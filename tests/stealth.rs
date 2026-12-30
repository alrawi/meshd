//! `stealth`: resting nodes and probes at the lighthouse, and two real nodes
//! behind a router that forgets idle connections.

mod common;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use meshd::ca;
use meshd::cert::{Cert, Kind};
use meshd::obfs::{Obfs, PacketKind};
use meshd::pad::PadData;
use meshd::probe::{Closed, Dialer, LhStream};
use meshd::session::{Initiator, TrustAnchor};
use meshd::tcp::TcpLimits;
use meshd::tcp_client::{ClientEvent, ClientTiming, TcpClient};
use meshd::transport::TransportMode;
use meshd::wire::{Have, Message, Packet, PKT_DATA};

const SEC: Duration = Duration::from_secs(1);

/// A lighthouse on which everything that is not resting goes quickly.
fn mesh() -> Mesh {
    mesh_idle(2 * SEC)
}

/// [`mesh`], keeping the silent sessions of peers that do not rest for `idle`.
fn mesh_idle(idle: Duration) -> Mesh {
    let limits = TcpLimits {
        idle_timeout: 2 * SEC,
        ..TcpLimits::default()
    };
    Mesh::with_tcp_custom(limits, |t| {
        t.session_idle = idle;
        t.peer_fresh = idle;
        t.rest_grace = 2 * SEC;
        t.probe_linger = SEC;
    })
}

struct Ident {
    cert: Cert,
    key: [u8; 32],
}

impl Ident {
    fn new(mesh: &Mesh, name: &str) -> Ident {
        let (cert, key) = issue(&mesh.ca_dir, name, &[], false);
        Ident { cert, key }
    }

    fn dialer(&self, mesh: &Mesh) -> Dialer {
        let SocketAddr::V4(target) = mesh.tcp_addr() else {
            panic!("not IPv4");
        };
        dialer(mesh, self, target)
    }

    fn tcp(&self, mesh: &Mesh) -> LhStream {
        LhStream::open(&self.dialer(mesh), true, WAIT, &AtomicBool::new(false)).unwrap()
    }

    fn udp(&self, mesh: &Mesh) -> Raw {
        Raw::connect(
            mesh.lh().local_addr(),
            &secret_of(&mesh.ca_dir),
            &self.cert,
            &self.key,
            &mesh.ca_pub,
            Kind::Lighthouse,
        )
        .expect("no handshake")
    }
}

fn dialer(mesh: &Mesh, id: &Ident, target: SocketAddrV4) -> Dialer {
    Dialer {
        obfs: Arc::new(Obfs::new(&secret_of(&mesh.ca_dir))),
        private_key: id.key,
        cert: id.cert.encode().unwrap(),
        ca_pub: mesh.ca_pub,
        crl: None,
        pad: PadData::default(),
        target: target.into(),
        other: None,
        web: None,
        fwmark: None,
        bound_if: None,
        timing: ClientTiming::default(),
    }
}

/// The next message `want` accepts, or `None` if none comes within `wait`.
fn next(s: &mut LhStream, wait: Duration, want: impl Fn(&Message) -> bool) -> Option<Message> {
    let end = Instant::now() + wait;
    loop {
        let left = end.checked_duration_since(Instant::now())?;
        match s.recv(left) {
            Ok(Some(m)) if want(&m) => return Some(m),
            Ok(Some(_)) => {}
            Ok(None) | Err(Closed) => return None,
        }
    }
}

fn closed_within(s: &mut LhStream, wait: Duration) -> bool {
    let end = Instant::now() + wait;
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        if s.recv(left) == Err(Closed) {
            return true;
        }
    }
    false
}

/// Put the node of `s` to rest for `ring_in` seconds.
fn rest(s: &mut LhStream, nonce: u64, ring_in: u32) {
    s.send(&Message::Rest {
        nonce,
        answers: 0,
        ring_in,
        have: Have::default(),
    })
    .unwrap();
    assert!(
        next(s, WAIT, |m| *m == Message::RestAck(nonce)).is_some(),
        "no RestAck"
    );
}

fn relay(from: &mut Raw, to: &Ident) {
    from.send(&Message::Relay {
        ip: to.cert.ip,
        inner: vec![PKT_DATA; 40],
        pad: 0,
    });
}

fn is_relay(m: &Message) -> bool {
    matches!(m, Message::Relay { .. })
}

fn resting(mesh: &Mesh) -> Vec<String> {
    mesh.lh().stats().resting.into_iter().map(|r| r.0).collect()
}

#[test]
fn a_resting_node_is_rung_when_it_asked_to_be_and_stays_online_until_then() {
    let mesh = mesh();
    let a = Ident::new(&mesh, "a");
    let mut s = a.tcp(&mesh);
    let asked = Instant::now();
    // longer than every idle limit of this lighthouse
    rest(&mut s, 11, 5);
    wait_until("resting", WAIT, || resting(&mesh) == ["a"]);
    assert!(mesh
        .lh()
        .stats()
        .report()
        .contains("a (resting, next check-in in 1 min)"));
    std::thread::sleep(3 * SEC);
    let stats = mesh.lh().stats();
    assert_eq!(
        (
            stats.nodes_online,
            stats.tcp_connections,
            stats.tcp_idle_closed
        ),
        (1, 1, 0)
    );
    assert!(next(&mut s, WAIT, |m| *m == Message::Ring(11)).is_some());
    let after = asked.elapsed();
    assert!(after >= 5 * SEC && after < 7 * SEC, "rung after {after:?}");
    // the answer rests again, without another RestAck
    s.send(&Message::Rest {
        nonce: 12,
        answers: 11,
        ring_in: 2,
        have: Have::default(),
    })
    .unwrap();
    let got = next(&mut s, WAIT, |m| {
        matches!(m, Message::Ring(_) | Message::RestAck(_))
    });
    assert_eq!(got, Some(Message::Ring(12)));
    // and no answer: forgotten, and the connection closed
    assert!(closed_within(&mut s, 5 * SEC));
    wait_until("offline", WAIT, || {
        resting(&mesh).is_empty() && mesh.lh().stats().nodes_online == 0
    });
}

#[test]
fn a_rest_out_of_range_or_over_udp_is_ignored() {
    let mesh = mesh();
    let a = Ident::new(&mesh, "a");
    let mut s = a.tcp(&mesh);
    for ring_in in [0, 7201] {
        s.send(&Message::Rest {
            nonce: 1,
            answers: 0,
            ring_in,
            have: Have::default(),
        })
        .ok();
    }
    assert_eq!(
        next(&mut s, SEC, |m| matches!(m, Message::RestAck(_))),
        None
    );
    let mut u = a.udp(&mesh);
    u.send(&Message::Rest {
        nonce: 1,
        answers: 0,
        ring_in: 60,
        have: Have::default(),
    });
    assert!(!u
        .recv_all(SEC)
        .iter()
        .any(|m| matches!(m, Message::RestAck(_))));
    assert!(resting(&mesh).is_empty());
}

#[test]
fn what_is_relayed_goes_down_the_doorbell_whatever_probes_and_strays_say() {
    let mesh = mesh_idle(60 * SEC);
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let epoch = secrets_of(&mesh.ca_dir).epoch();
    let mut peer = b.udp(&mesh);
    let mut bell = a.tcp(&mesh);
    rest(&mut bell, 1, 30);
    relay(&mut peer, &a);
    assert!(next(&mut bell, WAIT, is_relay).is_some());

    // probe connections of the same node
    let mut probes: Vec<LhStream> = (0..3).map(|_| a.tcp(&mesh)).collect();
    for (i, p) in probes.iter_mut().enumerate() {
        p.send(&Message::RestProbe {
            nonce: 100 + i as u64,
            ring_in: 2,
        })
        .unwrap();
    }
    // another session of the node over UDP that is not the node waking: it
    // says nothing, pings, and registers as `meshd rekey` does
    let mut other = a.udp(&mesh);
    other.send(&Message::Ping(5));
    other.send(&Message::Register {
        epoch: 0,
        endpoints: vec![],
    });
    assert!(!other.recv_all(SEC / 2).is_empty(), "still answered");
    relay(&mut peer, &a);
    assert!(next(&mut bell, WAIT, is_relay).is_some(), "moved away");
    assert_eq!(resting(&mesh), ["a"]);

    for (i, p) in probes.iter_mut().enumerate() {
        let got = next(p, WAIT, |m| {
            is_relay(m) || matches!(m, Message::ProbeRing(_))
        });
        assert_eq!(got, Some(Message::ProbeRing(100 + i as u64)));
        assert!(closed_within(p, 4 * SEC), "a probe stays open");
    }
    assert_eq!(mesh.lh().stats().tcp_closed_over_cap, 0);

    // the node waking: a REGISTER of its own over UDP
    let mut back = a.udp(&mesh);
    back.send(&Message::Register {
        epoch,
        endpoints: vec![],
    });
    wait_until("awake", WAIT, || resting(&mesh).is_empty());
    relay(&mut peer, &a);
    assert!(back.recv_all(SEC).iter().any(is_relay));
}

#[test]
fn a_node_holds_a_dozen_probes_at_most_and_they_take_no_other_connections_place() {
    let mesh = mesh();
    let a = Ident::new(&mesh, "a");
    let mut bell = a.tcp(&mesh);
    rest(&mut bell, 1, 60);
    let mut probes: Vec<LhStream> = Vec::new();
    for i in 0..14 {
        let mut p = a.tcp(&mesh);
        p.send(&Message::RestProbe {
            nonce: i,
            ring_in: 60,
        })
        .unwrap();
        probes.push(p);
    }
    for p in probes.iter_mut().take(2) {
        assert!(closed_within(p, WAIT), "the oldest are closed");
    }
    assert!(!closed_within(&mut probes[2], SEC));
    assert!(!closed_within(&mut bell, SEC), "the doorbell stays");
}

#[test]
fn revocation_ends_a_rest_and_its_probes_at_once() {
    let mesh = mesh();
    let a = Ident::new(&mesh, "a");
    let mut bell = a.tcp(&mesh);
    rest(&mut bell, 1, 60);
    let mut probe = a.tcp(&mesh);
    probe
        .send(&Message::RestProbe {
            nonce: 2,
            ring_in: 60,
        })
        .unwrap();
    // the CRL is sent at once, resting or not
    ca::revoke(&mesh.ca_dir, "a").unwrap();
    assert!(closed_within(&mut bell, WAIT));
    assert!(closed_within(&mut probe, WAIT));
    wait_until("forgotten", WAIT, || {
        resting(&mesh).is_empty() && mesh.lh().stats().nodes_online == 0
    });
}

// ------------------------------------------------- behind a forgetful router

/// A TCP proxy that behaves as a home router does with an idle connection:
/// after a silence longer than it keeps, everything goes nowhere, in both
/// directions, and neither end is told (no FIN, no RST; writes into it
/// still succeed, and what the node sends does not bring the path back).
struct Router {
    port: u16,
    keeps_ms: Arc<AtomicU64>,
    forgotten: Arc<AtomicU64>,
    /// Chunks passed on, either way.
    passed: Arc<AtomicU64>,
    /// The connections made so far.
    conns: Arc<Mutex<Vec<Conn>>>,
    /// Send TCP keepalives every second to what connects from now on, as a
    /// web server in the way does.
    keepalives: Arc<AtomicBool>,
}

/// When something last passed on a connection, and whether it was forgotten.
type Conn = Arc<Mutex<(Instant, bool)>>;

impl Router {
    fn start(to: SocketAddr, keeps: Duration) -> Router {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let router = Router {
            port: listener.local_addr().unwrap().port(),
            keeps_ms: Arc::new(AtomicU64::new(keeps.as_millis() as u64)),
            forgotten: Arc::default(),
            passed: Arc::default(),
            conns: Arc::default(),
            keepalives: Arc::default(),
        };
        let conns = router.conns.clone();
        let keepalives = router.keepalives.clone();
        let (keeps, forgotten, passed) = (
            router.keeps_ms.clone(),
            router.forgotten.clone(),
            router.passed.clone(),
        );
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let Ok(server) = TcpStream::connect(to) else {
                    continue;
                };
                if keepalives.load(Ordering::SeqCst) {
                    let every = socket2::TcpKeepalive::new()
                        .with_time(SEC)
                        .with_interval(SEC);
                    socket2::SockRef::from(&client)
                        .set_tcp_keepalive(&every)
                        .unwrap();
                }
                let state: Conn = Arc::new(Mutex::new((Instant::now(), false)));
                conns.lock().unwrap().push(state.clone());
                for (mut from, mut into) in [
                    (client.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, client),
                ] {
                    let (state, keeps, forgotten, passed) = (
                        state.clone(),
                        keeps.clone(),
                        forgotten.clone(),
                        passed.clone(),
                    );
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        loop {
                            let n = from.read(&mut buf).unwrap_or(0);
                            let mut st = state.lock().unwrap();
                            let limit = Duration::from_millis(keeps.load(Ordering::SeqCst));
                            if !st.1 && st.0.elapsed() > limit {
                                st.1 = true;
                                if n > 0 {
                                    forgotten.fetch_add(1, Ordering::SeqCst);
                                }
                            }
                            if st.1 {
                                if n == 0 {
                                    return;
                                }
                                continue;
                            }
                            st.0 = Instant::now();
                            drop(st);
                            if n == 0 || into.write_all(&buf[..n]).is_err() {
                                let _ = into.shutdown(Shutdown::Both);
                                return;
                            }
                            passed.fetch_add(1, Ordering::SeqCst);
                        }
                    });
                }
            }
        });
        router
    }

    /// Forget every connection there is now; new ones work.
    fn cut(&self) {
        for c in self.conns.lock().unwrap().iter() {
            c.lock().unwrap().1 = true;
        }
    }
}

fn quick_stealth() -> meshd::stealth::Timing {
    meshd::stealth::Timing {
        ring_margin: SEC,
        ack_timeout: 2 * SEC,
        open_timeout: 5 * SEC,
        probe_margin: 2 * SEC,
        probe_fuzz: 0.0,
        check_margin: 2 * SEC,
        stagger: (SEC / 10, SEC / 5),
        ..meshd::stealth::Timing::default()
    }
}

fn state(n: &TestNode) -> String {
    n.status().stealth.unwrap_or_default()
}

#[test]
fn a_node_behind_a_forgetful_router_learns_its_limit_rests_and_stays_reachable() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| {
        t.rest_grace = 2 * SEC;
        t.probe_linger = SEC;
    });
    let router = Router::start(mesh.tcp_addr(), 8 * SEC);
    let tap = Tap::start(mesh.lh().local_addr());
    let b = mesh.node("b", NodeCfg::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            stealth: Some(vec![2, 4, 6, 10]),
            lighthouse_host: Some(tap.addr.to_string()),
            lighthouse_tcp: Some(format!("127.0.0.1:{}", router.port)),
            timing: Some(meshd::node::Timing {
                stealth: quick_stealth(),
                ..fast_timing()
            }),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&a, &b]);
    let pkt = |from: &TestNode, to: &TestNode, tag| packet(from.ip(), to.ip(), tag);
    deliver_eventually(&a.os, &b.os, &pkt(&a, &b, 1), WAIT);
    deliver_eventually(&b.os, &a.os, &pkt(&b, &a, 2), WAIT);

    // the profile: 6 s is kept, 10 s is not
    wait_until("the profile", 3 * WAIT, || {
        std::fs::read_to_string(a.dir.join("stealth.toml"))
            .is_ok_and(|t| t.contains("limit_secs = 6"))
    });
    wait_until("a to rest", WAIT, || {
        state(&a).starts_with("resting") && state(&a).ends_with("at least 6 s")
    });
    // once the peer has given up on the session, a resting node sends nothing
    // over UDP, and next to nothing over TCP
    std::thread::sleep(6 * SEC);
    let (udp, tcp, lost) = (
        tap.up().len(),
        router.passed.load(Ordering::SeqCst),
        router.forgotten.load(Ordering::SeqCst),
    );
    std::thread::sleep(12 * SEC);
    assert!(state(&a).starts_with("resting"), "{}", state(&a));
    assert_eq!(tap.up().len(), udp, "UDP from a resting node");
    let tcp = router.passed.load(Ordering::SeqCst) - tcp;
    // a ring and its answer, every 1 to 4 s
    assert!((6..=26).contains(&tcp), "{tcp} chunks in 12 s");
    assert_eq!(router.forgotten.load(Ordering::SeqCst), lost);
    assert_eq!(
        a.status().peer("b").unwrap().path,
        meshd::node::PathState::Idle
    );

    // a peer reaches it while it rests
    deliver_eventually(&b.os, &a.os, &pkt(&b, &a, 3), WAIT);
    // (what passes the tap is noted by a thread of its own)
    wait_until("a on UDP again", WAIT, || tap.up().len() > udp);

    // the router gets stingier: rings are lost, the range shrinks, and the
    // node is reachable again
    wait_until("a to rest", WAIT, || state(&a).starts_with("resting"));
    router.keeps_ms.store(2500, Ordering::SeqCst);
    wait_until("a lost ring", 3 * WAIT, || {
        router.forgotten.load(Ordering::SeqCst) > lost
    });
    // gaps of at most 2 s from then on: nothing more is lost
    let mut settled = (router.forgotten.load(Ordering::SeqCst), Instant::now());
    wait_until("the range to settle", 6 * WAIT, || {
        let now = router.forgotten.load(Ordering::SeqCst);
        if now != settled.0 {
            settled = (now, Instant::now());
        }
        settled.1.elapsed() > 8 * SEC && state(&a).starts_with("resting")
    });
    deliver_eventually(&b.os, &a.os, &pkt(&b, &a, 4), WAIT);
    deliver_eventually(&a.os, &b.os, &pkt(&a, &b, 5), WAIT);
}

/// Inject at `from` until `to` has it; how long that took.
fn answered_after(from: &TestNode, to: &TestNode, tag: u32) -> Duration {
    let pkt = packet(from.ip(), to.ip(), tag);
    let start = Instant::now();
    loop {
        from.os.inject(&pkt);
        while let Some(got) = to.os.recv_timeout(SEC / 20) {
            if got == pkt {
                return start.elapsed();
            }
        }
        assert!(start.elapsed() < WAIT, "packet {tag} was never delivered");
    }
}

/// A node with stealth on, whose peers give up after `dead`.
fn sleeper(dead: Duration) -> NodeCfg {
    NodeCfg {
        stealth: Some(vec![3]),
        timing: Some(meshd::node::Timing {
            peer_dead_after: dead,
            stealth: quick_stealth(),
            ..fast_timing()
        }),
        ..NodeCfg::default()
    }
}

fn awake_peer(dead: Duration) -> NodeCfg {
    NodeCfg {
        timing: Some(meshd::node::Timing {
            peer_dead_after: dead,
            ..fast_timing()
        }),
        ..NodeCfg::default()
    }
}

#[test]
fn a_call_at_any_moment_around_the_lapse_is_answered_at_once() {
    let mesh = Mesh::with_tcp();
    // peers give up after 12 s: the node stops sending on a session 10 s
    // after going quiet, which it does 1 s after the last packet
    let dead = 12 * SEC;
    let b = mesh.node("b", awake_peer(dead));
    let a = mesh.node("a", sleeper(dead));
    mesh.wait_peers(&[&a, &b]);
    wait_until("a to rest", WAIT, || state(&a).starts_with("resting"));
    let mut tag = 0;
    for after_ms in [8_000, 11_200, 11_800, 12_400, 13_000, 14_500] {
        answered_after(&a, &b, tag + 1);
        answered_after(&b, &a, tag + 2);
        std::thread::sleep(Duration::from_millis(after_ms));
        let there = answered_after(&b, &a, tag + 3);
        let back = answered_after(&a, &b, tag + 4);
        println!("{after_ms} ms after traffic: there {there:?}, back {back:?}");
        assert!(
            there < SEC && back < SEC,
            "{after_ms} ms: {there:?}, {back:?}"
        );
        tag += 4;
    }
}

#[test]
fn a_restarted_node_is_reached_before_the_peer_gives_up_on_the_old_session() {
    let mesh = Mesh::with_tcp();
    let dead = 12 * SEC;
    let b = mesh.node("b", awake_peer(dead));
    let (cert, key) = issue(&mesh.ca_dir, "a", &[], false);
    let start = || mesh.node_with("a", cert.clone(), key, &mesh.ca_pub, sleeper(dead));
    let a = start();
    mesh.wait_peers(&[&a, &b]);
    answered_after(&a, &b, 1);
    answered_after(&b, &a, 2);
    drop(a);
    let a = start();
    let took = answered_after(&b, &a, 3);
    println!("reached {took:?} after the restart");
    assert!(took < 4 * SEC, "{took:?}");
}

#[test]
fn a_node_that_wakes_onto_a_dead_doorbell_without_udp_gets_through() {
    let mesh = Mesh::with_tcp();
    let router = Router::start(mesh.tcp_addr(), 600 * SEC);
    let tap = Tap::start(mesh.lh().local_addr());
    let b = mesh.node("b", NodeCfg::default());
    let mut cfg = sleeper(4 * SEC);
    // (neither the overdue ring nor the lighthouse's silence, for which a
    // real node waits 35 s, is what is to find the dead connection here)
    if let Some(t) = &mut cfg.timing {
        t.lighthouse_dead_after = 35 * SEC;
        t.stealth.ring_margin = 600 * SEC;
    }
    let a = mesh.node(
        "a",
        NodeCfg {
            // no direct path that would go around the blocked UDP
            relay_only: true,
            lighthouse_host: Some(tap.addr.to_string()),
            lighthouse_tcp: Some(format!("127.0.0.1:{}", router.port)),
            ..cfg
        },
    );
    mesh.wait_peers(&[&a, &b]);
    answered_after(&a, &b, 1);
    for round in 0..3 {
        wait_until("a to rest", WAIT, || state(&a).starts_with("resting"));
        std::thread::sleep(5 * SEC);
        tap.set_blocked(true);
        router.cut();
        let took = answered_after(&a, &b, 10 + round);
        println!("through {took:?} after waking");
        // (about 2 s when all is well; a connection held silent by the
        // lighthouse lasts 10 s and more)
        assert!(took < 8 * SEC, "{took:?}");
        tap.set_blocked(false);
    }
}

fn epoch_of(n: &TestNode) -> u32 {
    meshd::config::load_secrets(&n.dir).unwrap().epoch()
}

fn rests(n: &TestNode) {
    wait_until("the node to rest", 2 * WAIT, || {
        state(n).starts_with("resting")
    });
}

/// How a resting node comes to miss what the lighthouse gives out.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Missed {
    /// The router has dropped the doorbell: what is pushed goes nowhere.
    DeadDoorbell,
    LighthouseDown,
    /// Not at all: a secret and a revocation are pushed, a new node is not.
    Resting,
}

/// A rotated secret, a revocation and a new node, made while `a` rests: it
/// has all three after its next check-in.
fn a_resting_node_catches_up(missed: Missed, transport: TransportMode) {
    let mut mesh = Mesh::with_tcp();
    let router = Router::start(mesh.tcp_addr(), 600 * SEC);
    let tap = Tap::start(mesh.lh().local_addr());
    let b = mesh.node("b", NodeCfg::default());
    let mut cfg = sleeper(4 * SEC);
    if missed == Missed::DeadDoorbell {
        cfg.relay_only = true;
        cfg.lighthouse_host = Some(tap.addr.to_string());
        cfg.lighthouse_tcp = Some(format!("127.0.0.1:{}", router.port));
    }
    cfg.transport = Some(transport);
    let a = mesh.node("a", cfg);
    let _c = Ident::new(&mesh, "c");
    mesh.wait_peers(&[&a, &b]);
    rests(&a);
    std::thread::sleep(SEC);
    match missed {
        Missed::DeadDoorbell => {
            tap.set_blocked(true);
            router.cut();
        }
        Missed::LighthouseDown => mesh.stop_lighthouse(),
        Missed::Resting => {}
    }
    ca::rotate_secret(&mesh.ca_dir, 90, false).unwrap();
    ca::revoke(&mesh.ca_dir, "c").unwrap();
    if missed == Missed::LighthouseDown {
        std::thread::sleep(SEC);
        mesh.start_lighthouse_again();
    }
    let _d = mesh.node("d", NodeCfg::default());
    wait_until("a to have all three", 2 * WAIT, || {
        // and, when nothing was lost, none of it wakes the node
        if missed == Missed::Resting {
            assert!(state(&a).starts_with("resting"), "{}", state(&a));
        }
        epoch_of(&a) == 2
            && std::fs::read(meshd::config::crl_path(&a.dir)).is_ok_and(|c| !c.is_empty())
            && a.status().peer("d").is_some()
    });
    rests(&a);
    answered_after(&b, &a, 1);
}

#[test]
fn a_resting_node_catches_up_at_a_check_in() {
    a_resting_node_catches_up(Missed::Resting, TransportMode::Auto);
}

#[test]
fn a_resting_node_catches_up_after_the_lighthouse_was_down() {
    a_resting_node_catches_up(Missed::LighthouseDown, TransportMode::Auto);
    a_resting_node_catches_up(Missed::LighthouseDown, TransportMode::Tcp);
}

#[test]
fn a_resting_node_catches_up_after_its_doorbell_was_dead() {
    a_resting_node_catches_up(Missed::DeadDoorbell, TransportMode::Auto);
    a_resting_node_catches_up(Missed::DeadDoorbell, TransportMode::Tcp);
}

#[test]
fn a_node_that_is_gone_leaves_a_resting_nodes_list() {
    let mesh = mesh();
    let b = mesh.node("b", NodeCfg::default());
    let d = mesh.node("d", NodeCfg::default());
    let a = mesh.node("a", sleeper(4 * SEC));
    mesh.wait_peers(&[&a, &b, &d]);
    rests(&a);
    drop(d);
    wait_until("d to be forgotten", 2 * WAIT, || {
        assert!(state(&a).starts_with("resting"), "{}", state(&a));
        a.status().peer("d").is_none()
    });
    assert!(a.status().peer("b").is_some());
}

/// A check-in of a node that has everything is the ring and nothing else.
#[test]
fn a_check_in_brings_only_what_the_node_lacks() {
    let mesh = Mesh::with_tcp();
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let mut bell = a.tcp(&mesh);
    let nothing = Have {
        epoch: 1,
        crl: 0,
        nodes: meshd::wire::list_digest(Vec::new()),
    };
    // what is sent on the doorbell from a `Rest` on, up to the ring
    let check_in = |bell: &mut LhStream, nonce, have| {
        bell.send(&Message::Rest {
            nonce,
            answers: nonce - 1,
            ring_in: 1,
            have,
        })
        .unwrap();
        let mut got = Vec::new();
        loop {
            match bell.recv(WAIT).unwrap().expect("no ring") {
                Message::Ring(n) if n == nonce => return got,
                m => got.push(m),
            }
        }
    };
    // (what the handshake left behind)
    while bell.recv(SEC).unwrap().is_some() {}
    for nonce in 1..4 {
        let got = check_in(&mut bell, nonce, nothing);
        assert!(got.iter().all(|m| *m == Message::RestAck(nonce)), "{got:?}");
    }
    let mut peer = b.udp(&mesh);
    peer.send(&Message::Ping(1));
    // (it comes by another way than the `Rest`, which may not overtake it)
    wait_until("b online", WAIT, || mesh.lh().stats().nodes_online == 2);
    let got = check_in(&mut bell, 5, nothing);
    assert!(
        matches!(got[..], [Message::Peer { .. }]),
        "the new node, and nothing else: {got:?}"
    );
    let Message::Peer { endpoints, cert } = got[0].clone() else {
        unreachable!();
    };
    let has_it = Have {
        nodes: meshd::wire::list_digest(vec![(b.cert.ip, cert, endpoints)]),
        ..nothing
    };
    assert_eq!(check_in(&mut bell, 6, has_it), []);
    ca::rotate_secret(&mesh.ca_dir, 90, false).unwrap();
    // (the push)
    while !matches!(bell.recv(WAIT).unwrap(), Some(Message::Secret { .. })) {}
    let has_secret = Have { epoch: 2, ..has_it };
    assert_eq!(check_in(&mut bell, 7, has_secret), []);
}

/// Resting and waking push the other nodes nothing.
#[test]
fn going_to_rest_and_waking_pushes_nothing_to_the_others() {
    let mesh = Mesh::with_tcp();
    let b = mesh.node("b", NodeCfg::default());
    // (with an IPv6 address to report, on a machine that has IPv6)
    let mut cfg = sleeper(4 * SEC);
    cfg.local_ips6 = vec!["fd00::5".parse().unwrap()];
    let a = mesh.node("a", cfg);
    mesh.wait_peers(&[&a, &b]);
    answered_after(&a, &b, 1);
    rests(&a);
    // (what joining caused has been pushed by now)
    std::thread::sleep(3 * SEC);
    let before = mesh.lh().stats();
    for round in 0..5 {
        answered_after(&a, &b, 10 + round);
        rests(&a);
    }
    std::thread::sleep(3 * SEC);
    let after = mesh.lh().stats();
    let (registers, pushes) = (
        after.registers - before.registers,
        after.peer_pushes - before.peer_pushes,
    );
    println!("5 rests: {registers} REGISTERs, {pushes} pushes");
    assert!(registers >= 5, "{registers}");
    assert_eq!(pushes, 0);
}

/// The `REGISTER` of a waking node goes out over UDP and over the doorbell.
/// The doorbell's copy first is not news that the node has lost its address.
#[test]
fn a_waking_node_heard_over_tcp_first_is_not_announced_without_an_address() {
    let mesh = Mesh::with_tcp();
    let tap = Tap::start(mesh.lh().local_addr());
    let b = mesh.node("b", NodeCfg::default());
    let mut cfg = sleeper(4 * SEC);
    cfg.lighthouse_host = Some(tap.addr.to_string());
    let a = mesh.node("a", cfg);
    mesh.wait_peers(&[&a, &b]);
    answered_after(&a, &b, 1);
    rests(&a);
    std::thread::sleep(3 * SEC);
    let before = mesh.lh().stats();
    tap.set_blocked(true);
    a.os.inject(&packet(a.ip(), b.ip(), 2));
    std::thread::sleep(SEC / 2);
    tap.set_blocked(false);
    std::thread::sleep(2 * SEC);
    let after = mesh.lh().stats();
    assert!(after.registers > before.registers);
    assert_eq!(after.peer_pushes, before.peer_pushes);
}

/// Something on the way that closes a connection once it has been silent for
/// `idle` (a proxy's read timeout, a firewall that resets). Returns its
/// address.
fn closer(to: SocketAddr, idle: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let server = TcpStream::connect(to).unwrap();
            let last = Arc::new(Mutex::new(Instant::now()));
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                let last = last.clone();
                from.set_read_timeout(Some(SEC / 10)).unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    loop {
                        match from.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                *last.lock().unwrap() = Instant::now();
                                if to.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                if last.lock().unwrap().elapsed() > idle {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let _ = to.shutdown(Shutdown::Both);
                    let _ = from.shutdown(Shutdown::Both);
                });
            }
        }
    });
    addr
}

/// Where idle connections are closed, the profile still ends, and says why.
#[test]
fn a_proxy_that_closes_idle_connections_ends_the_profile() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| {
        t.rest_grace = 2 * SEC;
        t.probe_linger = SEC;
    });
    let proxy = closer(mesh.tcp_addr(), 5 * SEC / 2);
    let mut timing = fast_timing();
    timing.stealth = meshd::stealth::Timing {
        probe_retry: 2 * SEC,
        ..quick_stealth()
    };
    let a = mesh.node(
        "a",
        NodeCfg {
            stealth: Some(vec![4, 6]),
            lighthouse_tcp: Some(proxy.to_string()),
            timing: Some(timing),
            ..NodeCfg::default()
        },
    );
    wait_until("the profile to end", 4 * WAIT, || {
        state(&a).starts_with("unavailable")
    });
    assert!(
        state(&a).contains("closes idle connections after about"),
        "{}",
        state(&a)
    );
    wait_until("the turn to be given back", WAIT, || {
        mesh.lh().stats().measuring == (Vec::new(), 0)
    });
}

/// A node whose word that it has measured never arrives does not keep its
/// turn.
#[test]
fn a_turn_without_probe_connections_is_given_up() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| {
        t.probe_linger = SEC;
        t.probe_idle = 3 * SEC;
    });
    let n = Ident::new(&mesh, "n");
    let mut bell = n.tcp(&mesh);
    bell.send(&Message::Register {
        epoch: 1,
        endpoints: Vec::new(),
    })
    .unwrap();
    wait_until("the node", WAIT, || mesh.lh().stats().nodes_online == 1);
    let mut probe = n.tcp(&mesh);
    probe
        .send(&Message::RestProbe {
            nonce: 1,
            ring_in: 1,
        })
        .unwrap();
    wait_until("the turn", WAIT, || {
        mesh.lh().stats().measuring.0.len() == 1
    });
    wait_until("the turn to end", WAIT, || {
        mesh.lh().stats().measuring.0.is_empty()
    });
}

/// Probes are by turns, two nodes at a time, and take nothing from the caps
/// that ordinary connections are counted against.
#[test]
fn nodes_behind_one_address_measure_in_turn_and_nobody_is_refused() {
    // room for the doorbells and the ordinary node, not for probes as well
    let limits = TcpLimits {
        auth_per_ip: 14,
        ..TcpLimits::default()
    };
    let mesh = Mesh::with_tcp_custom(limits, |t| {
        t.probe_linger = SEC;
        t.probe_ask = SEC;
    });
    let ordinary = mesh.node("o", NodeCfg::tcp());
    let ladder = vec![2, 3, 4, 5, 6, 7, 8, 9];
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .map(|name| {
            mesh.node(
                name,
                NodeCfg {
                    stealth: Some(ladder.clone()),
                    timing: Some(meshd::node::Timing {
                        stealth: quick_stealth(),
                        ..fast_timing()
                    }),
                    ..NodeCfg::default()
                },
            )
        })
        .collect();
    let measured = |n: &TestNode| {
        std::fs::read_to_string(n.dir.join("stealth.toml"))
            .is_ok_and(|t| t.contains("limit_secs = 9"))
    };
    let waiting = "waiting for its turn to measure the router";
    wait_until("somebody to wait", WAIT, || {
        nodes.iter().any(|n| state(n).starts_with(waiting))
    });
    wait_until("all to be measured", 6 * WAIT, || {
        assert!(mesh.lh().stats().measuring.0.len() <= 2);
        nodes.iter().all(measured)
    });
    assert_eq!(mesh.lh().stats().tcp_rejected_cap, 0);
    wait_until("the turns to be given back", WAIT, || {
        mesh.lh().stats().measuring == (Vec::new(), 0)
    });
    answered_after(&ordinary, &nodes[0], 1);
}

/// A TCP connection to the lighthouse, datagram by datagram.
fn tcp_datagrams(mesh: &Mesh) -> (TcpClient, Receiver<ClientEvent>, Arc<Obfs>) {
    let obfs = Arc::new(Obfs::new(&secret_of(&mesh.ca_dir)));
    let (tx, rx) = channel();
    let keys = obfs.clone();
    let client = TcpClient::start(
        ClientTiming::default(),
        move || Some(keys.newest_stream_key()),
        move |e| {
            let _ = tx.send(e);
        },
    )
    .unwrap();
    let SocketAddr::V4(target) = mesh.tcp_addr() else {
        panic!("not IPv4");
    };
    client.set_route(Some(target.into()), None);
    client.set_wanted(true);
    assert!(matches!(rx.recv_timeout(WAIT), Ok(ClientEvent::Up(_))));
    (client, rx, obfs)
}

/// Make `n` handshakes on one connection, sending `msg` in each new session,
/// then `old` in the first one; what comes back to that.
fn answers_of_an_old_session(mesh: &Mesh, n: u32, msg: Message, old: Message) -> Vec<Message> {
    let id = Ident::new(mesh, "a");
    let (client, rx, obfs) = tcp_datagrams(mesh);
    let send = |kind, p: &Packet| {
        let bytes = seal_as(&obfs, kind, &p.encode().unwrap()).unwrap();
        assert!(client.send(bytes, false));
    };
    let datagram = |wait| loop {
        match rx.recv_timeout(wait) {
            Ok(ClientEvent::Datagram(d)) => {
                if let Ok(o) = obfs.open_at(&d, meshd::cert::now_unix()) {
                    return Packet::decode(&o.packet).ok();
                }
            }
            _ => return None,
        }
    };
    let seal = |session: &mut meshd::session::Session, to, msg: &Message| {
        let (counter, ciphertext) = session.seal(&msg.encode().unwrap()).unwrap();
        let data = Packet::Data {
            receiver_idx: to,
            counter,
            ciphertext,
        };
        send(PacketKind::Control, &data);
    };
    let mut sessions = Vec::new();
    for init_idx in 1..=n {
        let cert = id.cert.encode().unwrap();
        let mut i = Initiator::new(&id.key, cert).unwrap();
        let msg1 = i.write_msg1().unwrap();
        send(
            PacketKind::Handshake,
            &Packet::Hs1 {
                init_idx,
                msg: msg1,
            },
        );
        let (resp_idx, msg2) = loop {
            match datagram(WAIT).expect("no HS2") {
                Packet::Hs2 {
                    resp_idx,
                    init_idx: to,
                    msg,
                } if to == init_idx => break (resp_idx, msg),
                _ => {}
            }
        };
        let anchor = TrustAnchor {
            ca_pub: &mesh.ca_pub,
            crl: None,
            now: meshd::cert::now_unix(),
        };
        let accepted = i
            .read_msg2(&msg2, &anchor, |_| Ok(()))
            .map_err(|e| e.into_error())
            .unwrap();
        let (msg3, mut session, _) = accepted.write_msg3().unwrap();
        send(
            PacketKind::Handshake,
            &Packet::Hs3 {
                resp_idx,
                msg: msg3,
            },
        );
        seal(&mut session, resp_idx, &msg);
        sessions.push((init_idx, resp_idx, session));
    }
    // (everything sent so far has been dealt with)
    while datagram(2 * SEC).is_some() {}
    let (local, remote, first) = &mut sessions[0];
    seal(first, *remote, &old);
    let mut got = Vec::new();
    while let Some(p) = datagram(2 * SEC) {
        if let Packet::Data {
            receiver_idx,
            counter,
            ciphertext,
        } = p
        {
            if receiver_idx == *local {
                let plain = first.open(counter, &ciphertext).unwrap();
                got.push(Message::decode(&plain).unwrap());
            }
        }
    }
    got
}

/// A node could have the lighthouse keep any number of sessions otherwise.
#[test]
fn a_new_probe_on_a_connection_ends_the_session_of_the_one_before() {
    let probe = Message::RestProbe {
        nonce: 7,
        ring_in: 1,
    };
    let got = answers_of_an_old_session(&Mesh::with_tcp(), 20, probe.clone(), probe);
    assert_eq!(got, []);
}

#[test]
fn a_new_rest_on_a_connection_leaves_the_old_sessions_to_be_dropped() {
    let rest = Message::Rest {
        nonce: 7,
        answers: 0,
        ring_in: 600,
        have: Have::default(),
    };
    let got = answers_of_an_old_session(&Mesh::with_tcp(), 20, rest, Message::Ping(1));
    assert_eq!(got, []);
}

#[test]
fn a_probe_is_never_where_a_nodes_traffic_goes() {
    let mesh = Mesh::with_tcp();
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let mut peer = b.udp(&mesh);
    // the only connection this lighthouse has had from `a`, as after it was
    // restarted
    let mut probe = a.tcp(&mesh);
    probe
        .send(&Message::RestProbe {
            nonce: 1,
            ring_in: 60,
        })
        .unwrap();
    std::thread::sleep(SEC);
    relay(&mut peer, &a);
    assert_eq!(next(&mut probe, 2 * SEC, is_relay), None);
}

/// A node that was restarted and whose REGISTER was lost.
#[test]
fn what_a_new_session_relays_ends_the_rest() {
    let mesh = Mesh::with_tcp();
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let mut peer = b.udp(&mesh);
    let mut bell = a.tcp(&mesh);
    rest(&mut bell, 1, 600);
    let mut again = a.udp(&mesh);
    relay(&mut again, &b);
    std::thread::sleep(SEC / 2);
    relay(&mut peer, &a);
    assert!(again.recv_all(SEC).iter().any(is_relay));
    assert!(resting(&mesh).is_empty());
}

/// Linux counts the segments that come in, which is how this is seen.
#[cfg(target_os = "linux")]
#[test]
fn what_others_keep_alive_is_not_saved_as_the_routers_limit() {
    let mesh = Mesh::with_tcp();
    let router = Router::start(mesh.tcp_addr(), 600 * SEC);
    router.keepalives.store(true, Ordering::SeqCst);
    let b = mesh.node("b", NodeCfg::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            stealth: Some(vec![9]),
            lighthouse_tcp: Some(format!("127.0.0.1:{}", router.port)),
            timing: Some(meshd::node::Timing {
                stealth: quick_stealth(),
                ..fast_timing()
            }),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&a, &b]);
    wait_until("a to rest and say why", 2 * WAIT, || {
        state(&a).starts_with("resting") && state(&a).contains("keepalives")
    });
    assert!(!a.dir.join("stealth.toml").exists());
    answered_after(&b, &a, 1);
}

/// A datagram sent before the `Rest`, over UDP, that arrives after it: only
/// its counter says that it is no sign of life.
#[test]
fn a_late_packet_over_udp_does_not_end_the_rest() {
    let mesh = Mesh::with_tcp();
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let mut peer = b.udp(&mesh);
    let mut udp = a.udp(&mesh);
    let mut seal = |msg: &Message| {
        let (counter, ciphertext) = udp.sess.seal(&msg.encode().unwrap()).unwrap();
        let data = Packet::Data {
            receiver_idx: udp.remote_idx,
            counter,
            ciphertext,
        };
        seal_as(&udp.obfs, PacketKind::Control, &data.encode().unwrap()).unwrap()
    };
    let late = seal(&Message::Ping(1));
    let rest = seal(&Message::Rest {
        nonce: 1,
        answers: 0,
        ring_in: 600,
        have: Have::default(),
    });
    // the same session's `Rest`, on a connection
    let (client, rx, obfs) = tcp_datagrams(&mesh);
    let cert = a.cert.encode().unwrap();
    let msg = Initiator::new(&a.key, cert).unwrap().write_msg1().unwrap();
    let hs1 = Packet::Hs1 { init_idx: 9, msg };
    let hs1 = seal_as(&obfs, PacketKind::Handshake, &hs1.encode().unwrap()).unwrap();
    assert!(client.send(hs1, false));
    assert!(client.send(rest, false));
    wait_until("a to rest", WAIT, || resting(&mesh) == ["a"]);
    while rx.recv_timeout(SEC).is_ok() {}
    udp.sock.send_to(&late, udp.peer).unwrap();
    std::thread::sleep(SEC);
    assert_eq!(resting(&mesh), ["a"]);
    relay(&mut peer, &a);
    let came = std::iter::from_fn(|| rx.recv_timeout(2 * SEC).ok())
        .any(|e| matches!(e, ClientEvent::Datagram(_)));
    assert!(came, "what is relayed still goes down the doorbell");
}

/// A node may hold two TCP connections; the one it rests on is not the one
/// that goes when more come.
#[test]
fn the_doorbell_is_not_closed_for_the_nodes_other_connections() {
    let mesh = Mesh::with_tcp();
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let mut peer = b.udp(&mesh);
    let mut bell = a.tcp(&mesh);
    rest(&mut bell, 1, 600);
    let others: Vec<LhStream> = (0..3)
        .map(|i| {
            let mut s = a.tcp(&mesh);
            s.send(&Message::Ping(i)).unwrap();
            assert!(next(&mut s, WAIT, |m| *m == Message::Pong(i)).is_some());
            s
        })
        .collect();
    relay(&mut peer, &a);
    assert!(next(&mut bell, WAIT, is_relay).is_some());
    drop(others);
}

/// Two nodes with stealth on, one without UDP: both rest, call each other,
/// and one is restarted while it rests.
#[test]
fn two_resting_nodes_reach_each_other_also_after_a_restart_and_without_udp() {
    let mesh = Mesh::with_tcp();
    let tap = Tap::start(mesh.lh().local_addr());
    let dead = 4 * SEC;
    let (cert, key) = issue(&mesh.ca_dir, "a", &[], false);
    let start = || mesh.node_with("a", cert.clone(), key, &mesh.ca_pub, sleeper(dead));
    let a = start();
    let b = mesh.node(
        "b",
        NodeCfg {
            relay_only: true,
            lighthouse_host: Some(tap.addr.to_string()),
            ..sleeper(dead)
        },
    );
    mesh.wait_peers(&[&a, &b]);
    tap.set_blocked(true);
    for round in 0..2 {
        rests(&a);
        rests(&b);
        std::thread::sleep(dead);
        answered_after(&a, &b, 10 * round + 1);
        rests(&a);
        rests(&b);
        answered_after(&b, &a, 10 * round + 2);
    }
    rests(&a);
    drop(a);
    let a = start();
    answered_after(&b, &a, 30);
    rests(&a);
    answered_after(&b, &a, 31);
}

/// The wall clock jumps ahead of the monotonic one: the machine slept, and
/// what it rested on is gone.
#[test]
fn a_node_that_slept_wakes_and_connects_again() {
    let mesh = Mesh::with_tcp();
    let router = Router::start(mesh.tcp_addr(), 600 * SEC);
    let ahead = Arc::new(AtomicU32::new(0));
    let b = mesh.node("b", NodeCfg::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            wall_ahead: Some(ahead.clone()),
            lighthouse_tcp: Some(format!("127.0.0.1:{}", router.port)),
            ..sleeper(4 * SEC)
        },
    );
    mesh.wait_peers(&[&a, &b]);
    rests(&a);
    let before = router.conns.lock().unwrap().len();
    ahead.store(600, Ordering::SeqCst);
    wait_until("another doorbell", WAIT, || {
        router.conns.lock().unwrap().len() > before
    });
    rests(&a);
    answered_after(&b, &a, 1);
}

/// One packet, injected once: did it arrive?
fn sent_once(from: &TestNode, to: &TestNode, tag: u32) -> bool {
    let pkt = packet(from.ip(), to.ip(), tag);
    let start = Instant::now();
    from.os.inject(&pkt);
    while start.elapsed() < 9 * SEC {
        if to.os.recv_timeout(SEC / 20).is_some_and(|p| p == pkt) {
            return true;
        }
    }
    false
}

/// The packet that wakes a node is sent once, and whichever of its answers
/// reaches the lighthouse last, over TCP or UDP, it arrives.
#[test]
fn no_packet_that_wakes_a_resting_node_is_lost() {
    const PAIRS: u32 = 6;
    const EACH: u32 = 50;
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| {
        t.probe_ask = SEC;
        // (all behind one address)
        t.handshake_per_ip = meshd::limiter::Limit {
            burst: 1000.0,
            per_sec: 1000.0,
        };
    });
    let dead = 2 * SEC;
    let pairs: Vec<(TestNode, TestNode)> = (0..PAIRS)
        .map(|i| {
            let mut s = sleeper(dead);
            s.stealth = Some(vec![2]);
            (
                mesh.node(&format!("a{i}"), s),
                mesh.node(&format!("c{i}"), awake_peer(dead)),
            )
        })
        .collect();
    for (a, c) in &pairs {
        mesh.wait_peers(&[a, c]);
        answered_after(a, c, 1);
    }
    let lost = AtomicU64::new(0);
    std::thread::scope(|scope| {
        for (i, (a, c)) in pairs.iter().enumerate() {
            let lost = &lost;
            scope.spawn(move || {
                for n in 0..EACH {
                    let end = Instant::now() + 3 * WAIT;
                    while !state(a).starts_with("resting") {
                        assert!(Instant::now() < end, "pair {i}, wake {n}: {}", state(a));
                        std::thread::sleep(SEC / 20);
                    }
                    // (long enough for the sessions to have lapsed, mostly)
                    std::thread::sleep(Duration::from_millis(500 + u64::from(n % 5) * 400));
                    if !sent_once(c, a, 1000 * (i as u32 + 1) + n) {
                        println!("lost: pair {i}, wake {n}");
                        lost.fetch_add(1, Ordering::SeqCst);
                    }
                }
            });
        }
    });
    let lost = lost.load(Ordering::SeqCst);
    assert_eq!(lost, 0, "of {} packets that woke a node", PAIRS * EACH);
}

/// How many node lists a resting node is sent in `secs` s of check-ins, once
/// the first ones have told it what is new.
fn lists_sent(mesh: &Mesh, a: &TestNode, secs: u32) -> u64 {
    rests(a);
    std::thread::sleep(8 * SEC);
    let before = mesh.lh().stats().peer_pushes;
    std::thread::sleep(secs * SEC);
    assert!(state(a).starts_with("resting"), "{}", state(a));
    mesh.lh().stats().peer_pushes - before
}

/// A node on the lighthouse's own machine reports the machine's address. The
/// lighthouse does not know that address as its own (mesh.toml names a host
/// that means something else there); every node does, and refuses it.
#[test]
fn an_endpoint_only_the_node_refuses_is_not_sent_at_every_check_in() {
    // an address of this machine that is not loopback (nothing is sent)
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let host = match probe.connect("198.51.100.1:9").and(probe.local_addr()) {
        Ok(SocketAddr::V4(a)) if !a.ip().is_loopback() => *a.ip(),
        _ => return println!("skipped: this machine has no address but loopback"),
    };
    let mesh = Mesh::with_tcp_opts(|o| {
        o.listen = SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0);
        o.listen_tcp = vec![SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0)];
        o.timing.peer_fresh = 3 * SEC;
    });
    let udp = mesh.lh().local_addr().port();
    let tcp = mesh.tcp_addr().port();
    let _b = mesh.node(
        "b",
        NodeCfg {
            lighthouse_host: Some(format!("127.0.0.1:{udp}")),
            local_ips: vec![host],
            ..NodeCfg::default()
        },
    );
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(format!("{host}:{udp}")),
            lighthouse_tcp: Some(format!("{host}:{tcp}")),
            ..sleeper(4 * SEC)
        },
    );
    assert_eq!(lists_sent(&mesh, &a, 10), 0);
}

/// A peer whose certificate has run out while its session goes on: a node
/// that has not got it already refuses it.
#[test]
fn a_peer_with_an_expired_certificate_is_not_sent_at_every_check_in() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| t.peer_fresh = 3 * SEC);
    let (mut cert, key) = issue(&mesh.ca_dir, "b", &[], false);
    cert.not_after = meshd::cert::now_unix() + 4;
    cert.sign(&ca::load_ca_key(&mesh.ca_dir).unwrap()).unwrap();
    let _b = mesh.node_with("b", cert, key, &mesh.ca_pub, NodeCfg::default());
    wait_until("b online", WAIT, || mesh.lh().stats().nodes_online == 1);
    std::thread::sleep(6 * SEC);
    assert_eq!(mesh.lh().stats().nodes_online, 1, "b goes on");
    let a = mesh.node("a", sleeper(4 * SEC));
    assert_eq!(lists_sent(&mesh, &a, 10), 0);
}

/// A node that never comes to have what the lighthouse has, whatever the
/// cause (more nodes than it holds or than a `PeerList` names): the list goes
/// again only when it changes.
#[test]
fn a_list_that_is_never_taken_is_not_sent_at_every_check_in() {
    let mesh = Mesh::with_tcp();
    let (a, b, c) = (
        Ident::new(&mesh, "a"),
        Ident::new(&mesh, "b"),
        Ident::new(&mesh, "c"),
    );
    let online = |n| {
        wait_until("online", WAIT, || mesh.lh().stats().nodes_online == n);
    };
    let mut peer = b.udp(&mesh);
    peer.send(&Message::Ping(1));
    let never = Have {
        epoch: 1,
        crl: 0,
        nodes: [7; 16],
    };
    let check_in = |bell: &mut LhStream, nonce, answers| {
        bell.send(&Message::Rest {
            nonce,
            answers,
            ring_in: 1,
            have: never,
        })
        .unwrap();
        let mut peers = 0;
        loop {
            match bell.recv(WAIT).unwrap().expect("no ring") {
                Message::Ring(n) if n == nonce => return peers,
                Message::Peer { .. } => peers += 1,
                _ => {}
            }
        }
    };
    let mut bell = a.tcp(&mesh);
    online(2);
    while bell.recv(SEC).unwrap().is_some() {}
    assert_eq!(check_in(&mut bell, 1, 0), 1);
    // the node still says the same: not sent again
    for nonce in 2..5 {
        assert_eq!(check_in(&mut bell, nonce, nonce - 1), 0, "check-in {nonce}");
    }
    // until there is another
    let mut new = c.udp(&mesh);
    new.send(&Message::Ping(1));
    online(3);
    assert_eq!(check_in(&mut bell, 5, 4), 2);
    assert_eq!(check_in(&mut bell, 6, 5), 0);
    // nor on another connection
    let mut bell = a.tcp(&mesh);
    std::thread::sleep(SEC);
    assert_eq!(check_in(&mut bell, 7, 0), 0);
}

/// `Rest` after `Rest` costs the lighthouse no more than the allowance: past
/// it, not even a list that is news is worked out and sent.
#[test]
fn catching_up_is_rate_limited() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| {
        t.register_per_session = meshd::limiter::Limit {
            burst: 3.0,
            per_sec: 0.001,
        };
    });
    let (a, b) = (Ident::new(&mesh, "a"), Ident::new(&mesh, "b"));
    let mut peer = b.udp(&mesh);
    peer.send(&Message::Ping(1));
    let mut bell = a.tcp(&mesh);
    wait_until("online", WAIT, || mesh.lh().stats().nodes_online == 2);
    while bell.recv(SEC).unwrap().is_some() {}
    let mut check_in = |nonce: u64| {
        bell.send(&Message::Rest {
            nonce,
            answers: nonce - 1,
            ring_in: 1,
            have: Have {
                epoch: 1,
                crl: 0,
                nodes: [7; 16],
            },
        })
        .unwrap();
        let mut peers = 0;
        loop {
            match bell.recv(WAIT).unwrap().expect("no ring") {
                Message::Ring(n) if n == nonce => return peers,
                Message::Peer { .. } => peers += 1,
                _ => {}
            }
        }
    };
    assert_eq!(check_in(1), 1);
    assert_eq!((check_in(2), check_in(3)), (0, 0));
    let c = Ident::new(&mesh, "c");
    let mut new = c.udp(&mesh);
    new.send(&Message::Ping(1));
    wait_until("online", WAIT, || mesh.lh().stats().nodes_online == 3);
    assert_eq!(check_in(4), 0);
}

/// A resting peer whose doorbell is closed and made again (a new stream key,
/// a router that resets) is not gone; one that does not come back is.
#[test]
fn a_peer_that_reconnects_its_doorbell_is_not_forgotten() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| t.peer_fresh = 5 * SEC);
    let s = Ident::new(&mesh, "s");
    let mut bell = s.tcp(&mesh);
    rest(&mut bell, 1, 600);
    let a = mesh.node("a", sleeper(4 * SEC));
    wait_until("a knows s", WAIT, || a.status().peer("s").is_some());
    rests(&a);
    std::thread::sleep(6 * SEC);
    assert!(a.status().peer("s").is_some());
    // away for less than peer_fresh
    drop(bell);
    let end = Instant::now() + 3 * SEC;
    while Instant::now() < end {
        assert!(a.status().peer("s").is_some(), "forgotten at once");
        std::thread::sleep(SEC / 20);
    }
    // and for longer
    wait_until("s to be forgotten", 2 * WAIT, || {
        a.status().peer("s").is_none()
    });
}

/// All doorbells opened under the old secret are closed at once when its
/// grace ends.
#[test]
fn the_end_of_a_grace_makes_no_node_forget_another() {
    // (longer than a node takes to connect again, or to go quiet, which a
    // real lighthouse allows a minute for; shorter than a gap between rings)
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| {
        t.peer_fresh = 3 * SEC;
        t.probe_ask = SEC;
    });
    let nodes: Vec<TestNode> = ["a", "b", "c", "d"]
        .iter()
        .map(|name| {
            let cfg = NodeCfg {
                transport: Some(TransportMode::Tcp),
                stealth: Some(vec![12]),
                ..sleeper(4 * SEC)
            };
            mesh.node(name, cfg)
        })
        .collect();
    let refs: Vec<&TestNode> = nodes.iter().collect();
    mesh.wait_peers(&refs);
    for n in &nodes {
        rests(n);
    }
    std::thread::sleep(4 * SEC);
    ca::rotate_secret(&mesh.ca_dir, 6, false).unwrap();
    let start = Instant::now();
    while start.elapsed() < 14 * SEC {
        for n in &nodes {
            for m in nodes.iter().filter(|m| m.name != n.name) {
                assert!(
                    n.status().peer(&m.name).is_some(),
                    "{} forgot {} after {:?}",
                    n.name,
                    m.name,
                    start.elapsed()
                );
            }
        }
        std::thread::sleep(SEC / 50);
    }
}

fn router_of(subnet: &str) -> NodeCfg {
    NodeCfg {
        routes: vec![(subnet.parse().unwrap(), 24)],
        forward: Some(true),
        ..NodeCfg::default()
    }
}

/// A subnet router that comes, or comes back, while a node rests: its route is
/// gone from that node's system meanwhile, so the lighthouse says so at once.
#[test]
fn a_subnet_router_that_appears_is_known_to_a_resting_node_at_once() {
    let mesh = Mesh::with_tcp_custom(TcpLimits::default(), |t| t.peer_fresh = 3 * SEC);
    let a = mesh.node(
        "a",
        NodeCfg {
            stealth: Some(vec![25]),
            ..sleeper(4 * SEC)
        },
    );
    wait_until("a to rest", 4 * WAIT, || state(&a).starts_with("resting"));
    let start = Instant::now();
    let r = mesh.node("r", router_of("192.168.60.0"));
    wait_until("a to know r", WAIT, || a.status().peer("r").is_some());
    assert!(start.elapsed() < 3 * SEC, "{:?}", start.elapsed());
    assert!(state(&a).starts_with("resting"), "{}", state(&a));
    let pkt = packet(a.ip(), "192.168.60.5".parse().unwrap(), 7);
    a.os.inject(&pkt);
    assert_eq!(r.os.recv_timeout(2 * SEC), Some(pkt));
}

/// Such news at most once a minute for each resting node, and only of a node
/// with routes.
#[test]
fn news_of_routes_is_rationed() {
    let mesh = Mesh::with_tcp();
    let a = Ident::new(&mesh, "a");
    let mut bell = a.tcp(&mesh);
    rest(&mut bell, 1, 600);
    let news = |bell: &mut LhStream| {
        let mut n = 0;
        while let Some(m) = bell.recv(2 * SEC).unwrap() {
            n += u32::from(matches!(m, Message::Peer { .. }));
        }
        n
    };
    assert_eq!(news(&mut bell), 0);
    let _plain = mesh.node("b", NodeCfg::default());
    assert_eq!(news(&mut bell), 0, "no routes");
    let _r = mesh.node("r", router_of("192.168.60.0"));
    assert_eq!(news(&mut bell), 1);
    let _s = mesh.node("s", router_of("192.168.61.0"));
    assert_eq!(news(&mut bell), 0, "the rest waits for the check-in");
}

/// With an exit node configured a node does not rest, whether or not the exit
/// node is there: it is used as soon as it is back.
#[test]
fn a_node_with_an_exit_node_configured_does_not_rest() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node(
        "a",
        NodeCfg {
            exit_node: Some("x".into()),
            ..sleeper(4 * SEC)
        },
    );
    wait_until("the profile", 4 * WAIT, || {
        a.dir.join("stealth.toml").exists()
    });
    let end = Instant::now() + 5 * SEC;
    while Instant::now() < end {
        assert!(!state(&a).starts_with("resting"), "{}", state(&a));
        std::thread::sleep(SEC / 10);
    }
    let x = mesh.node(
        "x",
        NodeCfg {
            exit: true,
            forward: Some(true),
            ..NodeCfg::default()
        },
    );
    wait_until("x online", WAIT, || mesh.lh().stats().nodes_online == 2);
    let start = Instant::now();
    let pkt = packet(a.ip(), "198.51.100.7".parse().unwrap(), 7);
    loop {
        a.os.inject(&pkt);
        if x.os.recv_timeout(SEC / 10).is_some_and(|p| p == pkt) {
            break;
        }
        assert!(start.elapsed() < 3 * SEC, "not through");
    }
}

#[test]
fn a_resting_node_takes_up_its_renewed_certificate_without_waking() {
    let mesh = Mesh::with_tcp();
    let b = mesh.node("b", NodeCfg::default());
    // a certificate with 30 of its 730 days left
    let kp = meshd::session::generate_static_keypair().unwrap();
    let source = "127.0.0.1:1".parse().unwrap();
    ca::write_pending(&mesh.ca_dir, "a", &kp.public, source).unwrap();
    let ago = meshd::cert::now_unix() - 700 * 86_400;
    let cert = ca::approve_at(&mesh.ca_dir, "a", ca::ApproveOpts::default(), ago).unwrap();
    let dir = mesh.tmp.join("node-a");
    std::fs::create_dir_all(&dir).unwrap();
    meshd::config::write_node_cert(&dir, &cert).unwrap();
    let mut cfg = sleeper(4 * SEC);
    if let Some(t) = &mut cfg.timing {
        t.renew_after_start = SEC / 5;
        t.renew_every = SEC;
    }
    let a = mesh.node_with("a", cert.clone(), kp.private, &mesh.ca_pub, cfg);
    mesh.wait_peers(&[&a, &b]);
    rests(&a);
    ca::renew(&mesh.ca_dir, false).unwrap();
    let new = ca::lookup_issued(&mesh.ca_dir, "a").unwrap().unwrap();
    assert!(new.serial > cert.serial);
    wait_until("a to have the new certificate", 2 * WAIT, || {
        assert!(state(&a).starts_with("resting"), "{}", state(&a));
        meshd::config::load_node_cert(&a.dir).unwrap() == new
    });
    answered_after(&b, &a, 1);
}
