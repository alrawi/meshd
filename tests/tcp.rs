//! The TCP fallback over real loopback sockets: nodes that reach the
//! lighthouse over a TCP stream, with in-memory devices standing in for the
//! TUN.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use meshd::ca::{self, ApproveOpts};
use meshd::config;
use meshd::enroll::{self, JoinOpts};
use meshd::node::{LighthouseState, Timing};
use meshd::secrets::SecretSet;
use meshd::transport::{Transport, TransportMode};

fn up(n: &TestNode) -> bool {
    n.status().lighthouse == LighthouseState::Up
}

fn via(n: &TestNode) -> Option<Transport> {
    n.handle.lighthouse_transport()
}

/// Both directions deliver one packet.
fn exchange(a: &TestNode, b: &TestNode, tag: u32) {
    let p = packet(a.ip(), b.ip(), tag);
    deliver_eventually(&a.os, &b.os, &p, WAIT);
    let q = packet(b.ip(), a.ip(), tag + 1);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
}

/// A node that falls back to TCP quickly and probes UDP often.
fn quick_auto() -> NodeCfg {
    let mut t = fast_timing();
    t.tcp_fallback_after = Duration::from_millis(800);
    t.tcp_reprobe_every = Duration::from_millis(1500);
    t.tcp_reprobe_cap = Duration::from_secs(6);
    t.udp_confirm_window = Duration::from_millis(1200);
    t.udp_confirm_gap = Duration::from_millis(300);
    t.udp_confirm_silence = Duration::from_millis(1200);
    t.tcp_client.backoff_min = Duration::from_millis(100);
    t.tcp_client.backoff_max = Duration::from_millis(400);
    NodeCfg {
        timing: Some(t),
        ..NodeCfg::auto()
    }
}

#[test]
fn a_tcp_node_and_a_udp_node_exchange_identical_packets_through_the_relay() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node("a", NodeCfg::tcp());
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a is up over tcp", WAIT, || up(&a));
    wait_until("b is up", WAIT, || up(&b));
    assert_eq!(via(&a), Some(Transport::Tcp));
    let text = a.status().render();
    assert!(text.contains(" up (tcp)"), "{text}");
    assert_eq!(via(&b), Some(Transport::Udp));
    assert!(b.status().render().contains(" up (udp)"));
    mesh.wait_peers(&[&a, &b]);

    let p = packet(a.ip(), b.ip(), 1);
    deliver_eventually(&a.os, &b.os, &p, WAIT);
    let q = packet(b.ip(), a.ip(), 2);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
    for (i, size) in [60usize, 300, 900, 1200].into_iter().enumerate() {
        let big = sized_packet(a.ip(), b.ip(), size, 10 + i as u32);
        deliver_eventually(&a.os, &b.os, &big, WAIT);
        let back = sized_packet(b.ip(), a.ip(), size, 20 + i as u32);
        deliver_eventually(&b.os, &a.os, &back, WAIT);
    }
    // the lighthouse relayed all of it, and a TCP connection is what it
    // holds for a
    assert!(mesh.lh().stats().relayed_data > 0);
    let s = mesh.lh().stats();
    assert_eq!(s.tcp_connections, 1, "{s:?}");
    assert!(s.tcp_authenticated >= 1);
}

/// TCP is listened on over IPv6 wherever UDP is, and a node whose lighthouse
/// address is an IPv6 one falls back to it there.
#[test]
fn a_tcp_node_reaches_an_ipv6_lighthouse_address() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    }
    let mesh = Mesh::with_tcp_opts(|o| o.listen6 = Some("[::1]:0".parse().unwrap()));
    let udp6 = mesh.lh().local_addr6().unwrap();
    let tcp6 = SocketAddr::new(udp6.ip(), mesh.tcp_addr().port());
    assert!(mesh.lh().tcp_addrs().contains(&tcp6));
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(udp6.to_string()),
            lighthouse_tcp: Some(tcp6.to_string()),
            ..NodeCfg::tcp()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    wait_until("a is up over tcp", WAIT, || up(&a));
    assert_eq!(via(&a), Some(Transport::Tcp));
    assert_eq!(a.status().lighthouse_addr, Some(tcp6));
    exchange(&a, &b, 1);
}

/// A connection that leads nowhere over the lighthouse's IPv4 address is
/// tried over its IPv6 one.
#[test]
fn the_other_address_of_the_lighthouse_is_tried() {
    use meshd::tcp_client::{ClientTiming, TcpClient};
    let Ok(listener) = std::net::TcpListener::bind("[::1]:0") else {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    };
    // (nothing listens on this port over IPv4)
    let port = listener.local_addr().unwrap().port();
    let timing = ClientTiming {
        backoff_min: Duration::from_millis(100),
        ..ClientTiming::default()
    };
    let key = meshd::obfs::Obfs::new(&[7; 32]);
    let client = TcpClient::start(timing, move || Some(key.newest_stream_key()), |_| {}).unwrap();
    client.set_other(Some((
        std::net::Ipv4Addr::LOCALHOST,
        std::net::Ipv6Addr::LOCALHOST,
    )));
    client.set_target(Some(SocketAddr::from((
        std::net::Ipv4Addr::LOCALHOST,
        port,
    ))));
    client.set_wanted(true);
    listener.set_nonblocking(true).unwrap();
    let mut held = Vec::new();
    wait_until("a connection over IPv6", WAIT, || {
        held.extend(listener.accept().ok());
        !held.is_empty()
    });
    let there = Some(listener.local_addr().unwrap());
    wait_until("it says where it is connected", WAIT, || {
        client.peer() == there
    });
    client.shutdown();
}

#[test]
fn two_tcp_nodes_reach_each_other_through_the_relay() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node("a", NodeCfg::tcp());
    let b = mesh.node("b", NodeCfg::tcp());
    mesh.wait_peers(&[&a, &b]);
    wait_until("both up", WAIT, || up(&a) && up(&b));
    exchange(&a, &b, 1);
    exchange(&a, &b, 3);
    assert_eq!(mesh.lh().stats().tcp_connections, 2);
}

#[test]
fn a_tcp_connection_is_never_advertised_as_a_udp_endpoint() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node("a", NodeCfg::tcp());
    // b takes nothing directly, so it never learns a UDP address from a
    // packet either: what it knows of a is what the lighthouse told it
    let b = mesh.node("b", NodeCfg::relay_only());
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);
    // b was told nothing it could send UDP to: a registered no endpoint, and
    // the lighthouse's own idea of where a is, is a stream
    thread::sleep(Duration::from_millis(500));
    let peer = b.status().peer("a").cloned().unwrap();
    assert_eq!(peer.endpoint, None, "{peer:?}");
    assert_eq!(peer.path, meshd::node::PathState::Relayed);
}

#[test]
fn the_obfuscation_padding_applies_to_tcp_frames() {
    use meshd::pad::PadData;
    let mesh = Mesh::with_tcp();
    let tap = TcpTap::start(mesh.tcp_addr());
    let key = meshd::obfs::Obfs::with_secrets(&secrets_of(&mesh.ca_dir)).newest_stream_key();
    for (pad, check) in [
        (
            PadData::Mtu,
            Box::new(|n: usize| n == 1404) as Box<dyn Fn(usize) -> bool>,
        ),
        (
            PadData::Bucket(256),
            Box::new(|n: usize| n.is_multiple_of(256) || n == 1472),
        ),
    ] {
        let tag = format!("{pad:?}");
        let cfg = NodeCfg {
            pad_data: Some(pad),
            transport: Some(TransportMode::Tcp),
            lighthouse_tcp: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        };
        let before = tap.connections().len();
        let a = mesh.node(&format!("a{}", tag.len()), cfg);
        // b takes nothing directly: everything a sends goes through the relay
        let b = mesh.node(&format!("b{}", tag.len()), NodeCfg::relay_only());
        mesh.wait_peers(&[&a, &b]);
        wait_until("a up", WAIT, || up(&a));
        exchange(&a, &b, 1);
        thread::sleep(Duration::from_millis(300));
        let mark = a_frames(&tap, &key, before).len();
        for i in 0..12u32 {
            let size = 40 + (i as usize) * 37;
            let p = sized_packet(a.ip(), b.ip(), size, 100 + i);
            deliver_eventually(&a.os, &b.os, &p, WAIT);
        }
        thread::sleep(Duration::from_millis(300));
        let frames = a_frames(&tap, &key, before);
        let later: Vec<usize> = frames[mark..].to_vec();
        let padded = later.iter().filter(|n| check(**n)).count();
        assert!(later.len() >= 12, "{tag}: {later:?}");
        assert!(
            padded >= 12,
            "{tag}: DATA frames were not padded: {later:?}"
        );
    }
}

/// The lengths of the datagrams a node sent over its (first new) TCP
/// connection, read off the stream with the mesh secret (what an observer
/// without the secret could not do).
fn a_frames(tap: &TcpTap, key: &meshd::obfs::StreamKey, skip: usize) -> Vec<usize> {
    use meshd::stream::{Dir, FrameReader, LenMask};
    let conns = tap.connections();
    let (up, _) = &conns[skip];
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&up[..24]);
    let mut r = FrameReader::new(LenMask::new(key, Dir::ClientToServer, &nonce));
    r.push(&up[24..]);
    let mut out = Vec::new();
    while let Ok(Some(f)) = r.next_frame() {
        out.push(f.len());
    }
    out
}

/// A TCP segment is what a passive observer sees, whatever the stream
/// looks like once reassembled. Every connection used to open with the
/// 24-byte nonce alone in both directions (nonce, then the first frame in a
/// second write, with `TCP_NODELAY`): a size-only fingerprint. The nonce now
/// goes out in the same write as the first frame, and the sizes of the first
/// flights vary. The tap reads each direction with one `read` per segment
/// burst, so its chunk sizes are the segment sizes.
#[test]
fn no_connection_opens_with_a_lone_nonce_segment_and_first_flights_vary() {
    let mesh = Mesh::with_tcp();
    let tap = TcpTap::start(mesh.tcp_addr());
    let mut t = fast_timing();
    t.tcp_client.backoff_min = Duration::from_millis(20);
    t.tcp_client.backoff_max = Duration::from_millis(100);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            transport: Some(TransportMode::Tcp),
            lighthouse_tcp: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    let complete = |tap: &TcpTap| {
        tap.chunks()
            .into_iter()
            .filter(|(u, d)| !u.is_empty() && !d.is_empty())
            .collect::<Vec<_>>()
    };
    let end = Instant::now() + Duration::from_secs(90);
    while complete(&tap).len() < 24 && Instant::now() < end {
        wait_until("a is up", WAIT, || up(&a));
        thread::sleep(Duration::from_millis(150));
        tap.drop_connections();
        thread::sleep(Duration::from_millis(100));
    }
    let conns = complete(&tap);
    assert!(conns.len() >= 20, "only {} connections", conns.len());
    let mut up_sizes = std::collections::HashSet::new();
    let mut down_sizes = std::collections::HashSet::new();
    for (i, (u, d)) in conns.iter().enumerate() {
        assert!(
            u[0].1 > 24,
            "connection {i}: client opened with {} bytes",
            u[0].1
        );
        assert!(
            d[0].1 > 24,
            "connection {i}: server opened with {} bytes",
            d[0].1
        );
        assert!(
            u[0].0 <= d[0].0,
            "connection {i}: the server spoke before the client's first flight"
        );
        up_sizes.insert(u[0].1);
        down_sizes.insert(d[0].1);
    }
    assert!(up_sizes.len() >= 10, "client first flights: {up_sizes:?}");
    assert!(
        down_sizes.len() >= 10,
        "server first flights: {down_sizes:?}"
    );
    // the cover frame behind each client's first frame is opened and ignored,
    // not a protocol violation
    assert_eq!(mesh.lh().stats().tcp_violations, 0);
}

#[test]
fn auto_falls_back_to_tcp_when_udp_is_dropped_and_comes_back() {
    let mesh = Mesh::with_tcp();
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    let mut cfg = quick_auto();
    cfg.lighthouse_host = Some(tap.addr.to_string());
    let a = mesh.node("a", cfg);
    let b = mesh.node("b", NodeCfg::default());

    // UDP is dropped: a reaches the lighthouse over TCP
    wait_until("a to fall back to tcp", WAIT, || {
        via(&a) == Some(Transport::Tcp) && up(&a)
    });
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);
    assert!(a.status().render().contains(" up (tcp)"));

    // UDP works again: a probes it and moves back, and lets the stream go
    tap.set_blocked(false);
    wait_until("a to move back to udp", Duration::from_secs(15), || {
        via(&a) == Some(Transport::Udp)
    });
    wait_until("the stream to close", WAIT, || {
        mesh.lh().stats().tcp_connections == 0
    });
    exchange(&a, &b, 11);

    // and when UDP goes away again, the fallback comes again
    tap.set_blocked(true);
    wait_until("a to fall back again", Duration::from_secs(20), || {
        via(&a) == Some(Transport::Tcp) && up(&a)
    });
    exchange(&a, &b, 21);
}

/// One round of the traffic test: a packet each way, a wait of 100 ms in
/// all, and the books kept.
#[allow(clippy::too_many_arguments)]
fn traffic(
    a: &TestNode,
    b: &TestNode,
    tag: &mut u32,
    sent: &mut u32,
    got_ab: &mut u32,
    got_ba: &mut u32,
    worst_gap: &mut Duration,
    last_ok: &mut Instant,
) {
    assert_eq!(via(a), Some(Transport::Tcp), "the node left tcp");
    *tag += 2;
    let p = packet(a.ip(), b.ip(), *tag);
    let q = packet(b.ip(), a.ip(), *tag + 1);
    a.os.inject(&p);
    b.os.inject(&q);
    *sent += 1;
    let (mut ab, mut ba) = (false, false);
    let end = Instant::now() + Duration::from_millis(100);
    while Instant::now() < end && !(ab && ba) {
        ab |=
            b.os.recv_timeout(Duration::from_millis(10))
                .is_some_and(|g| g == p);
        ba |=
            a.os.recv_timeout(Duration::from_millis(10))
                .is_some_and(|g| g == q);
    }
    thread::sleep(end.saturating_duration_since(Instant::now()));
    *got_ab += u32::from(ab);
    *got_ba += u32::from(ba);
    if ab && ba {
        *last_ok = Instant::now();
    }
    *worst_gap = (*worst_gap).max(last_ok.elapsed());
}

/// Unknown UDP that passes for a moment and is then throttled (stateful
/// DPI on a hotel or campus network): the node used to see one answer to a
/// re-probe, switch to UDP and close its working TCP connection, and then
/// sit through the lighthouse timeout and the fallback delay. Now UDP has to
/// keep answering for a confirmation window first, and until it has, the TCP
/// connection is never touched.
#[test]
fn a_udp_path_that_passes_a_few_packets_and_drops_costs_a_tcp_node_no_outage() {
    let mesh = Mesh::with_tcp();
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    let mut cfg = quick_auto();
    cfg.lighthouse_host = Some(tap.addr.to_string());
    let a = mesh.node("a", cfg);
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a to fall back to tcp", WAIT, || {
        via(&a) == Some(Transport::Tcp) && up(&a)
    });
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);
    let accepted = mesh.lh().stats().tcp_accepted;

    // traffic in both directions all the while, one packet each way every
    // 100 ms. UDP is let through until the node's probe has been answered
    // (a few packets, less than the 1.2 s the node wants), then dropped for
    // 1.5 s, five times
    let mut tag = 1000u32;
    let (mut sent, mut got_ab, mut got_ba) = (0u32, 0u32, 0u32);
    let mut worst_gap = Duration::ZERO;
    let mut last_ok = Instant::now();
    let mut answered_rounds = 0;
    for _round in 0..5 {
        let mut phase = Some((tap.down().len(), Instant::now()));
        let blocked_until;
        loop {
            // the open phase ends when two datagrams came back (or after 8 s);
            // the blocked phase lasts 1.5 s
            match phase {
                Some((seen, since)) => {
                    tap.set_blocked(false);
                    let replies = tap.down().len() - seen;
                    if replies >= 2 && since.elapsed() >= Duration::from_millis(100) {
                        answered_rounds += 1;
                        phase = None;
                    } else if since.elapsed() >= Duration::from_secs(8) {
                        phase = None;
                    }
                    if phase.is_none() {
                        tap.set_blocked(true);
                    }
                }
                None => {
                    blocked_until = Instant::now() + Duration::from_millis(1500);
                    break;
                }
            }
            traffic(
                &a,
                &b,
                &mut tag,
                &mut sent,
                &mut got_ab,
                &mut got_ba,
                &mut worst_gap,
                &mut last_ok,
            );
        }
        while Instant::now() < blocked_until {
            traffic(
                &a,
                &b,
                &mut tag,
                &mut sent,
                &mut got_ab,
                &mut got_ba,
                &mut worst_gap,
                &mut last_ok,
            );
        }
    }
    assert!(
        answered_rounds >= 3,
        "UDP answered in only {answered_rounds} rounds"
    );
    // the connection was never closed, and the node never left it
    let st = mesh.lh().stats();
    assert_eq!(
        st.tcp_accepted, accepted,
        "a new TCP connection was made: {st:?}"
    );
    assert_eq!(st.tcp_connections, 1);
    assert_eq!(via(&a), Some(Transport::Tcp));
    eprintln!(
        "sent {sent} each way; delivered a->b {got_ab}, b->a {got_ba}; worst gap {worst_gap:?}"
    );
    assert!(got_ab * 10 >= sent * 9, "a->b: {got_ab} of {sent}");
    assert!(got_ba * 10 >= sent * 8, "b->a: {got_ba} of {sent}");
    assert!(
        worst_gap < Duration::from_millis(1500),
        "an outage of {worst_gap:?}"
    );

    // UDP that really works is adopted after the confirmation window, and
    // the stream is let go only then
    tap.set_blocked(false);
    wait_until("a to move back to udp", Duration::from_secs(30), || {
        via(&a) == Some(Transport::Udp)
    });
    wait_until("the stream to close", WAIT, || {
        mesh.lh().stats().tcp_connections == 0
    });
    exchange(&a, &b, 5000);
}

#[test]
fn a_udp_only_node_never_opens_a_tcp_connection() {
    let mesh = Mesh::with_tcp();
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    let mut cfg = quick_auto();
    cfg.transport = Some(TransportMode::Udp);
    cfg.lighthouse_host = Some(tap.addr.to_string());
    let a = mesh.node("a", cfg);
    thread::sleep(Duration::from_secs(3));
    assert!(!up(&a));
    assert_eq!(mesh.lh().stats().tcp_accepted, 0);
}

/// A join string for the mesh whose UDP address is `udp` and whose TCP
/// port is the lighthouse's.
fn join_string_via(mesh: &Mesh, udp: &str, epoch: u32, secret: &[u8; 32]) -> String {
    ca::make_join_string_tcp(
        udp,
        &mesh.ca_pub,
        secret,
        epoch,
        Some(&mesh.tcp_addr().port().to_string()),
    )
}

fn approve_when_pending(ca_dir: &std::path::Path, name: &str) {
    let ca_dir = ca_dir.to_path_buf();
    let name = name.to_owned();
    thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if ca::list_pending(&ca_dir)
                .unwrap()
                .iter()
                .any(|r| r.name == name)
            {
                ca::approve(&ca_dir, &name, ApproveOpts::default()).unwrap();
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
}

#[test]
fn join_works_over_tcp_when_udp_is_dropped() {
    let mesh = Mesh::with_tcp();
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    for (name, transport) in [("forced", Some(TransportMode::Tcp)), ("auto", None)] {
        let s = join_string_via(&mesh, &tap.addr.to_string(), 1, &mesh.secret);
        let mut o = JoinOpts::new(&s, name, mesh.tmp.join(&format!("join-{name}")));
        o.poll_interval = Duration::from_millis(100);
        o.timeout = Duration::from_secs(20);
        o.transport = transport;
        o.tcp_fallback_after = Duration::from_millis(500);
        approve_when_pending(&mesh.ca_dir, name);
        let cert = enroll::join(&o, |_| {}).unwrap();
        assert_eq!(cert.name, name);
        // the string named the TCP port: the node's config keeps it
        let cfg = config::Config::load(&config::config_path(&o.dir)).unwrap();
        assert_eq!(
            cfg.lighthouse_tcp.as_deref(),
            Some(format!("127.0.0.1:{}", mesh.tcp_addr().port()).as_str())
        );
        assert!(o.dir.join("node.cert").exists());
    }
    let st = mesh.lh().stats();
    assert!(st.tcp_authenticated >= 2, "{st:?}");
}

/// `join` keeps one connection and waits for the operator, possibly for an
/// hour. The lighthouse does not let an enrollment connection idle in an
/// authenticated slot for longer than its lifetime: it closes it, and the
/// client's connection manager reconnects and asks again.
#[test]
fn a_join_waiting_for_approval_does_not_hold_a_slot_beyond_the_enrollment_lifetime() {
    let limits = meshd::tcp::TcpLimits {
        enroll_lifetime: Duration::from_millis(1200),
        ..meshd::tcp::TcpLimits::default()
    };
    let mesh = Mesh::with_tcp_limits(limits);
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    let s = join_string_via(&mesh, &tap.addr.to_string(), 1, &mesh.secret);
    let mut o = JoinOpts::new(&s, "slow", mesh.tmp.join("join-slow"));
    o.poll_interval = Duration::from_millis(150);
    o.timeout = Duration::from_secs(40);
    o.transport = Some(TransportMode::Tcp);
    let mut t = o.tcp_timing.clone();
    t.backoff_min = Duration::from_millis(50);
    t.backoff_max = Duration::from_millis(200);
    o.tcp_timing = t;
    let joiner = thread::spawn(move || enroll::join(&o, |_| {}));
    // nobody approves for a while: the connection is closed at the end of
    // its lifetime again and again, and the client keeps asking
    let mut max_held = 0;
    wait_until(
        "three enrollment lifetimes to pass",
        Duration::from_secs(30),
        || {
            let st = mesh.lh().stats();
            max_held = max_held.max(st.tcp_connections);
            st.tcp_enroll_expired >= 3
        },
    );
    assert!(max_held <= 1, "{max_held} connections for one client");
    assert!(mesh.lh().stats().enroll_accepted >= 3);
    wait_until("the request to be pending", WAIT, || {
        ca::list_pending(&mesh.ca_dir)
            .unwrap()
            .iter()
            .any(|r| r.name == "slow")
    });
    ca::approve(&mesh.ca_dir, "slow", ApproveOpts::default()).unwrap();
    let cert = joiner
        .join()
        .unwrap()
        .expect("join completes after approval");
    assert_eq!(cert.name, "slow");
}

#[test]
fn an_online_rekey_works_over_tcp_when_udp_is_dropped() {
    let mesh = Mesh::with_tcp();
    ca::rotate_secret(&mesh.ca_dir, 600, false).unwrap();
    let cur = meshd_secrets(&mesh);
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);

    // a machine that is enrolled, on the first secret
    let dir = mesh.tmp.join("rekeyed");
    let (cert, key) = issue(&mesh.ca_dir, "n", &[], false);
    fs::create_dir_all(&dir).unwrap();
    config::Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub)
        .save(&config::config_path(&dir))
        .unwrap();
    config::write_node_cert(&dir, &cert).unwrap();
    config::create_node_key(&dir, &key).unwrap();
    config::write_secrets(&dir, &SecretSet::initial(mesh.secret)).unwrap();

    // the string: the previous secret still works (grace), the endpoint is
    // the dead UDP one, and the string names the TCP port
    let s = join_string_via(&mesh, &tap.addr.to_string(), 1, &mesh.secret);
    let _ = cur;
    let (outcome, _) =
        enroll::rekey_online(&dir, &s, Duration::from_secs(20), Some(TransportMode::Tcp)).unwrap();
    assert_eq!(
        outcome,
        enroll::RekeyOutcome::Installed {
            from_epoch: 1,
            to_epoch: 2
        }
    );
    assert_eq!(config::load_secrets(&dir).unwrap().epoch(), 2);
}

fn meshd_secrets(mesh: &Mesh) -> SecretSet {
    secrets_of(&mesh.ca_dir)
}

/// The epochs of the mesh secrets whose stream keys can read the client's
/// half of a recorded connection (`up`: nonce and frames): the keys of
/// `secrets` that decode every length field of it.
fn stream_epochs(up: &[u8], secrets: &SecretSet) -> Vec<u32> {
    use meshd::stream::{Dir, FrameReader, LenMask};
    // a connection just opened may not have sent its first flight yet
    if up.len() < 24 {
        return Vec::new();
    }
    let obfs = meshd::obfs::Obfs::with_secrets(secrets);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&up[..24]);
    obfs.stream_keys(meshd::cert::now_unix())
        .into_iter()
        .filter(|k| {
            let mut r = FrameReader::new(LenMask::new(k, Dir::ClientToServer, &nonce));
            r.push(&up[24..]);
            let mut frames = 0;
            loop {
                match r.next_frame() {
                    Ok(Some(_)) => frames += 1,
                    Ok(None) => break frames >= 2,
                    Err(_) => break false,
                }
            }
        })
        .map(|k| k.epoch)
        .collect()
}

/// A connection keeps its stream key for its whole life, so after a rotation
/// the node replaces its connection by one whose nonces and stream keys come
/// from the new secret (a retired, possibly leaked, secret must not keep
/// unmasking the lengths of a long-lived stream), and carries on.
#[test]
fn a_rotation_reaches_a_tcp_node_which_reconnects_under_the_new_secret() {
    let mesh = Mesh::with_tcp();
    let tap = TcpTap::start(mesh.tcp_addr());
    let mut t = fast_timing();
    t.tcp_client.rekey_delay = (Duration::from_millis(50), Duration::from_millis(300));
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            transport: Some(TransportMode::Tcp),
            lighthouse_tcp: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);
    assert_eq!(a.status().secret_epoch, 1);
    let newest = |tap: &TcpTap| tap.connections().last().unwrap().0.clone();
    assert_eq!(stream_epochs(&newest(&tap), &meshd_secrets(&mesh)), [1]);
    assert_eq!(tap.connections().len(), 1);

    let set = ca::rotate_secret(&mesh.ca_dir, 600, false).unwrap().secrets;
    assert_eq!(set.epoch(), 2);
    wait_until("the TCP node to learn the new secret", WAIT, || {
        a.status().secret_epoch == 2 && b.status().secret_epoch == 2
    });
    // the previous secret is still accepted (grace), yet the node moves its
    // stream to the new one
    // (the new connection exists a moment before its bytes are on record)
    wait_until("a to reconnect under epoch 2", WAIT, || {
        tap.connections().len() >= 2 && up(&a) && stream_epochs(&newest(&tap), &set) == [2]
    });
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 31);

    // the end of the grace: the old secret goes at once, and the node's
    // stream is under the new one again
    let set = ca::rotate_secret(&mesh.ca_dir, 0, true).unwrap().secrets;
    assert_eq!(set.epoch(), 3);
    wait_until("epoch 3", WAIT, || a.status().secret_epoch == 3);
    // (the new connection exists a moment before its bytes are on record)
    wait_until("a to reconnect under epoch 3", WAIT, || {
        tap.connections().len() >= 3 && up(&a) && stream_epochs(&newest(&tap), &set) == [3]
    });
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 41);
    wait_until("one connection left", WAIT, || {
        mesh.lh().stats().tcp_connections == 1
    });
    // ... and a node that starts under epoch 3 joins over tcp
    let before = mesh.lh().stats().tcp_accepted;
    let c = mesh.node(
        "c",
        NodeCfg {
            secrets: Some(secrets_of(&mesh.ca_dir)),
            ..NodeCfg::tcp()
        },
    );
    wait_until(
        "a node that starts under epoch 3 joins over tcp",
        WAIT,
        || up(&c),
    );
    assert!(mesh.lh().stats().tcp_accepted > before);
    mesh.wait_peers(&[&a, &c]);
    exchange(&a, &c, 51);
}

/// A node that never learns of a rotation (it was offline, or its SECRET
/// was lost) keeps a stream under a secret the lighthouse stops accepting:
/// the lighthouse closes the connection when the grace ends, not 90 s of
/// silence later.
#[test]
fn the_lighthouse_closes_streams_keyed_by_a_retired_secret_when_the_grace_ends() {
    let hold = Arc::new(AtomicBool::new(true));
    let mesh = Mesh::with_tcp_secret_hold(hold.clone());
    let a = mesh.node("a", NodeCfg::tcp());
    wait_until("a up over tcp", WAIT, || up(&a));
    assert_eq!(mesh.lh().stats().tcp_connections, 1);

    // grace of 3 s: the stream stays while the old secret is accepted
    ca::rotate_secret(&mesh.ca_dir, 3, false).unwrap();
    wait_until("the lighthouse to rotate", WAIT, || {
        mesh.lh().stats().secret_epoch == 2
    });
    thread::sleep(Duration::from_millis(1200));
    assert_eq!(a.status().secret_epoch, 1, "the SECRET is held back");
    let st = mesh.lh().stats();
    assert_eq!(st.tcp_stale_key_closed, 0, "{st:?}");
    assert_eq!(st.tcp_connections, 1, "{st:?}");
    // the grace ends: the connection goes
    wait_until("the stale stream to be closed", WAIT, || {
        mesh.lh().stats().tcp_stale_key_closed >= 1
    });
    wait_until("no connection left", WAIT, || {
        mesh.lh().stats().tcp_connections == 0
    });
}

/// The node's own traffic can reach the lighthouse between the end of the
/// grace and the lighthouse's next secrets check. That frame no longer
/// opens: it is a stale stream, closed as such, and not a violation (whose
/// linger is meant for strangers).
#[test]
fn a_frame_under_a_just_retired_secret_closes_the_stream_as_stale() {
    let hold = Arc::new(AtomicBool::new(true));
    let h2 = hold.clone();
    let mesh = Mesh::with_tcp_opts(move |o| {
        o.hold_secret_for_test = Some(h2);
        // wide enough that the node speaks before the lighthouse looks
        o.timing.secrets_check = Duration::from_secs(5);
    });
    let a = mesh.node("a", NodeCfg::tcp());
    wait_until("a up over tcp", WAIT, || up(&a));
    ca::rotate_secret(&mesh.ca_dir, 7, false).unwrap();
    wait_until(
        "the stale stream to be closed",
        Duration::from_secs(20),
        || {
            let st = mesh.lh().stats();
            st.tcp_stale_key_closed >= 1 || st.tcp_violations >= 1
        },
    );
    let st = mesh.lh().stats();
    assert_eq!(st.tcp_violations, 0, "{st:?}");
    assert!(st.tcp_stale_key_closed >= 1, "{st:?}");
}

/// ... and with `--grace 0` as soon as the short bridge after the rotation
/// is over.
#[test]
fn a_rotation_with_no_grace_closes_streams_keyed_by_the_old_secret() {
    let hold = Arc::new(AtomicBool::new(true));
    let mesh = Mesh::with_tcp_secret_hold(hold.clone());
    let a = mesh.node("a", NodeCfg::tcp());
    wait_until("a up over tcp", WAIT, || up(&a));
    ca::rotate_secret(&mesh.ca_dir, 0, true).unwrap();
    wait_until("the stale stream to be closed", WAIT, || {
        mesh.lh().stats().tcp_stale_key_closed >= 1
    });
    assert_eq!(a.status().secret_epoch, 1);
}

/// Two changes close together: the node has taken the middle secret and its
/// stream is still keyed by the first, which the second change retires. The
/// last one is on its way on that stream, so it stays while the bridge is up.
#[test]
fn a_stream_two_rotations_behind_stays_while_the_last_secret_is_on_its_way() {
    let mesh = Mesh::with_tcp();
    let mut t = fast_timing();
    // (the node has not yet moved its stream when the second change comes)
    t.tcp_client.rekey_delay = (Duration::from_secs(600), Duration::from_secs(600));
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            ..NodeCfg::tcp()
        },
    );
    wait_until("a up over tcp", WAIT, || up(&a));
    ca::rotate_secret(&mesh.ca_dir, 600, false).unwrap();
    wait_until("epoch 2", WAIT, || a.status().secret_epoch == 2);
    ca::rotate_secret(&mesh.ca_dir, 0, true).unwrap();
    wait_until("the lighthouse to rotate", WAIT, || {
        mesh.lh().stats().secret_epoch == 3
    });
    thread::sleep(Duration::from_millis(500));
    let st = mesh.lh().stats();
    assert_eq!(st.tcp_stale_key_closed, 0, "{st:?}");
    wait_until("epoch 3", WAIT, || a.status().secret_epoch == 3);
    wait_until("the stream closed once the bridge is gone", WAIT, || {
        mesh.lh().stats().tcp_stale_key_closed >= 1
    });
}

#[test]
fn revocation_cuts_a_tcp_node_off_and_closes_its_connection() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node("a", NodeCfg::tcp());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);
    assert_eq!(mesh.lh().stats().tcp_connections, 1);

    ca::revoke(&mesh.ca_dir, "a").unwrap();
    wait_until("the lighthouse to drop a", WAIT, || {
        mesh.lh().stats().nodes_online == 1
    });
    wait_until("the connection to close", WAIT, || {
        mesh.lh().stats().tcp_closed_revoked >= 1
    });
    wait_until("a to lose the lighthouse", WAIT, || !up(&a));
    wait_until("b to forget a", WAIT, || b.status().peer("a").is_none());
}

#[test]
fn one_certificate_holds_at_most_two_connections() {
    let mesh = Mesh::with_tcp();
    let (cert, key) = issue(&mesh.ca_dir, "dup", &[], false);
    let mk = |name: &str| mesh.node_with(name, cert.clone(), key, &mesh.ca_pub, NodeCfg::tcp());
    let _n1 = mk("dup1");
    wait_until("first up", WAIT, || {
        mesh.lh().stats().tcp_authenticated >= 1
    });
    let _n2 = mk("dup2");
    wait_until("second", WAIT, || mesh.lh().stats().tcp_authenticated >= 2);
    let _n3 = mk("dup3");
    wait_until("the oldest is closed for the third", WAIT, || {
        mesh.lh().stats().tcp_closed_over_cap >= 1
    });
}

// ---------------------------------------------------------------- probes

/// Connect, send `payload` (and nothing else), and watch: no byte may ever
/// come back. Returns how long the lighthouse held the connection.
fn probe(addr: std::net::SocketAddr, payload: &[u8], patience: Duration) -> Duration {
    let mut s = TcpStream::connect(addr).unwrap();
    let start = Instant::now();
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return start.elapsed(),
            Ok(n) => panic!("the lighthouse sent {n} bytes to a client without the secret"),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            // a close with data in flight may come as a reset: still no bytes
            Err(_) => return start.elapsed(),
        }
        assert!(
            start.elapsed() < patience,
            "the connection was never closed ({:?})",
            start.elapsed()
        );
    }
}

fn quick_limits() -> meshd::tcp::TcpLimits {
    meshd::tcp::TcpLimits {
        handshake_deadline: (Duration::from_millis(800), Duration::from_millis(1600)),
        violation_linger: (Duration::from_millis(800), Duration::from_millis(1600)),
        ..meshd::tcp::TcpLimits::default()
    }
}

#[test]
fn clients_without_the_secret_get_no_bytes_and_are_closed_only_at_the_deadline() {
    use rand::RngCore;
    let mesh = Mesh::with_tcp_limits(quick_limits());
    let addr = mesh.tcp_addr();
    let mut random = vec![0u8; 700];
    rand::thread_rng().fill_bytes(&mut random);
    // a TLS 1.3 ClientHello's first bytes (what a scanner sends to 443)
    let mut hello = vec![
        0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
    ];
    hello.extend_from_slice(&[0x5a; 32]);
    hello.extend_from_slice(&[0x20]);
    hello.extend_from_slice(&[0xa5; 32]);
    let http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    // under 24 bytes, exactly a nonce, and a nonce and more
    let short = vec![7u8; 10];
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("nothing", vec![]),
        ("random", random),
        ("tls", hello),
        ("http", http),
        ("short", short),
        ("big-random", {
            let mut v = vec![0u8; 20_000];
            rand::thread_rng().fill_bytes(&mut v);
            v
        }),
    ];
    for (name, payload) in cases.drain(..) {
        let held = probe(addr, &payload, Duration::from_secs(6));
        assert!(
            held >= Duration::from_millis(700),
            "{name}: closed after {held:?}, before the deadline"
        );
        assert!(
            held <= Duration::from_millis(3500),
            "{name}: held for {held:?}, past the deadline"
        );
    }
    let s = mesh.lh().stats();
    assert_eq!(s.tcp_authenticated, 0);
    assert!(s.tcp_unauthenticated_closed >= 6, "{s:?}");
}

// ------------------------------------------------- authenticated slots

/// The first flight of a connection from a holder of the mesh secret who is
/// no member: a fresh HS1 from a throwaway key, sealed under the secret,
/// framed on a new stream. The lighthouse answers it (nonce and HS2) and
/// waits for an HS3 with a certificate that never comes.
fn throwaway_first_flight(mesh: &Mesh) -> Vec<u8> {
    use meshd::stream::{Dir, FrameWriter, LenMask};
    use rand::RngCore;
    let obfs = meshd::obfs::Obfs::with_secrets(&secrets_of(&mesh.ca_dir));
    let hs1 = meshd::wire::Packet::Hs1 {
        init_idx: rand::random::<u32>() | 1,
        msg: fresh_msg1(),
    }
    .encode()
    .unwrap();
    let datagram = seal_as(&obfs, meshd::obfs::PacketKind::Handshake, &hs1).unwrap();
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut w = FrameWriter::new(LenMask::new(
        &obfs.newest_stream_key(),
        Dir::ClientToServer,
        &nonce,
    ));
    let mut out = nonce.to_vec();
    w.encode(&datagram, &mut out).unwrap();
    out
}

/// A loopback source address other than 127.0.0.1 (Linux has all of
/// 127.0.0.0/8; macOS only 127.0.0.1).
fn other_loopback() -> [u8; 4] {
    if cfg!(target_os = "linux") {
        [127, 0, 0, 2]
    } else {
        [127, 0, 0, 1]
    }
}

/// Connect from the loopback address `from` and send `flight`.
fn connect_from(from: [u8; 4], to: std::net::SocketAddr, flight: &[u8]) -> TcpStream {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    sock.bind(&std::net::SocketAddr::from((from, 0)).into())
        .unwrap();
    sock.connect(&to.into()).unwrap();
    let mut s = TcpStream::from(sock);
    s.write_all(flight).unwrap();
    s
}

/// Read until the peer closes (or `patience` runs out): what came, and when
/// the end came (`None`: still open).
fn read_to_end(mut s: TcpStream, patience: Duration) -> (usize, Option<Duration>) {
    let start = Instant::now();
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut total = 0;
    let mut buf = [0u8; 4096];
    while start.elapsed() < patience {
        match s.read(&mut buf) {
            Ok(0) => return (total, Some(start.elapsed())),
            Ok(n) => total += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(_) => return (total, Some(start.elapsed())),
        }
    }
    (total, None)
}

/// A holder of the mesh secret (any leaked join string) used to be able to
/// take every authenticated slot with HS1s from throwaway keys: one fresh
/// HS1 promoted the connection, and nothing bounded it but the 90 s idle
/// timeout, renewable with another HS1. Such a connection is now counted as
/// unauthenticated until a handshake with a valid certificate completes.
#[test]
fn hs1s_from_throwaway_keys_cannot_lock_real_nodes_out() {
    let limits = meshd::tcp::TcpLimits {
        max_unauth: 100,
        // macOS has only 127.0.0.1: every held connection comes from it there
        unauth_per_ip: if cfg!(target_os = "linux") { 8 } else { 100 },
        max_auth: 6,
        auth_per_ip: 3,
        handshake_deadline: (Duration::from_secs(20), Duration::from_secs(30)),
        ..meshd::tcp::TcpLimits::default()
    };
    let mesh = Mesh::with_tcp_limits(limits);
    // 4 source addresses with 8 connections each: more than every
    // authenticated cap (6 in all, 3 per address) allows. Where all of them
    // come from node a's own address (no other loopback), 24: the lighthouse
    // lets one source address have 32 handshakes half open
    // (`LH_HALF_OPEN_PER_SOURCE`, src/hs.rs), and at 32 a would be refused
    // until these expired
    let mut held = Vec::new();
    let hosts = if cfg!(target_os = "linux") {
        2..=5u8
    } else {
        1..=1u8
    };
    let per_host = if cfg!(target_os = "linux") { 8 } else { 24 };
    for host in hosts {
        for _ in 0..per_host {
            held.push(connect_from(
                [127, 0, 0, host],
                mesh.tcp_addr(),
                &throwaway_first_flight(&mesh),
            ));
        }
    }
    // the lighthouse answers each (nonce and HS2), as it did before ...
    for s in &mut held {
        s.set_read_timeout(Some(WAIT)).unwrap();
        let mut b = [0u8; 24];
        s.read_exact(&mut b).expect("the lighthouse's nonce");
    }
    // ... but none of them is an authenticated connection
    assert_eq!(mesh.lh().stats().tcp_authenticated, 0);
    let n = held.len();
    assert!(mesh.lh().stats().tcp_unauthenticated >= n);
    // so a real node still gets in, while all of them are still connected
    let a = mesh.node("a", NodeCfg::tcp());
    wait_until("a is up over tcp", WAIT, || up(&a));
    let st = mesh.lh().stats();
    assert_eq!(st.tcp_authenticated, 1, "{st:?}");
    assert!(st.tcp_unauthenticated >= n, "{st:?}");
    drop(held);
}

/// ... and they are closed, silently, at the handshake deadline.
#[test]
fn a_valid_hs1_without_a_certificate_is_closed_at_the_deadline() {
    let mesh = Mesh::with_tcp_limits(quick_limits());
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (addr, flight) = (mesh.tcp_addr(), throwaway_first_flight(&mesh));
            thread::spawn(move || {
                let s = connect_from(other_loopback(), addr, &flight);
                read_to_end(s, Duration::from_secs(8))
            })
        })
        .collect();
    for h in handles {
        let (bytes, closed) = h.join().unwrap();
        let closed = closed.expect("closed at the deadline");
        assert!(
            closed >= Duration::from_millis(700) && closed <= Duration::from_millis(3500),
            "{closed:?}"
        );
        // the nonce and the HS2, nothing after
        assert!(bytes > 24 && bytes <= 24 + 2 + 1472, "{bytes} bytes");
    }
    let st = mesh.lh().stats();
    assert_eq!(st.tcp_authenticated, 0, "{st:?}");
    assert!(st.tcp_unbound_closed >= 8, "{st:?}");
    wait_until("the slots to come back", WAIT, || {
        mesh.lh().stats().tcp_unauthenticated == 0
    });
}

#[test]
fn a_replayed_first_frame_gets_nothing() {
    let mesh = Mesh::with_tcp_limits(quick_limits());
    let tap = TcpTap::start(mesh.tcp_addr());
    let cfg = NodeCfg {
        transport: Some(TransportMode::Tcp),
        lighthouse_tcp: Some(tap.addr.to_string()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg);
    wait_until("a up", WAIT, || up(&a));
    let conns = tap.connections();
    let (recorded, _) = &conns[0];
    // the nonce and the first frame, as the node sent them
    let first = &recorded[..recorded.len().min(24 + 2 + 1472)];
    let before = mesh.lh().stats().tcp_authenticated;
    let held = probe(mesh.tcp_addr(), first, Duration::from_secs(6));
    assert!(held >= Duration::from_millis(700), "{held:?}");
    assert_eq!(mesh.lh().stats().tcp_authenticated, before);
    assert!(mesh.lh().stats().tcp_violations >= 1);
}

#[test]
fn the_caps_on_unauthenticated_connections_hold() {
    let limits = meshd::tcp::TcpLimits {
        max_unauth: 10,
        unauth_per_ip: 4,
        ..quick_limits()
    };
    let mesh = Mesh::with_tcp_limits(limits);
    // per IP: the fifth silent connection from one address is turned away at
    // once (closed, no thread, no bytes)
    let held: Vec<TcpStream> = (0..4)
        .map(|_| TcpStream::connect(mesh.tcp_addr()).unwrap())
        .collect();
    wait_until("four held", WAIT, || {
        mesh.lh().stats().tcp_unauthenticated == 4
    });
    let started = Instant::now();
    let t = probe(mesh.tcp_addr(), &[], Duration::from_secs(5));
    assert!(
        t < Duration::from_millis(600),
        "{t:?} (started {:?})",
        started.elapsed()
    );
    assert!(mesh.lh().stats().tcp_rejected_cap >= 1);
    drop(held);
}

#[test]
fn a_half_open_flood_stops_neither_udp_nor_authenticated_tcp_nodes() {
    let limits = meshd::tcp::TcpLimits {
        max_unauth: 40,
        unauth_per_ip: 40,
        handshake_deadline: (Duration::from_secs(20), Duration::from_secs(30)),
        ..quick_limits()
    };
    let mesh = Mesh::with_tcp_limits(limits);
    let a = mesh.node("a", NodeCfg::tcp());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);

    // the flood: as many silent connections as are allowed, and more
    let flood: Vec<TcpStream> = (0..60)
        .filter_map(|_| TcpStream::connect(mesh.tcp_addr()).ok())
        .collect();
    // both in one wait: the accept loop may not have come to the 41st
    // connection when the 40th is counted
    wait_until("the cap to be reached", WAIT, || {
        let st = mesh.lh().stats();
        st.tcp_unauthenticated >= 40 && st.tcp_rejected_cap >= 1
    });
    // everything that was up still works, and a new UDP node still joins
    exchange(&a, &b, 11);
    let c = mesh.node("c", NodeCfg::default());
    mesh.wait_peers(&[&a, &b, &c]);
    exchange(&c, &a, 21);
    exchange(&c, &b, 31);
    drop(flood);
}

#[test]
fn a_tcp_reader_that_never_reads_does_not_block_the_lighthouse() {
    // a small kernel send buffer, so that the queue's policy is what is
    // tested and not the size of the machine's autotuned buffers
    let mesh = Mesh::with_tcp_limits(meshd::tcp::TcpLimits {
        send_buffer: Some(16 * 1024),
        ..meshd::tcp::TcpLimits::default()
    });
    let tap = TcpTap::start(mesh.tcp_addr());
    let a = mesh.node(
        "a",
        NodeCfg {
            transport: Some(TransportMode::Tcp),
            lighthouse_tcp: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    let c = mesh.node("c", NodeCfg::default());
    // d sends through the relay only, and does not give up on a when it
    // stops answering
    let mut patient = fast_timing();
    patient.peer_dead_after = Duration::from_secs(3600);
    let d = mesh.node(
        "d",
        NodeCfg {
            timing: Some(patient),
            ..NodeCfg::relay_only()
        },
    );
    mesh.wait_peers(&[&a, &b, &c, &d]);
    exchange(&a, &b, 1);

    // d and a have a session before a stops reading
    exchange(&a, &d, 5);

    // a stops reading; d sends it more than any buffer holds
    tap.set_stalled(true);
    let stop = Arc::new(AtomicBool::new(false));
    let flooder = {
        let (os, src, dst, stop) = (d.os.clone(), d.ip(), a.ip(), stop.clone());
        thread::spawn(move || {
            let mut i = 0u32;
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..100 {
                    os.inject(&sized_packet(src, dst, 1200, i));
                    i += 1;
                }
                thread::sleep(Duration::from_millis(5));
            }
        })
    };
    // meanwhile the UDP nodes keep talking, promptly
    let started = Instant::now();
    for i in 0..10u32 {
        let p = packet(b.ip(), c.ip(), 100_000 + i);
        deliver_eventually(&b.os, &c.os, &p, Duration::from_secs(5));
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "b to c took {:?} with a stalled TCP reader",
        started.elapsed()
    );
    wait_until(
        "the lighthouse to have dropped DATA for a",
        Duration::from_secs(60),
        || {
            thread::sleep(Duration::from_millis(200));
            mesh.lh().stats().tcp_queue_dropped_data > 0
        },
    );
    stop.store(true, Ordering::Relaxed);
    flooder.join().unwrap();
    // it dropped, and did not block: the others still talk
    let p = packet(b.ip(), c.ip(), 200_000);
    deliver_eventually(&b.os, &c.os, &p, Duration::from_secs(5));
    tap.set_stalled(false);
}

// ---------------------------------------------------- stream statistics

/// Chi-square statistic of `bytes` against the uniform distribution.
///
/// What this can and cannot show: a byte histogram that is flat (and a
/// first-byte histogram over many connections that is flat) rules out a
/// fixed header, a skewed length field or a constant first byte. It says
/// nothing about anything else a classifier can measure: the *sizes* and
/// timing of segments (see `no_connection_opens_with_a_lone_nonce_segment...`
/// and DESIGN.md, "TCP fallback"), byte-pair or positional structure, or
/// entropy tests that need no histogram at all. Ciphertext passes it by
/// construction; it is a regression guard against someone leaving plaintext
/// in the stream, not evidence that the stream is indistinguishable.
fn chi_square(bytes: &[u8]) -> f64 {
    let mut count = [0u64; 256];
    for b in bytes {
        count[*b as usize] += 1;
    }
    let expected = bytes.len() as f64 / 256.0;
    count
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum()
}

#[test]
fn the_stream_has_no_structure_a_passive_observer_without_the_secret_can_see() {
    use meshd::session::Initiator;
    use meshd::tcp_client::{ClientEvent, ClientTiming, TcpClient};
    use meshd::wire::Packet;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let limits = meshd::tcp::TcpLimits {
        auth_per_ip: 1000,
        max_auth: 1000,
        per_node: 1000,
        ..meshd::tcp::TcpLimits::default()
    };
    let mesh = Mesh::with_tcp_custom(limits, |t| {
        t.handshake_per_ip = meshd::limiter::Limit {
            burst: 1000.0,
            per_sec: 1000.0,
        };
        // half-open handshakes (nobody finishes these) go quickly
        t.half_open_expiry = Duration::from_millis(50);
    });
    let tap = TcpTap::start(mesh.tcp_addr());
    let obfs = Arc::new(meshd::obfs::Obfs::with_secrets(&secrets_of(&mesh.ca_dir)));
    let (cert, key) = issue(&mesh.ca_dir, "stat", &[], false);

    // 240 connections, each a real client: its nonce, a first frame (a fresh
    // HS1 of a handshake) and the server's answer
    const N: usize = 240;
    for _ in 0..N {
        let answered = Arc::new(AtomicUsize::new(0));
        let sent = Arc::new(Mutex::new(false));
        let (obfs2, answered2, sent2) = (obfs.clone(), answered.clone(), sent.clone());
        let key2 = key;
        let cert2 = cert.encode().unwrap();
        let client_slot: Arc<Mutex<Option<Arc<TcpClient>>>> = Arc::default();
        let slot2 = client_slot.clone();
        let kobfs = obfs.clone();
        let client = Arc::new(
            TcpClient::start(
                ClientTiming::default(),
                move || Some(kobfs.newest_stream_key()),
                move |ev| match ev {
                    ClientEvent::Up(_) => {
                        let mut init = Initiator::new(&key2, cert2.clone()).unwrap();
                        let m1 = init.write_msg1().unwrap();
                        let wire = Packet::Hs1 {
                            init_idx: 7,
                            msg: m1,
                        }
                        .encode()
                        .unwrap();
                        let d = obfs2
                            .seal(
                                meshd::obfs::PacketKind::Handshake,
                                &wire,
                                meshd::obfs::PadPolicy::Auto { pad_data: 0 },
                            )
                            .unwrap();
                        if let Some(c) = slot2.lock().unwrap().as_ref() {
                            c.send(d, false);
                            *sent2.lock().unwrap() = true;
                        }
                    }
                    ClientEvent::Datagram(_) => {
                        answered2.fetch_add(1, Ordering::Relaxed);
                    }
                    ClientEvent::Down => {}
                },
            )
            .unwrap(),
        );
        *client_slot.lock().unwrap() = Some(client.clone());
        client.set_target(Some(tap.addr));
        client.set_wanted(true);
        wait_until("an answer", WAIT, || answered.load(Ordering::Relaxed) > 0);
        client.shutdown();
        *client_slot.lock().unwrap() = None;
    }

    let conns = tap.connections();
    assert!(conns.len() >= N, "{}", conns.len());
    for (dir, name) in [(0usize, "client to server"), (1, "server to client")] {
        let first64: Vec<Vec<u8>> = conns
            .iter()
            .map(|c| {
                let v = if dir == 0 { &c.0 } else { &c.1 };
                v.iter().copied().take(64).collect::<Vec<u8>>()
            })
            .filter(|v| v.len() == 64)
            .collect();
        assert!(
            first64.len() >= 200,
            "{name}: only {} full prefixes",
            first64.len()
        );
        // no fixed byte, and no value that dominates, at any offset
        for off in 0..64 {
            let mut seen = [0usize; 256];
            for p in &first64 {
                seen[p[off] as usize] += 1;
            }
            let distinct = seen.iter().filter(|c| **c > 0).count();
            let most = *seen.iter().max().unwrap();
            assert!(
                distinct >= 100 && most <= 12,
                "{name}: offset {off}: {distinct} distinct values, one seen {most} times"
            );
        }
        let pooled: Vec<u8> = first64.concat();
        let x = chi_square(&pooled);
        assert!(
            (150.0..=380.0).contains(&x),
            "{name}: chi-square of the first 64 bytes is {x:.1}"
        );
    }

    // and a megabyte of an established stream, in both directions
    let a = mesh.node(
        "a",
        NodeCfg {
            transport: Some(TransportMode::Tcp),
            lighthouse_tcp: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    // everything goes through the lighthouse, and so over the stream
    let b = mesh.node("b", NodeCfg::relay_only());
    mesh.wait_peers(&[&a, &b]);
    exchange(&a, &b, 1);
    let before = tap.connections().len();
    // 1100 packets each way, and on a machine so busy that the bounded
    // queues dropped many of them, more until the sample is there
    let sampled = || {
        let c = tap.connections();
        c[before - 1].0.len() >= 500_000 && c[before - 1].1.len() >= 500_000
    };
    let patience = Instant::now() + Duration::from_secs(60);
    let mut i = 0u32;
    while i < 1100 || (!i.is_multiple_of(100) || !sampled()) && Instant::now() < patience {
        let p = sized_packet(a.ip(), b.ip(), 1200, i);
        a.os.inject(&p);
        let q = sized_packet(b.ip(), a.ip(), 1200, 10_000 + i);
        b.os.inject(&q);
        // paced: a stream this size is not a flood
        thread::sleep(Duration::from_millis(2));
        i += 1;
    }
    // (on a loaded machine the bounded queue may drop some: the statistics
    // do not need every packet, only a large sample)
    thread::sleep(Duration::from_millis(3000));
    let conns = tap.connections();
    let (up_bytes, down_bytes) = &conns[before - 1];
    assert!(
        up_bytes.len() >= 500_000 && down_bytes.len() >= 500_000,
        "{} / {} bytes",
        up_bytes.len(),
        down_bytes.len()
    );
    for (name, v) in [("up", up_bytes), ("down", down_bytes)] {
        let x = chi_square(v);
        assert!(
            (150.0..=380.0).contains(&x),
            "{name}: chi-square of {} bytes is {x:.1}",
            v.len()
        );
    }
}

#[allow(dead_code)]
fn unused(_: Timing) {}

// ------------------------------------------------- bind failure, queue quota

/// A TCP bind failure (a port in use, a missing capability) is no reason to
/// stop serving UDP: the error is reported, UDP nodes work, the bind is
/// retried and the fallback comes up when it succeeds.
#[test]
fn a_tcp_bind_failure_does_not_take_udp_down_and_the_bind_is_retried() {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
    let blocker = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = blocker.local_addr().unwrap().port();
    let mesh = Mesh::with_tcp_opts(|o| {
        o.listen_tcp = vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)];
        o.tcp_bind_retry = Duration::from_millis(200);
    });
    let st = mesh.lh().stats();
    let err = st.tcp_error.clone().expect("the bind error is reported");
    assert!(err.contains("TCP"), "{err}");
    assert!(mesh.lh().tcp_addrs().is_empty());
    assert!(
        mesh.lh().stats().report().contains("NOT LISTENING"),
        "{}",
        mesh.lh().stats().report()
    );

    // UDP works as usual
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a, b up", WAIT, || up(&a) && up(&b));
    exchange(&a, &b, 1);

    // the port comes free: the retry binds and the error goes away
    drop(blocker);
    wait_until("the bind to succeed", WAIT, || {
        !mesh.lh().tcp_addrs().is_empty() && mesh.lh().stats().tcp_error.is_none()
    });
    let addr = mesh.lh().tcp_addrs()[0];
    let c = mesh.node(
        "c",
        NodeCfg {
            lighthouse_tcp: Some(addr.to_string()),
            ..NodeCfg::tcp()
        },
    );
    wait_until("c up over tcp", WAIT, || {
        up(&c) && via(&c) == Some(Transport::Tcp)
    });
    exchange(&a, &c, 10);
}

/// Datagrams from TCP connections have a share of the lighthouse's input of
/// their own: a connection flooding valid frames fills that, and takes no
/// place from the UDP nodes.
#[test]
fn a_flood_on_a_tcp_connection_cannot_fill_the_queue_of_the_udp_nodes() {
    use meshd::stream::{Dir, FrameWriter, LenMask};
    use rand::RngCore;
    let pause = Arc::new(AtomicBool::new(false));
    let p2 = pause.clone();
    let mesh = Mesh::with_tcp_opts(move |o| {
        o.pause_for_test = Some(p2);
        o.tcp_queue = 16;
    });
    let a = mesh.node("a", NodeCfg::default());
    wait_until("a up", WAIT, || up(&a));

    // the packet thread stops; one TCP connection sends 2000 frames
    pause.store(true, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(100));
    let obfs = meshd::obfs::Obfs::with_secrets(&secrets_of(&mesh.ca_dir));
    let mut nonce = [0u8; 24];
    rand::thread_rng().fill_bytes(&mut nonce);
    let mut w = FrameWriter::new(LenMask::new(
        &obfs.newest_stream_key(),
        Dir::ClientToServer,
        &nonce,
    ));
    let mut out = nonce.to_vec();
    // a first frame that opens like an HS1, then cover frames
    let hs1 = meshd::wire::Packet::Hs1 {
        init_idx: rand::random::<u32>() | 1,
        msg: fresh_msg1(),
    }
    .encode()
    .unwrap();
    let first = seal_as(&obfs, meshd::obfs::PacketKind::Handshake, &hs1).unwrap();
    w.encode(&first, &mut out).unwrap();
    for _ in 0..2000 {
        w.encode(&obfs.cover_datagram().unwrap(), &mut out).unwrap();
    }
    let mut s = connect_from([127, 0, 0, 1], mesh.tcp_addr(), &out);

    // the UDP nodes talk meanwhile (their registers, pings and so on)
    wait_until("the quota to refuse frames", WAIT, || {
        mesh.lh().stats().tcp_queue_full > 0
    });
    let _ = s.flush();
    thread::sleep(Duration::from_millis(500));
    let st = mesh.lh().stats();
    assert!(st.tcp_queue_full > 0, "{st:?}");
    assert_eq!(st.rx_queue_full, 0, "{st:?}");

    // and once the thread runs again, the node is served
    pause.store(false, Ordering::SeqCst);
    let b = mesh.node("b", NodeCfg::default());
    wait_until("b up", WAIT, || up(&b));
    exchange(&a, &b, 20);
    drop(s);
}

/// A node on TCP renews its session by a first message on the connection it
/// has. Past its source's limit the message may be dropped; the connection and
/// the session on it stay, also while somebody behind the same address sends
/// more than the limit over UDP.
#[test]
fn a_renewal_past_the_limit_leaves_the_tcp_connection_alone() {
    let mesh = Mesh::with_tcp_custom(meshd::tcp::TcpLimits::default(), |t| {
        t.handshake_per_ip = meshd::limiter::Limit {
            burst: 2.0,
            per_sec: 0.01,
        };
    });
    let mut timing = fast_timing();
    timing.rekey_after = Duration::from_millis(1500);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(timing),
            ..NodeCfg::tcp()
        },
    );
    wait_until("a up over tcp", WAIT, || up(&a));
    let flood = Wire::bind(&mesh.secret);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(6) {
        flood.send_to(
            &hs1_with_index(&fresh_msg1(), rand::random::<u32>() | 1),
            mesh.lh_addr,
        );
        std::thread::sleep(Duration::from_millis(100));
        assert!(up(&a), "the node lost the lighthouse");
    }
    let st = mesh.lh().stats();
    assert!(st.handshakes_limited > 0, "the limit was not reached");
    assert_eq!(st.tcp_violations, 0, "{st:?}");
}

/// A request that is marked for somebody else is dropped, over TCP as over
/// UDP.
#[test]
fn a_request_for_somebody_else_leaves_the_tcp_connection_alone() {
    use meshd::obfs::{now_ts, Addressee, PacketKind, PadPolicy};
    let mesh = Mesh::with_tcp();
    let obfs = Arc::new(meshd::obfs::Obfs::new(&mesh.secret));
    let keys = obfs.clone();
    let client = meshd::tcp_client::TcpClient::start(
        meshd::tcp_client::ClientTiming::default(),
        move || Some(keys.newest_stream_key()),
        |_| {},
    )
    .unwrap();
    client.set_target(Some(mesh.tcp_addr()));
    client.set_wanted(true);
    let request = |to| {
        let p = meshd::wire::Packet::Hs1 {
            init_idx: rand::random::<u32>() | 1,
            msg: fresh_msg1(),
        };
        let pad = PadPolicy::Auto { pad_data: 0 };
        let bytes = p.encode().unwrap();
        obfs.seal_out(None, PacketKind::Handshake, &bytes, pad, now_ts(), Some(to))
            .unwrap()
    };
    let first = request(Addressee::Lighthouse);
    wait_until("the client is connected", WAIT, || {
        client.send(first.clone(), false)
    });
    wait_until("the lighthouse has the connection", WAIT, || {
        mesh.lh().stats().tcp_accepted == 1
    });
    std::thread::sleep(Duration::from_millis(300));
    let other = Addressee::Node(std::net::Ipv4Addr::new(10, 77, 0, 9));
    assert!(client.send(request(other), false));
    std::thread::sleep(Duration::from_millis(700));
    let st = mesh.lh().stats();
    assert_eq!(st.tcp_violations, 0, "{st:?}");
    client.shutdown();
}

/// With the one enrollment place taken, a second
/// join over TCP is
/// refused a place, and a node still gets in.
#[test]
fn waiting_joins_take_no_place_of_a_node() {
    use meshd::tcp::TcpLimits;
    let m = Mesh::with_tcp_limits(TcpLimits {
        max_enroll: 1,
        ..TcpLimits::default()
    });
    let s = ca::make_join_string_tcp(
        &m.lh_addr.to_string(),
        &m.ca_pub,
        &m.secret,
        1,
        Some(&m.tcp_addr().port().to_string()),
    );
    let mut joins = Vec::new();
    for name in ["one", "two"] {
        let mut o = JoinOpts::new(&s, name, m.tmp.join(name));
        o.poll_interval = Duration::from_millis(100);
        o.timeout = Duration::from_secs(4);
        o.transport = Some(TransportMode::Tcp);
        joins.push(std::thread::spawn(move || enroll::join(&o, |_| {})));
        std::thread::sleep(Duration::from_millis(700));
    }
    let n = m.node("a", NodeCfg::tcp());
    wait_until("the node is up over TCP", WAIT, || {
        n.handle.lighthouse_connected()
    });
    assert!(m.lh().stats().tcp_rejected_cap > 0, "no join was refused");
    for j in joins {
        let _ = j.join();
    }
}
