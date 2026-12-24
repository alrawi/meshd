//! The lighthouse's loopback listener for the HTTPS fallback, over real
//! loopback sockets. A small proxy stands in for the web server.

mod common;
#[path = "common/tls.rs"]
mod tls;

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use boring::ssl::{SslAcceptor, SslMethod};
use common::*;
use meshd::ca::{self, WebChange};
use meshd::cert::Kind;
use meshd::config;
use meshd::enroll::{self, JoinOpts};
use meshd::node::{LighthouseState, Timing};
use meshd::tcp::TcpLimits;
use meshd::web;
use meshd::wire::Message;

const DOMAIN: &str = "mesh.example.org";

/// A mesh whose lighthouse has the web listener on (a free loopback port).
fn web_mesh(limits: TcpLimits) -> (Mesh, SocketAddr, String) {
    web_mesh_as(limits, |_| {})
}

fn web_mesh_with(after: impl FnOnce(&std::path::Path)) -> (Mesh, SocketAddr, String) {
    web_mesh_as(TcpLimits::default(), after)
}

fn web_mesh_as(
    limits: TcpLimits,
    after: impl FnOnce(&std::path::Path),
) -> (Mesh, SocketAddr, String) {
    let mesh = Mesh::with_lh_opts(move |o| {
        ca::set_web(
            &o.dir,
            WebChange::On {
                domain: DOMAIN.into(),
                listen: None,
                path: None,
                hold: false,
            },
        )
        .unwrap();
        after(&o.dir);
        let mut w = ca::load_mesh(&o.dir).unwrap().web.unwrap();
        w.listen = "127.0.0.1:0".into();
        o.web = Some(w);
        o.tcp = limits;
    });
    let addr = mesh.lh().web_addr().expect("the web listener is up");
    let path = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap().path;
    (mesh, addr, path)
}

fn request(path: &str, client: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {DOMAIN}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         X-Forwarded-For: {client}\r\n\r\n"
    )
    .into_bytes()
}

fn connect(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}

/// The response head, byte by byte so that nothing after it is taken.
fn read_head(s: &mut TcpStream) -> io::Result<String> {
    let mut got = Vec::new();
    let mut b = [0u8; 1];
    while web::head_end(&got).is_none() {
        if s.read(&mut b)? == 0 {
            break;
        }
        got.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&got).into_owned())
}

/// Read until the peer closes; returns the bytes and how long it took.
fn drain(mut s: TcpStream) -> (Vec<u8>, Duration) {
    let start = Instant::now();
    s.set_read_timeout(Some(WAIT)).unwrap();
    let mut all = Vec::new();
    let mut b = [0u8; 1024];
    loop {
        match s.read(&mut b) {
            Ok(0) => return (all, start.elapsed()),
            Ok(n) => all.extend_from_slice(&b[..n]),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => return (all, start.elapsed()),
            Err(e) => panic!("the connection stayed open: {e}"),
        }
    }
}

/// Is the connection still open (nothing to read, no end)?
fn open(s: &mut TcpStream) -> bool {
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let mut b = [0u8; 16];
    matches!(s.read(&mut b), Err(e) if e.kind() == io::ErrorKind::WouldBlock
        || e.kind() == io::ErrorKind::TimedOut)
}

fn upgraded(addr: SocketAddr, path: &str, client: &str) -> TcpStream {
    let mut s = connect(addr);
    s.write_all(&request(path, client)).unwrap();
    let head = read_head(&mut s).unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head:?}");
    s
}

/// What Caddy does: ends the TLS, says who the client is, hands the request
/// to the web listener and then copies bytes both ways.
struct Front {
    addr: SocketAddr,
    root: Vec<u8>,
    web: Arc<Mutex<Option<SocketAddr>>>,
    stop: Arc<AtomicBool>,
    /// The network in between now fails every connection to the website.
    broken: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Front {
    fn start() -> Front {
        let ca = tls::new_ca();
        let key = tls::new_key();
        let leaf = tls::certificate(DOMAIN, &key, Some(&ca));
        let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        b.set_private_key(&key).unwrap();
        b.set_certificate(&leaf).unwrap();
        let acceptor = Arc::new(b.build());
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let front = Front {
            addr: l.local_addr().unwrap(),
            root: ca.cert.to_der().unwrap(),
            web: Arc::default(),
            stop: Arc::default(),
            broken: Arc::default(),
            requests: Arc::default(),
        };
        let (web, stop, requests, broken) = (
            front.web.clone(),
            front.stop.clone(),
            front.requests.clone(),
            front.broken.clone(),
        );
        thread::spawn(move || {
            for client in l.incoming() {
                let Ok(client) = client else { return };
                let (acceptor, stop, requests) = (acceptor.clone(), stop.clone(), requests.clone());
                let broken = broken.clone();
                if broken.load(Ordering::Relaxed) {
                    continue;
                }
                let web = web.lock().unwrap().expect("the listener's address");
                thread::spawn(move || {
                    let _ = relay(&acceptor, client, web, (&stop, &broken), &requests);
                });
            }
        });
        front
    }

    /// A lighthouse whose web listener is behind this.
    fn mesh(&self) -> Mesh {
        let domain = format!("{DOMAIN}:{}", self.addr.port());
        let mesh = Mesh::with_lh_opts(move |o| {
            ca::set_web(
                &o.dir,
                WebChange::On {
                    domain,
                    listen: None,
                    path: None,
                    hold: false,
                },
            )
            .unwrap();
            let mut w = ca::load_mesh(&o.dir).unwrap().web.unwrap();
            w.listen = "127.0.0.1:0".into();
            o.web = Some(w);
        });
        *self.web.lock().unwrap() = mesh.lh().web_addr();
        mesh
    }

    fn address(&self, mesh: &Mesh) -> String {
        let web = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap();
        web.address().to_string()
    }

    /// Timers of a node that trusts this front's certificate.
    fn timing(&self) -> Timing {
        let mut t = fast_timing();
        t.tcp_client.backoff_min = Duration::from_millis(100);
        t.tcp_client.backoff_max = Duration::from_millis(400);
        t.tcp_client.web_roots = Some(Arc::new(vec![self.root.clone()]));
        t.tcp_client.web_retry = Duration::from_millis(500);
        t
    }

    /// A lighthouse with the plain TCP listener on and the website in front,
    /// which nodes are not told of until [`announce`].
    fn mesh_with_plain(&self) -> Mesh {
        let domain = format!("{DOMAIN}:{}", self.addr.port());
        let mesh = Mesh::with_tcp_opts(move |o| {
            ca::set_web(&o.dir, turn_on(&domain)).unwrap();
            ca::set_web(&o.dir, WebChange::Announce(false)).unwrap();
            let mut w = ca::load_mesh(&o.dir).unwrap().web.unwrap();
            w.listen = "127.0.0.1:0".into();
            o.web = Some(w);
            o.listen_tcp = vec!["127.0.0.1:0".parse().unwrap()];
        });
        *self.web.lock().unwrap() = mesh.lh().web_addr();
        mesh
    }
}

impl Drop for Front {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn relay(
    acceptor: &SslAcceptor,
    client: TcpStream,
    web: SocketAddr,
    (stop, broken): (&AtomicBool, &AtomicBool),
    requests: &Mutex<Vec<String>>,
) -> io::Result<()> {
    client.set_read_timeout(Some(WAIT))?;
    let mut tls = acceptor
        .accept(client)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut head = Vec::new();
    let mut buf = [0u8; 4096];
    while web::head_end(&head).is_none() {
        match tls.read(&mut buf)? {
            0 => return Ok(()),
            n => head.extend_from_slice(&buf[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    requests.lock().unwrap().push(text.clone());
    let forwarded = text.replacen("\r\n\r\n", "\r\nX-Forwarded-For: 203.0.113.7\r\n\r\n", 1);
    let mut server = TcpStream::connect(web)?;
    server.write_all(forwarded.as_bytes())?;
    let turn = Some(Duration::from_millis(2));
    tls.get_ref().set_read_timeout(turn)?;
    server.set_read_timeout(turn)?;
    let idle = |e: &io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    };
    while !stop.load(Ordering::Relaxed) && !broken.load(Ordering::Relaxed) {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => server.write_all(&buf[..n])?,
            Err(e) if idle(&e) => {}
            Err(e) => return Err(e),
        }
        match server.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => tls.write_all(&buf[..n])?,
            Err(e) if idle(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn up(n: &TestNode) -> bool {
    n.status().lighthouse == LighthouseState::Up
}

fn saved_web(n: &TestNode) -> Option<String> {
    config::Config::load(&config::config_path(&n.dir))
        .unwrap()
        .lighthouse_web
}

/// A node that uses HTTPS only, and already knows where.
fn https_node(front: &Front, mesh: &Mesh) -> NodeCfg {
    NodeCfg {
        timing: Some(front.timing()),
        lighthouse_web: Some(front.address(mesh)),
        ..NodeCfg::tcp()
    }
}

#[test]
fn a_node_on_https_and_a_node_on_udp_exchange_packets() {
    let front = Front::start();
    let mesh = front.mesh();
    let a = mesh.node("a", https_node(&front, &mesh));
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a is up", WAIT, || up(&a));
    wait_until("b is up", WAIT, || up(&b));
    let text = a.status().render();
    assert!(text.contains(" up (https)"), "{text}");
    assert!(
        text.contains(&format!("https fallback: ready ({DOMAIN}:")),
        "{text}"
    );
    mesh.wait_peers(&[&a, &b]);
    for (i, size) in [60usize, 600, 1200].into_iter().enumerate() {
        let p = sized_packet(a.ip(), b.ip(), size, 10 + i as u32);
        deliver_eventually(&a.os, &b.os, &p, WAIT);
        let q = sized_packet(b.ip(), a.ip(), size, 20 + i as u32);
        deliver_eventually(&b.os, &a.os, &q, WAIT);
    }
    let stats = mesh.lh().stats();
    assert_eq!(stats.tcp_connections, 1, "{stats:?}");
    assert_eq!(stats.web_refused, 0);
    let report = stats.report();
    assert!(report.contains("https: listening"), "{report}");
    let path = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap().path;
    assert!(!report.contains(&path), "the path is a secret");
    // what went through the web server is Chrome's request, for that name
    let requests = front.requests.lock().unwrap();
    assert!(
        requests[0].starts_with(&format!("GET {path} HTTP/1.1\r\nHost: {DOMAIN}:")),
        "{}",
        requests[0]
    );
}

#[test]
fn a_joined_node_is_given_the_address_and_keeps_up_with_it() {
    let front = Front::start();
    let mesh = front.mesh();
    let cfg = NodeCfg {
        timing: Some(front.timing()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg);
    assert_eq!(saved_web(&a), None);
    let first = front.address(&mesh);
    wait_until("a saved the address", WAIT, || {
        saved_web(&a).as_deref() == Some(first.as_str())
    });
    wait_until("the lighthouse knows that a has it", WAIT, || {
        mesh.lh().stats().web_nodes == ["a"]
    });
    assert!(mesh.lh().stats().report().contains("have the address: a"));
    assert!(a
        .status()
        .render()
        .contains("https fallback: address known, not tried yet ("));

    // a new path reaches it within seconds, without a restart
    ca::set_web(&mesh.ca_dir, WebChange::NewPath).unwrap();
    let second = front.address(&mesh);
    wait_until("a saved the new one", WAIT, || {
        saved_web(&a).as_deref() == Some(second.as_str())
    });
    // held back: the node keeps what works
    ca::set_web(&mesh.ca_dir, WebChange::Announce(false)).unwrap();
    ca::set_web(&mesh.ca_dir, WebChange::NewPath).unwrap();
    thread::sleep(Duration::from_secs(1));
    assert_eq!(saved_web(&a).as_deref(), Some(second.as_str()));
    ca::set_web(&mesh.ca_dir, WebChange::Announce(true)).unwrap();
    let third = front.address(&mesh);
    wait_until("announced again", WAIT, || {
        saved_web(&a).as_deref() == Some(third.as_str())
    });
    // turned off: the line goes, so that the plain stream is used again
    ca::set_web(&mesh.ca_dir, WebChange::Off).unwrap();
    wait_until("a removed it", WAIT, || saved_web(&a).is_none());
    assert!(up(&a));
}

#[test]
fn an_address_learned_over_udp_is_used_when_udp_is_dropped() {
    let front = Front::start();
    let mesh = front.mesh();
    let tap = Tap::start(mesh.lh_addr);
    let mut t = front.timing();
    t.tcp_fallback_after = Duration::from_millis(800);
    t.tcp_reprobe_every = Duration::from_millis(1500);
    t.tcp_reprobe_cap = Duration::from_secs(6);
    let cfg = NodeCfg {
        timing: Some(t),
        lighthouse_host: Some(tap.addr.to_string()),
        ..NodeCfg::auto()
    };
    let a = mesh.node("a", cfg);
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a saved the address", WAIT, || saved_web(&a).is_some());
    mesh.wait_peers(&[&a, &b]);
    tap.set_blocked(true);
    wait_until("a moved to https", WAIT, || {
        a.status().render().contains(" up (https)")
    });
    let p = packet(a.ip(), b.ip(), 1);
    deliver_eventually(&a.os, &b.os, &p, WAIT);
    let q = packet(b.ip(), a.ip(), 2);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
}

#[test]
fn a_node_that_lost_udp_before_it_learned_the_address_says_so() {
    let front = Front::start();
    let mesh = front.mesh();
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    let mut t = front.timing();
    t.tcp_fallback_after = Duration::from_millis(500);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            lighthouse_host: Some(tap.addr.to_string()),
            ..NodeCfg::auto()
        },
    );
    thread::sleep(Duration::from_millis(1500));
    let text = a.status().render();
    assert!(text.contains("https fallback: no address yet"), "{text}");
    assert!(front.requests.lock().unwrap().is_empty());
}

#[test]
fn a_certificate_that_is_not_trusted_is_refused_and_reported() {
    let front = Front::start();
    let mesh = front.mesh();
    // the built-in web roots know nothing of the test's authority
    let mut t = front.timing();
    t.tcp_client.web_roots = None;
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            ..https_node(&front, &mesh)
        },
    );
    wait_until("the failure is in the status", WAIT, || {
        a.status()
            .render()
            .contains("last attempt failed: the server's certificate was refused")
    });
    assert!(!up(&a));
    assert!(front.requests.lock().unwrap().is_empty());
}

#[test]
fn join_over_https_with_udp_dropped() {
    let front = Front::start();
    let mesh = front.mesh();
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    let s = ca::join_string(&mesh.ca_dir).unwrap();
    assert!(s.contains("?web=mesh.example.org:"), "{s}");
    let at = s.find("127.0.0.1:").unwrap();
    let rest = &s[at + s[at..].find('/').unwrap()..];
    // the mesh's join string, with a UDP address that answers nothing
    let s = format!("meshd://{}{rest}", tap.addr);
    let mut o = JoinOpts::new(&s, "phone", mesh.tmp.join("join-phone"));
    o.poll_interval = Duration::from_millis(100);
    o.timeout = Duration::from_secs(20);
    o.tcp_fallback_after = Duration::from_millis(500);
    o.tcp_timing = front.timing().tcp_client;
    let ca_dir = mesh.ca_dir.clone();
    let approver = thread::spawn(move || {
        wait_until("a request", WAIT, || {
            !ca::list_pending(&ca_dir).unwrap().is_empty()
        });
        ca::approve(&ca_dir, "phone", ca::ApproveOpts::default()).unwrap();
    });
    let cert = enroll::join(&o, |_| {}).unwrap();
    approver.join().unwrap();
    assert_eq!(cert.name, "phone");
    let cfg = config::Config::load(&config::config_path(&o.dir)).unwrap();
    assert_eq!(cfg.lighthouse_web, Some(front.address(&mesh)));
}

#[test]
fn only_the_expected_request_upgrades() {
    let (mesh, addr, path) = web_mesh(TcpLimits::default());
    let ok = |bytes: &[u8]| {
        let mut s = connect(addr);
        s.write_all(bytes).unwrap();
        read_head(&mut s).unwrap()
    };
    assert_eq!(
        ok(&request(&path, "203.0.113.7")),
        web::switching_protocols("dGhlIHNhbXBsZSBub25jZQ==")
    );
    let mut long = format!("GET {path} HTTP/1.1\r\nX: ").into_bytes();
    long.resize(web::MAX_HEAD + 1, b'a');
    let mut no_forwarded = request(&path, "203.0.113.7");
    let at = no_forwarded
        .windows(15)
        .position(|w| w == b"X-Forwarded-For")
        .unwrap();
    no_forwarded[at] = b'Y';
    for bad in [
        request("/nothing", "203.0.113.7"),
        request(&web::new_path(), "203.0.113.7"),
        no_forwarded,
        long,
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\r\n\r\n".to_vec(),
    ] {
        let mut s = connect(addr);
        s.write_all(&bad).unwrap();
        let (got, _) = drain(s);
        // (an oversize request may be reset before the answer is read)
        assert!(got.is_empty() || got == web::NOT_FOUND, "{got:?}");
    }
    assert_eq!(mesh.lh().stats().web_refused, 5);
    assert_eq!(mesh.lh().stats().tcp_connections, 0);
}

#[test]
fn a_request_in_pieces_upgrades_and_a_slow_one_is_dropped() {
    let limits = TcpLimits {
        head_deadline: Duration::from_millis(700),
        ..TcpLimits::default()
    };
    let (_mesh, addr, path) = web_mesh(limits);
    let mut s = connect(addr);
    s.set_nodelay(true).unwrap();
    for piece in request(&path, "203.0.113.7").chunks(7) {
        s.write_all(piece).unwrap();
        thread::sleep(Duration::from_millis(2));
    }
    assert!(read_head(&mut s).unwrap().starts_with("HTTP/1.1 101 "));
    // a byte now and then does not extend the deadline
    let mut s = connect(addr);
    let mut slow = s.try_clone().unwrap();
    let t = thread::spawn(move || {
        for b in b"GET /" {
            if slow.write_all(&[*b]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(300));
        }
    });
    let start = Instant::now();
    let mut got = Vec::new();
    let _ = s.read_to_end(&mut got);
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(600) && took < Duration::from_secs(3),
        "{took:?}"
    );
    t.join().unwrap();
}

#[test]
fn a_local_client_cannot_lock_anyone_out() {
    let limits = TcpLimits {
        web_head_slots: 4,
        unauth_per_ip: 2,
        max_unauth: 6,
        ..TcpLimits::default()
    };
    let (mesh, addr, path) = web_mesh(limits);
    // silent connections fill the slots for unread requests: the newest wins
    let mut idle: Vec<TcpStream> = (0..10).map(|_| connect(addr)).collect();
    let mut real = upgraded(addr, &path, "203.0.113.7");
    wait_until("the oldest idle ones are gone", WAIT, || {
        !open(&mut idle[0])
    });
    assert!(open(&mut idle[9]));
    // claiming a node's address does not keep the node out
    let mut forged: Vec<TcpStream> = (0..2)
        .map(|_| upgraded(addr, &path, "198.51.100.1"))
        .collect();
    let mut node = upgraded(addr, &path, "198.51.100.1");
    wait_until("the oldest claim is gone", WAIT, || !open(&mut forged[0]));
    assert!(open(&mut node));
    assert!(open(&mut forged[1]));
    assert!(open(&mut real));
    // nor does rotating through addresses
    let _many: Vec<TcpStream> = (0..20)
        .map(|i| upgraded(addr, &path, &format!("10.0.0.{i}")))
        .collect();
    let mut late = upgraded(addr, &path, "198.51.100.2");
    assert!(open(&mut late));
    wait_until("only the newest are kept", WAIT, || {
        mesh.lh().stats().tcp_unauthenticated <= 6
    });
    assert!(mesh.lh().stats().web_evicted > 0);
}

#[test]
fn the_web_listener_has_caps_of_its_own() {
    let limits = TcpLimits {
        unauth_per_ip: 2,
        ..TcpLimits::default()
    };
    let mesh = Mesh::with_tcp_opts(move |o| {
        ca::set_web(
            &o.dir,
            WebChange::On {
                domain: DOMAIN.into(),
                listen: None,
                path: None,
                hold: false,
            },
        )
        .unwrap();
        let mut w = ca::load_mesh(&o.dir).unwrap().web.unwrap();
        w.listen = "127.0.0.1:0".into();
        o.web = Some(w);
        o.tcp = limits;
    });
    let addr = mesh.lh().web_addr().unwrap();
    let path = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap().path;
    let _claims: Vec<TcpStream> = (0..2).map(|_| upgraded(addr, &path, "127.0.0.1")).collect();
    let a = mesh.node("a", NodeCfg::tcp());
    wait_until("a is up over the plain listener", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    assert_eq!(mesh.lh().stats().tcp_rejected_cap, 0);
}

#[test]
fn a_new_path_is_picked_up_and_the_previous_one_still_answers() {
    let (mesh, addr, first) = web_mesh(TcpLimits::default());
    let status = |path: &str| {
        let mut s = connect(addr);
        s.write_all(&request(path, "203.0.113.7")).unwrap();
        read_head(&mut s).unwrap()
    };
    ca::set_web(&mesh.ca_dir, WebChange::NewPath).unwrap();
    let second = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap().path;
    assert_ne!(first, second);
    wait_until("the new path answers", WAIT, || {
        status(&second).contains(" 101 ")
    });
    assert!(
        status(&first).contains(" 101 "),
        "until the web server moves"
    );
    ca::set_web(&mesh.ca_dir, WebChange::NewPath).unwrap();
    let third = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap().path;
    wait_until("the third answers", WAIT, || {
        status(&third).contains(" 101 ")
    });
    // the web server has the first one until it is told otherwise
    assert!(status(&first).contains(" 101 "));
    // once announced, a further change retires the first
    ca::set_web(&mesh.ca_dir, WebChange::Announce(true)).unwrap();
    ca::set_web(&mesh.ca_dir, WebChange::NewPath).unwrap();
    let fourth = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap().path;
    wait_until("the fourth answers", WAIT, || {
        status(&fourth).contains(" 101 ")
    });
    assert!(status(&first).contains(" 404 "));
    assert!(status(&third).contains(" 101 "));
}

#[test]
fn a_listener_that_is_not_loopback_is_refused_and_udp_goes_on() {
    let mesh = Mesh::with_lh_opts(|o| {
        o.web = Some(web::WebConfig {
            domain: DOMAIN.into(),
            port: None,
            announce: true,
            off: false,
            path: web::new_path(),
            previous_path: None,
            listen: "0.0.0.0:0".into(),
        });
    });
    assert_eq!(mesh.lh().web_addr(), None);
    let e = mesh.lh().stats().web_error.expect("an error");
    assert!(e.contains("loopback"), "{e}");
    let a = mesh.node("a", NodeCfg::default());
    wait_until("a is up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
}

#[test]
fn the_web_settings_are_written_shown_and_removed() {
    let tmp = TempDir::new();
    let dir = tmp.0.join("ca");
    init_ca(&dir);
    let toml = || std::fs::read_to_string(dir.join("mesh.toml")).unwrap();
    let before = toml();
    assert!(ca::load_mesh(&dir).unwrap().web.is_none());
    assert!(!ca::set_web(&dir, WebChange::Off).unwrap());
    assert!(ca::set_web(&dir, WebChange::NewPath).is_err());
    let on = |domain: &str, listen: Option<&str>| {
        ca::set_web(
            &dir,
            WebChange::On {
                domain: domain.into(),
                listen: listen.map(str::to_string),
                path: None,
                hold: false,
            },
        )
    };
    for (d, l) in [
        ("not a domain", None),
        (DOMAIN, Some("0.0.0.0:9446")),
        (DOMAIN, Some("127.0.0.1:0")),
    ] {
        assert!(on(d, l).is_err(), "{d} {l:?}");
    }
    assert_eq!(toml(), before);
    assert!(on("Mesh.Example.org", None).unwrap());
    let w = ca::load_mesh(&dir).unwrap().web.unwrap();
    assert_eq!(w.domain, DOMAIN);
    assert_eq!(w.listen, web::DEFAULT_LISTEN);
    web::check_path(&w.path).unwrap();
    // the same again changes nothing; another port keeps the path
    assert!(!on(DOMAIN, None).unwrap());
    assert!(on(DOMAIN, Some("127.0.0.1:9447")).unwrap());
    let w2 = ca::load_mesh(&dir).unwrap().web.unwrap();
    assert_eq!(
        (w2.path.as_str(), w2.listen.as_str()),
        (w.path.as_str(), "127.0.0.1:9447")
    );
    // the plain TCP setting changes around it
    ca::set_tcp(&dir, Some(8443)).unwrap();
    ca::set_tcp(&dir, None).unwrap();
    assert_eq!(ca::load_mesh(&dir).unwrap().web, Some(w2));
    assert!(ca::set_web(&dir, WebChange::Off).unwrap());
    assert!(!ca::set_web(&dir, WebChange::Off).unwrap());
    let off = ca::load_mesh(&dir).unwrap().web.unwrap();
    assert!(off.off);
    assert!(ca::set_web(&dir, WebChange::NewPath).is_err());
    assert!(toml().starts_with(before.trim_end()), "{}", toml());
    // on again: the same path
    assert!(on(DOMAIN, None).unwrap());
    let again = ca::load_mesh(&dir).unwrap().web.unwrap();
    assert_eq!((again.off, again.path), (false, off.path));
}

fn turn_on(domain: &str) -> WebChange {
    WebChange::On {
        domain: domain.into(),
        listen: None,
        path: None,
        hold: false,
    }
}

fn announce(mesh: &Mesh) {
    ca::set_web(&mesh.ca_dir, WebChange::Announce(true)).unwrap();
}

fn text(n: &TestNode) -> String {
    n.status().render()
}

fn on_plain(n: &TestNode) -> bool {
    text(n).contains(" up (tcp)")
}

fn on_https(n: &TestNode) -> bool {
    text(n).contains(" up (https)")
}

/// For `how_long`, the node stays up by the plain stream or (while it is
/// being replaced) comes straight back: it is never down for long.
fn stays_reachable(n: &TestNode, how_long: Duration) {
    let end = Instant::now() + how_long;
    let mut down_since = None;
    while Instant::now() < end {
        if up(n) {
            down_since = None;
        } else {
            let since = *down_since.get_or_insert_with(Instant::now);
            assert!(since.elapsed() < Duration::from_secs(3), "{}", text(n));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_node_on_plain_tcp_keeps_it_when_https_does_not_work() {
    let front = Front::start();
    let mesh = front.mesh_with_plain();
    // a network that inspects TLS, or a wrong clock: the certificate is refused
    let mut t = front.timing();
    t.tcp_client.web_roots = None;
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            ..NodeCfg::tcp()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a is on the plain stream", WAIT, || on_plain(&a));
    announce(&mesh);
    wait_until("a saved the address", WAIT, || saved_web(&a).is_some());
    wait_until("the failure shows", WAIT, || {
        let t = text(&a);
        t.contains("https fallback: address known, not working yet")
            && t.contains("last attempt failed: the server's certificate was refused")
    });
    stays_reachable(&a, Duration::from_secs(3));
    assert!(on_plain(&a), "{}", text(&a));
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 1), WAIT);
}

#[test]
fn a_node_on_plain_tcp_moves_to_https_and_then_never_back() {
    let front = Front::start();
    let mesh = front.mesh_with_plain();
    front.broken.store(true, Ordering::Relaxed);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(front.timing()),
            ..NodeCfg::tcp()
        },
    );
    wait_until("a is on the plain stream", WAIT, || on_plain(&a));
    announce(&mesh);
    wait_until("a saved the address", WAIT, || saved_web(&a).is_some());
    stays_reachable(&a, Duration::from_secs(2));
    // the website starts to work: a later try finds it
    front.broken.store(false, Ordering::Relaxed);
    wait_until("a moved to https", WAIT, || on_https(&a));
    wait_until("and says it works", WAIT, || {
        text(&a).contains("https fallback: ready (")
    });
    // from now on there is no way back to the plain stream
    front.broken.store(true, Ordering::Relaxed);
    wait_until("a is down", WAIT, || !up(&a));
    thread::sleep(Duration::from_secs(3));
    assert!(!up(&a), "{}", text(&a));
    front.broken.store(false, Ordering::Relaxed);
    wait_until("a is back", WAIT, || on_https(&a));
}

#[test]
fn an_address_that_was_never_tried_is_not_called_ready() {
    let front = Front::start();
    let mesh = front.mesh();
    let a = mesh.node("a", NodeCfg::auto());
    wait_until("a saved the address", WAIT, || saved_web(&a).is_some());
    let t = text(&a);
    assert!(
        t.contains("https fallback: address known, not tried yet ("),
        "{t}"
    );
}

fn stale() -> String {
    format!("{DOMAIN}:1/{}", "A".repeat(22))
}

#[test]
fn a_join_string_sets_or_clears_the_address() {
    let front = Front::start();
    let mesh = front.mesh();
    let with = ca::join_string(&mesh.ca_dir).unwrap();
    let without = ca::join_string_with(&mesh.ca_dir, true, false).unwrap();
    assert!(with.contains("web=") && !without.contains("web="));
    // a machine that has joined: what `rekey` works on
    let dir = mesh.tmp.join("rekeyed");
    let (cert, key) = issue(&mesh.ca_dir, "n", &[], false);
    std::fs::create_dir_all(&dir).unwrap();
    config::Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub)
        .save(&config::config_path(&dir))
        .unwrap();
    config::write_node_cert(&dir, &cert).unwrap();
    config::create_node_key(&dir, &key).unwrap();
    config::write_secrets(&dir, &meshd::secrets::SecretSet::initial(mesh.secret)).unwrap();
    // (the strings name the address the CA was set up with, not the test's)
    let here = |s: &str| {
        let (_, rest) = s["meshd://".len()..].split_once('/').unwrap();
        format!("meshd://{}/{rest}", mesh.lh_addr)
    };
    let (with, without) = (here(&with), here(&without));
    for offline in [true, false] {
        for (string, want) in [(&without, None), (&with, Some(front.address(&mesh)))] {
            config::set_lighthouse_web(&dir, Some(&stale())).unwrap();
            if offline {
                enroll::rekey_offline(&dir, string).unwrap();
            } else {
                enroll::rekey_online(&dir, string, Duration::from_secs(30), None).unwrap();
            }
            let got = config::Config::load(&config::config_path(&dir))
                .unwrap()
                .lighthouse_web;
            assert_eq!(got, want, "offline={offline}");
        }
    }
}

#[test]
fn a_running_node_takes_up_a_change_of_the_address_in_its_config() {
    let front = Front::start();
    let mesh = front.mesh();
    // a stale address, and no other way in
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_web: Some(stale()),
            ..https_node(&front, &mesh)
        },
    );
    thread::sleep(Duration::from_millis(500));
    assert!(!up(&a));
    // what `meshd rekey` does with a new join string
    config::set_lighthouse_web(&a.dir, Some(&front.address(&mesh))).unwrap();
    wait_until("a is up over https", WAIT, || on_https(&a));
}

#[test]
fn nodes_say_that_they_heard_the_fallback_is_off() {
    let front = Front::start();
    let mesh = front.mesh();
    // one over UDP, one that has no other way than HTTPS
    let _a = mesh.node("a", NodeCfg::default());
    let h = mesh.node("h", https_node(&front, &mesh));
    wait_until("h is up over https", WAIT, || on_https(&h));
    wait_until("both have it", WAIT, || {
        mesh.lh().stats().web_nodes == ["a", "h"]
    });
    ca::set_web(&mesh.ca_dir, WebChange::Off).unwrap();
    wait_until("both heard", WAIT, || {
        let s = mesh.lh().stats();
        s.web_off && s.web_nodes == ["a", "h"]
    });
    assert!(saved_web(&h).is_none());
}

#[test]
fn the_lighthouse_names_who_is_connected_and_who_on_plain_tcp() {
    let mesh = Mesh::with_tcp_opts(|o| o.listen_tcp = vec!["127.0.0.1:0".parse().unwrap()]);
    let _a = mesh.node("a", NodeCfg::tcp());
    let _b = mesh.node("b", NodeCfg::default());
    wait_until("both are named", WAIT, || {
        let s = mesh.lh().stats();
        s.connected_names == ["a", "b"] && s.plain_tcp_names == ["a"]
    });
    // what `meshd-setup` reads
    let report = mesh.lh().stats().report();
    assert!(
        report.contains("nodes connected now: a, b; by plain TCP: a; by HTTPS: none; up "),
        "{report}"
    );
}

#[test]
fn a_new_path_keeps_the_old_one_until_it_is_announced() {
    let front = Front::start();
    let mesh = front.mesh();
    let a = mesh.node("a", NodeCfg::default());
    wait_until("a saved the address", WAIT, || saved_web(&a).is_some());
    let old = front.address(&mesh);
    ca::set_web(&mesh.ca_dir, WebChange::NewPath).unwrap();
    let w = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap();
    assert!(old.ends_with(w.previous_path.as_deref().unwrap()));
    assert_eq!(
        w.address().to_string(),
        old,
        "nodes and join strings keep the old path"
    );
    // a lighthouse that starts now takes both
    let (second, addr, _) = web_mesh_with(|dir| {
        ca::set_web(dir, WebChange::NewPath).unwrap();
    });
    let w = ca::load_mesh(&second.ca_dir).unwrap().web.unwrap();
    for path in [w.path.as_str(), w.previous_path.as_deref().unwrap()] {
        upgraded(addr, path, "203.0.113.7");
    }
    announce(&mesh);
    let w = ca::load_mesh(&mesh.ca_dir).unwrap().web.unwrap();
    assert_eq!(w.previous_path, None);
    wait_until("a has the new one", WAIT, || {
        saved_web(&a).is_some_and(|s| s.ends_with(&w.path))
    });
}

/// A web server that accepts every upgrade and then carries nothing: what a
/// network looks like that lets a connection start and then stalls it.
fn silent_front(upgrades: Arc<AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for client in l.incoming() {
            let Ok(mut s) = client else { return };
            let upgrades = upgrades.clone();
            thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 4096];
                while web::head_end(&head).is_none() {
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&b[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let Some(key) = text
                    .lines()
                    .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                else {
                    return;
                };
                let _ = s.write_all(web::switching_protocols(key.trim()).as_bytes());
                upgrades.fetch_add(1, Ordering::Relaxed);
                while matches!(s.read(&mut b), Ok(n) if n > 0) {}
            });
        }
    });
    addr
}

#[test]
fn a_website_that_accepts_and_then_says_nothing_costs_little_and_less_often() {
    let front = Front::start();
    let mesh = front.mesh_with_plain();
    let upgrades = Arc::new(AtomicUsize::new(0));
    *front.web.lock().unwrap() = Some(silent_front(upgrades.clone()));
    let mut timing = front.timing();
    timing.tcp_client.web_proof_timeout = Duration::from_millis(500);
    timing.tcp_client.web_retry = Duration::from_millis(500);
    timing.tcp_client.web_retry_max = Duration::from_secs(4);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(timing),
            ..NodeCfg::tcp()
        },
    );
    wait_until("plain", WAIT, || on_plain(&a));
    announce(&mesh);
    wait_until("the first try", WAIT, || {
        upgrades.load(Ordering::Relaxed) > 0
    });

    let start = Instant::now();
    let mut off_since: Option<Instant> = None;
    let mut longest = Duration::ZERO;
    let mut failed_once = false;
    while start.elapsed() < Duration::from_secs(14) {
        let shown = text(&a);
        assert!(!shown.contains("(https)"), "nothing was heard: {shown}");
        if shown.contains("not working yet") {
            failed_once = true;
        }
        if failed_once {
            assert!(!shown.contains("not tried yet"), "{shown}");
        }
        if up(&a) && on_plain(&a) {
            off_since = None;
        } else {
            let since = *off_since.get_or_insert_with(Instant::now);
            longest = longest.max(since.elapsed());
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(failed_once);
    assert!(longest < Duration::from_secs(4), "off for {longest:?}");
    // 0.5, 1, 2, 4, 4 seconds apart, not every second
    let tries = upgrades.load(Ordering::Relaxed);
    assert!((3..=8).contains(&tries), "{tries} tries");
}

#[test]
fn a_refused_offline_rekey_leaves_the_address() {
    let front = Front::start();
    let mesh = front.mesh();
    let dir = mesh.tmp.join("rekeyed");
    let (cert, key) = issue(&mesh.ca_dir, "n", &[], false);
    std::fs::create_dir_all(&dir).unwrap();
    // printed before the mesh secret was rotated, and without an address
    let old = ca::join_string_with(&mesh.ca_dir, true, false).unwrap();
    let mut c = config::Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub);
    c.lighthouse_web = Some(front.address(&mesh));
    c.save(&config::config_path(&dir)).unwrap();
    config::write_node_cert(&dir, &cert).unwrap();
    config::create_node_key(&dir, &key).unwrap();
    let newer = meshd::secrets::SecretSet::from_parts(2, [7u8; 32], None).unwrap();
    config::write_secrets(&dir, &newer).unwrap();
    config::set_https_worked(&dir, Some("x")).unwrap();
    assert!(enroll::rekey_offline(&dir, &old).is_err());
    let kept = config::Config::load(&config::config_path(&dir)).unwrap();
    assert_eq!(kept.lighthouse_web, Some(front.address(&mesh)));
    assert_eq!(config::https_worked(&dir).as_deref(), Some("x"));
}

#[test]
fn a_late_answer_about_an_earlier_setting_is_not_counted() {
    let front = Front::start();
    let mesh = front.mesh();
    let (cert, key) = issue(&mesh.ca_dir, "raw", &[], false);
    let mut node = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .expect("handshake with the lighthouse");
    let address = front.address(&mesh);
    ca::set_web(&mesh.ca_dir, WebChange::Off).unwrap();
    wait_until("off", WAIT, || mesh.lh().stats().web_off);
    // was on its way when the setting changed
    node.send(&Message::WebAck(address));
    thread::sleep(Duration::from_millis(300));
    assert!(mesh.lh().stats().web_nodes.is_empty());
    node.send(&Message::WebAck(String::new()));
    wait_until("counted", WAIT, || mesh.lh().stats().web_nodes == ["raw"]);
}

#[test]
fn a_join_through_the_website_does_not_leave_it_while_waiting_for_approval() {
    let front = Front::start();
    let mesh = front.mesh_with_plain();
    announce(&mesh);
    // UDP does not get through
    let tap = Tap::start(mesh.lh_addr);
    tap.set_blocked(true);
    // where the join string says the plain stream is: only counted
    let plain = TcpListener::bind("127.0.0.1:0").unwrap();
    let plain_port = plain.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let seen = connections.clone();
    thread::spawn(move || {
        for c in plain.incoming() {
            let Ok(c) = c else { return };
            seen.fetch_add(1, Ordering::Relaxed);
            drop(c);
        }
    });
    let s = ca::join_string(&mesh.ca_dir).unwrap();
    let (_, rest) = s["meshd://".len()..].split_once('/').unwrap();
    let (path, query) = rest.split_once('?').unwrap();
    let web = &query[query.find("web=").unwrap()..];
    let s = format!(
        "meshd://{}/{path}?tcp=127.0.0.1:{plain_port}&{web}",
        tap.addr
    );
    let mut opts = JoinOpts::new(&s, "phone", mesh.tmp.join("join-phone"));
    opts.poll_interval = Duration::from_millis(100);
    opts.timeout = WAIT * 2;
    opts.tcp_fallback_after = Duration::from_millis(300);
    let mut timing = front.timing().tcp_client;
    timing.web_proof_timeout = Duration::from_secs(2);
    opts.tcp_timing = timing;
    let joining = thread::spawn(move || enroll::join(&opts, |_| {}).map(|c| c.name));
    wait_until("the request by https", WAIT, || {
        !front.requests.lock().unwrap().is_empty()
    });
    thread::sleep(Duration::from_secs(5));
    ca::approve(&mesh.ca_dir, "phone", ca::ApproveOpts::default()).unwrap();
    assert_eq!(joining.join().unwrap().unwrap(), "phone");
    assert_eq!(connections.load(Ordering::Relaxed), 0, "plain TCP was used");
    assert_eq!(front.requests.lock().unwrap().len(), 1);
}

#[test]
fn an_address_that_could_not_be_saved_is_not_acknowledged_and_is_saved_later() {
    let front = Front::start();
    let mesh = front.mesh_with_plain();
    let a = mesh.node("a", NodeCfg::default());
    wait_until("up", WAIT, || up(&a));
    // what a full disk does to the write: it fails
    let lock = a.dir.join("node.lock");
    let _ = std::fs::remove_file(&lock);
    std::fs::create_dir(&lock).unwrap();
    announce(&mesh);
    wait_until("a has the address", WAIT, || {
        text(&a).contains("https fallback: ")
    });
    thread::sleep(Duration::from_millis(800));
    assert_eq!(saved_web(&a), None);
    let counted = mesh.lh().stats().web_nodes;
    assert!(counted.is_empty(), "{counted:?}");
    assert!(text(&a).contains(DOMAIN), "still in use: {}", text(&a));
    std::fs::remove_dir(&lock).unwrap();
    wait_until("saved", WAIT, || {
        saved_web(&a) == Some(front.address(&mesh))
    });
    wait_until("acknowledged", WAIT, || {
        mesh.lh().stats().web_nodes == ["a"]
    });
}

#[test]
fn a_silence_that_runs_out_during_a_try_does_not_bring_the_next_one_forward() {
    let front = Front::start();
    let mesh = front.mesh_with_plain();
    let upgrades = Arc::new(AtomicUsize::new(0));
    *front.web.lock().unwrap() = Some(silent_front(upgrades.clone()));
    let mut timing = front.timing();
    // the lighthouse counts as silent (1.5 s here) before a try is given up
    timing.tcp_client.web_proof_timeout = Duration::from_secs(4);
    timing.tcp_client.web_retry = Duration::from_millis(500);
    timing.tcp_client.web_retry_max = Duration::from_secs(16);
    assert!(timing.lighthouse_dead_after < timing.tcp_client.web_proof_timeout);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(timing),
            ..NodeCfg::tcp()
        },
    );
    wait_until("plain", WAIT, || on_plain(&a));
    announce(&mesh);
    wait_until("the first try", WAIT, || {
        upgrades.load(Ordering::Relaxed) > 0
    });
    let start = Instant::now();
    let mut off_since: Option<Instant> = None;
    let mut longest = Duration::ZERO;
    while start.elapsed() < Duration::from_secs(20) {
        if up(&a) && on_plain(&a) {
            off_since = None;
        } else {
            let since = *off_since.get_or_insert_with(Instant::now);
            longest = longest.max(since.elapsed());
        }
        thread::sleep(Duration::from_millis(50));
    }
    // one try per turn: the silence ends it, and it counts
    assert!(longest < Duration::from_secs(4), "off for {longest:?}");
    // 0.5, 1, 2, 4, 8 s apart, not from the start again each time
    let tries = upgrades.load(Ordering::Relaxed);
    assert!((3..=6).contains(&tries), "{tries} tries in 20 s");
    // another network: from the start again. Right after a try has failed,
    // the next is many seconds away
    let seen = upgrades.load(Ordering::Relaxed);
    wait_until("one more try", WAIT * 3, || {
        upgrades.load(Ordering::Relaxed) > seen
    });
    wait_until("back on plain", WAIT, || on_plain(&a));
    thread::sleep(Duration::from_millis(200));
    let before = upgrades.load(Ordering::Relaxed);
    a.handle.set_local(&[Ipv4Addr::new(192, 0, 2, 44)], &[]);
    wait_until("a try at once", Duration::from_secs(3), || {
        upgrades.load(Ordering::Relaxed) > before
    });
}
