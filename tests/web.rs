//! The lighthouse's loopback listener for the HTTPS fallback, over real
//! loopback sockets. A small proxy stands in for the web server.

mod common;

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use meshd::ca::{self, WebChange};
use meshd::node::LighthouseState;
use meshd::tcp::TcpLimits;
use meshd::transport::Transport;
use meshd::web;

const DOMAIN: &str = "mesh.example.org";

/// A mesh whose lighthouse has the web listener on (a free loopback port).
fn web_mesh(limits: TcpLimits) -> (Mesh, SocketAddr, String) {
    let mesh = Mesh::with_lh_opts(move |o| {
        ca::set_web(
            &o.dir,
            WebChange::On {
                domain: DOMAIN.into(),
                listen: None,
            },
        )
        .unwrap();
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

/// What Caddy does, without the TLS: takes a connection, asks the listener to
/// upgrade on the node's behalf, then copies bytes both ways.
struct Proxy {
    addr: SocketAddr,
    socks: Arc<Mutex<Vec<TcpStream>>>,
}

impl Proxy {
    fn start(web: SocketAddr, path: &str) -> Proxy {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let socks: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let (path, kept) = (path.to_string(), socks.clone());
        thread::spawn(move || {
            for client in l.incoming() {
                let Ok(client) = client else { return };
                let server = upgraded(web, &path, "203.0.113.7");
                server.set_read_timeout(None).unwrap();
                kept.lock()
                    .unwrap()
                    .extend([client.try_clone().unwrap(), server.try_clone().unwrap()]);
                for (mut from, mut to) in [
                    (client.try_clone().unwrap(), server.try_clone().unwrap()),
                    (server, client),
                ] {
                    thread::spawn(move || {
                        let _ = io::copy(&mut from, &mut to);
                        let _ = to.shutdown(Shutdown::Both);
                    });
                }
            }
        });
        Proxy { addr, socks }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        for s in self.socks.lock().unwrap().iter() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

#[test]
fn a_node_behind_the_web_listener_joins_the_mesh() {
    let (mesh, addr, path) = web_mesh(TcpLimits::default());
    let proxy = Proxy::start(addr, &path);
    let mut cfg = NodeCfg::tcp();
    cfg.lighthouse_tcp = Some(proxy.addr.to_string());
    let a = mesh.node("a", cfg);
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a is up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    wait_until("b is up", WAIT, || {
        b.status().lighthouse == LighthouseState::Up
    });
    assert_eq!(a.handle.lighthouse_transport(), Some(Transport::Tcp));
    mesh.wait_peers(&[&a, &b]);
    let p = packet(a.ip(), b.ip(), 1);
    deliver_eventually(&a.os, &b.os, &p, WAIT);
    let q = packet(b.ip(), a.ip(), 2);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
    let stats = mesh.lh().stats();
    assert_eq!(stats.tcp_connections, 1, "{stats:?}");
    assert_eq!(stats.web_refused, 0);
    assert!(
        stats.report().contains("https: listening"),
        "{}",
        stats.report()
    );
    assert!(!stats.report().contains(&path), "the path is a secret");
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
    assert!(status(&first).contains(" 404 "));
    assert!(status(&second).contains(" 101 "));
}

#[test]
fn a_listener_that_is_not_loopback_is_refused_and_udp_goes_on() {
    let mesh = Mesh::with_lh_opts(|o| {
        o.web = Some(web::WebConfig {
            domain: DOMAIN.into(),
            path: web::new_path(),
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
    assert!(ca::load_mesh(&dir).unwrap().web.is_none());
    assert!(toml().starts_with(before.trim_end()), "{}", toml());
}
