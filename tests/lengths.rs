//! Datagram lengths: what the sizes on the wire give away. Handshake and
//! enrollment datagrams all draw their length from one common range, and
//! steady-state keepalive traffic does not have a length that stands out.

mod common;

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use meshd::ca::{self, ApproveOpts};
use meshd::cert::Kind;
use meshd::limiter::Limit;
use meshd::node::{LighthouseState, Timing};
use meshd::obfs::{Obfs, HANDSHAKE_FLOOR, HANDSHAKE_PAD_MAX};
use meshd::session::generate_static_keypair;
use meshd::wire::{Message, Packet, PKT_ENROLL_ISSUED, PKT_ENROLL_PENDING, PKT_ENROLL_TAKEN};

const LO: usize = HANDSHAKE_FLOOR;
const HI: usize = HANDSHAKE_FLOOR + HANDSHAKE_PAD_MAX as usize;

fn unlimited() -> Limit {
    Limit {
        burst: 1e9,
        per_sec: 1e9,
    }
}

/// Every limit a few hundred handshakes in a row would otherwise hit.
fn lh_timing() -> meshd::lighthouse::Timing {
    let mut t = fast_lh_timing();
    t.handshake_per_ip = unlimited();
    t.relay_handshake_per_node = unlimited();
    t.enroll_per_ip = unlimited();
    t.enroll_global = unlimited();
    t.register_per_session = unlimited();
    t
}

fn assert_spans_the_common_range(name: &str, lens: &[usize]) {
    assert!(lens.len() >= 300, "{name}: {} samples", lens.len());
    let (min, max) = (*lens.iter().min().unwrap(), *lens.iter().max().unwrap());
    assert!(
        min >= LO && max <= HI,
        "{name}: lengths {min}..={max} leave the common range {LO}..={HI}"
    );
    // 300 samples of a uniform draw reach within 10 bytes of both ends
    // (the chance of missing is about 1 in 100,000)
    assert!(
        min <= LO + 10 && max >= HI - 10,
        "{name}: lengths {min}..={max} do not span the common range {LO}..={HI}"
    );
}

/// HS1, HS2, HS3, the enrollment request and its three replies, and a
/// handshake relayed through the lighthouse on both of its legs, all have
/// one and the same length distribution: a minimum length no longer tells
/// the types apart.
#[test]
fn handshake_and_enrollment_datagrams_share_one_length_range() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, lh_timing());
    let (cert, key) = issue(&ca_dir, "stat", &[], false);
    let mut classes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();

    // HS1 / HS2 / HS3 straight to the lighthouse
    for _ in 0..320 {
        let raw = Raw::connect(
            lh.local_addr(),
            &secret,
            &cert,
            &key,
            &ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake");
        let cap = raw.capture.borrow();
        classes.entry("hs1").or_default().push(cap[0].len());
        classes.entry("hs2").or_default().push(cap[1].len());
        classes.entry("hs3").or_default().push(cap[2].len());
    }

    // enrollment: the request, then Pending, Taken and Issued
    let obfs = Obfs::new(&secret);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let kp = generate_static_keypair().unwrap();
    let other = generate_static_keypair().unwrap();
    let ask = |name: &str, pubkey: [u8; 32], classes: &mut BTreeMap<&str, Vec<usize>>| {
        let req = Packet::EnrollRequest {
            pubkey,
            name: name.into(),
        }
        .encode()
        .unwrap();
        let d = seal_as(&obfs, kind_of(&req), &req).unwrap();
        classes.entry("enroll request").or_default().push(d.len());
        send_to(&sock, &d, lh.local_addr());
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).expect("an enrollment reply");
        let reply = obfs.open(&buf[..n]).expect("a valid reply").packet;
        let class = match reply[0] {
            PKT_ENROLL_PENDING => "enroll pending",
            PKT_ENROLL_TAKEN => "enroll taken",
            PKT_ENROLL_ISSUED => "enroll issued",
            t => panic!("unexpected reply {t:#x}"),
        };
        classes.entry(class).or_default().push(n);
    };
    for _ in 0..320 {
        ask("laptop", kp.public, &mut classes);
    }
    for _ in 0..320 {
        ask("laptop", other.public, &mut classes); // the name is taken
    }
    ca::approve(&ca_dir, "laptop", ApproveOpts::default()).unwrap();
    for _ in 0..320 {
        ask("laptop", kp.public, &mut classes); // issued
    }

    // a handshake relayed from x to y: the leg to the lighthouse and the
    // leg from it
    let mut x = Raw::connect(
        lh.local_addr(),
        &secret,
        &cert,
        &key,
        &ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    let (ycert, ykey) = issue(&ca_dir, "why", &[], false);
    let mut y = Raw::connect(
        lh.local_addr(),
        &secret,
        &ycert,
        &ykey,
        &ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    // consume the lighthouse's confirming PINGs
    x.recv_all(Duration::from_millis(300));
    y.recv_all(Duration::from_millis(300));
    x.send(&Message::Register { endpoints: vec![] });
    y.send(&Message::Register { endpoints: vec![] });
    x.recv_all(Duration::from_millis(300));
    y.recv_all(Duration::from_millis(300));
    let before_x = x.capture.borrow().len();
    let before_y = y.capture.borrow().len();
    let mut got = 0;
    for _ in 0..320 {
        x.send(&Message::Relay {
            ip: ycert.ip,
            inner: vec![0x01, 1, 2, 3, 4], // looks like a handshake packet
            pad: 0,
        });
        // read as we go: the socket buffer would not hold them all
        while let Some(m) = y.recv(Duration::from_millis(20)) {
            if matches!(m, Message::Relay { .. }) {
                got += 1;
                break;
            }
        }
    }
    assert_eq!(got, 320, "relayed handshakes that arrived");
    let leg_in: Vec<usize> = x.capture.borrow()[before_x..]
        .iter()
        .map(Vec::len)
        .collect();
    let leg_out: Vec<usize> = y.capture.borrow()[before_y..]
        .iter()
        .filter(|d| d.len() >= LO) // not a PEER push or a PONG
        .map(Vec::len)
        .collect();
    classes.insert("relayed, to the lighthouse", leg_in);
    classes.insert("relayed, from the lighthouse", leg_out);

    for (name, lens) in &classes {
        println!(
            "{name:<30} n {:<4} min {} max {}",
            lens.len(),
            lens.iter().min().unwrap(),
            lens.iter().max().unwrap()
        );
        assert_spans_the_common_range(name, lens);
    }
    assert_eq!(classes.len(), 9, "{:?}", classes.keys().collect::<Vec<_>>());
}

fn count_by_length(lens: &[usize]) -> BTreeMap<usize, usize> {
    let mut m = BTreeMap::new();
    for l in lens {
        *m.entry(*l).or_insert(0) += 1;
    }
    m
}

fn assert_no_dominant_length(what: &str, lens: &[usize]) {
    let counts = count_by_length(lens);
    let (len, n) = counts.iter().max_by_key(|(_, n)| **n).unwrap();
    let share = *n as f64 / lens.len() as f64;
    println!(
        "{what}: {} datagrams, {} distinct lengths, most common {len} bytes = {:.1}%",
        lens.len(),
        counts.len(),
        share * 100.0
    );
    assert!(
        share <= 0.05,
        "{what}: {len} bytes is {:.1}% of {} datagrams",
        share * 100.0,
        lens.len()
    );
    assert!(counts.len() >= 40, "{what}: only {} lengths", counts.len());
}

/// Steady-state traffic at a high rate: a real node and the lighthouse (every
/// datagram seen by a byte-only tap), and a real node and a peer that talk
/// directly (every datagram seen from the peer's socket). 2000+ datagrams in
/// all; none of the sizes is more than 5% of the traffic.
#[test]
fn keepalive_lengths_do_not_form_a_small_alphabet() {
    let fast = || Timing {
        register_interval: Duration::from_millis(6),
        ping_interval: Duration::from_millis(6),
        ..fast_timing()
    };
    let mesh = Mesh::with_lighthouse_timing(lh_timing());

    // (1) a node and the lighthouse, through the tap
    let tap = Tap::start(mesh.lh_addr);
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(tap.addr.to_string()),
            timing: Some(fast()),
            ..NodeCfg::default()
        },
    );
    wait_until("a to reach the lighthouse", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    let end = Instant::now() + Duration::from_secs(60);
    while tap.up().len() + tap.down().len() < 1200 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(a);
    // skip the handshake at the start (three datagrams each way at most)
    let (up, down) = (tap.up(), tap.down());
    let lh_lens: Vec<usize> = up[4..]
        .iter()
        .chain(down[4..].iter())
        .map(Vec::len)
        .collect();
    assert!(lh_lens.len() >= 1000, "{} datagrams", lh_lens.len());

    // (2) a node and a peer, directly: the peer's socket sees both directions
    let e = mesh.node(
        "e",
        NodeCfg {
            timing: Some(fast()),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&e]);
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let mut xe = Raw::connect(
        e.addr(),
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("handshake with e");
    let SocketAddr::V4(r) = xe.sock.local_addr().unwrap() else {
        unreachable!()
    };
    let mut xl = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .expect("handshake with the lighthouse");
    xl.send(&Message::Register { endpoints: vec![r] });
    let end = Instant::now() + Duration::from_secs(60);
    let mut n = 0u64;
    while xe.capture.borrow().len() < 1200 && Instant::now() < end {
        if let Some(Message::Ping(p)) = xe.recv(Duration::from_millis(20)) {
            xe.send(&Message::Pong(p));
        }
        // the peer pings too, as a real node does
        n += 1;
        if n.is_multiple_of(3) {
            xe.send(&Message::Ping(n));
        }
    }
    let node_lens: Vec<usize> = xe.capture.borrow()[4..].iter().map(Vec::len).collect();
    drop(e);
    assert!(node_lens.len() >= 1000, "{} datagrams", node_lens.len());

    assert!(lh_lens.len() + node_lens.len() >= 2000);
    assert_no_dominant_length("node <-> lighthouse", &lh_lens);
    assert_no_dominant_length("node <-> peer", &node_lens);
    let all: Vec<usize> = lh_lens.iter().chain(node_lens.iter()).copied().collect();
    assert_no_dominant_length("all keepalive traffic", &all);
}
