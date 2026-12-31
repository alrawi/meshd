//! The obfuscation layer seen from outside: what a party without the mesh
//! secret can and cannot do to a lighthouse or a node, and what the bytes on
//! the wire look like.

mod common;

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use common::*;
use meshd::cert::Kind;
use meshd::lighthouse::Stats;
use meshd::limiter::Limit;
use meshd::obfs::{Obfs, PacketKind, PadPolicy};
use meshd::session::{generate_static_keypair, Initiator};
use meshd::wire::{Message, Packet, PKT_ENROLL_REQUEST};

fn client_socket() -> UdpSocket {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    s
}

/// True if anything at all arrives on `s` within its read timeout.
fn hears_anything(s: &UdpSocket) -> bool {
    let mut buf = [0u8; 4096];
    s.recv_from(&mut buf).is_ok()
}

/// Send in small batches so the kernel's receive buffer is not the limit.
fn send_paced(s: &UdpSocket, datagrams: &[Vec<u8>], to: SocketAddr) {
    for chunk in datagrams.chunks(10) {
        for d in chunk {
            s.send_to(d, to).unwrap();
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn hs1_packet(idx: u32) -> Vec<u8> {
    let kp = generate_static_keypair().unwrap();
    let mut i = Initiator::new(&kp.private, vec![1]).unwrap();
    Packet::Hs1 {
        init_idx: idx,
        msg: i.write_msg1().unwrap(),
    }
    .encode()
    .unwrap()
}

fn enroll_request_packet() -> Vec<u8> {
    let kp = generate_static_keypair().unwrap();
    let p = Packet::EnrollRequest {
        pubkey: kp.public,
        name: "intruder".into(),
    }
    .encode()
    .unwrap();
    assert_eq!(p[0], PKT_ENROLL_REQUEST);
    p
}

/// Random bytes of assorted lengths, with first bytes that look like every
/// packet type.
fn garbage(n: usize) -> Vec<Vec<u8>> {
    let mut seed = 0x9E37_79B9u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    (0..n)
        .map(|i| {
            let len = 1 + (next() % 1400) as usize;
            let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            b[0] = [1, 2, 3, 4, 0x10, 0x11, 0x12, 0x13, 0, 7][i % 10];
            b
        })
        .collect()
}

/// Everything an outsider might try, as datagrams ready to send, with how
/// many of them the receiver should count as invalid and as stale. `secret`
/// is the secret the sender believes in (`None`: no obfuscation at all).
struct Attack {
    datagrams: Vec<Vec<u8>>,
    invalid: u64,
    stale: u64,
}

fn attack(believed_secret: Option<[u8; 32]>, right_secret: &[u8; 32]) -> Attack {
    let mut datagrams = Vec::new();
    let mut invalid = 0;
    let mut stale = 0;
    // (a) random garbage
    for g in garbage(200) {
        datagrams.push(g);
        invalid += 1;
    }
    // (b) well-formed packets of the previous, un-obfuscated format or
    // wrapped in the wrong secret
    let plain = [hs1_packet(5), enroll_request_packet()];
    for p in &plain {
        match believed_secret {
            None => datagrams.push(p.clone()),
            Some(s) => datagrams.push(
                Obfs::new(&s)
                    .seal(kind_of(p), p, PadPolicy::Auto { pad_data: 0 })
                    .unwrap(),
            ),
        }
        invalid += 1;
    }
    // (c) a captured, once valid HS1 and enrollment request, replayed after
    // the window: this one is wrapped in the real secret (an eavesdropper's
    // recording), so it is "stale", not "invalid"
    let real = Obfs::new(right_secret);
    for p in &plain {
        let old = meshd::obfs::now_ts().wrapping_sub(3600);
        datagrams.push(
            real.seal_at(kind_of(p), p, PadPolicy::Random(255), old)
                .unwrap(),
        );
        stale += 1;
    }
    Attack {
        datagrams,
        invalid,
        stale,
    }
}

/// The part of the lighthouse's counters that outsiders must not move.
fn quiet_part(s: &Stats) -> Stats {
    Stats {
        obfs_invalid: 0,
        obfs_stale: 0,
        up_secs: 0, // the time itself
        ..s.clone()
    }
}

fn settle() {
    std::thread::sleep(Duration::from_millis(300));
}

#[test]
fn outsiders_get_no_answer_from_a_lighthouse_and_change_nothing() {
    for believed in [None, Some([0x42u8; 32])] {
        let tmp = TempDir::new();
        let ca_dir = tmp.join("lh");
        init_ca(&ca_dir);
        let secret = secret_of(&ca_dir);
        let mut t = fast_lh_timing();
        t.handshake_per_ip = Limit {
            burst: 1e9,
            per_sec: 1e9,
        };
        let lh = start_lighthouse(&ca_dir, 0, t);
        settle();
        let before = lh.stats();

        let a = attack(believed, &secret);
        let s = client_socket();
        send_paced(&s, &a.datagrams, lh.local_addr());
        assert!(
            !hears_anything(&s),
            "an outsider got a reply ({believed:?})"
        );
        wait_until(
            &format!("the lighthouse to count the drops: {:?}", lh.stats()),
            WAIT,
            || {
                let st = lh.stats();
                st.obfs_invalid + st.obfs_stale >= a.invalid + a.stale
            },
        );
        settle();
        let after = lh.stats();
        assert_eq!(after.obfs_invalid, a.invalid, "{believed:?}");
        assert_eq!(after.obfs_stale, a.stale, "{believed:?}");
        assert_eq!(quiet_part(&after), quiet_part(&before), "{believed:?}");
        assert_eq!((after.half_open, after.limiter_entries), (0, 0));
        assert!(!hears_anything(&s));
    }
}

#[test]
fn outsiders_get_no_answer_from_a_node_and_change_nothing() {
    for believed in [None, Some([0x42u8; 32])] {
        let mesh = Mesh::new();
        let a = mesh.node("a", NodeCfg::default());
        wait_until("a to reach the lighthouse", WAIT, || {
            a.status().lighthouse == meshd::node::LighthouseState::Up
        });
        settle();
        let before = a.status().counters;

        let atk = attack(believed, &mesh.secret);
        let s = client_socket();
        send_paced(&s, &atk.datagrams, a.addr());
        assert!(
            !hears_anything(&s),
            "an outsider got a reply ({believed:?})"
        );
        // only HS1 and enrollment requests are looked at for `ts`; the node
        // has no enrollment endpoint, so it ignores that packet type's
        // staleness but must count the HS1 replay
        wait_until("the node to count the drops", WAIT, || {
            let c = a.status().counters;
            c.drop_obfs >= atk.invalid && c.drop_obfs_stale >= 1
        });
        settle();
        let after = a.status().counters;
        assert_eq!(after.drop_obfs, atk.invalid, "{believed:?}");
        assert!(after.drop_obfs_stale >= 1);
        for (what, x, y) in [
            ("half_open", before.half_open, after.half_open),
            (
                "limiter_entries",
                before.limiter_entries,
                after.limiter_entries,
            ),
            (
                "handshakes_limited",
                before.handshakes_limited,
                after.handshakes_limited,
            ),
            (
                "handshakes_rejected",
                before.handshakes_rejected,
                after.handshakes_rejected,
            ),
            (
                "handshakes_completed",
                before.handshakes_completed,
                after.handshakes_completed,
            ),
            (
                "drop_malformed",
                before.drop_malformed,
                after.drop_malformed,
            ),
        ] {
            assert_eq!(x, y, "{what} moved ({believed:?})");
        }
        assert!(!hears_anything(&s));
    }
}

#[test]
fn an_untagged_flood_costs_only_the_tag_check() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    settle();
    let before = lh.stats();
    // many source addresses, as a spoofing flooder would have: if limiter
    // or half-open state were touched before the tag check, this would
    // create an entry per source
    let socks: Vec<UdpSocket> = (0..150).map(|_| client_socket()).collect();
    let mut sent = 0u64;
    for round in 0..20 {
        for s in &socks {
            let g = &garbage(1)[0];
            let mut g = g.clone();
            g[0] = if round % 2 == 0 { 1 } else { 0x10 };
            s.send_to(&g, lh.local_addr()).unwrap();
            s.send_to(&hs1_packet(round), lh.local_addr()).unwrap();
            sent += 2;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    wait_until("the lighthouse to see most of it", WAIT, || {
        lh.stats().obfs_invalid >= sent * 9 / 10
    });
    settle();
    let after = lh.stats();
    assert_eq!(quiet_part(&after), quiet_part(&before));
    assert_eq!(after.limiter_entries, 0, "no source was ever tracked");
    assert_eq!(after.half_open, 0);
    for s in &socks[..5] {
        assert!(!hears_anything(s));
    }
}

#[test]
fn a_node_with_the_wrong_secret_never_connects() {
    let mesh = Mesh::new();
    let bad = mesh.node(
        "bad",
        NodeCfg {
            secret: Some([9u8; 32]),
            ..NodeCfg::default()
        },
    );
    std::thread::sleep(Duration::from_millis(2500));
    assert_ne!(
        bad.status().lighthouse,
        meshd::node::LighthouseState::Up,
        "a node with a foreign secret must not connect"
    );
    let st = mesh.lh().stats();
    assert_eq!(st.handshakes_ok, 0);
    assert_eq!(st.nodes_online, 0);
    assert!(
        st.obfs_invalid > 0,
        "the lighthouse counts what it cannot verify, got {st:?}"
    );
    // a correct node is unaffected
    let good = mesh.node("good", NodeCfg::default());
    wait_until("the right secret to connect", WAIT, || {
        good.status().lighthouse == meshd::node::LighthouseState::Up
    });
}

/// A datagram that is valid, inside the window and has never been seen is
/// answered once (this is the first the lighthouse sees of it); every copy
/// after that, from other sockets, is dropped in silence and creates nothing.
#[test]
fn a_fresh_hs1_is_answered_once_and_its_copies_from_many_sockets_are_not() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let hs1 = hs1_packet(77);
    let datagram = Obfs::new(&secret)
        .seal(PacketKind::Handshake, &hs1, PadPolicy::Auto { pad_data: 0 })
        .unwrap();
    let socks: Vec<UdpSocket> = (0..400).map(|_| client_socket()).collect();
    let mut answers = 0;
    for s in &socks {
        s.set_read_timeout(Some(Duration::from_millis(2))).unwrap();
        s.send_to(&datagram, lh.local_addr()).unwrap();
        let mut buf = [0u8; 2048];
        if s.recv_from(&mut buf).is_ok() {
            answers += 1;
        }
    }
    // an answer to a copy may arrive late: look again at every socket
    settle();
    let end = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        for s in &socks {
            s.set_read_timeout(Some(Duration::from_millis(1))).unwrap();
            let mut buf = [0u8; 2048];
            if s.recv_from(&mut buf).is_ok() {
                answers += 1;
            }
        }
        if answers > 0 || std::time::Instant::now() >= end {
            break;
        }
    }
    assert_eq!(answers, 1, "only the first copy is answered");
    let st = lh.stats();
    assert_eq!(st.obfs_replayed, 399);
    assert_eq!(
        st.half_open, 1,
        "one half-open handshake, from the first copy"
    );
    assert_eq!(
        st.limiter_entries, 1,
        "one source IP, one limiter entry, got {}",
        st.limiter_entries
    );
    assert_eq!(st.obfs_invalid, 0);
}

/// What `count` real handshakes and the data around them look like on the
/// wire: every datagram, as sent or received by a client.
fn capture_handshakes(count: usize) -> (Vec<Vec<u8>>, Vec<usize>) {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let mut t = fast_lh_timing();
    t.handshake_per_ip = Limit {
        burst: 1e9,
        per_sec: 1e9,
    };
    let lh = start_lighthouse(&ca_dir, 0, t);
    let (cert, key) = issue(&ca_dir, "stat", &[], false);
    let mut all = Vec::new();
    let mut hs_lens = Vec::new();
    for _ in 0..count {
        let mut raw = Raw::connect(
            lh.local_addr(),
            &secret,
            &cert,
            &key,
            &ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake");
        assert!(matches!(raw.recv(WAIT), Some(Message::Ping(_))));
        for i in 0..3u64 {
            raw.send(&Message::Ping(i));
            assert_eq!(raw.recv(WAIT), Some(Message::Pong(i)));
        }
        let cap = raw.capture.borrow();
        hs_lens.extend(cap[..3].iter().map(Vec::len));
        all.extend(cap.iter().cloned());
    }
    (all, hs_lens)
}

#[test]
fn real_traffic_looks_like_random_bytes() {
    let (all, hs_lens) = capture_handshakes(350);
    assert!(all.len() >= 2000, "only {} datagrams", all.len());

    let shortest = all.iter().map(Vec::len).min().unwrap();
    for pos in 0..32 {
        let mut hist = [0u32; 256];
        for d in &all {
            hist[usize::from(d[pos])] += 1;
        }
        let distinct = hist.iter().filter(|&&c| c > 0).count();
        let expected = all.len() as f64 / 256.0;
        let chi2: f64 = hist
            .iter()
            .map(|&c| (f64::from(c) - expected).powi(2) / expected)
            .sum();
        assert!(distinct >= 200, "offset {pos}: {distinct} distinct values");
        // 255 degrees of freedom: mean 255, sd ~22.6; 400 is a loose bound
        assert!(chi2 < 400.0, "offset {pos}: chi-square {chi2:.0}");
    }
    // no fixed byte anywhere (also beyond the first 32 offsets)
    for pos in 0..shortest {
        let first = all[0][pos];
        assert!(
            all.iter().any(|d| d[pos] != first),
            "offset {pos} is constant"
        );
    }
    // handshake datagram lengths vary: HS1/HS2/HS3 carry random padding
    let mut lens = hs_lens.clone();
    lens.sort_unstable();
    lens.dedup();
    assert!(lens.len() >= 150, "only {} distinct lengths", lens.len());
}

#[test]
fn pad_data_rounds_what_a_node_sends_up_to_a_multiple() {
    let mesh = Mesh::new();
    let a = mesh.node(
        "a",
        NodeCfg {
            pad_data: Some(meshd::pad::PadData::Bucket(256)),
            ..NodeCfg::default()
        },
    );
    wait_until("a to reach the lighthouse", WAIT, || {
        a.status().lighthouse == meshd::node::LighthouseState::Up
    });
    let (cert, key) = issue(&mesh.ca_dir, "peer", &[], false);
    let mut raw = Raw::connect(
        a.addr(),
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("handshake with a");
    for i in 0..5u64 {
        raw.send(&Message::Ping(i));
        // the node pings us too; skip what is not our answer
        loop {
            match raw.recv(WAIT) {
                Some(Message::Pong(n)) => {
                    assert_eq!(n, i);
                    break;
                }
                Some(_) => {}
                None => panic!("no PONG"),
            }
        }
    }
    let cap = raw.capture.borrow();
    // [0] HS1 out, [1] HS2 in, [2] HS3 out; the rest is DATA, the received
    // ones were produced by the node
    let from_node: Vec<usize> = cap[3..]
        .iter()
        .filter(|d| !d.is_empty())
        .map(Vec::len)
        .collect();
    assert!(!from_node.is_empty());
    let node_data: Vec<&usize> = from_node.iter().filter(|l| **l % 256 == 0).collect();
    assert!(
        node_data.len() >= 5,
        "the node's DATA datagrams are multiples of 256: {from_node:?}"
    );
    // our own (unpadded) DATA is shorter than a bucket and is accepted as is
    assert!(cap[3..].iter().any(|d| d.len() % 256 != 0));
}

#[test]
fn sockets_without_the_secret_cannot_even_probe_the_port() {
    // a scanner sweeping the lighthouse port with assorted payloads
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let addr: SocketAddr = lh.local_addr();
    let s = client_socket();
    for payload in [
        &b""[..],
        &b"\x00"[..],
        &b"\x01\x00\x00\x00"[..],
        &[0u8; 1472][..],
        &b"GET / HTTP/1.0\r\n\r\n"[..],
        &[0xffu8; 64][..],
    ] {
        s.send_to(payload, addr).unwrap();
    }
    assert!(!hears_anything(&s));
}

/// A peer of the previous release (wire version 2: RELAY without `pad`) is
/// not misread, it is refused at the first datagram: no handshake, no
/// answer, nothing half-working. The lighthouse counts it apart from noise
/// and says so in its log (`speaks a different meshd wire version`), and a
/// current node handshakes with it as before.
#[test]
fn a_peer_of_the_previous_wire_version_is_refused_and_counted_apart() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let addr = lh.local_addr();
    let s = client_socket();
    let kp = generate_static_keypair().unwrap();
    let mut i = Initiator::new(&kp.private, vec![1]).unwrap();
    let hs1 = Packet::Hs1 {
        init_idx: 9,
        msg: i.write_msg1().unwrap(),
    }
    .encode()
    .unwrap();
    // junk is "invalid"; an old release's HS1 is "another version"
    for _ in 0..5 {
        s.send_to(&[7u8; 200], addr).unwrap();
        std::thread::sleep(Duration::from_millis(30));
    }
    for _ in 0..5 {
        let old = seal_as_previous_version(&secret, &hs1, meshd::cert::now_unix() as u32);
        s.send_to(&old, addr).unwrap();
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(
        !hears_anything(&s),
        "a peer of another version is not answered"
    );
    let st = lh.stats();
    assert!(st.obfs_other_version >= 1, "{st:?}");
    assert!(st.obfs_invalid >= 5, "junk is counted as junk: {st:?}");
    assert_eq!(st.handshakes_ok + st.handshakes_rejected, 0);
    // a current client is served as ever
    let (cert, key) = issue(&ca_dir, "x", &[], false);
    assert!(
        Raw::connect(addr, &secret, &cert, &key, &ca_pub, Kind::Lighthouse).is_some(),
        "a peer of this version still handshakes"
    );
}
