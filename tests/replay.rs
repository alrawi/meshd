//! Replays: what a party without the mesh secret gets for resending a
//! datagram it recorded on the wire. The recordings are made by a byte-only
//! UDP tap that never holds the secret; the replays come from fresh sockets
//! and from many source addresses. The answer must be: nothing, and no state
//! changes (no half-open handshake, no limiter entry, no pending request).

mod common;

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use common::*;
use meshd::ca;
use meshd::cert::Kind;
use meshd::enroll::{self, JoinOpts};
use meshd::lighthouse::Stats;
use meshd::node::LighthouseState;

/// `n` sockets with distinct source addresses: distinct ports always, and
/// distinct IPs (127.0.0.1, .2, ...) where the OS has them (Linux does;
/// macOS only has 127.0.0.1). The second number is how many distinct IPs.
fn sources(n: usize) -> (Vec<UdpSocket>, usize) {
    let mut ips = HashSet::new();
    let socks = (0..n)
        .map(|i| {
            let ip = Ipv4Addr::new(127, 0, 0, 1 + (i % 100) as u8);
            let s = UdpSocket::bind((ip, 0))
                .unwrap_or_else(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
            s.set_nonblocking(true).unwrap();
            ips.insert(s.local_addr().unwrap().ip());
            s
        })
        .collect();
    (socks, ips.len())
}

/// Send `datagram` to `to` from every socket, wait for any answer, and
/// report how many bytes came back in all.
fn replay_from(socks: &[UdpSocket], datagram: &[u8], to: SocketAddr) -> usize {
    for chunk in socks.chunks(8) {
        for s in chunk {
            send_to(s, datagram, to);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(400));
    let mut bytes = 0;
    let mut buf = [0u8; 4096];
    for s in socks {
        while let Ok((n, _)) = s.recv_from(&mut buf) {
            bytes += n;
        }
    }
    bytes
}

fn settle() {
    std::thread::sleep(Duration::from_millis(300));
}

/// Everything in the lighthouse's counters except the replay counters.
fn but_replays(s: &Stats) -> Stats {
    Stats {
        obfs_replayed: 0,
        up_secs: 0, // the time itself
        ..s.clone()
    }
}

fn nonces(datagrams: &[Vec<u8>]) -> HashSet<Vec<u8>> {
    datagrams.iter().map(|d| d[..24].to_vec()).collect()
}

/// A node's own HS1, which it sends to every address listed for a peer and
/// somebody on the way can pick up: sent back to it, it is not answered, so
/// that nobody learns from that what listens there.
#[test]
fn a_nodes_own_hs1_sent_back_to_it_is_not_answered() {
    let mesh = Mesh::new();
    // the "lighthouse" only takes what the node sends it
    let hole = UdpSocket::bind("127.0.0.1:0").unwrap();
    hole.set_read_timeout(Some(WAIT)).unwrap();
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(hole.local_addr().unwrap().to_string()),
            ..NodeCfg::default()
        },
    );
    let mut buf = [0u8; 4096];
    let n = hole.recv(&mut buf).unwrap();
    let stranger = [UdpSocket::bind("127.0.0.1:0").unwrap()];
    stranger[0].set_nonblocking(true).unwrap();
    assert_eq!(
        replay_from(&stranger, &buf[..n], a.addr()),
        0,
        "answered its own HS1"
    );
}

/// What is recorded on its way to the lighthouse is not answered by another
/// computer of the mesh either.
#[test]
fn an_hs1_for_the_lighthouse_shown_to_a_computer_is_not_answered() {
    let mesh = Mesh::new();
    let tap = Tap::start(mesh.lh_addr);
    let b = mesh.node("b", NodeCfg::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    wait_until("a to reach the lighthouse through the tap", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    let hs1 = tap.up()[0].clone();
    let stranger = [UdpSocket::bind("127.0.0.1:0").unwrap()];
    stranger[0].set_nonblocking(true).unwrap();
    assert_eq!(
        replay_from(&stranger, &hs1, b.addr()),
        0,
        "b answered what was sent to the lighthouse"
    );
}

#[test]
fn a_recorded_node_hs1_replayed_from_many_addresses_gets_no_answer_and_changes_no_state() {
    let mesh = Mesh::new();
    let tap = Tap::start(mesh.lh_addr);
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    wait_until("a to reach the lighthouse through the tap", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    // The recording: the node's first datagram is its HS1, and the lighthouse
    // answered it (the HS2 came back through the tap).
    let hs1 = tap.up()[0].clone();
    assert!(!tap.down().is_empty(), "the lighthouse answered the HS1");
    assert_eq!(
        mesh.lh().stats().obfs_replayed,
        0,
        "a node's own traffic is never a replay"
    );
    // stop the node so that nothing else moves the counters
    drop(a);
    settle();
    let before = mesh.lh().stats();
    assert!(before.handshakes_ok >= 1);

    // from one fresh socket first, then from many source addresses
    let (one, _) = sources(1);
    assert_eq!(
        replay_from(&one, &hs1, mesh.lh_addr),
        0,
        "a replay was answered"
    );
    let (many, ips) = sources(60);
    if cfg!(target_os = "linux") {
        assert!(ips >= 50, "expected many source IPs, got {ips}");
    }
    assert_eq!(
        replay_from(&many, &hs1, mesh.lh_addr),
        0,
        "a replay was answered"
    );
    settle();
    let after = mesh.lh().stats();
    assert_eq!(after.obfs_replayed, 61, "{after:?}");
    assert_eq!(but_replays(&after), but_replays(&before));
    assert_eq!(after.half_open, 0);
    assert_eq!(
        after.limiter_entries, before.limiter_entries,
        "no source was tracked"
    );
}

#[test]
fn a_recorded_join_request_replayed_gets_no_answer_and_a_denied_request_stays_denied() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let tap = Tap::start(lh.local_addr());
    // a real `join`, through the tap, that waits a little for approval
    let mut o = JoinOpts::new(
        &ca::make_join_string(&tap.addr.to_string(), &ca_pub, &secret),
        "laptop",
        tmp.join("node-laptop"),
    );
    o.poll_interval = Duration::from_millis(100);
    o.timeout = Duration::from_millis(1500);
    let err = enroll::join(&o, |_| {}).expect_err("nobody approves");
    assert!(err.to_string().contains("gave up"), "{err}");
    let recorded = tap.up();
    assert!(recorded.len() >= 5, "{} requests recorded", recorded.len());
    assert!(!tap.down().is_empty(), "the lighthouse answered");
    // `join` seals every poll afresh: no two requests share a nonce, and
    // the lighthouse never took one for a replay
    assert_eq!(
        nonces(&recorded).len(),
        recorded.len(),
        "a poll was resent as is"
    );
    settle();
    assert_eq!(lh.stats().obfs_replayed, 0);
    assert!(ca::list_pending(&ca_dir)
        .unwrap()
        .iter()
        .any(|r| r.name == "laptop"));

    // the operator denies it
    ca::deny(&ca_dir, "laptop").unwrap();
    assert!(ca::list_pending(&ca_dir).unwrap().is_empty());
    let before = lh.stats();

    let request = recorded[0].clone();
    let (one, _) = sources(1);
    assert_eq!(
        replay_from(&one, &request, lh.local_addr()),
        0,
        "a replay was answered"
    );
    let (many, _) = sources(40);
    assert_eq!(
        replay_from(&many, &request, lh.local_addr()),
        0,
        "a replay was answered"
    );
    settle();
    assert!(
        ca::list_pending(&ca_dir).unwrap().is_empty(),
        "a denied request came back: {:?}",
        ca::list_pending(&ca_dir).unwrap()
    );
    let after = lh.stats();
    assert_eq!(after.obfs_replayed, 41, "{after:?}");
    assert_eq!(but_replays(&after), but_replays(&before));
    assert_eq!(after.limiter_entries, before.limiter_entries);
}

#[test]
fn a_recorded_hs1_replayed_at_a_node_gets_no_answer_and_changes_no_state() {
    let mesh = Mesh::new();
    let b = mesh.node("b", NodeCfg::default());
    wait_until("b to reach the lighthouse", WAIT, || {
        b.status().lighthouse == LighthouseState::Up
    });
    let (cert, key) = issue(&mesh.ca_dir, "x", &[], false);
    let x = Raw::connect(
        b.addr(),
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("handshake with b");
    let hs1 = x.capture.borrow()[0].clone();
    wait_until("b to finish the handshake", WAIT, || {
        b.status().counters.handshakes_completed >= 2
    });
    assert_eq!(b.status().counters.drop_obfs_replayed, 0);
    settle();
    let before = b.status().counters;

    let (one, _) = sources(1);
    assert_eq!(
        replay_from(&one, &hs1, b.addr()),
        0,
        "a replay was answered"
    );
    let (many, _) = sources(60);
    assert_eq!(
        replay_from(&many, &hs1, b.addr()),
        0,
        "a replay was answered"
    );
    settle();
    let after = b.status().counters;
    assert_eq!(after.drop_obfs_replayed, 61);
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
        assert_eq!(x, y, "{what} moved");
    }
}

/// The retransmissions meshd itself makes are sealed afresh, so the replay
/// cache never takes them for replays: an HS1 whose HS2 was lost is resent,
/// and the lighthouse answers the resend (from its cache of the HS2).
#[test]
fn a_nodes_own_hs1_retransmissions_are_fresh_datagrams_and_still_work() {
    let mesh = Mesh::new();
    let tap = Tap::start(mesh.lh_addr);
    tap.drop_down(2); // the first HS2s never reach the node
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(tap.addr.to_string()),
            ..NodeCfg::default()
        },
    );
    wait_until("a to connect despite the lost HS2s", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    let up = tap.up();
    assert!(
        up.len() >= 3,
        "expected resent HS1s, got {} datagrams",
        up.len()
    );
    assert_eq!(
        nonces(&up).len(),
        up.len(),
        "a datagram was sent twice as is"
    );
    assert_eq!(mesh.lh().stats().obfs_replayed, 0);
    assert_eq!(mesh.lh().stats().obfs_replay_full, 0);
}
