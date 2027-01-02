//! Nodes and a lighthouse over real loopback UDP sockets, with in-memory
//! devices standing in for the TUN.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use meshd::ca;
use meshd::cert::Kind;
use meshd::node::{LighthouseState, PathState};
use meshd::session::generate_static_keypair;
use meshd::wire::{Message, Packet};

fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
    Ipv4Addr::new(a, b, c, d)
}

/// Read `f` until it has not changed for half a second (or 10 s pass) and
/// return the final value: lets packets that are in flight land first.
fn settled(f: impl Fn() -> u64) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = f();
    let mut since = Instant::now();
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
        let now = f();
        if now != last {
            last = now;
            since = Instant::now();
        } else if since.elapsed() >= Duration::from_millis(500) {
            break;
        }
    }
    last
}

#[test]
fn two_nodes_exchange_packets_directly() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    wait_until("lighthouse sessions", WAIT, || {
        a.status().lighthouse == LighthouseState::Up && b.status().lighthouse == LighthouseState::Up
    });

    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);
    let q = packet(b.ip(), a.ip(), 2);
    b.os.inject(&q);
    expect_next(&a.os, &q);

    wait_until("both sides direct", WAIT, || {
        a.peer_path("b") == Some(PathState::Direct) && b.peer_path("a") == Some(PathState::Direct)
    });
    // Once direct, data takes the direct path. The lighthouse counts relayed
    // DATA packets, and that includes sealed pings: some that a node sent
    // while it was not yet direct may still be on their way to the
    // lighthouse (and be counted after we look), and under load a path can
    // lapse for a moment and ping through the relay again. So: let what is
    // in flight drain before taking the baseline, and then require that the
    // burst of N data packets did not go through the relay. Relayed data
    // would add one counter tick *per packet* (at least N); a stray ping or
    // two cannot reach that.
    let relayed = settled(|| mesh.lh().stats().relayed_data);
    const N: u64 = 20;
    for i in 0..N {
        let p = packet(a.ip(), b.ip(), 100 + i as u32);
        a.os.inject(&p);
        expect_next(&b.os, &p);
    }
    let after = mesh.lh().stats().relayed_data;
    assert!(
        after - relayed < N,
        "the {N} data packets went through the lighthouse: relayed_data {relayed} -> {after}"
    );
    assert_eq!(a.peer_path("b"), Some(PathState::Direct));
    assert_eq!(b.peer_path("a"), Some(PathState::Direct));

    // the status file says the same thing
    wait_until("status file", WAIT, || {
        fs::read_to_string(a.runtime.join("status"))
            .is_ok_and(|s| s.contains("direct") && s.contains(&format!("{}", b.ip())))
    });
    let text = fs::read_to_string(a.runtime.join("status")).unwrap();
    assert!(text.contains("node: a 10.77.0.2/24"), "{text}");
    assert!(text.contains("lighthouse: 127.0.0.1:"), "{text}");
    assert!(text.contains(" up"), "{text}");
    let st = a.status();
    assert!(st.counters.tx_ip >= 21 && st.counters.rx_ip >= 1);
    assert_eq!(st.counters.handshakes_rejected, 0);
}

#[test]
fn relay_only_pair_uses_the_lighthouse_for_everything() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::relay_only());
    let b = mesh.node("b", NodeCfg::relay_only());
    mesh.wait_peers(&[&a, &b]);

    let p = packet(a.ip(), b.ip(), 7);
    a.os.inject(&p);
    expect_next(&b.os, &p);
    let q = packet(b.ip(), a.ip(), 8);
    b.os.inject(&q);
    expect_next(&a.os, &q);

    let s = mesh.lh().stats();
    assert!(
        s.relayed_data >= 2,
        "both packets went through the lighthouse as DATA: {s:?}"
    );
    assert!(
        s.relayed_handshake >= 3,
        "handshake went through it too: {s:?}"
    );

    // pings run for a while: still relayed, never direct
    thread::sleep(Duration::from_millis(600));
    assert_eq!(a.peer_path("b"), Some(PathState::Relayed));
    assert_eq!(b.peer_path("a"), Some(PathState::Relayed));
    let p = packet(a.ip(), b.ip(), 9);
    let before = mesh.lh().stats().relayed_data;
    a.os.inject(&p);
    expect_next(&b.os, &p);
    assert!(mesh.lh().stats().relayed_data > before);
    let text = fs::read_to_string(a.runtime.join("status")).unwrap();
    assert!(text.contains("relay only"), "{text}");
}

#[test]
fn relay_only_node_ignores_direct_packets_from_a_peer() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::relay_only());
    mesh.wait_peers(&[&a, &b]);
    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);
    // a would love to be direct; b never agrees, so b never sees a direct path
    thread::sleep(Duration::from_millis(600));
    assert_eq!(b.peer_path("a"), Some(PathState::Relayed));
    // a can still reach b (via relay) and b can reach a
    let q = packet(b.ip(), a.ip(), 2);
    b.os.inject(&q);
    expect_next(&a.os, &q);
}

#[test]
fn three_nodes_a_sends_to_b_and_c_concurrently() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    let c = mesh.node("c", NodeCfg::default());
    mesh.wait_peers(&[&a, &b, &c]);

    const N: u32 = 12; // below the 16-packet handshake queue
    let to_b: Vec<Vec<u8>> = (0..N).map(|i| packet(a.ip(), b.ip(), 1000 + i)).collect();
    let to_c: Vec<Vec<u8>> = (0..N).map(|i| packet(a.ip(), c.ip(), 2000 + i)).collect();
    let (os1, os2) = (a.os.clone(), a.os.clone());
    let (p1, p2) = (to_b.clone(), to_c.clone());
    let t1 = thread::spawn(move || p1.iter().for_each(|p| os1.inject(p)));
    let t2 = thread::spawn(move || p2.iter().for_each(|p| os2.inject(p)));
    t1.join().unwrap();
    t2.join().unwrap();

    let collect = |os: &meshd::device::MemOs| -> BTreeSet<Vec<u8>> {
        let mut got = BTreeSet::new();
        while got.len() < N as usize {
            match os.recv_timeout(WAIT) {
                Some(p) => {
                    got.insert(p);
                }
                None => break,
            }
        }
        got
    };
    assert_eq!(collect(&b.os), to_b.iter().cloned().collect());
    assert_eq!(collect(&c.os), to_c.iter().cloned().collect());
    // nothing leaked to the wrong node, and B and C talk to each other too
    assert!(b.os.try_recv().is_none() && c.os.try_recv().is_none());
    let p = packet(b.ip(), c.ip(), 3);
    b.os.inject(&p);
    expect_next(&c.os, &p);
}

#[test]
fn packets_during_the_handshake_are_queued_up_to_sixteen() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    let pkts: Vec<Vec<u8>> = (0..40).map(|i| packet(a.ip(), b.ip(), 500 + i)).collect();
    for p in &pkts {
        a.os.inject(p);
    }
    wait_until("the queue to overflow and drain", WAIT, || {
        let c = a.status().counters;
        c.tx_ip + c.drop_queue_full >= 40
    });
    let c = a.status().counters;
    assert!(c.drop_queue_full >= 1, "{c:?}");
    // everything that was not dropped arrived intact and in order
    let mut got = Vec::new();
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match b.os.recv_timeout(Duration::from_millis(500)) {
            Some(p) => got.push(p),
            // quiet: the end, unless some are still to come
            None if got.len() as u64 >= c.tx_ip || Instant::now() >= end => break,
            None => {}
        }
    }
    assert_eq!(got.len() as u64, c.tx_ip, "{c:?}");
    assert!(got.len() >= 16, "the queued packets must be delivered");
    let order: Vec<usize> = got
        .iter()
        .map(|g| pkts.iter().position(|p| p == g).expect("unknown packet"))
        .collect();
    assert!(
        order.windows(2).all(|w| w[0] < w[1]),
        "reordered: {order:?}"
    );
    assert_eq!(order[0], 0, "the oldest packets are the ones queued");
}

#[test]
fn revoked_node_is_cut_off_and_cannot_come_back() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    let mut c_cfg = NodeCfg::default();
    // C re-handshakes quickly once its peers stop answering
    let mut t = fast_timing();
    t.peer_dead_after = Duration::from_millis(1200);
    c_cfg.timing = Some(t);
    let c = mesh.node("c", c_cfg);
    mesh.wait_peers(&[&a, &b, &c]);

    // everyone talks to C
    let p = packet(c.ip(), a.ip(), 1);
    c.os.inject(&p);
    expect_next(&a.os, &p);
    let p = packet(c.ip(), b.ip(), 2);
    c.os.inject(&p);
    expect_next(&b.os, &p);
    let p = packet(a.ip(), c.ip(), 3);
    a.os.inject(&p);
    expect_next(&c.os, &p);
    assert_eq!(mesh.lh().stats().nodes_online, 3);

    ca::revoke(&mesh.ca_dir, "c").unwrap();

    wait_until("lighthouse to drop C", WAIT, || {
        mesh.lh().stats().nodes_online == 2
    });
    wait_until("A and B to forget C", WAIT, || {
        a.status().peer("c").is_none() && b.status().peer("c").is_none()
    });
    assert!(mesh.lh().stats().crl_reloads >= 1);
    // the nodes saved the list (outside the engine lock) for their next start
    for n in [&a, &b] {
        wait_until("the CRL to be saved", WAIT, || {
            fs::read(meshd::config::crl_path(&n.dir))
                .ok()
                .and_then(|b| meshd::cert::Crl::decode(&b).ok())
                .is_some_and(|c| c.version >= 1)
        });
    }

    // C's packets are no longer accepted: a control packet from B overtakes
    // anything C sends afterwards
    for i in 0..5 {
        c.os.inject(&packet(c.ip(), a.ip(), 10 + i));
    }
    let control = packet(b.ip(), a.ip(), 99);
    b.os.inject(&control);
    expect_next(&a.os, &control);
    thread::sleep(Duration::from_millis(500));
    assert!(
        a.os.try_recv().is_none(),
        "traffic from C still accepted by A"
    );
    assert!(b.os.try_recv().is_none());

    // C cannot register again: its handshakes are refused by the lighthouse
    wait_until("lighthouse to refuse C", WAIT, || {
        mesh.lh().stats().handshakes_rejected >= 1
    });
    assert_eq!(mesh.lh().stats().nodes_online, 2);
    wait_until("C to lose the lighthouse", WAIT, || {
        c.status().lighthouse == LighthouseState::Connecting
    });
    // nor can it handshake with A directly: A refuses the revoked certificate
    let before = a.status().counters.handshakes_rejected;
    wait_until("A to refuse a handshake from C", WAIT, || {
        c.os.inject(&packet(c.ip(), a.ip(), 50));
        a.status().counters.handshakes_rejected > before
    });
    assert!(a.status().peer("c").is_none());

    // A and B are unaffected
    let p = packet(a.ip(), b.ip(), 4);
    a.os.inject(&p);
    expect_next(&b.os, &p);
}

#[test]
fn node_with_a_certificate_from_another_ca_gets_nowhere() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    mesh.wait_peers(&[&a]);

    // a second CA issues a certificate for the same network
    let other = TempDir::new();
    let other_dir = other.join("ca2");
    let other_pub = init_ca(&other_dir);
    let (cert, key) = issue(&other_dir, "evil", &[], false);

    // The engine refuses to start with a certificate its own CA did not sign.
    {
        use meshd::config::Config;
        use meshd::device::mem_pair;
        use meshd::node::{Node, NodeOpts};
        let (dev, _os) = mem_pair("m");
        let cfg = Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub);
        let opts = NodeOpts::new(
            mesh.tmp.join("evil-1"),
            cfg,
            cert.clone(),
            key,
            mesh.secret,
            dev,
        );
        assert!(Node::start(opts).is_err());
    }
    // A rogue that trusts its own CA starts, but cannot talk to the real
    // lighthouse: it does not accept the lighthouse's certificate either.
    let rogue = mesh.node_with("evil", cert.clone(), key, &other_pub, NodeCfg::default());
    wait_until("the rogue to refuse the lighthouse", WAIT, || {
        rogue.status().counters.handshakes_rejected >= 1
    });
    assert_ne!(rogue.status().lighthouse, LighthouseState::Up);

    // A client that skips that check and presents the foreign certificate is
    // turned away by the lighthouse...
    let rejected = mesh.lh().stats().handshakes_rejected;
    let mut raw = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .expect("the lighthouse answers HS1");
    raw.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    assert!(
        raw.recv(Duration::from_millis(500)).is_none(),
        "no session, no reply"
    );
    wait_until("lighthouse to count the refusal", WAIT, || {
        mesh.lh().stats().handshakes_rejected > rejected
    });
    assert_eq!(mesh.lh().stats().nodes_online, 1, "only A is registered");
    assert!(a.status().peer("evil").is_none());

    // ...and so is a direct handshake with A: A answers HS1 (it cannot know
    // yet), then refuses the certificate in HS3 and stays silent
    let mut raw = Raw::connect(
        a.addr(),
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("A answers the first handshake message");
    raw.send(&Message::Ping(1));
    assert!(
        raw.recv(Duration::from_millis(500)).is_none(),
        "A must not answer a node holding a foreign certificate"
    );
    wait_until("A to count the refusal", WAIT, || {
        a.status().counters.handshakes_rejected >= 1
    });
    assert!(a.status().peer("evil").is_none());
}

#[test]
fn inbound_packet_with_a_spoofed_source_is_dropped() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    let c = mesh.node("c", NodeCfg::default());
    mesh.wait_peers(&[&a, &b, &c]);

    // a malicious A claims to be C (a second injection with another source)
    let spoof_peer = packet(c.ip(), b.ip(), 1);
    let spoof_outside = packet(ip(8, 8, 8, 8), b.ip(), 2);
    let spoof_self = packet(b.ip(), b.ip(), 3);
    for p in [&spoof_peer, &spoof_outside, &spoof_self] {
        a.os.inject(p);
    }
    let genuine = packet(a.ip(), b.ip(), 4);
    a.os.inject(&genuine);
    expect_next(&b.os, &genuine);
    let c = b.status().counters;
    assert_eq!(c.drop_inbound_src, 3, "{c:?}");
    assert_eq!(c.rx_ip, 1);
    assert!(b.os.try_recv().is_none());
}

#[test]
fn malformed_ip_packets_never_leave_the_node() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    let good = packet(a.ip(), b.ip(), 1);
    let mut v5 = good.clone();
    v5[0] = 0x55;
    // an IPv6 header cut short
    let mut short6 = good[..39].to_vec();
    short6[0] = 0x60;
    let mut lying = good.clone();
    lying[2..4].copy_from_slice(&500u16.to_be_bytes());
    for bad in [&v5, &short6, &lying, &good[..10].to_vec(), &vec![]] {
        a.os.inject(bad);
    }
    a.os.inject(&good);
    expect_next(&b.os, &good);
    assert_eq!(a.status().counters.drop_malformed, 4);
    assert!(b.os.try_recv().is_none());
}

#[test]
fn subnet_routes_are_forwarded_only_where_allowed() {
    let mesh = Mesh::new();
    let lan = (ip(192, 168, 50, 0), 24);
    let hooks = Arc::new(RecordingHooks::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            hooks: Some(hooks.clone()),
            ..NodeCfg::default()
        },
    );
    let noaccept = mesh.node(
        "noaccept",
        NodeCfg {
            no_accept_routes: true,
            ..NodeCfg::default()
        },
    );
    let overlap = mesh.node(
        "overlap",
        NodeCfg {
            // this machine is itself on 192.168.50.0/24
            local_subnets: vec![lan],
            ..NodeCfg::default()
        },
    );
    let c = mesh.node(
        "c",
        NodeCfg {
            routes: vec![lan],
            ..NodeCfg::default()
        },
    );
    let noforward = mesh.node(
        "noforward",
        NodeCfg {
            routes: vec![(ip(192, 168, 60, 0), 24)],
            forward: Some(false),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&a, &noaccept, &overlap, &c, &noforward]);

    // A accepts C's route and the hook hears about it
    wait_until("route hook", WAIT, || {
        hooks.routes.lock().unwrap().iter().any(|r| {
            r.iter()
                .any(|e| e.net == lan.0 && e.prefix == 24 && e.via == c.ip() && e.peer == "c")
        })
    });
    let st = a.status();
    assert_eq!(st.peer("c").unwrap().routes, vec![lan]);
    assert!(fs::read_to_string(a.runtime.join("status")).is_ok());

    // delivered to the forwarding router
    let p = packet(a.ip(), ip(192, 168, 50, 7), 1);
    a.os.inject(&p);
    expect_next(&c.os, &p);
    // ...and the reply from the LAN host comes back through it
    let reply = packet(ip(192, 168, 50, 7), a.ip(), 2);
    c.os.inject(&reply);
    expect_next(&a.os, &reply);

    // accept_routes = false: dropped at the sender
    noaccept
        .os
        .inject(&packet(noaccept.ip(), ip(192, 168, 50, 7), 3));
    wait_until("noaccept to drop", WAIT, || {
        noaccept.status().counters.drop_no_route == 1
    });
    // overlapping a local subnet: route skipped, dropped at the sender
    assert!(
        !overlap.status().routes.iter().any(|r| r.net == lan.0),
        "the overlapping route must be skipped"
    );
    overlap
        .os
        .inject(&packet(overlap.ip(), ip(192, 168, 50, 7), 4));
    wait_until("overlap to drop", WAIT, || {
        overlap.status().counters.drop_no_route == 1
    });
    // a router that does not forward refuses at the receiver
    let p = packet(a.ip(), ip(192, 168, 60, 9), 5);
    a.os.inject(&p);
    wait_until("noforward to refuse", WAIT, || {
        noforward.status().counters.drop_inbound_dst == 1
    });
    assert!(noforward.os.try_recv().is_none());
    // a plain peer addressed by mesh IP still works afterwards
    let q = packet(a.ip(), noforward.ip(), 6);
    a.os.inject(&q);
    expect_next(&noforward.os, &q);
    // none of the refused packets reached C
    assert!(c.os.try_recv().is_none());
}

#[test]
fn exit_node_receives_internet_bound_packets_only_if_its_certificate_allows() {
    let mesh = Mesh::new();
    let hooks = Arc::new(RecordingHooks::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            exit_node: Some("c".into()),
            hooks: Some(hooks.clone()),
            ..NodeCfg::default()
        },
    );
    let a2 = mesh.node(
        "a2",
        NodeCfg {
            exit_node: Some("d".into()),
            ..NodeCfg::default()
        },
    );
    let c = mesh.node(
        "c",
        NodeCfg {
            exit: true,
            ..NodeCfg::default()
        },
    );
    let d = mesh.node("d", NodeCfg::default()); // no exit flag
    mesh.wait_peers(&[&a, &a2, &c, &d]);

    wait_until("exit hook", WAIT, || {
        hooks
            .exits
            .lock()
            .unwrap()
            .iter()
            .any(|e| e.as_ref().is_some_and(|e| e.name == "c" && e.ip == c.ip()))
    });
    assert!(a.status().peer("c").unwrap().exit);
    assert!(
        a2.status().exit.is_none(),
        "d has no exit flag in its certificate"
    );
    // the hook is told about every address we talk to underneath
    wait_until("endpoint hook", WAIT, || {
        hooks
            .endpoints
            .lock()
            .unwrap()
            .iter()
            .any(|v| v.contains(&Ipv4Addr::LOCALHOST))
    });

    let p = packet(a.ip(), ip(8, 8, 8, 8), 1);
    a.os.inject(&p);
    expect_next(&c.os, &p);
    // the answer comes back from "the internet" and is accepted from the exit
    let reply = packet(ip(8, 8, 8, 8), a.ip(), 2);
    c.os.inject(&reply);
    expect_next(&a.os, &reply);
    // but the exit node may not impersonate another mesh peer
    let forged = packet(d.ip(), a.ip(), 3);
    c.os.inject(&forged);
    let after = packet(ip(1, 1, 1, 1), a.ip(), 4);
    c.os.inject(&after);
    expect_next(&a.os, &after);
    assert_eq!(a.status().counters.drop_inbound_src, 1);

    // D is not an exit node: A2's internet traffic is dropped at A2
    a2.os.inject(&packet(a2.ip(), ip(8, 8, 8, 8), 5));
    wait_until("a2 to drop", WAIT, || {
        a2.status().counters.drop_no_route == 1
    });
    assert!(d.os.try_recv().is_none());
    // mesh traffic is unaffected by the exit setting
    let m = packet(a.ip(), d.ip(), 6);
    a.os.inject(&m);
    expect_next(&d.os, &m);
}

#[test]
fn exit_flag_alone_does_not_make_a_node_forward_when_it_opts_out() {
    let mesh = Mesh::new();
    let a = mesh.node(
        "a",
        NodeCfg {
            exit_node: Some("c".into()),
            ..NodeCfg::default()
        },
    );
    let c = mesh.node(
        "c",
        NodeCfg {
            exit: true,
            forward: Some(false),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&a, &c]);
    wait_until("exit resolved", WAIT, || a.status().exit.is_some());
    a.os.inject(&packet(a.ip(), ip(8, 8, 8, 8), 1));
    wait_until("c to refuse", WAIT, || {
        c.status().counters.drop_inbound_dst == 1
    });
    assert!(c.os.try_recv().is_none());
}

#[test]
fn nodes_recover_when_the_lighthouse_restarts() {
    let mut mesh = Mesh::new();
    let mut t = fast_timing();
    t.peer_dead_after = Duration::from_secs(20);
    let cfg = |t: &meshd::node::Timing| NodeCfg {
        relay_only: true,
        timing: Some(t.clone()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg(&t));
    let b = mesh.node("b", cfg(&t));
    mesh.wait_peers(&[&a, &b]);
    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);

    mesh.stop_lighthouse();
    // nothing can be relayed now; the nodes notice the silence
    wait_until("nodes to notice", WAIT, || {
        a.status().lighthouse == LighthouseState::Connecting
            && b.status().lighthouse == LighthouseState::Connecting
    });
    mesh.start_lighthouse_again();
    wait_until("nodes to register again", WAIT, || {
        mesh.lh().stats().nodes_online == 2
    });
    wait_until("both sessions up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up && b.status().lighthouse == LighthouseState::Up
    });

    // the relay-only pair works again, in both directions
    let q = packet(a.ip(), b.ip(), 2);
    deliver_eventually(&a.os, &b.os, &q, WAIT);
    let r = packet(b.ip(), a.ip(), 3);
    deliver_eventually(&b.os, &a.os, &r, WAIT);
    assert!(mesh.lh().stats().relayed_data >= 2);
}

#[test]
fn garbage_on_the_wire_changes_nothing() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);

    // Part one: random bytes with no obfuscation layer (a scanner, noise).
    // Part two, below: the same kind of rubbish properly wrapped, which is
    // what a mesh member could send and reaches the protocol code.
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let targets = [mesh.lh_addr, a.addr(), b.addr()];
    let mut seed = 0x1234_5678u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    for i in 0..3000 {
        let len = (next() % 200) as usize;
        let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if let Some(first) = buf.first_mut() {
            *first = [1, 2, 3, 4, 0x10, 0x11, 0x12, 0x13, 0, 7][(next() % 10) as usize];
        }
        send_to(&sock, &buf, targets[i % 3]);
    }
    // structurally valid packets that name sessions that do not exist, and
    // garbage inside the layer
    let member = Wire::bind(&mesh.secret);
    for target in targets {
        for i in 0..200 {
            let len = 1 + (next() % 200) as usize;
            let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            buf[0] = [1, 2, 3, 4, 0x10, 0x11, 0x12, 0x13, 0, 7][(i % 10) as usize];
            member.send_to(&buf, target);
        }
        for pkt in [
            Packet::Data {
                receiver_idx: 7,
                counter: 1,
                ciphertext: vec![1; 40],
            },
            Packet::Hs3 {
                resp_idx: 9,
                msg: vec![2; 100],
            },
            Packet::Hs1 {
                init_idx: 5,
                msg: vec![3; 32],
            },
            Packet::Hs2 {
                resp_idx: 5,
                init_idx: 6,
                msg: vec![3; 120],
            },
        ] {
            member.send_to(&pkt.encode().unwrap(), target);
        }
    }
    // The mesh still works. The flood can fill a socket's receive buffer, and
    // then the kernel drops even good datagrams for a moment: that is UDP, not
    // the engine, so retry until the backlog has drained.
    let q = packet(b.ip(), a.ip(), 2);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
    let r = packet(a.ip(), b.ip(), 3);
    deliver_eventually(&a.os, &b.os, &r, WAIT);
    assert_eq!(a.status().peers.len(), 1);
    assert_eq!(mesh.lh().stats().nodes_online, 2);
    // the unwrapped part of the flood was dropped by the layer, uncounted
    // by anything else
    assert!(mesh.lh().stats().obfs_invalid > 100);
    assert!(a.status().counters.drop_obfs > 100);
}

#[test]
fn a_node_directory_with_a_stale_certificate_is_refused_at_start() {
    use meshd::config::Config;
    use meshd::device::mem_pair;
    use meshd::node::{Node, NodeOpts};
    let mesh = Mesh::new();
    let (cert, key) = issue(&mesh.ca_dir, "x", &[], false);
    let other = generate_static_keypair().unwrap();
    let (dev, _os) = mem_pair("m");
    let cfg = Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub);
    // key that does not belong to the certificate
    let opts = NodeOpts::new(
        mesh.tmp.join("n1"),
        cfg.clone(),
        cert.clone(),
        other.private,
        mesh.secret,
        dev,
    );
    let err = Node::start(opts).err().expect("must refuse");
    assert!(err.to_string().contains("node.key"), "{err}");
    // wrong CA
    let (dev, _os) = mem_pair("m");
    let wrong = Config::new(&mesh.lh_addr.to_string(), &[9; 32]);
    let opts = NodeOpts::new(mesh.tmp.join("n2"), wrong, cert, key, mesh.secret, dev);
    assert!(Node::start(opts).is_err());
}

#[test]
fn lighthouse_name_is_resolved_when_connecting() {
    let mesh = Mesh::new();
    let host = format!("localhost:{}", mesh.lh_addr.port());
    let cfg = |h: &str| NodeCfg {
        lighthouse_host: Some(h.to_owned()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg(&host));
    let b = mesh.node("b", cfg(&host));
    mesh.wait_peers(&[&a, &b]);
    assert_eq!(
        a.status().lighthouse_addr,
        Some(std::net::SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            mesh.lh_addr.port()
        )))
    );
    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);
}

#[test]
fn simultaneous_handshakes_leave_a_working_pair_of_sessions() {
    let mesh = Mesh::new();
    let mut saw_two_sessions = false;
    for round in 0..15u8 {
        let (an, bn) = (format!("a{round}"), format!("b{round}"));
        let a = mesh.node(&an, NodeCfg::default());
        let b = mesh.node(&bn, NodeCfg::default());
        mesh.wait_peers(&[&a, &b]);
        // both sides send at the same instant, before any session exists
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (pa, pb) = (packet(a.ip(), b.ip(), 1), packet(b.ip(), a.ip(), 2));
        let t = {
            let (barrier, os, p) = (barrier.clone(), a.os.clone(), pa.clone());
            thread::spawn(move || {
                barrier.wait();
                os.inject(&p);
            })
        };
        barrier.wait();
        b.os.inject(&pb);
        t.join().unwrap();
        expect_next(&b.os, &pa);
        expect_next(&a.os, &pb);
        // traffic keeps flowing on whichever session is newest
        for i in 0..5 {
            let p = packet(a.ip(), b.ip(), 10 + i);
            a.os.inject(&p);
            expect_next(&b.os, &p);
            let q = packet(b.ip(), a.ip(), 20 + i);
            b.os.inject(&q);
            expect_next(&a.os, &q);
        }
        let (sa, sb) = (
            a.status().peer(&bn).unwrap().sessions,
            b.status().peer(&an).unwrap().sessions,
        );
        assert!((1..=2).contains(&sa) && (1..=2).contains(&sb), "{sa} {sb}");
        if sa == 2 || sb == 2 {
            saw_two_sessions = true;
            break;
        }
    }
    assert!(
        saw_two_sessions,
        "15 simultaneous rounds never produced two sessions"
    );
}

#[test]
fn keepalive_pings_hold_a_quiet_session_open() {
    let mesh = Mesh::new();
    let mut t = fast_timing();
    t.peer_dead_after = Duration::from_millis(1200);
    let cfg = |t: &meshd::node::Timing| NodeCfg {
        timing: Some(t.clone()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg(&t));
    let b = mesh.node("b", cfg(&t));
    mesh.wait_peers(&[&a, &b]);
    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);
    // keepalive pings hold the session open well past the dead-peer timeout
    thread::sleep(Duration::from_millis(2500));
    assert_eq!(a.status().peer("b").unwrap().sessions, 1);
    assert_ne!(a.peer_path("b"), Some(PathState::Idle));
    let q = packet(a.ip(), b.ip(), 2);
    a.os.inject(&q);
    expect_next(&b.os, &q);
}

#[test]
fn a_peer_that_goes_away_turns_idle() {
    let mesh = Mesh::new();
    let mut t = fast_timing();
    t.peer_dead_after = Duration::from_millis(1200);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(t),
            ..NodeCfg::default()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    let p = packet(a.ip(), b.ip(), 1);
    a.os.inject(&p);
    expect_next(&b.os, &p);
    assert_ne!(a.peer_path("b"), Some(PathState::Idle));
    drop(b);
    wait_until("A to give up on B", WAIT, || {
        a.peer_path("b") == Some(PathState::Idle)
    });
    assert_eq!(a.status().peer("b").unwrap().sessions, 0);
}

#[test]
fn the_initiator_rekeys_without_interrupting_traffic() {
    let mesh = Mesh::new();
    let mut t = fast_timing();
    t.rekey_after = Duration::from_millis(700);
    t.peer_dead_after = Duration::from_millis(1500);
    let cfg = |t: &meshd::node::Timing| NodeCfg {
        timing: Some(t.clone()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg(&t));
    let b = mesh.node("b", cfg(&t));
    mesh.wait_peers(&[&a, &b]);
    let mut max_sessions = 0;
    for i in 0..120 {
        let p = packet(a.ip(), b.ip(), i);
        a.os.inject(&p);
        expect_next(&b.os, &p);
        let q = packet(b.ip(), a.ip(), 1000 + i);
        b.os.inject(&q);
        expect_next(&a.os, &q);
        max_sessions = max_sessions.max(a.status().peer("b").unwrap().sessions);
        thread::sleep(Duration::from_millis(50));
    }
    assert!(max_sessions >= 2, "no rekey happened in 6 s");
    // A session is replaced every 0.7 s and idles out 1.5 s after its last
    // packet: the new one and three older. The other side renews too if it
    // has had no new session some 0.2 s past that time, which on a busy
    // machine it has not: then two a period, up to seven. Eight (the cap) is
    // what stays without the idling out, after the eight renewals run here.
    assert!(max_sessions <= 7, "old sessions pile up: {max_sessions}");
}

/// B2 (the reviewer's R2): a hostile mesh node registers arbitrary
/// endpoints. With the production rules neither the lighthouse nor the nodes
/// pass them on, the endpoint hook never sees them, and nothing is sent to
/// them.
#[test]
fn a_hostile_node_cannot_steer_endpoint_candidates_or_the_endpoint_hook() {
    let mesh = Mesh::strict();
    let hooks = Arc::new(RecordingHooks::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            hooks: Some(hooks.clone()),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&a]);
    let victim = UdpSocket::bind("127.0.0.1:0").unwrap();
    victim
        .set_read_timeout(Some(Duration::from_millis(800)))
        .unwrap();
    let vport = victim.local_addr().unwrap().port();
    let (mcert, mkey) = issue(&mesh.ca_dir, "m", &[], false);
    let mut m = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &mcert,
        &mkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    let public: SocketAddrV4 = "203.0.113.9:53".parse().unwrap();
    m.send(&Message::Register {
        epoch: 1,
        endpoints: vec![
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, vport),
            public,
            "169.254.169.254:80".parse().unwrap(),
            SocketAddrV4::new(a.ip(), 9), // A's own mesh address
            "0.1.2.3:4".parse().unwrap(),
            "240.0.0.1:4".parse().unwrap(),
            "224.0.0.1:4".parse().unwrap(),
        ],
    });
    wait_until("A to learn m", WAIT, || a.status().peer("m").is_some());

    // The only candidate A holds for m is the public one.
    assert_eq!(a.status().peer("m").unwrap().endpoint, Some(public.into()));

    // A talks to m: handshakes go to the relay and to 203.0.113.9:53 only.
    a.os.inject(&packet(a.ip(), mcert.ip, 1));
    let mut buf = [0u8; 2048];
    assert!(
        victim.recv_from(&mut buf).is_err(),
        "nothing may reach the victim's loopback socket"
    );

    // The hook only ever reports the lighthouse's address.
    thread::sleep(Duration::from_millis(300));
    let calls = hooks.endpoints.lock().unwrap().clone();
    assert!(!calls.is_empty());
    for call in calls {
        assert_eq!(
            call,
            vec![Ipv4Addr::LOCALHOST],
            "only the lighthouse (127.0.0.1 here) is reported, not unproven candidates"
        );
    }
}

/// A hostile mesh member lists an address it does not control (A) next to
/// its real one (R) and answers the victim's PINGs, read at R, with PONGs
/// sent from A. A PING carries a nonce per destination address, so the echo
/// proves nothing about A: the victim must never mark A direct.
#[test]
fn a_hostile_member_cannot_get_an_address_it_does_not_control_marked_direct() {
    let mesh = Mesh::new();
    let e = mesh.node("e", NodeCfg::default());
    mesh.wait_peers(&[&e]);
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    // X talks to E from its real socket, R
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
    // A: a socket the attacker uses only to send from; nothing reads it
    let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(a) = sock_a.local_addr().unwrap() else {
        unreachable!()
    };
    assert_ne!(a, r);
    let mut xl = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .expect("handshake with the lighthouse");
    xl.send(&Message::Register {
        epoch: 1,
        endpoints: vec![r, a],
    });
    wait_until("e to learn x", WAIT, || e.status().peer("x").is_some());

    let mut seen = BTreeSet::new();
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        if let Some(Message::Ping(n)) = xe.recv(Duration::from_millis(50)) {
            seen.insert(n);
            // the PONG for a PING read at R, sent from A
            let wire = xe.wire_packet(&Message::Pong(n));
            let datagram = xe.datagram(&wire);
            send_to(&sock_a, &datagram, e.addr());
        }
        let status = e.status();
        let st = status.peer("x").unwrap();
        assert!(
            st.path != PathState::Direct && st.endpoint != Some(std::net::SocketAddr::from(a)),
            "an address x does not control was marked direct: {st:?}"
        );
    }
    assert!(seen.len() >= 3, "e pinged x only {} times", seen.len());

    // the positive control: answering from R, the address the PING went to,
    // does make x direct (so the loop above really watched a working peer)
    let end = Instant::now() + WAIT;
    while Instant::now() < end {
        if let Some(Message::Ping(n)) = xe.recv(Duration::from_millis(50)) {
            xe.send(&Message::Pong(n));
        }
        let status = e.status();
        let st = status.peer("x").unwrap();
        if st.path == PathState::Direct {
            assert_eq!(st.endpoint, Some(r.into()));
            return;
        }
    }
    panic!("x never became direct at R");
}

/// B1: a stream of unauthenticated HS1s from one socket used to fill the
/// node's half-open table and lock out every inbound handshake. A handshakes
/// on DESIGN's schedule (1 s retry, 5 tries) while the flood runs.
#[test]
fn an_hs1_flood_from_one_source_does_not_lock_a_node_out() {
    let mesh = Mesh::new();
    let mut slow = fast_timing();
    slow.handshake_retry = Duration::from_secs(1);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(slow),
            ..NodeCfg::default()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);

    let target = b.addr();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    // a mesh member (or whoever holds a leaked join string): the packets are
    // properly wrapped, so they reach the limiters this test is about
    let secret = mesh.secret;
    let flood = thread::spawn(move || {
        let sock = Wire::bind(&secret);
        // one msg1 reused with a fresh index each time: the duplicate cache
        // never hits, so every packet would cost a full handshake step
        let msg1 = fresh_msg1();
        let t0 = Instant::now();
        let mut n = 0u64;
        while !stop2.load(Ordering::Relaxed) {
            let pkt = hs1_with_index(&msg1, rand::random::<u32>() | 1);
            sock.send_to(&pkt, target);
            n += 1;
            let due = t0 + Duration::from_micros(n * 1_000_000 / 3000);
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                thread::sleep(d);
            }
        }
        n
    });
    thread::sleep(Duration::from_secs(1)); // long enough to fill any table
    let p = packet(a.ip(), b.ip(), 1);
    let started = Instant::now();
    let delivered = try_deliver(&a.os, &b.os, &p, Duration::from_secs(4));
    let took = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    let sent = flood.join().unwrap();
    assert!(
        delivered,
        "A could not reach B under the flood ({sent} HS1s sent): a lockout"
    );
    eprintln!("delivered under flood after {took:?}");

    // The flood really arrived, and was cut down rather than answered.
    let c = b.status().counters;
    assert!(
        c.handshakes_limited > 500,
        "the flood should have been refused cheaply: {c:?}"
    );
}

/// B1, authenticated variant: a mesh node pushes RELAY{B, HS1} through the
/// lighthouse as fast as it can. The lighthouse limits relayed handshake
/// packets per sending node, and B keeps relayed HS1s in their own pool with
/// a per-source cap, so A still gets through.
#[test]
fn relayed_hs1_flood_from_a_mesh_node_does_not_lock_a_node_out() {
    let mesh = Mesh::new();
    let mut slow = fast_timing();
    slow.handshake_retry = Duration::from_secs(1);
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(slow),
            ..NodeCfg::default()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    let (mcert, mkey) = issue(&mesh.ca_dir, "m", &[], false);
    let mut m = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &mcert,
        &mkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    m.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    mesh.wait_peers(&[&a, &b]);

    let msg1 = fresh_msg1();
    let bip = b.ip();
    let flood = |m: &mut Raw, n: usize| {
        for _ in 0..n {
            let inner = hs1_with_index(&msg1, rand::random::<u32>() | 1);
            m.send(&Message::Relay {
                ip: bip,
                inner,
                pad: 0,
            });
        }
    };
    flood(&mut m, 300);
    thread::sleep(Duration::from_millis(200));
    let p = packet(a.ip(), b.ip(), 1);
    let end = Instant::now() + Duration::from_secs(4);
    let mut delivered = false;
    while Instant::now() < end && !delivered {
        flood(&mut m, 100);
        delivered = try_deliver(&a.os, &b.os, &p, Duration::from_secs(1));
    }
    assert!(delivered, "A could not reach B under the relayed flood");
    let limited = mesh.lh().stats().relay_limited;
    assert!(
        limited > 200,
        "the lighthouse limited relayed HS1s: {limited}"
    );
}

/// S1 (the reviewer's R3): a hostile node flips its REGISTER endpoints as
/// fast as it can. The lighthouse honours a few REGISTERs per second, pushes
/// PEER updates about the node at most about once a second, and the other
/// nodes' endpoint hook does not fire per packet.
#[test]
fn register_churn_is_limited_and_does_not_fan_out() {
    let mesh = Mesh::new();
    let hooks = Arc::new(RecordingHooks::default());
    let a = mesh.node(
        "a",
        NodeCfg {
            hooks: Some(hooks.clone()),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&a]);
    let (ycert, ykey) = issue(&mesh.ca_dir, "y", &[], false);
    let mut y = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &ycert,
        &ykey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let (mcert, mkey) = issue(&mesh.ca_dir, "m", &[], false);
    let mut m = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &mcert,
        &mkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    m.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    wait_until("A to learn m", WAIT, || a.status().peer("m").is_some());
    thread::sleep(Duration::from_millis(300));
    y.recv_all(Duration::from_millis(200)); // what happened so far
    let before = mesh.lh().stats();
    let hook_calls = hooks.endpoints.lock().unwrap().len();

    let n = 800u32;
    let t0 = Instant::now();
    for i in 0..n {
        let e = SocketAddrV4::new(Ipv4Addr::from(0x0101_0000u32 + i), 1);
        m.send(&Message::Register {
            epoch: 1,
            endpoints: vec![e],
        });
        thread::sleep(Duration::from_millis(3));
    }
    let secs = t0.elapsed().as_secs_f64();
    thread::sleep(Duration::from_millis(1200)); // the last coalesced push
    let s = mesh.lh().stats();
    let honoured = s.registers - before.registers;
    let pushes = s.peer_pushes - before.peer_pushes;
    eprintln!("{n} REGISTERs in {secs:.1}s: honoured {honoured}, PEER pushes {pushes}");
    // m gets its burst of 3, then one REGISTER a second; everything else is
    // dropped (A's own REGISTERs, one per 150 ms here, are within limits)
    let limited = s.registers_limited - before.registers_limited;
    assert!(
        limited as f64 >= f64::from(n) - (4.0 + secs),
        "limited {limited} of {n}: {s:?}"
    );
    // at most one push per node per second (to each of the two others)
    assert!(
        pushes as f64 <= 2.0 * (secs + 3.0),
        "{pushes} pushes in {secs:.1}s"
    );
    let seen_by_y = y
        .recv_all(Duration::from_millis(300))
        .iter()
        .filter(|m| matches!(m, Message::Peer { cert, .. } if cert == &mcert.encode().unwrap()))
        .count();
    assert!(
        seen_by_y as f64 <= secs + 3.0,
        "y saw {seen_by_y} PEERs for m in {secs:.1}s"
    );
    // and A's endpoint hook did not follow every flip (it only reports
    // proven endpoints, so nothing new at all)
    let after = hooks.endpoints.lock().unwrap().len();
    assert!(after - hook_calls <= 2, "{} hook calls", after - hook_calls);
}

/// S2: a name lookup that takes seconds happens off the timer thread: the
/// timers (status file) keep running and shutdown does not wait for it.
#[test]
fn a_slow_lighthouse_lookup_does_not_stall_the_timer_or_shutdown() {
    let mesh = Mesh::new();
    let lh = mesh.lh_addr;
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c2 = calls.clone();
    let resolver: meshd::node::Resolver = Arc::new(move |_| {
        c2.fetch_add(1, Ordering::SeqCst);
        thread::sleep(Duration::from_secs(4));
        match lh {
            std::net::SocketAddr::V4(a) => Some(std::net::SocketAddr::V4(a)),
            std::net::SocketAddr::V6(_) => None,
        }
    });
    let a = mesh.node(
        "a",
        NodeCfg {
            resolver: Some(resolver),
            ..NodeCfg::default()
        },
    );
    let status_updated = |n: &TestNode| -> Option<u64> {
        fs::read_to_string(n.runtime.join("status"))
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix("updated: ")?.trim().parse().ok())
    };
    wait_until("the lookup to start", WAIT, || {
        calls.load(Ordering::SeqCst) == 1
    });
    wait_until("a status file", WAIT, || status_updated(&a).is_some());
    let first = status_updated(&a).unwrap();
    thread::sleep(Duration::from_millis(1600));
    assert!(
        status_updated(&a).unwrap() > first,
        "the timer thread kept running while the lookup was stuck"
    );
    assert_eq!(a.status().lighthouse, LighthouseState::Connecting);
    assert_eq!(calls.load(Ordering::SeqCst), 1, "one lookup at a time");

    let TestNode { handle, .. } = a;
    let t0 = Instant::now();
    handle.shutdown();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "shutdown waited for the lookup: {:?}",
        t0.elapsed()
    );
}

fn v4(a: std::net::SocketAddr) -> std::net::SocketAddrV4 {
    match a {
        std::net::SocketAddr::V4(a) => a,
        std::net::SocketAddr::V6(_) => unreachable!("the test lighthouse is IPv4"),
    }
}

/// N2: the resolver can be unable to answer (its server is reachable only
/// through the tunnel, which needs the lighthouse first). A node that knows
/// the lighthouse's address from before connects with it, never waiting for
/// a lookup that cannot succeed; and keeps asking in the background.
#[test]
fn a_node_with_a_known_lighthouse_address_connects_without_the_resolver() {
    let mesh = Mesh::new();
    let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let a2 = asked.clone();
    let resolver: meshd::node::Resolver = Arc::new(move |_| {
        a2.fetch_add(1, Ordering::SeqCst);
        None
    });
    let a = mesh.node(
        "a",
        NodeCfg {
            resolver: Some(resolver),
            lighthouse_host: Some("lh.meshd.test:51820".into()),
            lighthouse_hint: Some(mesh.lh_addr),
            ..NodeCfg::default()
        },
    );
    wait_until("a to connect to the lighthouse", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    assert!(
        asked.load(Ordering::SeqCst) >= 1,
        "it still asks, in the background"
    );
}

/// ... and a resolver that hangs delays nothing either.
#[test]
fn a_hanging_resolver_does_not_keep_a_node_with_a_known_address_from_connecting() {
    let mesh = Mesh::new();
    let resolver: meshd::node::Resolver = Arc::new(|_| {
        thread::sleep(Duration::from_secs(30));
        None
    });
    let a = mesh.node(
        "a",
        NodeCfg {
            resolver: Some(resolver),
            lighthouse_host: Some("lh.meshd.test:51820".into()),
            lighthouse_hint: Some(mesh.lh_addr),
            ..NodeCfg::default()
        },
    );
    let t0 = Instant::now();
    wait_until("a to connect while the lookup hangs", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let TestNode { handle, .. } = a;
    handle.shutdown();
}

/// Without a hint the node still needs the lookup, as before; what the
/// lookup finds is remembered in the node directory.
#[test]
fn the_resolved_lighthouse_address_is_remembered_in_the_node_directory() {
    use std::os::unix::fs::PermissionsExt;
    let mesh = Mesh::new();
    let lh = v4(mesh.lh_addr);
    let resolver: meshd::node::Resolver = Arc::new(move |_| Some(lh.into()));
    let a = mesh.node(
        "a",
        NodeCfg {
            resolver: Some(resolver),
            lighthouse_host: Some("lh.meshd.test:51820".into()),
            ..NodeCfg::default()
        },
    );
    wait_until("a to connect", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    let path = meshd::config::last_lighthouse_path(&a.dir);
    wait_until("the address to be saved", WAIT, || path.exists());
    assert_eq!(
        meshd::config::load_last_lighthouse(&a.dir, "lh.meshd.test:51820"),
        Some(lh.into())
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert!(
        !a.dir.read_dir().unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp")),
        "written atomically, nothing left over"
    );
}

/// S6: `set_local` replaces the local addresses and subnets on a running
/// node: endpoints go to the lighthouse, and routes are re-evaluated.
#[test]
fn set_local_updates_endpoints_and_rebuilds_routes() {
    let mesh = Mesh::new();
    let hooks = Arc::new(RecordingHooks::default());
    let lan = (ip(192, 168, 50, 0), 24);
    let a = mesh.node(
        "a",
        NodeCfg {
            hooks: Some(hooks.clone()),
            ..NodeCfg::default()
        },
    );
    let r = mesh.node(
        "r",
        NodeCfg {
            routes: vec![lan],
            ..NodeCfg::default()
        },
    );
    let (ycert, ykey) = issue(&mesh.ca_dir, "y", &[], false);
    let mut y = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &ycert,
        &ykey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    mesh.wait_peers(&[&a, &r]);
    let last_routes = || hooks.routes.lock().unwrap().last().cloned();
    wait_until("the route to be installed", WAIT, || {
        last_routes().is_some_and(|v| v.len() == 1 && (v[0].net, v[0].prefix) == lan)
    });

    // the laptop joins a network that uses 192.168.50.0/24 itself
    let new_ip = ip(198, 51, 100, 7);
    a.handle.set_local(&[new_ip], &[lan]);
    wait_until("the overlapping route to be dropped", WAIT, || {
        last_routes().is_some_and(|v| v.is_empty()) && a.status().routes.is_empty()
    });
    // and the lighthouse is told about the new address
    let want = SocketAddrV4::new(new_ip, a.handle.local_addr().port());
    let acert = a.cert.encode().unwrap();
    let end = Instant::now() + WAIT;
    let mut told = false;
    while Instant::now() < end && !told {
        if let Some(Message::Peer { cert, endpoints }) = y.recv(Duration::from_millis(200)) {
            told = cert == acert && endpoints.contains(&want);
        }
    }
    assert!(told, "the lighthouse never passed on {want}");

    // back on the old network
    a.handle.set_local(&[new_ip], &[]);
    wait_until("the route to come back", WAIT, || {
        last_routes().is_some_and(|v| v.len() == 1) && a.status().routes.len() == 1
    });
}

#[test]
fn a_device_that_fails_for_good_is_reported_as_fatal() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    assert_eq!(a.handle.fatal_error(), None);
    a.os.remove_interface();
    wait_until("the node reports the failure", WAIT, || {
        a.handle.fatal_error().is_some()
    });
    let why = a.handle.fatal_error().unwrap();
    assert!(why.contains("packet device failed"), "{why}");
    // a clean stop afterwards is not reported as fatal and does not hang
    let b = mesh.node("b", NodeCfg::default());
    assert_eq!(b.handle.fatal_error(), None);
    b.handle.shutdown();
    assert!(a.handle.fatal_error().is_some());
}

#[test]
fn the_status_file_names_the_process_and_start_time() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    wait_until("status file", WAIT, || a.runtime.join("status").exists());
    let text = fs::read_to_string(a.runtime.join("status")).unwrap();
    assert!(
        text.lines()
            .any(|l| l == format!("pid: {}", std::process::id())),
        "{text}"
    );
    let started: u64 = text
        .lines()
        .find_map(|l| l.strip_prefix("started: "))
        .expect("started line")
        .parse()
        .unwrap();
    let now = meshd::cert::now_unix();
    assert!(started <= now && now - started < 60);
}

#[test]
fn hooks_can_add_lines_to_the_status_file() {
    struct Lines;
    impl meshd::node::Hooks for Lines {
        fn status_lines(&self) -> Vec<String> {
            vec!["exit: NOT ACTIVE (traffic is going out directly)".into()]
        }
    }
    let mesh = Mesh::new();
    let a = mesh.node(
        "a",
        NodeCfg {
            hooks: Some(Arc::new(Lines)),
            ..NodeCfg::default()
        },
    );
    wait_until("status file with the hook's line", WAIT, || {
        fs::read_to_string(a.runtime.join("status"))
            .is_ok_and(|s| s.contains("exit: NOT ACTIVE (traffic is going out directly)\n"))
    });
}

/// A node whose lighthouse address is an IPv6 one runs its session there and
/// is a member like any other; the lighthouse learns where it is seen.
#[test]
fn a_node_reaches_the_mesh_through_an_ipv6_lighthouse_address() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    }
    let mesh = Mesh::with_ipv6();
    let lh6 = mesh.lh().local_addr6().unwrap();
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(lh6.to_string()),
            ..NodeCfg::default()
        },
    );
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    assert_eq!(a.status().lighthouse_addr, Some(lh6));
    for (from, to) in [(&a, &b), (&b, &a)] {
        let p = packet(from.ip(), to.ip(), 1);
        from.os.inject(&p);
        expect_next(&to.os, &p);
    }

    let (cert, key) = issue(&mesh.ca_dir, "spy", &[], false);
    let mut spy = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        meshd::cert::Kind::Lighthouse,
    )
    .expect("handshake with the lighthouse");
    spy.send(&meshd::wire::Message::Register6(Vec::new()));
    let end = Instant::now() + WAIT;
    loop {
        assert!(Instant::now() < end, "no PEER6 about a");
        match spy.recv(WAIT) {
            Some(meshd::wire::Message::Peer6 { ip, endpoints }) if ip == a.ip() => {
                if let [seen] = endpoints[..] {
                    assert_eq!(*seen.ip(), std::net::Ipv6Addr::LOCALHOST);
                    break;
                }
            }
            _ => {}
        }
        // (a node's REGISTER6 ages out: ask again for what there is)
        spy.send(&meshd::wire::Message::Ping(1));
    }
}

/// A certificate that ends takes its sessions with it, at both nodes and at
/// the lighthouse, although nobody revoked it.
#[test]
fn nothing_is_delivered_to_or_from_a_computer_whose_certificate_has_ended() {
    let mesh = Mesh::new();
    let mut t = fast_timing();
    t.rekey_after = Duration::from_secs(1); // 1 h in the program
    let cfg = || NodeCfg {
        timing: Some(t.clone()),
        ..NodeCfg::default()
    };
    let (mut cert, key) = issue(&mesh.ca_dir, "b", &[], false);
    let end = meshd::cert::now_unix() + 8;
    cert.not_after = end;
    cert.sign(&meshd::ca::load_ca_key(&mesh.ca_dir).unwrap())
        .unwrap();
    let a = mesh.node("a", cfg());
    let b = mesh.node_with("b", cert, key, &mesh.ca_pub, cfg());
    mesh.wait_peers(&[&a, &b]);
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 1), WAIT);
    wait_until("the certificate to end", Duration::from_secs(20), || {
        meshd::cert::now_unix() > end + 1
    });
    wait_until("the lighthouse to drop b", WAIT, || {
        mesh.lh().stats().nodes_online == 1
    });
    for (i, (from, to)) in [(&a, &b), (&b, &a)].into_iter().enumerate() {
        let p = packet(from.ip(), to.ip(), 2 + i as u32);
        assert!(!try_deliver(&from.os, &to.os, &p, Duration::from_secs(2)));
    }
    assert!(a.status().peer("b").is_none_or(|p| p.sessions == 0));
}

/// A computer whose clock is behind its certificate is told so, and not sent
/// to join again.
#[test]
fn a_clock_in_the_past_is_named_at_the_start() {
    let mesh = Mesh::new();
    let (mut cert, key) = issue(&mesh.ca_dir, "pi", &[], false);
    cert.not_before = meshd::cert::now_unix() + 2 * 86_400;
    cert.sign(&meshd::ca::load_ca_key(&mesh.ca_dir).unwrap())
        .unwrap();
    let (dev, _os) = meshd::device::mem_pair("mem-pi");
    let config = meshd::config::Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub);
    let set = meshd::secrets::SecretSet::initial(mesh.secret);
    let dir = mesh.tmp.join("pi");
    std::fs::create_dir_all(&dir).unwrap();
    let opts = meshd::node::NodeOpts::new(dir, config, cert, key, set, dev);
    let Err(e) = meshd::node::Node::start(opts) else {
        panic!("it started");
    };
    let text = e.to_string();
    assert!(text.contains("clock of this computer is behind"), "{text}");
    assert!(!text.contains("meshd join"), "{text}");
}
