//! The TCP fallback over real loopback sockets: a node that reaches the
//! lighthouse over a TCP stream, in-memory devices standing in for the TUN.

mod common;

use std::time::Duration;

use common::*;
use meshd::node::LighthouseState;
use meshd::transport::Transport;

fn up(n: &TestNode) -> bool {
    n.status().lighthouse == LighthouseState::Up
}

#[test]
fn a_tcp_node_and_a_udp_node_exchange_identical_packets_through_the_relay() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node("a", NodeCfg::tcp());
    let b = mesh.node("b", NodeCfg::default());
    wait_until("a is up over tcp", WAIT, || up(&a));
    wait_until("b is up", WAIT, || up(&b));
    assert_eq!(a.handle.lighthouse_transport(), Some(Transport::Tcp));
    assert!(
        a.status().render().contains("up (tcp)"),
        "{}",
        a.status().render()
    );
    assert_eq!(b.handle.lighthouse_transport(), Some(Transport::Udp));
    mesh.wait_peers(&[&a, &b]);

    let p = packet(a.ip(), b.ip(), 1);
    deliver_eventually(&a.os, &b.os, &p, WAIT);
    let q = packet(b.ip(), a.ip(), 2);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
    let big = sized_packet(a.ip(), b.ip(), 1200, 3);
    deliver_eventually(&a.os, &b.os, &big, WAIT);
    // the TCP node is never direct to anyone: everything was relayed
    assert!(mesh.lh().stats().relayed_data > 0);
    let _ = Duration::ZERO;
}
