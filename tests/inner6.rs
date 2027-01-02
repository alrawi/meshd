//! IPv6 inside the mesh.

mod common;

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use common::*;
use meshd::routing::{mesh6_addr, mesh6_prefix};

fn addr6(m: &Mesh, n: &TestNode) -> Ipv6Addr {
    mesh6_addr(mesh6_prefix(&m.ca_pub), n.ip())
}

fn packet6(src: Ipv6Addr, dst: Ipv6Addr, tag: u32) -> Vec<u8> {
    let mut p = vec![0u8; 40 + 24];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&24u16.to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p[40..44].copy_from_slice(&tag.to_be_bytes());
    p
}

fn names6(n: &TestNode) -> Vec<(Ipv6Addr, String)> {
    let six = |(ip, name)| match ip {
        IpAddr::V6(a) => Some((a, name)),
        IpAddr::V4(_) => None,
    };
    n.handle.names().into_iter().filter_map(six).collect()
}

fn both_ways(m: &Mesh, cfg: fn() -> NodeCfg) {
    let (a, b) = (m.node("a", cfg()), m.node("b", cfg()));
    m.wait_peers(&[&a, &b]);
    let (a6, b6) = (addr6(m, &a), addr6(m, &b));
    deliver_eventually(&a.os, &b.os, &packet6(a6, b6, 1), WAIT);
    deliver_eventually(&b.os, &a.os, &packet6(b6, a6, 2), WAIT);
    // IPv4 goes on as before
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 3), WAIT);
    assert_eq!(a.status().ip6, Some(a6));
    assert_eq!(names6(&a), [(a6, "a".to_owned()), (b6, "b".to_owned())]);
}

#[test]
fn ipv6_is_carried_between_the_mesh_addresses() {
    both_ways(&Mesh::new(), NodeCfg::default);
}

#[test]
fn ipv6_is_carried_through_the_relay_too() {
    both_ways(&Mesh::new(), NodeCfg::relay_only);
}

#[test]
fn a_peer_sends_from_its_own_ipv6_address_or_not_at_all() {
    let m = Mesh::new();
    let (a, b) = (
        m.node("a", NodeCfg::default()),
        m.node("b", NodeCfg::default()),
    );
    m.wait_peers(&[&a, &b]);
    let (a6, b6) = (addr6(&m, &a), addr6(&m, &b));
    deliver_eventually(&a.os, &b.os, &packet6(a6, b6, 1), WAIT);
    while b.os.recv_timeout(Duration::from_millis(300)).is_some() {}
    let prefix = mesh6_prefix(&m.ca_pub);
    let other = mesh6_addr(prefix, "10.77.0.200".parse().unwrap());
    for (tag, src) in [(2, other), (3, b6), (4, "2001:db8::1".parse().unwrap())] {
        a.os.inject(&packet6(src, b6, tag));
    }
    // not to an address of another computer's either
    a.os.inject(&packet6(a6, other, 5));
    let last = packet6(a6, b6, 6);
    a.os.inject(&last);
    expect_next(&b.os, &last);
}

#[test]
fn a_computer_with_ipv6_off_is_sent_none() {
    let m = Mesh::new();
    let a = m.node("a", NodeCfg::default());
    let off = NodeCfg {
        no_ipv6: true,
        ..NodeCfg::default()
    };
    let b = m.node("b", off);
    m.wait_peers(&[&a, &b]);
    let (a6, b6) = (addr6(&m, &a), addr6(&m, &b));
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 1), WAIT);
    deliver_eventually(&b.os, &a.os, &packet(b.ip(), a.ip(), 2), WAIT);
    assert!(!try_deliver(
        &a.os,
        &b.os,
        &packet6(a6, b6, 3),
        Duration::from_secs(2)
    ));
    assert_eq!(names6(&a), [(a6, "a".to_owned())]);
    assert_eq!(b.status().ip6, None);
    assert_eq!(names6(&b), []);
}

#[test]
fn an_exit_node_carries_ipv6_once_the_system_says_it_can() {
    let m = Mesh::new();
    let exit = NodeCfg {
        exit: true,
        local_ips6: vec!["2001:db8:1::5".parse().unwrap()],
        ..NodeCfg::default()
    };
    let x = m.node("x", exit);
    let via = NodeCfg {
        exit_node: Some("x".to_owned()),
        ..NodeCfg::default()
    };
    let a = m.node("a", via);
    m.wait_peers(&[&a, &x]);
    let (a6, x6) = (addr6(&m, &a), addr6(&m, &x));
    let far: Ipv6Addr = "2001:db8:9::1".parse().unwrap();
    let neighbour: Ipv6Addr = "2001:db8:1::6".parse().unwrap();
    deliver_eventually(&a.os, &x.os, &packet6(a6, x6, 1), WAIT);
    let out = packet6(a6, far, 2);
    let none = Duration::from_secs(2);
    assert!(!try_deliver(&a.os, &x.os, &out, none));

    x.handle.set_carries6(true);
    deliver_eventually(&a.os, &x.os, &out, WAIT);
    // and back from the internet
    deliver_eventually(&x.os, &a.os, &packet6(far, a6, 3), WAIT);
    // the exit node's neighbours stay out of reach
    assert!(!try_deliver(&a.os, &x.os, &packet6(a6, neighbour, 4), none));

    x.handle.set_carries6(false);
    wait_until("A to stop sending IPv6 to the exit", WAIT, || {
        while x.os.recv_timeout(Duration::from_millis(50)).is_some() {}
        a.os.inject(&out);
        x.os.recv_timeout(Duration::from_millis(300)).is_none()
    });
}

#[test]
fn an_exit_node_is_asked_before_there_is_any_traffic_for_it() {
    let m = Mesh::new();
    let exit = NodeCfg {
        exit: true,
        ..NodeCfg::default()
    };
    let x = m.node("x", exit);
    x.handle.set_carries6(true);
    let via = NodeCfg {
        exit_node: Some("x".to_owned()),
        ..NodeCfg::default()
    };
    let a = m.node("a", via);
    let far: Ipv6Addr = "2001:db8:9::1".parse().unwrap();
    // nothing but IPv6 to the internet: nothing else would call the exit node
    deliver_eventually(&a.os, &x.os, &packet6(addr6(&m, &a), far, 1), WAIT);
}
