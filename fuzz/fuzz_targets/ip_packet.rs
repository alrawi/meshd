#![no_main]
//! A packet from the mesh or from the machine, before it is routed: both
//! families, and what an IPv6 one from a peer may be.
use std::net::Ipv6Addr;
use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use meshd::cert::{Cert, Kind};
use meshd::config::Config;
use meshd::routing::{self, Policy};
use meshd_fuzz::bounded;

fn cert(last: u8, exit: bool) -> Cert {
    Cert {
        version: 1,
        kind: Kind::Node,
        serial: u64::from(last),
        name: format!("n{last}"),
        ip: [10, 77, 0, last].into(),
        prefix: 24,
        pubkey: [last; 32],
        exit,
        not_before: 0,
        not_after: u64::MAX,
        routes: Vec::new(),
        signature: [0; 64],
    }
}

/// A client of the exit node `n3`, the exit node itself, their certificates.
static MESH: LazyLock<(Policy, Policy, Cert, Cert)> = LazyLock::new(|| {
    let (client, exit) = (cert(2, false), cert(3, true));
    let mut cfg = Config::new("h:1", &[1; 32]);
    let mut at_exit = Policy::new(&exit, &cfg, &[]);
    cfg.exit_node = Some("n3".to_owned());
    let mut at_client = Policy::new(&client, &cfg, &[]);
    let prefix = Some(routing::mesh6_prefix(&[1; 32]));
    (at_client.prefix6, at_exit.prefix6) = (prefix, prefix);
    (at_client, at_exit, client, exit)
});

fn global(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xe000 == 0x2000
}

fuzz_target!(|data: &[u8]| {
    let _ = bounded(256, || routing::parse_ipv4(data));
    let Some(p) = bounded(256, || routing::parse_ipv6(data)) else {
        return;
    };
    assert!(p.len >= 40 && p.len <= data.len());
    let (at_client, at_exit, client, exit) = &*MESH;
    let own: [Ipv6Addr; 1] = ["2001:db8:1::5".parse().expect("an address")];
    let (a, x) = (at_client.ip6().expect("on"), at_exit.ip6().expect("on"));

    // at the client, from its exit node: to itself only, and from the exit
    // node or the internet
    if routing::check_inbound6(at_client, exit, None, p.src, p.dst).is_ok() {
        assert!(p.dst == a && (p.src == x || global(p.src)));
    }
    // at the exit node, from the client: only from the client's own address,
    // to the exit node or, if it carries IPv6, to the internet
    for carry in [None, Some(&own[..])] {
        if routing::check_inbound6(at_exit, client, carry, p.src, p.dst).is_ok() {
            assert!(p.src == a);
            assert!(p.dst == x || (carry.is_some() && global(p.dst)));
        }
    }
    // from the machine: only the internet and the mesh go to anybody
    let known = |ip| ip == exit.ip;
    let to = routing::select_outbound6(at_client, known, Some(exit.ip), p.dst);
    if let routing::Outbound::Peer(ip) = to {
        assert!(ip == exit.ip && (p.dst == x || global(p.dst)));
    }
});
