//! Which underlay addresses a node or the lighthouse will accept as the
//! endpoint of another node.
//!
//! Endpoints arrive from nodes (REGISTER) and are passed on by the lighthouse
//! (PEER). A hostile mesh node controls what it registers, so every address
//! that could make another machine send handshakes to, or add host routes
//! for, something that is not that node's real public address is refused on
//! both sides.

use std::net::{Ipv4Addr, SocketAddrV4};

use crate::cert::net_contains;

/// Is `ip` an address that can never be a peer's underlay address?
///
/// Refused: 0/8 (including the unspecified address), loopback (unless the
/// test-only switch allows it), link-local 169.254/16, multicast 224/4 and
/// 240/4 (which includes the broadcast address).
pub fn is_unusable_underlay_ip(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = ip.octets();
    o[0] == 0
        || (ip.is_loopback() && !allow_loopback)
        || ip.is_link_local()
        || ip.is_multicast()
        || o[0] >= 240
}

/// May `e` be used as a peer's endpoint?
///
/// On top of [`is_unusable_underlay_ip`]: port 0, anything inside the mesh
/// network `mesh` (address, prefix) and the lighthouse's own address(es) are
/// refused. `allow_loopback` exists for the in-process tests, which run every
/// daemon on 127.0.0.1; it is a field of the daemon options and is never read
/// from a configuration file or the command line.
pub fn endpoint_allowed(
    e: &SocketAddrV4,
    mesh: (Ipv4Addr, u8),
    lighthouse: &[Ipv4Addr],
    allow_loopback: bool,
) -> bool {
    let ip = *e.ip();
    e.port() != 0
        && !is_unusable_underlay_ip(ip, allow_loopback)
        && !net_contains(mesh.0, mesh.1, ip)
        && !lighthouse.contains(&ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESH: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 77, 0, 1), 24);
    const LH: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

    fn ep(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn ok(s: &str) -> bool {
        endpoint_allowed(&ep(s), MESH, &[LH], false)
    }

    #[test]
    fn public_and_private_underlay_addresses_pass() {
        for good in [
            "8.8.8.8:53",
            "203.0.113.9:51820",
            "192.168.1.5:4000",
            "172.16.4.4:1",
            "10.0.0.7:65535",
            "10.78.0.1:4000", // next to the mesh network, not in it
            "100.64.0.1:9",
        ] {
            assert!(ok(good), "{good}");
        }
    }

    #[test]
    fn every_special_class_is_refused() {
        for bad in [
            "8.8.8.8:0",          // port 0
            "0.0.0.0:7",          // unspecified
            "0.1.2.3:7",          // 0/8
            "127.0.0.1:7",        // loopback
            "127.9.9.9:7",        // all of 127/8
            "169.254.169.254:80", // link-local, the cloud metadata address
            "169.254.0.1:80",
            "224.0.0.1:7", // multicast
            "239.255.255.250:1900",
            "240.0.0.1:7",       // 240/4
            "255.255.255.255:7", // broadcast
            "10.77.0.2:9",       // inside the mesh network
            "10.77.0.255:9",
            "203.0.113.1:51820", // the lighthouse itself...
            "203.0.113.1:22",    // ...on any port
        ] {
            assert!(!ok(bad), "{bad}");
        }
    }

    #[test]
    fn the_test_switch_allows_only_loopback() {
        let allow = |s: &str| endpoint_allowed(&ep(s), MESH, &[LH], true);
        assert!(allow("127.0.0.1:4000"));
        for still_bad in [
            "0.0.0.0:7",
            "169.254.1.1:7",
            "224.0.0.1:7",
            "240.0.0.1:7",
            "10.77.0.2:9",
            "203.0.113.1:22",
            "127.0.0.1:0",
        ] {
            assert!(!allow(still_bad), "{still_bad}");
        }
    }
}
