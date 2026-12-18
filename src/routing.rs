//! Routing and packet filtering decisions, as pure functions.
//!
//! Nothing here touches sockets, time or the OS. Inputs are our own
//! certificate, our configuration and the certificates of known peers; the
//! outputs say where an outbound packet goes and whether an inbound one may
//! pass. DESIGN.md, "Routing", is the specification.

use std::net::Ipv4Addr;

use crate::cert::{net_contains, nets_overlap, Cert, Kind};
use crate::config::Config;

/// A subnet route installed via a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteEntry {
    pub net: Ipv4Addr,
    pub prefix: u8,
    /// Mesh IP of the peer that routes it.
    pub via: Ipv4Addr,
    /// Name of that peer.
    pub peer: String,
}

/// The chosen exit node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitInfo {
    pub name: String,
    pub ip: Ipv4Addr,
}

/// A route we refused to install, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkippedRoute {
    pub net: Ipv4Addr,
    pub prefix: u8,
    pub peer: String,
    pub reason: SkipReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    /// Overlaps a subnet of one of our own interfaces.
    LocalOverlap,
    /// Overlaps the mesh network itself.
    MeshOverlap,
}

impl std::fmt::Display for SkipReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SkipReason::LocalOverlap => "overlaps a local interface subnet",
            SkipReason::MeshOverlap => "overlaps the mesh network",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReason {
    /// Not a well-formed IPv4 packet (or larger than the mesh MTU allows).
    Malformed,
    /// Addressed to ourselves; it should never reach the device.
    ToSelf,
    /// Inside the mesh network but no such peer is known.
    UnknownPeer,
    /// No mesh address, accepted route or exit node matches.
    NoRoute,
    /// Inbound: the source address is not one this peer may use.
    SourceNotAllowed,
    /// Inbound: the destination is not one we deliver or forward.
    DestNotAllowed,
}

/// Where an outbound packet goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outbound {
    /// Send to the peer with this mesh IP.
    Peer(Ipv4Addr),
    Drop(DropReason),
}

/// Everything about *us* that routing depends on.
#[derive(Clone, Debug)]
pub struct Policy {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// Routes our own certificate grants us.
    pub routes: Vec<(Ipv4Addr, u8)>,
    pub exit: bool,
    pub accept_routes: bool,
    pub exit_node: Option<String>,
    /// Whether we forward traffic for others.
    pub forward: bool,
    /// Subnets of our own interfaces; peers' routes overlapping them are
    /// skipped.
    pub local_subnets: Vec<(Ipv4Addr, u8)>,
}

impl Policy {
    pub fn new(own: &Cert, cfg: &Config, local_subnets: &[(Ipv4Addr, u8)]) -> Policy {
        let grants = own.exit || !own.routes.is_empty();
        Policy {
            ip: own.ip,
            prefix: own.prefix,
            routes: own.routes.clone(),
            exit: own.exit,
            accept_routes: cfg.accept_routes,
            exit_node: cfg.exit_node.clone(),
            forward: cfg.forward.unwrap_or(grants),
            local_subnets: local_subnets.to_vec(),
        }
    }

    pub fn mesh_contains(&self, ip: Ipv4Addr) -> bool {
        net_contains(self.ip, self.prefix, ip)
    }

    /// Why a peer-advertised route must not be installed, if so.
    pub fn skip_reason(&self, net: Ipv4Addr, prefix: u8) -> Option<SkipReason> {
        if nets_overlap(self.ip, self.prefix, net, prefix) {
            Some(SkipReason::MeshOverlap)
        } else if self
            .local_subnets
            .iter()
            .any(|&(n, p)| nets_overlap(n, p, net, prefix))
        {
            Some(SkipReason::LocalOverlap)
        } else {
            None
        }
    }

    /// Is `peer` the exit node we chose, and does its certificate allow it?
    pub fn is_exit(&self, peer: &Cert) -> bool {
        peer.kind == Kind::Node && peer.exit && self.exit_node.as_deref() == Some(&peer.name)
    }
}

/// Routes and exit node derived from the current peer certificates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteTable {
    /// Accepted routes, most specific first; ties go to the lowest peer IP.
    pub routes: Vec<RouteEntry>,
    pub skipped: Vec<SkippedRoute>,
    pub exit: Option<ExitInfo>,
}

/// Compute the accepted routes and the exit node from peer certificates.
pub fn build_table(policy: &Policy, peers: &[&Cert]) -> RouteTable {
    let mut t = RouteTable::default();
    for peer in peers.iter().filter(|c| c.kind == Kind::Node) {
        if policy.accept_routes {
            for &(net, prefix) in &peer.routes {
                match policy.skip_reason(net, prefix) {
                    None => t.routes.push(RouteEntry {
                        net,
                        prefix,
                        via: peer.ip,
                        peer: peer.name.clone(),
                    }),
                    Some(reason) => t.skipped.push(SkippedRoute {
                        net,
                        prefix,
                        peer: peer.name.clone(),
                        reason,
                    }),
                }
            }
        }
        if policy.is_exit(peer) && t.exit.is_none() {
            t.exit = Some(ExitInfo {
                name: peer.name.clone(),
                ip: peer.ip,
            });
        }
    }
    t.routes.sort_by(|a, b| {
        b.prefix
            .cmp(&a.prefix)
            .then(u32::from(a.net).cmp(&u32::from(b.net)))
            .then(u32::from(a.via).cmp(&u32::from(b.via)))
    });
    t.routes.dedup();
    t.skipped
        .sort_by_key(|s| (u32::from(s.net), s.prefix, s.peer.clone()));
    t
}

/// Header facts of a well-formed IPv4 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Info {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// The packet's own total-length field; bytes beyond it are padding.
    pub len: usize,
}

/// Largest IP packet carried (the mesh MTU is 1300; this leaves headroom).
pub const MAX_IP_PACKET: usize = 1400;

/// Accept only a plausible IPv4 packet: version 4, header at least 20 bytes
/// and fully present, total length covering the header and not beyond the
/// buffer, and no larger than [`MAX_IP_PACKET`].
pub fn parse_ipv4(pkt: &[u8]) -> Option<Ipv4Info> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if ihl < 20 || total < ihl || total > pkt.len() || total > MAX_IP_PACKET {
        return None;
    }
    Some(Ipv4Info {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        len: total,
    })
}

fn is_special_dst(ip: Ipv4Addr) -> bool {
    ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified()
}

/// Choose the next hop for a packet read from the device: destination in the
/// mesh network goes to that peer; otherwise the longest accepted subnet
/// route; otherwise the exit node; otherwise drop. `peer_known` says whether
/// a mesh IP belongs to a known peer.
pub fn select_outbound(
    policy: &Policy,
    table: &RouteTable,
    peer_known: impl Fn(Ipv4Addr) -> bool,
    dst: Ipv4Addr,
) -> Outbound {
    if dst == policy.ip {
        return Outbound::Drop(DropReason::ToSelf);
    }
    if policy.mesh_contains(dst) {
        return if peer_known(dst) {
            Outbound::Peer(dst)
        } else {
            Outbound::Drop(DropReason::UnknownPeer)
        };
    }
    if is_special_dst(dst) {
        return Outbound::Drop(DropReason::NoRoute);
    }
    if let Some(r) = table
        .routes
        .iter()
        .find(|r| net_contains(r.net, r.prefix, dst))
    {
        return Outbound::Peer(r.via);
    }
    match &table.exit {
        Some(e) => Outbound::Peer(e.ip),
        None => Outbound::Drop(DropReason::NoRoute),
    }
}

/// May a packet from `peer` (authenticated by its session) with these
/// addresses pass?
///
/// Source: the peer's own mesh IP, or an address in one of its certified
/// routes that we accept, or (if it is our chosen exit node) any address
/// outside the mesh network. Destination: our mesh IP, or, when we forward,
/// an address in our own certified routes, or any address outside the mesh
/// network if our certificate allows exit.
pub fn check_inbound(
    policy: &Policy,
    peer: &Cert,
    src: Ipv4Addr,
    dst: Ipv4Addr,
) -> std::result::Result<(), DropReason> {
    let src_ok = src == peer.ip
        || (policy.accept_routes
            && peer
                .routes
                .iter()
                .any(|&(n, p)| net_contains(n, p, src) && policy.skip_reason(n, p).is_none()))
        || (policy.is_exit(peer) && !policy.mesh_contains(src));
    if !src_ok {
        return Err(DropReason::SourceNotAllowed);
    }
    let dst_ok = dst == policy.ip
        || (policy.forward
            && !is_special_dst(dst)
            && (policy.routes.iter().any(|&(n, p)| net_contains(n, p, dst))
                || (policy.exit && !policy.mesh_contains(dst))));
    if !dst_ok {
        return Err(DropReason::DestNotAllowed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    fn cert(name: &str, last: u8, routes: &[(Ipv4Addr, u8)], exit: bool) -> Cert {
        Cert {
            version: 1,
            kind: Kind::Node,
            serial: u64::from(last),
            name: name.into(),
            ip: ip(10, 77, 0, last),
            prefix: 24,
            pubkey: [last; 32],
            exit,
            not_before: 0,
            not_after: u64::MAX,
            routes: routes.to_vec(),
            signature: [0; 64],
        }
    }

    fn cfg() -> Config {
        Config::new("h:1", &[1; 32])
    }

    fn policy(own: &Cert, edit: impl FnOnce(&mut Config), local: &[(Ipv4Addr, u8)]) -> Policy {
        let mut c = cfg();
        edit(&mut c);
        Policy::new(own, &c, local)
    }

    fn packet(src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    #[test]
    fn parse_accepts_only_well_formed_ipv4() {
        let p = packet(ip(10, 77, 0, 2), ip(10, 77, 0, 3), 40);
        let i = parse_ipv4(&p).unwrap();
        assert_eq!(
            (i.src, i.dst, i.len),
            (ip(10, 77, 0, 2), ip(10, 77, 0, 3), 40)
        );
        // padding after the total length is ignored but reported
        let mut padded = p.clone();
        padded.extend_from_slice(&[0; 6]);
        assert_eq!(parse_ipv4(&padded).unwrap().len, 40);
        assert!(parse_ipv4(&[]).is_none());
        assert!(parse_ipv4(&p[..19]).is_none());
        let mut v6 = p.clone();
        v6[0] = 0x65;
        assert!(parse_ipv4(&v6).is_none());
        let mut short_ihl = p.clone();
        short_ihl[0] = 0x44;
        assert!(parse_ipv4(&short_ihl).is_none());
        let mut long_ihl = p.clone();
        long_ihl[0] = 0x4f; // header claims 60 bytes
        long_ihl[2..4].copy_from_slice(&50u16.to_be_bytes());
        assert!(parse_ipv4(&long_ihl).is_none());
        let mut lying = p.clone();
        lying[2..4].copy_from_slice(&41u16.to_be_bytes());
        assert!(parse_ipv4(&lying).is_none());
        let big = packet(ip(1, 1, 1, 1), ip(2, 2, 2, 2), MAX_IP_PACKET + 1);
        assert!(parse_ipv4(&big).is_none());
        assert!(parse_ipv4(&packet(ip(1, 1, 1, 1), ip(2, 2, 2, 2), MAX_IP_PACKET)).is_some());
    }

    #[test]
    fn outbound_mesh_destination_goes_to_that_peer() {
        let me = cert("me", 2, &[], false);
        let pol = policy(&me, |_| {}, &[]);
        let t = RouteTable::default();
        let known = |i: Ipv4Addr| i == ip(10, 77, 0, 3);
        assert_eq!(
            select_outbound(&pol, &t, known, ip(10, 77, 0, 3)),
            Outbound::Peer(ip(10, 77, 0, 3))
        );
        assert_eq!(
            select_outbound(&pol, &t, known, ip(10, 77, 0, 9)),
            Outbound::Drop(DropReason::UnknownPeer)
        );
        assert_eq!(
            select_outbound(&pol, &t, known, ip(10, 77, 0, 2)),
            Outbound::Drop(DropReason::ToSelf)
        );
        // the broadcast address of the mesh is not a peer
        assert_eq!(
            select_outbound(&pol, &t, known, ip(10, 77, 0, 255)),
            Outbound::Drop(DropReason::UnknownPeer)
        );
        assert_eq!(
            select_outbound(&pol, &t, known, ip(8, 8, 8, 8)),
            Outbound::Drop(DropReason::NoRoute)
        );
    }

    #[test]
    fn longest_prefix_wins_and_ties_go_to_lowest_peer() {
        let me = cert("me", 2, &[], false);
        let wide = cert("wide", 5, &[(ip(192, 168, 0, 0), 16)], false);
        let narrow = cert("narrow", 4, &[(ip(192, 168, 50, 0), 24)], false);
        let dup = cert("dup", 3, &[(ip(192, 168, 50, 0), 24)], false);
        let pol = policy(&me, |_| {}, &[]);
        let t = build_table(&pol, &[&wide, &narrow, &dup]);
        let known = |_| true;
        assert_eq!(
            select_outbound(&pol, &t, known, ip(192, 168, 50, 7)),
            Outbound::Peer(ip(10, 77, 0, 3)),
            "/24 beats /16, lowest peer IP breaks the tie"
        );
        assert_eq!(
            select_outbound(&pol, &t, known, ip(192, 168, 9, 9)),
            Outbound::Peer(ip(10, 77, 0, 5))
        );
        assert_eq!(
            select_outbound(&pol, &t, known, ip(172, 16, 0, 1)),
            Outbound::Drop(DropReason::NoRoute)
        );
        assert_eq!(t.routes.len(), 3);
    }

    #[test]
    fn accept_routes_false_installs_nothing() {
        let me = cert("me", 2, &[], false);
        let r = cert("r", 3, &[(ip(192, 168, 50, 0), 24)], false);
        let pol = policy(&me, |c| c.accept_routes = false, &[]);
        let t = build_table(&pol, &[&r]);
        assert!(t.routes.is_empty());
        assert_eq!(
            select_outbound(&pol, &t, |_| true, ip(192, 168, 50, 7)),
            Outbound::Drop(DropReason::NoRoute)
        );
    }

    #[test]
    fn overlapping_routes_are_skipped_with_a_reason() {
        let me = cert("me", 2, &[], false);
        let r = cert(
            "r",
            3,
            &[
                (ip(192, 168, 50, 0), 24),
                (ip(10, 0, 0, 0), 8),
                (ip(172, 16, 0, 0), 12),
            ],
            false,
        );
        let pol = policy(&me, |_| {}, &[(ip(192, 168, 50, 0), 24)]);
        let t = build_table(&pol, &[&r]);
        // local /24 overlaps the first; 10/8 contains the mesh network
        let kept: Vec<_> = t.routes.iter().map(|r| (r.net, r.prefix)).collect();
        assert_eq!(kept, vec![(ip(172, 16, 0, 0), 12)]);
        assert_eq!(t.skipped.len(), 2);
        assert!(t
            .skipped
            .iter()
            .any(|s| s.net == ip(192, 168, 50, 0) && s.reason == SkipReason::LocalOverlap));
        assert!(t
            .skipped
            .iter()
            .any(|s| s.net == ip(10, 0, 0, 0) && s.reason == SkipReason::MeshOverlap));
        // a local /16 that contains the route also overlaps it
        let pol = policy(&me, |_| {}, &[(ip(172, 16, 0, 0), 16)]);
        let kept: Vec<_> = build_table(&pol, &[&r])
            .routes
            .iter()
            .map(|r| (r.net, r.prefix))
            .collect();
        assert_eq!(kept, vec![(ip(192, 168, 50, 0), 24)]);
    }

    #[test]
    fn exit_node_resolution_by_name() {
        let me = cert("me", 2, &[], false);
        let exit = cert("gw", 3, &[], true);
        let notexit = cert("plain", 4, &[], false);
        let pol = policy(&me, |c| c.exit_node = Some("gw".into()), &[]);
        let t = build_table(&pol, &[&notexit, &exit]);
        assert_eq!(
            t.exit,
            Some(ExitInfo {
                name: "gw".into(),
                ip: ip(10, 77, 0, 3)
            })
        );
        assert_eq!(
            select_outbound(&pol, &t, |_| true, ip(8, 8, 8, 8)),
            Outbound::Peer(ip(10, 77, 0, 3))
        );
        // mesh and routes still win over the exit node
        assert_eq!(
            select_outbound(&pol, &t, |_| true, ip(10, 77, 0, 4)),
            Outbound::Peer(ip(10, 77, 0, 4))
        );
        // named peer without the exit flag in its certificate: no exit
        let pol = policy(&me, |c| c.exit_node = Some("plain".into()), &[]);
        let t = build_table(&pol, &[&notexit, &exit]);
        assert_eq!(t.exit, None);
        assert_eq!(
            select_outbound(&pol, &t, |_| true, ip(8, 8, 8, 8)),
            Outbound::Drop(DropReason::NoRoute)
        );
        // unknown name
        let pol = policy(&me, |c| c.exit_node = Some("nobody".into()), &[]);
        assert_eq!(build_table(&pol, &[&exit]).exit, None);
        // no exit configured: the exit-capable peer is not used
        let pol = policy(&me, |_| {}, &[]);
        assert_eq!(build_table(&pol, &[&exit]).exit, None);
    }

    #[test]
    fn multicast_and_broadcast_are_never_routed() {
        let me = cert("me", 2, &[], false);
        let exit = cert("gw", 3, &[], true);
        let pol = policy(&me, |c| c.exit_node = Some("gw".into()), &[]);
        let t = build_table(&pol, &[&exit]);
        for d in [ip(224, 0, 0, 251), ip(255, 255, 255, 255), ip(0, 0, 0, 0)] {
            assert_eq!(
                select_outbound(&pol, &t, |_| true, d),
                Outbound::Drop(DropReason::NoRoute)
            );
        }
    }

    #[test]
    fn inbound_source_must_belong_to_the_peer() {
        let me = cert("me", 2, &[], false);
        let a = cert("a", 3, &[], false);
        let pol = policy(&me, |_| {}, &[]);
        let me_ip = ip(10, 77, 0, 2);
        assert_eq!(check_inbound(&pol, &a, a.ip, me_ip), Ok(()));
        // another peer's address, our own address, or an outside address
        for spoof in [ip(10, 77, 0, 4), me_ip, ip(8, 8, 8, 8)] {
            assert_eq!(
                check_inbound(&pol, &a, spoof, me_ip),
                Err(DropReason::SourceNotAllowed)
            );
        }
    }

    #[test]
    fn inbound_source_in_certified_routes_needs_accept_routes() {
        let me = cert("me", 2, &[], false);
        let r = cert("r", 3, &[(ip(192, 168, 50, 0), 24)], false);
        let src = ip(192, 168, 50, 7);
        let me_ip = ip(10, 77, 0, 2);
        let pol = policy(&me, |_| {}, &[]);
        assert_eq!(check_inbound(&pol, &r, src, me_ip), Ok(()));
        assert_eq!(
            check_inbound(&pol, &r, ip(192, 168, 51, 7), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        let off = policy(&me, |c| c.accept_routes = false, &[]);
        assert_eq!(
            check_inbound(&off, &r, src, me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        // a skipped (overlapping) route is not accepted either
        let overlap = policy(&me, |_| {}, &[(ip(192, 168, 50, 0), 24)]);
        assert_eq!(
            check_inbound(&overlap, &r, src, me_ip),
            Err(DropReason::SourceNotAllowed)
        );
    }

    #[test]
    fn inbound_from_exit_node_allows_outside_sources_only() {
        let me = cert("me", 2, &[], false);
        let gw = cert("gw", 3, &[], true);
        let other = cert("o", 4, &[], true);
        let me_ip = ip(10, 77, 0, 2);
        let pol = policy(&me, |c| c.exit_node = Some("gw".into()), &[]);
        assert_eq!(check_inbound(&pol, &gw, ip(8, 8, 8, 8), me_ip), Ok(()));
        // the exit node may not claim another mesh peer's address
        assert_eq!(
            check_inbound(&pol, &gw, ip(10, 77, 0, 4), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        // a different exit-capable peer is not our exit node
        assert_eq!(
            check_inbound(&pol, &other, ip(8, 8, 8, 8), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        // no exit configured
        let none = policy(&me, |_| {}, &[]);
        assert_eq!(
            check_inbound(&none, &gw, ip(8, 8, 8, 8), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
    }

    #[test]
    fn inbound_destination_rules() {
        let a = cert("a", 3, &[], false);
        let me_ip = ip(10, 77, 0, 2);
        let outside = ip(8, 8, 8, 8);
        let lan = ip(192, 168, 50, 7);

        // plain node: only itself
        let plain = cert("me", 2, &[], false);
        let pol = policy(&plain, |_| {}, &[]);
        assert_eq!(check_inbound(&pol, &a, a.ip, me_ip), Ok(()));
        assert_eq!(
            check_inbound(&pol, &a, a.ip, lan),
            Err(DropReason::DestNotAllowed)
        );
        assert_eq!(
            check_inbound(&pol, &a, a.ip, ip(10, 77, 0, 9)),
            Err(DropReason::DestNotAllowed)
        );

        // subnet router: its routes, not the internet
        let router = cert("me", 2, &[(ip(192, 168, 50, 0), 24)], false);
        let pol = policy(&router, |_| {}, &[]);
        assert_eq!(check_inbound(&pol, &a, a.ip, lan), Ok(()));
        assert_eq!(
            check_inbound(&pol, &a, a.ip, outside),
            Err(DropReason::DestNotAllowed)
        );
        // forward = false turns forwarding off even though the cert grants it
        let pol = policy(&router, |c| c.forward = Some(false), &[]);
        assert_eq!(
            check_inbound(&pol, &a, a.ip, lan),
            Err(DropReason::DestNotAllowed)
        );
        assert_eq!(check_inbound(&pol, &a, a.ip, me_ip), Ok(()));

        // exit node: anything outside the mesh, but never mesh addresses
        let exit = cert("me", 2, &[], true);
        let pol = policy(&exit, |_| {}, &[]);
        assert_eq!(check_inbound(&pol, &a, a.ip, outside), Ok(()));
        assert_eq!(
            check_inbound(&pol, &a, a.ip, ip(10, 77, 0, 9)),
            Err(DropReason::DestNotAllowed)
        );
        assert_eq!(
            check_inbound(&pol, &a, a.ip, ip(224, 0, 0, 1)),
            Err(DropReason::DestNotAllowed)
        );
        // forward = true cannot grant what the certificate does not
        let pol = policy(&plain, |c| c.forward = Some(true), &[]);
        assert_eq!(
            check_inbound(&pol, &a, a.ip, outside),
            Err(DropReason::DestNotAllowed)
        );
    }

    #[test]
    fn forward_defaults_follow_the_certificate() {
        let plain = cert("me", 2, &[], false);
        assert!(!policy(&plain, |_| {}, &[]).forward);
        let router = cert("me", 2, &[(ip(192, 168, 50, 0), 24)], false);
        assert!(policy(&router, |_| {}, &[]).forward);
        let exit = cert("me", 2, &[], true);
        assert!(policy(&exit, |_| {}, &[]).forward);
        assert!(!policy(&exit, |c| c.forward = Some(false), &[]).forward);
    }
}
