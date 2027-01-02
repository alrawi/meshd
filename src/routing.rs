//! Routing and packet filtering decisions, as pure functions.
//!
//! Nothing here touches sockets, time or the OS. Inputs are our own
//! certificate, our configuration and the certificates of known peers; the
//! outputs say where an outbound packet goes and whether an inbound one may
//! pass. DESIGN.md, "Routing", is the specification.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use blake2::digest::consts::U32;
use blake2::{Blake2s, Digest as _};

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
    /// It carries IPv6 to the internet, and we send it some.
    pub ipv6: bool,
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

/// The /48 of the IPv6 addresses inside a mesh: `fd` and 40 bits of a hash of
/// the CA's public key.
pub fn mesh6_prefix(ca_pub: &[u8; 32]) -> [u8; 6] {
    let hash = Blake2s::<U32>::new()
        .chain_update(b"meshd-ula-v1")
        .chain_update(ca_pub)
        .finalize();
    [0xfd, hash[0], hash[1], hash[2], hash[3], hash[4]]
}

/// The IPv6 mesh address that goes with the IPv4 one: the prefix, zeros, and
/// the IPv4 address in the last 32 bits. No certificate names it.
pub fn mesh6_addr(prefix: [u8; 6], ip: Ipv4Addr) -> Ipv6Addr {
    let mut a = [0u8; 16];
    a[..6].copy_from_slice(&prefix);
    a[12..].copy_from_slice(&ip.octets());
    Ipv6Addr::from(a)
}

/// Addresses and length of an IPv6 packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Info {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    /// The whole packet, header included.
    pub len: usize,
}

pub fn parse_ipv6(pkt: &[u8]) -> Option<Ipv6Info> {
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return None;
    }
    let len = 40 + usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    if len > pkt.len() || len > MAX_IP_PACKET {
        return None;
    }
    let addr = |at: usize| <[u8; 16]>::try_from(&pkt[at..at + 16]).map(Ipv6Addr::from);
    Some(Ipv6Info {
        src: addr(8).ok()?,
        dst: addr(24).ok()?,
        len,
    })
}

/// What tells the sender of a packet read from the device, as far as the
/// packet says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sent {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// 6 is TCP, 17 UDP.
    pub proto: u8,
    /// Source and destination port; `None` in all but the first fragment.
    pub ports: Option<(u16, u16)>,
    /// The identification of a fragment; `None` in a packet that is whole.
    pub fragment: Option<u32>,
}

/// The [`Sent`] of a TCP or UDP packet, whole or a fragment. IPv6 extension
/// headers other than the fragment header are not looked past: the system
/// puts none on an ordinary socket's packets.
pub fn sent(pkt: &[u8]) -> Option<Sent> {
    let (src, dst, proto, rest, offset, more, id): (IpAddr, IpAddr, u8, &[u8], u16, bool, u32) =
        match pkt.first()? >> 4 {
            4 => {
                let h = parse_ipv4(pkt)?;
                let ihl = usize::from(pkt[0] & 0x0f) * 4;
                let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
                (
                    h.src.into(),
                    h.dst.into(),
                    pkt[9],
                    &pkt[ihl..h.len],
                    frag & 0x1fff,
                    frag & 0x2000 != 0,
                    u32::from(u16::from_be_bytes([pkt[4], pkt[5]])),
                )
            }
            6 => {
                let h = parse_ipv6(pkt)?;
                let (src, dst) = (h.src.into(), h.dst.into());
                match (pkt[6], pkt.get(40..h.len)?) {
                    (44, f) if f.len() >= 8 => {
                        let frag = u16::from_be_bytes([f[2], f[3]]);
                        let id = u32::from_be_bytes([f[4], f[5], f[6], f[7]]);
                        (src, dst, f[0], &f[8..], frag >> 3, frag & 1 != 0, id)
                    }
                    (next, rest) => (src, dst, next, rest, 0, false, 0),
                }
            }
            _ => return None,
        };
    if !matches!(proto, 6 | 17) {
        return None;
    }
    let ports = match (offset, rest) {
        (0, [a, b, c, d, ..]) => Some((u16::from_be_bytes([*a, *b]), u16::from_be_bytes([*c, *d]))),
        (0, _) => return None,
        _ => None,
    };
    Some(Sent {
        src,
        dst,
        proto,
        ports,
        fragment: (more || offset != 0).then_some(id),
    })
}

/// Everything about *us* that routing depends on.
#[derive(Clone, Debug)]
pub struct Policy {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// The mesh's IPv6 /48; `None`: no IPv6 inside the mesh here.
    pub prefix6: Option<[u8; 6]>,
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
            prefix6: None,
            routes: own.routes.clone(),
            exit: own.exit,
            accept_routes: cfg.accept_routes,
            exit_node: cfg.exit_node.clone(),
            forward: cfg.forward.unwrap_or(grants),
            local_subnets: local_subnets.to_vec(),
        }
    }

    /// Our IPv6 mesh address, if IPv6 is carried here.
    pub fn ip6(&self) -> Option<Ipv6Addr> {
        self.prefix6.map(|p| mesh6_addr(p, self.ip))
    }

    /// The IPv4 mesh address that `ip` goes with, if it is a mesh address.
    pub fn mesh4_of(&self, ip: Ipv6Addr) -> Option<Ipv4Addr> {
        let o = ip.octets();
        let v4 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
        (mesh6_addr(self.prefix6?, v4) == ip && self.mesh_contains(v4)).then_some(v4)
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
    let mut exit_serial = 0;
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
        // Two certificates with the exit node's name: an expired one that is
        // still held, and its successor, which has the higher serial.
        if policy.is_exit(peer) && (t.exit.is_none() || peer.serial > exit_serial) {
            exit_serial = peer.serial;
            t.exit = Some(ExitInfo {
                name: peer.name.clone(),
                ip: peer.ip,
                ipv6: false, // the engine knows what the peer said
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
/// It is the largest for which a relayed DATA packet, with the obfuscation
/// layer around it, still fits one 1472-byte datagram: 104 bytes of headers
/// and tags surround an IP packet that went through the lighthouse.
pub const MAX_IP_PACKET: usize = 1368;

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

/// [`select_outbound`] for IPv6: a mesh address goes to its computer, the
/// internet (global unicast) to `exit`, the exit node that carries IPv6.
pub fn select_outbound6(
    policy: &Policy,
    peer_known: impl Fn(Ipv4Addr) -> bool,
    exit: Option<Ipv4Addr>,
    dst: Ipv6Addr,
) -> Outbound {
    match policy.mesh4_of(dst) {
        Some(ip) if ip == policy.ip => Outbound::Drop(DropReason::ToSelf),
        Some(ip) if peer_known(ip) => Outbound::Peer(ip),
        Some(_) => Outbound::Drop(DropReason::UnknownPeer),
        None => match exit {
            Some(ip) if is_global6(dst) => Outbound::Peer(ip),
            _ => Outbound::Drop(DropReason::NoRoute),
        },
    }
}

/// Global unicast, `2000::/3`.
fn is_global6(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xe000 == 0x2000
}

/// What an exit node never forwards to over IPv6: anything but global
/// unicast, and the /64 of each of its own addresses (`own`), where its
/// neighbours are. Its own addresses themselves are its own services.
pub fn is_exit_forbidden_dst6(ip: Ipv6Addr, own: &[Ipv6Addr]) -> bool {
    let neighbour = own.iter().any(|o| o.segments()[..4] == ip.segments()[..4]);
    !is_global6(ip) || (neighbour && !own.contains(&ip))
}

/// [`check_inbound`] for IPv6. From the sender's mesh address to ours, or
/// through an exit node: from the internet if the sender is the exit node we
/// chose, to the internet if `carry` says that we are one that carries IPv6
/// (it holds our own addresses).
pub fn check_inbound6(
    policy: &Policy,
    peer: &Cert,
    carry: Option<&[Ipv6Addr]>,
    src: Ipv6Addr,
    dst: Ipv6Addr,
) -> std::result::Result<(), DropReason> {
    let ours = Some(dst) == policy.ip6();
    match policy.mesh4_of(src) {
        Some(ip) if ip == peer.ip => {}
        None if ours && policy.is_exit(peer) && is_global6(src) => return Ok(()),
        _ => return Err(DropReason::SourceNotAllowed),
    }
    if ours {
        return Ok(());
    }
    match carry {
        Some(own) if !is_exit_forbidden_dst6(dst, own) => Ok(()),
        _ => Err(DropReason::DestNotAllowed),
    }
}

/// Destinations an exit node never forwards to unless one of its own
/// certified routes covers them: this host and its neighbours (loopback,
/// link-local — which includes cloud metadata services at 169.254.169.254 —
/// 0/8, 240/4), multicast and broadcast, and every private range (RFC 1918
/// and the carrier-grade 100.64/10), which belong to whatever network the
/// exit node itself sits in.
pub fn is_exit_forbidden_dst(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || o[0] == 0
        || o[0] >= 240
        || ip.is_private()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
}

/// Is `dst` inside the certified route (`net`/`prefix`) of a subnet router,
/// and a host address of it? The network and directed-broadcast addresses
/// of a route (when it has more than two addresses) are not hosts.
fn is_host_in_route(net: Ipv4Addr, prefix: u8, dst: Ipv4Addr) -> bool {
    if !net_contains(net, prefix, dst) {
        return false;
    }
    if prefix >= 31 {
        return true;
    }
    let host_mask = u32::MAX >> prefix;
    let host = u32::from(dst) & host_mask;
    host != 0 && host != host_mask
}

/// May a packet from `peer` (authenticated by its session) with these
/// addresses pass?
///
/// Source: the peer's own mesh IP, or an address in one of its certified
/// routes that we accept, or (if it is our chosen exit node) any address
/// outside the mesh network that is not inside a subnet route we accepted
/// from a *different* peer. Destination: our mesh IP, or, when we forward,
/// a host address in our own certified routes, or (if our certificate allows
/// exit) any address outside the mesh network except the ranges in
/// [`is_exit_forbidden_dst`], which only a certified route can expose.
/// `table` holds the routes we accepted.
pub fn check_inbound(
    policy: &Policy,
    table: &RouteTable,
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
        || (policy.is_exit(peer)
            && !policy.mesh_contains(src)
            && !table
                .routes
                .iter()
                .any(|r| r.via != peer.ip && net_contains(r.net, r.prefix, src)));
    if !src_ok {
        return Err(DropReason::SourceNotAllowed);
    }
    let dst_ok = dst == policy.ip
        || (policy.forward
            && !is_special_dst(dst)
            && (policy
                .routes
                .iter()
                .any(|&(n, p)| is_host_in_route(n, p, dst))
                || (policy.exit
                    && !policy.mesh_contains(dst)
                    && !is_exit_forbidden_dst(dst)
                    && !policy.routes.iter().any(|&(n, p)| net_contains(n, p, dst)))));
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

    /// `check_inbound` with the route table built from `peer` alone.
    fn ci(
        pol: &Policy,
        peer: &Cert,
        src: Ipv4Addr,
        dst: Ipv4Addr,
    ) -> std::result::Result<(), DropReason> {
        check_inbound(pol, &build_table(pol, &[peer]), peer, src, dst)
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
    fn ipv6_mesh_addresses() {
        let prefix = mesh6_prefix(&[1; 32]);
        assert_eq!(prefix[0], 0xfd);
        assert_ne!(prefix, mesh6_prefix(&[2; 32]));
        let a = |last| mesh6_addr(prefix, ip(10, 77, 0, last));
        let (own, peer) = (cert("a", 2, &[], false), cert("b", 3, &[], false));
        let mut pol = policy(&own, |_| {}, &[]);
        // off until there is a prefix
        assert_eq!(pol.ip6(), None);
        assert_eq!(pol.mesh4_of(a(3)), None);
        pol.prefix6 = Some(prefix);
        assert_eq!(pol.ip6(), Some(a(2)));
        assert_eq!(pol.mesh4_of(a(3)), Some(ip(10, 77, 0, 3)));
        // outside the IPv4 mesh, or not zero in between
        assert_eq!(pol.mesh4_of(mesh6_addr(prefix, ip(10, 78, 0, 3))), None);
        let mut o = a(3).octets();
        o[8] = 1;
        assert_eq!(pol.mesh4_of(Ipv6Addr::from(o)), None);

        let known = |i| i == peer.ip;
        let out = |dst| select_outbound6(&pol, known, None, dst);
        assert_eq!(out(a(3)), Outbound::Peer(peer.ip));
        assert_eq!(out(a(2)), Outbound::Drop(DropReason::ToSelf));
        assert_eq!(out(a(4)), Outbound::Drop(DropReason::UnknownPeer));
        let far: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(out(far), Outbound::Drop(DropReason::NoRoute));

        let ci = |src, dst| check_inbound6(&pol, &peer, None, src, dst);
        assert_eq!(ci(a(3), a(2)), Ok(()));
        for src in [a(2), a(4), far] {
            assert_eq!(ci(src, a(2)), Err(DropReason::SourceNotAllowed));
        }
        for dst in [a(3), a(4), far] {
            assert_eq!(ci(a(3), dst), Err(DropReason::DestNotAllowed));
        }
    }

    #[test]
    fn ipv6_through_an_exit_node() {
        let prefix = mesh6_prefix(&[1; 32]);
        let a = |last| mesh6_addr(prefix, ip(10, 77, 0, last));
        let six = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        let (client, exit) = (cert("a", 2, &[], false), cert("x", 3, &[], true));
        let far = six("2001:db8:9::1");
        // the client, which chose x
        let mut pol = policy(&client, |c| c.exit_node = Some("x".into()), &[]);
        pol.prefix6 = Some(prefix);
        let out = |e, dst| select_outbound6(&pol, |i| i == exit.ip, e, dst);
        assert_eq!(out(Some(exit.ip), far), Outbound::Peer(exit.ip));
        assert_eq!(out(None, far), Outbound::Drop(DropReason::NoRoute));
        for local in ["fe80::1", "ff02::1", "fd00::1", "::1"] {
            assert_eq!(
                out(Some(exit.ip), six(local)),
                Outbound::Drop(DropReason::NoRoute),
                "{local}"
            );
        }
        let from_exit = |src, dst| check_inbound6(&pol, &exit, None, src, dst);
        assert_eq!(from_exit(far, a(2)), Ok(()));
        assert_eq!(from_exit(a(3), a(2)), Ok(()));
        assert_eq!(from_exit(a(4), a(2)), Err(DropReason::SourceNotAllowed));
        for src in ["fe80::1", "fd00::1", "ff02::1", "::1"] {
            assert_eq!(from_exit(six(src), a(2)), Err(DropReason::SourceNotAllowed));
        }
        assert_eq!(from_exit(far, a(4)), Err(DropReason::SourceNotAllowed));
        // only the exit we chose may bring the internet
        let other = cert("y", 4, &[], true);
        assert_eq!(
            check_inbound6(&pol, &other, None, far, a(2)),
            Err(DropReason::SourceNotAllowed)
        );

        // the exit node
        let mut pol = policy(&exit, |_| {}, &[]);
        pol.prefix6 = Some(prefix);
        let own = [six("2001:db8:1::5"), six("fd12::5")];
        let from = |carry: bool, src, dst| {
            check_inbound6(&pol, &client, carry.then_some(&own[..]), src, dst)
        };
        assert_eq!(from(true, a(2), far), Ok(()));
        assert_eq!(from(true, a(2), own[0]), Ok(()));
        assert_eq!(from(false, a(2), far), Err(DropReason::DestNotAllowed));
        for dst in [
            six("2001:db8:1::6"), // a neighbour
            six("fd12::6"),
            six("fe80::1"),
            six("ff02::1"),
            six("::1"),
            a(4),
        ] {
            assert_eq!(
                from(true, a(2), dst),
                Err(DropReason::DestNotAllowed),
                "{dst}"
            );
        }
        assert_eq!(from(true, far, far), Err(DropReason::SourceNotAllowed));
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
    fn a_name_issued_again_means_the_newer_exit_node() {
        let me = cert("me", 2, &[], false);
        let (old, new) = (cert("gw", 3, &[], true), cert("gw", 4, &[], true));
        let pol = policy(&me, |c| c.exit_node = Some("gw".into()), &[]);
        for peers in [[&old, &new], [&new, &old]] {
            let t = build_table(&pol, &peers);
            assert_eq!(t.exit.map(|e| e.ip), Some(new.ip));
        }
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
                ip: ip(10, 77, 0, 3),
                ipv6: false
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
        assert_eq!(ci(&pol, &a, a.ip, me_ip), Ok(()));
        // another peer's address, our own address, or an outside address
        for spoof in [ip(10, 77, 0, 4), me_ip, ip(8, 8, 8, 8)] {
            assert_eq!(
                ci(&pol, &a, spoof, me_ip),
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
        assert_eq!(ci(&pol, &r, src, me_ip), Ok(()));
        assert_eq!(
            ci(&pol, &r, ip(192, 168, 51, 7), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        let off = policy(&me, |c| c.accept_routes = false, &[]);
        assert_eq!(ci(&off, &r, src, me_ip), Err(DropReason::SourceNotAllowed));
        // a skipped (overlapping) route is not accepted either
        let overlap = policy(&me, |_| {}, &[(ip(192, 168, 50, 0), 24)]);
        assert_eq!(
            ci(&overlap, &r, src, me_ip),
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
        assert_eq!(ci(&pol, &gw, ip(8, 8, 8, 8), me_ip), Ok(()));
        // the exit node may not claim another mesh peer's address
        assert_eq!(
            ci(&pol, &gw, ip(10, 77, 0, 4), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        // a different exit-capable peer is not our exit node
        assert_eq!(
            ci(&pol, &other, ip(8, 8, 8, 8), me_ip),
            Err(DropReason::SourceNotAllowed)
        );
        // no exit configured
        let none = policy(&me, |_| {}, &[]);
        assert_eq!(
            ci(&none, &gw, ip(8, 8, 8, 8), me_ip),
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
        assert_eq!(ci(&pol, &a, a.ip, me_ip), Ok(()));
        assert_eq!(ci(&pol, &a, a.ip, lan), Err(DropReason::DestNotAllowed));
        assert_eq!(
            ci(&pol, &a, a.ip, ip(10, 77, 0, 9)),
            Err(DropReason::DestNotAllowed)
        );

        // subnet router: its routes, not the internet
        let router = cert("me", 2, &[(ip(192, 168, 50, 0), 24)], false);
        let pol = policy(&router, |_| {}, &[]);
        assert_eq!(ci(&pol, &a, a.ip, lan), Ok(()));
        assert_eq!(ci(&pol, &a, a.ip, outside), Err(DropReason::DestNotAllowed));
        // forward = false turns forwarding off even though the cert grants it
        let pol = policy(&router, |c| c.forward = Some(false), &[]);
        assert_eq!(ci(&pol, &a, a.ip, lan), Err(DropReason::DestNotAllowed));
        assert_eq!(ci(&pol, &a, a.ip, me_ip), Ok(()));

        // exit node: anything outside the mesh, but never mesh addresses
        let exit = cert("me", 2, &[], true);
        let pol = policy(&exit, |_| {}, &[]);
        assert_eq!(ci(&pol, &a, a.ip, outside), Ok(()));
        assert_eq!(
            ci(&pol, &a, a.ip, ip(10, 77, 0, 9)),
            Err(DropReason::DestNotAllowed)
        );
        assert_eq!(
            ci(&pol, &a, a.ip, ip(224, 0, 0, 1)),
            Err(DropReason::DestNotAllowed)
        );
        // forward = true cannot grant what the certificate does not
        let pol = policy(&plain, |c| c.forward = Some(true), &[]);
        assert_eq!(ci(&pol, &a, a.ip, outside), Err(DropReason::DestNotAllowed));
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

    // ----- S4: exit node and subnet router tightening -----

    #[test]
    fn exit_node_may_not_source_another_peers_subnet_or_the_mesh() {
        let me = cert("me", 2, &[], false);
        let gw = cert("gw", 3, &[], true);
        let router = cert("r", 4, &[(ip(192, 168, 50, 0), 24)], false);
        let pol = policy(&me, |c| c.exit_node = Some("gw".into()), &[]);
        let table = build_table(&pol, &[&gw, &router]);
        let me_ip = ip(10, 77, 0, 2);
        let from_gw = |src| check_inbound(&pol, &table, &gw, src, me_ip);
        // impersonating a LAN host behind the subnet router
        assert_eq!(
            from_gw(ip(192, 168, 50, 7)),
            Err(DropReason::SourceNotAllowed)
        );
        // the mesh range, as before
        assert_eq!(from_gw(ip(10, 77, 0, 4)), Err(DropReason::SourceNotAllowed));
        // the internet, and a private range nobody routes, stay fine
        assert_eq!(from_gw(ip(8, 8, 8, 8)), Ok(()));
        assert_eq!(from_gw(ip(192, 168, 51, 7)), Ok(()));
        // the router itself still sources its own subnet
        assert_eq!(
            check_inbound(&pol, &table, &router, ip(192, 168, 50, 7), me_ip),
            Ok(())
        );
        // a route the exit node owns itself does not block its own sources
        let gw2 = cert("gw", 3, &[(ip(172, 20, 0, 0), 16)], true);
        let table = build_table(&pol, &[&gw2, &router]);
        assert_eq!(
            check_inbound(&pol, &table, &gw2, ip(172, 20, 1, 1), me_ip),
            Ok(())
        );
        // a route we did not accept (overlaps a local subnet, or
        // accept_routes off) does not count as another peer's route
        let local = policy(
            &me,
            |c| c.exit_node = Some("gw".into()),
            &[(ip(192, 168, 50, 0), 24)],
        );
        let table = build_table(&local, &[&gw, &router]);
        assert!(table.routes.is_empty());
        assert_eq!(
            check_inbound(&local, &table, &gw, ip(192, 168, 50, 7), me_ip),
            Ok(())
        );
    }

    #[test]
    fn exit_node_refuses_local_and_private_destinations() {
        let a = cert("a", 3, &[], false);
        let exit = cert("me", 2, &[], true);
        let pol = policy(&exit, |_| {}, &[]);
        for bad in [
            ip(127, 0, 0, 1),
            ip(127, 255, 255, 254),
            ip(169, 254, 169, 254),
            ip(169, 254, 0, 1),
            ip(0, 1, 2, 3),
            ip(0, 0, 0, 0),
            ip(240, 0, 0, 1),
            ip(255, 255, 255, 254),
            ip(255, 255, 255, 255),
            ip(224, 0, 0, 1),
            ip(239, 255, 255, 250),
            ip(10, 0, 0, 1),
            ip(10, 77, 0, 9),
            ip(172, 16, 0, 1),
            ip(172, 31, 255, 255),
            ip(192, 168, 1, 1),
            ip(100, 64, 0, 1),
            ip(100, 127, 255, 254),
        ] {
            assert_eq!(
                ci(&pol, &a, a.ip, bad),
                Err(DropReason::DestNotAllowed),
                "{bad} must not be forwarded"
            );
        }
        // addresses next to those ranges are ordinary internet
        for good in [
            ip(8, 8, 8, 8),
            ip(1, 1, 1, 1),
            ip(172, 15, 255, 255),
            ip(172, 32, 0, 1),
            ip(100, 63, 255, 255),
            ip(100, 128, 0, 1),
            ip(169, 253, 0, 1),
            ip(169, 255, 0, 1),
            ip(126, 255, 255, 255),
            ip(128, 0, 0, 1),
            ip(223, 255, 255, 255),
        ] {
            assert_eq!(ci(&pol, &a, a.ip, good), Ok(()), "{good} should pass");
        }
    }

    #[test]
    fn exit_node_exposes_a_private_range_only_through_its_own_route() {
        let a = cert("a", 3, &[], false);
        let exit_router = cert("me", 2, &[(ip(192, 168, 60, 0), 24)], true);
        let pol = policy(&exit_router, |_| {}, &[]);
        assert_eq!(ci(&pol, &a, a.ip, ip(192, 168, 60, 7)), Ok(()));
        assert_eq!(
            ci(&pol, &a, a.ip, ip(192, 168, 61, 7)),
            Err(DropReason::DestNotAllowed),
            "another private range is still refused"
        );
        assert_eq!(
            ci(&pol, &a, a.ip, ip(127, 0, 0, 1)),
            Err(DropReason::DestNotAllowed)
        );
        assert_eq!(ci(&pol, &a, a.ip, ip(8, 8, 8, 8)), Ok(()));
        // a route that is not private is just as explicit
        let pub_router = cert("me", 2, &[(ip(203, 0, 113, 0), 24)], true);
        let pol = policy(&pub_router, |_| {}, &[]);
        assert_eq!(ci(&pol, &a, a.ip, ip(203, 0, 113, 9)), Ok(()));
        // ...and its network and broadcast addresses are not hosts
        for edge in [ip(203, 0, 113, 0), ip(203, 0, 113, 255)] {
            assert_eq!(ci(&pol, &a, a.ip, edge), Err(DropReason::DestNotAllowed));
        }
    }

    #[test]
    fn subnet_router_refuses_network_and_broadcast_address_of_its_routes() {
        let a = cert("a", 3, &[], false);
        let router = cert(
            "me",
            2,
            &[
                (ip(192, 168, 50, 0), 24),
                (ip(192, 168, 70, 4), 30),
                (ip(192, 168, 80, 6), 31),
                (ip(192, 168, 90, 9), 32),
                (ip(172, 16, 0, 0), 12),
            ],
            false,
        );
        let pol = policy(&router, |_| {}, &[]);
        let to = |d| ci(&pol, &a, a.ip, d);
        // hosts pass
        for ok in [
            ip(192, 168, 50, 1),
            ip(192, 168, 50, 254),
            ip(192, 168, 70, 5),
            ip(192, 168, 70, 6),
            ip(192, 168, 80, 6),
            ip(192, 168, 80, 7),
            ip(192, 168, 90, 9),
            ip(172, 16, 0, 1),
            ip(172, 17, 3, 3),
            // only the very ends of the /12 are special, not those of its /16s
            ip(172, 16, 255, 255),
            ip(172, 17, 0, 0),
        ] {
            assert_eq!(to(ok), Ok(()), "{ok}");
        }
        // network and directed broadcast addresses (prefix <= 30) do not
        for bad in [
            ip(192, 168, 50, 0),
            ip(192, 168, 50, 255),
            ip(192, 168, 70, 4),
            ip(192, 168, 70, 7),
            ip(172, 16, 0, 0),
            ip(172, 31, 255, 255),
        ] {
            assert_eq!(to(bad), Err(DropReason::DestNotAllowed), "{bad}");
        }
        // outside its routes nothing passes, and our own address still does
        assert_eq!(to(ip(8, 8, 8, 8)), Err(DropReason::DestNotAllowed));
        assert_eq!(ci(&pol, &a, a.ip, ip(10, 77, 0, 2)), Ok(()));
    }
}
