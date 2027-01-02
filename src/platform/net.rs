//! Pure helpers: netmask arithmetic, default-gateway parsers for `ip` and
//! `netstat`, and the choice of which interface addresses count as "local".
//! Nothing here touches the OS, so everything is unit tested on any platform.

use std::net::Ipv4Addr;

use crate::cert::net_contains;

/// The netmask for a prefix length (values above 32 count as 32).
pub fn prefix_to_netmask(prefix: u8) -> Ipv4Addr {
    let p = u32::from(prefix.min(32));
    Ipv4Addr::from(if p == 0 { 0 } else { u32::MAX << (32 - p) })
}

/// The prefix length of a netmask, or `None` if its ones are not contiguous
/// from the top (`255.0.255.0`).
pub fn netmask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let m = u32::from(mask);
    let ones = m.leading_ones();
    // contiguous iff nothing but zeros follows the leading ones
    if ones == 32 || m << ones == 0 {
        Some(ones as u8)
    } else {
        None
    }
}

/// `ip` with the host bits cleared.
pub fn network_of(ip: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(ip) & u32::from(prefix_to_netmask(prefix)))
}

/// Is `ip` inside one of the `(network, prefix)` subnets?
pub fn in_any_subnet(subnets: &[(Ipv4Addr, u8)], ip: Ipv4Addr) -> bool {
    subnets
        .iter()
        .any(|&(net, p)| network_of(ip, p) == network_of(net, p))
}

/// Where the machine's real default route leads.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gateway {
    /// The next hop; `None` for a route that is simply "out of this
    /// interface" (a point-to-point link, or macOS `gateway: link#N`).
    pub ip: Option<Ipv4Addr>,
    pub iface: String,
}

impl std::fmt::Display for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.ip {
            Some(ip) => write!(f, "{ip} dev {}", self.iface),
            None => write!(f, "dev {}", self.iface),
        }
    }
}

/// Parse the output of `ip -4 route show default`.
///
/// Several default routes: the lowest metric wins (a missing metric is 0),
/// the first listed among equals. Routes out of `exclude` (our own interface)
/// and routes marked `linkdown` are ignored, as is a next hop that is not an
/// IPv4 address. `nexthop` lines of a multipath default count as candidates
/// with the metric of their `default` line.
pub fn parse_linux_default(text: &str, exclude: &str) -> Option<Gateway> {
    let mut best: Option<(u32, Gateway)> = None;
    let mut consider = |metric: u32, gw: Gateway| {
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, gw));
        }
    };
    let mut multipath_metric: Option<u32> = None;
    for line in text.lines() {
        let tok: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = tok.first() else {
            continue;
        };
        let is_default = first == "default";
        let is_nexthop = first == "nexthop";
        if !is_default && !is_nexthop {
            continue;
        }
        if is_default {
            multipath_metric = None;
        }
        let field = |key: &str| {
            tok.iter()
                .position(|t| *t == key)
                .and_then(|i| tok.get(i + 1).copied())
        };
        let metric = if is_nexthop {
            multipath_metric.unwrap_or(0)
        } else {
            field("metric").and_then(|m| m.parse().ok()).unwrap_or(0)
        };
        if is_default {
            multipath_metric = Some(metric);
        }
        if tok.contains(&"linkdown") {
            continue;
        }
        let ip = match field("via") {
            None => None,
            Some(v) => match v.parse::<Ipv4Addr>() {
                Ok(ip) => Some(ip),
                Err(_) => continue,
            },
        };
        let Some(dev) = field("dev") else {
            continue; // a multipath header line carries no device
        };
        if dev == exclude {
            continue;
        }
        consider(
            metric,
            Gateway {
                ip,
                iface: dev.to_owned(),
            },
        );
    }
    best.map(|(_, g)| g)
}

/// One IPv4 default route of the macOS routing table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacDefault {
    /// A next hop that is not an IPv4 address (`link#14`, a MAC address, an
    /// interface name) is `None`.
    pub route: Gateway,
    /// Interface-scoped (flag `I`): consulted only for sockets bound to the
    /// interface. The one without the flag is the machine's default route.
    pub scoped: bool,
    /// Flag `1` (`route add -proto1`): how meshd marks the one it adds.
    pub proto1: bool,
}

/// The `default` lines of `netstat -rn -f inet` (`Destination Gateway Flags
/// Netif [Expire]`).
///
/// `route -n get default` is no use here: with a scoped default in the table
/// it answers with that one, whatever has become of the real default route.
pub fn parse_macos_defaults(text: &str) -> Vec<MacDefault> {
    text.lines()
        .filter_map(|line| {
            let mut w = line.split_whitespace();
            if w.next() != Some("default") {
                return None;
            }
            let (gateway, flags, iface) = (w.next()?, w.next()?, w.next()?);
            Some(MacDefault {
                route: Gateway {
                    ip: gateway.parse().ok(),
                    iface: iface.to_owned(),
                },
                scoped: flags.contains('I'),
                proto1: flags.contains('1'),
            })
        })
        .collect()
}

/// An unscoped route of `netstat -rn -f inet` other than a default one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacRoute {
    pub net: Ipv4Addr,
    pub prefix: u8,
    pub iface: String,
}

/// `a[.b[.c[.d]]][/len]`. `netstat` drops trailing zero octets, and the
/// length too where it is the one the number of octets says: `4` is
/// `4.0.0.0/8`, `150.1` is `150.1.0.0/16`, four octets alone are a host.
fn macos_destination(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l.parse::<u8>().ok().filter(|l| *l <= 32)?)),
        None => (s, None),
    };
    let mut octets = [0u8; 4];
    let mut n = 0;
    for part in addr.split('.') {
        *octets.get_mut(n)? = part.parse().ok()?;
        n += 1;
    }
    Some((Ipv4Addr::from(octets), len.unwrap_or(8 * n as u8)))
}

/// The routes that decide where an unbound socket's packets go: not the
/// scoped ones (`I`), and not the entries the kernel clones for single hosts
/// (`W`).
pub fn parse_macos_routes(text: &str) -> Vec<MacRoute> {
    text.lines()
        .filter_map(|line| {
            let mut w = line.split_whitespace();
            let (net, prefix) = macos_destination(w.next()?)?;
            let (_gateway, flags, iface) = (w.next()?, w.next()?, w.next()?);
            (!flags.contains(['I', 'W'])).then(|| MacRoute {
                net,
                prefix,
                iface: iface.to_owned(),
            })
        })
        .collect()
}

/// The machine's default route: the first unscoped one that does not leave
/// through `exclude` (our own interface).
pub fn macos_primary(defaults: &[MacDefault], exclude: &str) -> Option<Gateway> {
    defaults
        .iter()
        .find(|d| !d.scoped && d.route.iface != exclude)
        .map(|d| d.route.clone())
}

/// The interface to bind IPv6 sockets to, from the `default` lines of
/// `netstat -rn -f inet6`: the one IPv4 leaves by (`v4`) if it has such a
/// line too, else the first unscoped one, else the first. A tunnel (`utun`:
/// the system's own and other VPNs' have link-local default routes) and our
/// own interface are never it.
pub fn macos_ipv6_interface(
    defaults: &[MacDefault],
    v4: Option<&str>,
    exclude: &str,
) -> Option<String> {
    let usable = || {
        defaults
            .iter()
            .filter(|d| d.route.iface != exclude && !d.route.iface.starts_with("utun"))
    };
    usable()
        .find(|d| Some(d.route.iface.as_str()) == v4)
        .or_else(|| usable().find(|d| !d.scoped))
        .or_else(|| usable().next())
        .map(|d| d.route.iface.clone())
}

/// One IPv4 address of one interface, as `getifaddrs` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfEntry {
    pub name: String,
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub up: bool,
    pub loopback: bool,
}

/// What the engine wants to know about this machine's networks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalNets {
    /// Interface addresses, sorted and unique.
    pub ips: Vec<Ipv4Addr>,
    /// `(network, prefix)` of each of them, sorted and unique.
    pub subnets: Vec<(Ipv4Addr, u8)>,
}

/// The addresses and subnets of up, non-loopback interfaces, leaving out the
/// mesh interface itself. Entries with a non-contiguous or empty netmask
/// give an address but no subnet. Sorted so that two snapshots compare equal
/// exactly when nothing changed.
pub fn local_nets(entries: &[IfEntry], exclude: &str) -> LocalNets {
    let mut out = LocalNets::default();
    for e in entries {
        if !e.up || e.loopback || e.name == exclude || e.ip.is_unspecified() {
            continue;
        }
        out.ips.push(e.ip);
        match netmask_to_prefix(e.mask) {
            Some(p) if p > 0 => out.subnets.push((network_of(e.ip, p), p)),
            _ => {}
        }
    }
    out.ips.sort();
    out.ips.dedup();
    out.subnets.sort();
    out.subnets.dedup();
    out
}

/// What `stealth` keeps its measurements by: the subnet and next hop of the
/// default route, so that a bridge or a VPN that appears beside it changes
/// nothing. Empty for a route without a next hop.
pub fn default_network(gateway: &Gateway, subnets: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
    let Some(hop) = gateway.ip else {
        return Vec::new();
    };
    let on = subnets.iter().filter(|(a, p)| net_contains(*a, *p, hop));
    on.copied().chain([(hop, 32)]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn netmask_conversions() {
        assert_eq!(prefix_to_netmask(0), ip("0.0.0.0"));
        assert_eq!(prefix_to_netmask(1), ip("128.0.0.0"));
        assert_eq!(prefix_to_netmask(24), ip("255.255.255.0"));
        assert_eq!(prefix_to_netmask(25), ip("255.255.255.128"));
        assert_eq!(prefix_to_netmask(32), ip("255.255.255.255"));
        assert_eq!(prefix_to_netmask(40), ip("255.255.255.255"));
        for p in 0..=32u8 {
            assert_eq!(netmask_to_prefix(prefix_to_netmask(p)), Some(p), "{p}");
        }
        assert_eq!(netmask_to_prefix(ip("255.0.255.0")), None);
        assert_eq!(netmask_to_prefix(ip("0.255.255.255")), None);
        assert_eq!(netmask_to_prefix(ip("255.255.255.253")), None);
    }

    #[test]
    fn network_and_membership() {
        assert_eq!(network_of(ip("192.168.50.77"), 24), ip("192.168.50.0"));
        assert_eq!(network_of(ip("10.1.2.3"), 0), ip("0.0.0.0"));
        assert_eq!(network_of(ip("10.1.2.3"), 32), ip("10.1.2.3"));
        let subs = [(ip("192.168.1.0"), 24), (ip("10.0.0.0"), 8)];
        assert!(in_any_subnet(&subs, ip("192.168.1.200")));
        assert!(in_any_subnet(&subs, ip("10.9.9.9")));
        assert!(!in_any_subnet(&subs, ip("192.168.2.1")));
        assert!(!in_any_subnet(&[], ip("1.1.1.1")));
    }

    #[test]
    fn linux_default_typical() {
        let out = "default via 192.168.1.1 dev eth0 proto dhcp src 192.168.1.50 metric 100\n";
        assert_eq!(
            parse_linux_default(out, "mesh0"),
            Some(Gateway {
                ip: Some(ip("192.168.1.1")),
                iface: "eth0".into()
            })
        );
    }

    #[test]
    fn linux_default_none() {
        assert_eq!(parse_linux_default("", "mesh0"), None);
        assert_eq!(parse_linux_default("\n\n", "mesh0"), None);
        // `ip route show default` with other routes in the text only
        let out = "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.2\n";
        assert_eq!(parse_linux_default(out, "mesh0"), None);
    }

    #[test]
    fn linux_default_multiple_lowest_metric_wins() {
        let out = "default via 10.0.0.1 dev eth1 metric 200\n\
                   default via 192.168.1.1 dev eth0 proto dhcp metric 100\n\
                   default via 172.16.0.1 dev wlan0 metric 600\n";
        let g = parse_linux_default(out, "mesh0").unwrap();
        assert_eq!(g.iface, "eth0");
        assert_eq!(g.ip, Some(ip("192.168.1.1")));
        // a missing metric is 0 and beats any explicit one
        let out = "default via 10.0.0.1 dev eth1 metric 5\ndefault via 10.9.9.1 dev eth2\n";
        assert_eq!(parse_linux_default(out, "mesh0").unwrap().iface, "eth2");
        // equal metrics: the first listed
        let out =
            "default via 10.0.0.1 dev eth1 metric 5\ndefault via 10.9.9.1 dev eth2 metric 5\n";
        assert_eq!(parse_linux_default(out, "mesh0").unwrap().iface, "eth1");
    }

    #[test]
    fn linux_default_dev_without_via() {
        let out = "default dev ppp0 scope link\n";
        assert_eq!(
            parse_linux_default(out, "mesh0"),
            Some(Gateway {
                ip: None,
                iface: "ppp0".into()
            })
        );
        // but a real gateway at a worse metric loses to it only on metric
        let out = "default via 192.168.1.1 dev eth0 metric 100\ndefault dev ppp0 scope link\n";
        assert_eq!(parse_linux_default(out, "mesh0").unwrap().iface, "ppp0");
    }

    #[test]
    fn linux_default_skips_own_interface_and_dead_links() {
        let out = "default dev mesh0 scope link\n\
                   default via 192.168.1.1 dev eth0 metric 100 linkdown\n\
                   default via 10.0.0.1 dev eth1 metric 900\n";
        let g = parse_linux_default(out, "mesh0").unwrap();
        assert_eq!(g.iface, "eth1");
        assert_eq!(
            parse_linux_default("default dev mesh0 scope link\n", "mesh0"),
            None
        );
    }

    #[test]
    fn linux_default_ignores_non_ipv4_next_hops() {
        let out = "default via inet6 fe80::1 dev eth0\ndefault via 10.0.0.1 dev eth1 metric 50\n";
        assert_eq!(parse_linux_default(out, "mesh0").unwrap().iface, "eth1");
        assert_eq!(
            parse_linux_default("default via inet6 fe80::1 dev eth0\n", "mesh0"),
            None
        );
    }

    #[test]
    fn linux_default_multipath() {
        let out = "default metric 100 \n\
                   \tnexthop via 10.0.0.1 dev eth0 weight 1\n\
                   \tnexthop via 10.0.1.1 dev eth1 weight 1\n\
                   default via 172.16.0.1 dev wlan0 metric 300\n";
        let g = parse_linux_default(out, "mesh0").unwrap();
        assert_eq!(g.ip, Some(ip("10.0.0.1")));
        assert_eq!(g.iface, "eth0");
    }

    /// As printed by a macos-latest runner, plus a secondary interface.
    const NETSTAT: &str = "Routing tables\n\nInternet:\n\
Destination        Gateway            Flags               Netif Expire\n\
0/1                utun4              UScg                utun4\n\
default            192.168.64.1       UGScIg                en0\n\
default            192.168.64.1       UGScg                 en0\n\
default            link#22            UCSIg           bridge100      !\n\
127                127.0.0.1          UCS                   lo0\n";

    #[test]
    fn macos_defaults_and_the_primary() {
        let d = parse_macos_defaults(NETSTAT);
        let gw = |i: Option<&str>, n: &str| Gateway {
            ip: i.map(ip),
            iface: n.into(),
        };
        let got: Vec<(Gateway, bool)> = d.iter().map(|d| (d.route.clone(), d.scoped)).collect();
        assert_eq!(
            got,
            vec![
                (gw(Some("192.168.64.1"), "en0"), true),
                (gw(Some("192.168.64.1"), "en0"), false),
                (gw(None, "bridge100"), true),
            ]
        );
        assert_eq!(
            macos_primary(&d, "utun4"),
            Some(gw(Some("192.168.64.1"), "en0"))
        );
        // only scoped ones left (the network is gone): no default route
        let only = "default 192.168.64.1 UGScIg en0\n";
        assert_eq!(macos_primary(&parse_macos_defaults(only), "utun4"), None);
        // another VPN as the default route; our own interface never
        let vpn = "default utun2 UScg utun2\n";
        assert_eq!(
            macos_primary(&parse_macos_defaults(vpn), "utun4"),
            Some(gw(None, "utun2"))
        );
        assert_eq!(macos_primary(&parse_macos_defaults(vpn), "utun2"), None);
        assert!(parse_macos_defaults("").is_empty());
        assert!(parse_macos_defaults("default\n").is_empty());
    }

    fn entry(name: &str, ip_: &str, mask: &str, up: bool, lo: bool) -> IfEntry {
        IfEntry {
            name: name.into(),
            ip: ip(ip_),
            mask: ip(mask),
            up,
            loopback: lo,
        }
    }

    #[test]
    fn the_default_network_is_the_gateways() {
        let via = |hop: &str| Gateway {
            ip: Some(ip(hop)),
            iface: "eth0".into(),
        };
        let home = (ip("192.168.1.0"), 24);
        let docker = (ip("172.17.0.0"), 16);
        let gw = via("192.168.1.1");
        let want = vec![home, (ip("192.168.1.1"), 32)];
        assert_eq!(default_network(&gw, &[home]), want);
        assert_eq!(default_network(&gw, &[docker, home]), want);
        assert_ne!(default_network(&via("192.168.1.254"), &[home]), want);
    }

    #[test]
    fn local_nets_filters_and_sorts() {
        let v = vec![
            entry("lo", "127.0.0.1", "255.0.0.0", true, true),
            entry("eth0", "192.168.1.50", "255.255.255.0", true, false),
            entry("eth1", "10.0.0.2", "255.255.0.0", false, false), // down
            entry("mesh0", "10.77.0.2", "255.255.255.0", true, false), // ours
            entry("docker0", "172.17.0.1", "255.255.0.0", true, false),
            entry("eth0", "192.168.1.51", "255.255.255.0", true, false), // alias
            entry("odd", "10.5.5.5", "255.0.255.0", true, false),
            entry("ppp0", "100.64.0.9", "255.255.255.255", true, false),
        ];
        let n = local_nets(&v, "mesh0");
        assert_eq!(
            n.ips,
            vec![
                ip("10.5.5.5"),
                ip("100.64.0.9"),
                ip("172.17.0.1"),
                ip("192.168.1.50"),
                ip("192.168.1.51")
            ]
        );
        assert_eq!(
            n.subnets,
            vec![
                (ip("100.64.0.9"), 32),
                (ip("172.17.0.0"), 16),
                (ip("192.168.1.0"), 24)
            ]
        );
        // the same machine listed in another order is the same snapshot
        let mut r = v.clone();
        r.reverse();
        assert_eq!(local_nets(&r, "mesh0"), n);
        assert_eq!(local_nets(&[], "mesh0"), LocalNets::default());
    }

    #[test]
    fn local_nets_ignores_empty_mask_and_unspecified() {
        let v = vec![
            entry("a", "10.1.1.1", "0.0.0.0", true, false),
            entry("b", "0.0.0.0", "255.255.255.0", true, false),
        ];
        let n = local_nets(&v, "mesh0");
        assert_eq!(n.ips, vec![ip("10.1.1.1")]);
        assert!(n.subnets.is_empty(), "a /0 would hide every peer route");
    }

    /// Lines as a macOS 15 runner printed them.
    #[test]
    fn macos_netstat_destinations_are_read_back() {
        let text = "Destination        Gateway            Flags               Netif Expire\n\
                    0/1                utun4              UScg                utun4\n\
                    default            192.168.64.1       UGScg                 en0\n\
                    default            192.168.64.1       UGS1cIg               en0\n\
                    4                  utun4              USc                 utun4\n\
                    9.9.9.9/32         utun4              USc                 utun4\n\
                    10/24              utun4              USc                 utun4\n\
                    10                 utun4              USc                 utun4\n\
                    100.64/10          utun4              USc                 utun4\n\
                    150.1              utun4              USc                 utun4\n\
                    192.0.0/2          utun4              USc                 utun4\n\
                    192.168.64         link#7             UCS                   en0      !\n\
                    192.168.64.1       a6:77:f3:10:73:64  UHLWIir               en0   1150\n\
                    200.1.0            utun4              USc                 utun4\n";
        let got: Vec<String> = parse_macos_routes(text)
            .iter()
            .map(|r| format!("{}/{} {}", r.net, r.prefix, r.iface))
            .collect();
        assert_eq!(
            got,
            [
                "0.0.0.0/1 utun4",
                "4.0.0.0/8 utun4",
                "9.9.9.9/32 utun4",
                "10.0.0.0/24 utun4",
                "10.0.0.0/8 utun4",
                "100.64.0.0/10 utun4",
                "150.1.0.0/16 utun4",
                "192.0.0.0/2 utun4",
                "192.168.64.0/24 en0",
                "200.1.0.0/24 utun4",
            ]
        );
        let d = parse_macos_defaults(text);
        assert_eq!(d.len(), 2);
        assert!(!d[0].proto1 && !d[0].scoped);
        assert!(d[1].proto1 && d[1].scoped);
    }

    #[test]
    fn ipv6_is_bound_to_the_interface_its_own_default_route_leaves_by() {
        let text = |lines: &[(&str, &str, &str)]| -> Vec<MacDefault> {
            let text: String = lines
                .iter()
                .map(|(gw, flags, ifc)| format!("default  {gw}  {flags}  {ifc}\n"))
                .collect();
            parse_macos_defaults(&text)
        };
        let both = text(&[
            ("fe80::%utun0", "UGcIg", "utun0"),
            ("fe80::1%en5", "UGcg", "en5"),
            ("fe80::1%en0", "UGcIg", "en0"),
        ]);
        let pick = |d: &[MacDefault], v4| macos_ipv6_interface(d, v4, "utun9");
        // the same as IPv4's where that one has IPv6
        assert_eq!(pick(&both, Some("en0")).as_deref(), Some("en0"));
        // IPv4 elsewhere, or none at all: IPv6's own default
        assert_eq!(pick(&both, Some("en7")).as_deref(), Some("en5"));
        assert_eq!(pick(&both, None).as_deref(), Some("en5"));
        // tunnels only, our own among them: none
        let tunnels = text(&[
            ("fe80::%utun0", "UGcg", "utun0"),
            ("link#20", "UCSg", "utun9"),
        ]);
        assert_eq!(pick(&tunnels, Some("utun0")), None);
    }
}
