//! Pure helpers: netmask arithmetic, default-gateway parsers for `ip` and
//! `route`, and the choice of which interface addresses count as "local".
//! Nothing here touches the OS, so everything is unit tested on any platform.

use std::net::Ipv4Addr;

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

/// Parse the output of `route -n get default` on macOS. A `gateway:` that is
/// not an IPv4 address (`link#14`, or a MAC address) yields a gateway without
/// a next hop. No `interface:` line (the "not in table" case prints only an
/// error) or an interface equal to `exclude` yields `None`.
pub fn parse_macos_default(text: &str, exclude: &str) -> Option<Gateway> {
    let mut gateway: Option<&str> = None;
    let mut iface: Option<&str> = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("gateway:") {
            gateway = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("interface:") {
            iface = Some(v.trim());
        }
    }
    let iface = iface.filter(|i| !i.is_empty() && *i != exclude)?;
    Some(Gateway {
        ip: gateway.and_then(|g| g.parse().ok()),
        iface: iface.to_owned(),
    })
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

    const MAC_TYPICAL: &str = "   route to: default\n\
destination: default\n\
       mask: default\n\
    gateway: 192.168.1.1\n\
  interface: en0\n\
      flags: <UP,GATEWAY,DONE,STATIC,PRIVATE>\n\
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n\
       0         0         0         0         0         0      1500         0\n";

    #[test]
    fn macos_default_typical() {
        assert_eq!(
            parse_macos_default(MAC_TYPICAL, "utun4"),
            Some(Gateway {
                ip: Some(ip("192.168.1.1")),
                iface: "en0".into()
            })
        );
    }

    #[test]
    fn macos_default_link_gateway() {
        for gw in ["link#14", "link#4", "aa:bb:cc:dd:ee:ff"] {
            let out = format!(
                "   route to: default\ndestination: default\n       mask: default\n    gateway: {gw}\n  interface: en5\n      flags: <UP,GATEWAY,DONE,STATIC,PRIVATE>\n"
            );
            assert_eq!(
                parse_macos_default(&out, "utun4"),
                Some(Gateway {
                    ip: None,
                    iface: "en5".into()
                }),
                "{gw}"
            );
        }
    }

    #[test]
    fn macos_default_none_and_own_interface() {
        // `route -n get default` with no default route prints only an error
        // (on stderr, so the captured text may be empty or just the error)
        assert_eq!(parse_macos_default("", "utun4"), None);
        assert_eq!(
            parse_macos_default("route: writing to routing socket: not in table\n", "utun4"),
            None
        );
        let own = MAC_TYPICAL.replace("en0", "utun4");
        assert_eq!(parse_macos_default(&own, "utun4"), None);
        // an interface line with nothing after it
        assert_eq!(parse_macos_default("  interface:\n", "utun4"), None);
    }

    #[test]
    fn macos_default_other_vpn_is_still_a_gateway() {
        let out = MAC_TYPICAL
            .replace("192.168.1.1", "10.8.0.5")
            .replace("en0", "utun2");
        let g = parse_macos_default(&out, "utun4").unwrap();
        assert_eq!(g.iface, "utun2");
        assert_eq!(g.ip, Some(ip("10.8.0.5")));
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
}
