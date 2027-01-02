//! OS routes driven by engine events.
//!
//! The engine says which subnet routes it accepts and whether an exit node
//! is in use ([`Hooks`]); [`OsRoutes`] keeps that as a *wish* ([`Want`]) and
//! asks a platform backend ([`RouteNet`]) to make the machine match it. A
//! backend's `sync` looks at what is really installed and fixes the
//! difference, so every event is idempotent, a failed operation is retried
//! at the next event or refresh, and a rule or route that someone removed
//! behind our back comes back at the next refresh.
//!
//! meshd never installs per-host "bypass" routes. Its own UDP socket is kept
//! off the tunnel instead:
//!
//! * **Linux** (like `wg-quick`): the socket carries `SO_MARK`; every route
//!   meshd installs for a destination outside the mesh (accepted subnet
//!   routes, the exit node's default route) lives in a table of its own, and
//!   three policy rules, all `not fwmark <mark>`, decide who consults it:
//!   `rule_priority - 1` looks in that table but ignores its default route
//!   (`suppress_prefixlength 0`), `rule_priority` looks in the main table
//!   but ignores *its* default route, and `rule_priority + 1` looks in
//!   meshd's table in full. So the subnet routes of the mesh come first, the
//!   more specific routes of the main table (the LAN) second, and the exit
//!   route last, and marked traffic (meshd's own packets) never consults any
//!   of them. Without an exit only the last rule is installed. Every route
//!   points at the mesh interface, so they disappear with it if the process
//!   is killed; the rules then fall through to the main table and the
//!   machine is back on its normal path. The replies to meshd's marked
//!   packets are unmarked, so connmark rules and `src_valid_mark` make the
//!   reverse-path filter see them as marked (see [`crate::platform::marks`]).
//! * **macOS**: the socket is bound to the default-route interface
//!   (`IP_BOUND_IF`, see `up.rs`), and the exit route is the usual pair of
//!   `0/1` and `128/1` routes through the interface, added with `route add`
//!   only. A route that another interface holds is not meshd's and is left
//!   alone. The exit route is never installed while the socket is unbound,
//!   and never without an interface-scoped default route on the bound
//!   interface: with only the unscoped one, a socket bound to the interface
//!   cannot send at all once `0/1` and `128/1` are in (`ENETUNREACH`).
//!   Apple's `route` exits 0 when the kernel refuses a change, and deletes by
//!   destination whatever interface it is told, so every change is read back
//!   from `netstat` and every delete is preceded by a look at who holds the
//!   route.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::cert::{format_cidr, net_contains};
use crate::error::{Error, Result};
use crate::node::{ExitInfo, Hooks, RouteEntry};
use crate::platform::cmd::{failure_text, Cmd, Output, Runner};
use crate::platform::exitpf::{Cards, Ended, ExitPf, ENDED_ALL, ENDED_BUT_APPLES};
use crate::platform::ifaddrs::{list_addrs, list_interfaces};
use crate::platform::marks::Marks;
use crate::platform::net::{
    macos_ipv6_interface, macos_primary, parse_linux_default, parse_macos_defaults,
    parse_macos_routes, prefix_to_netmask, Gateway, MacDefault, MacRoute,
};
use crate::platform::resolved;
use crate::platform::state::{Changes, StateFile, StatusBoard};
use crate::routing::mesh6_addr;

/// The two halves of the macOS exit route.
pub const EXIT_HALVES: [(Ipv4Addr, u8); 2] = [
    (Ipv4Addr::new(0, 0, 0, 0), 1),
    (Ipv4Addr::new(128, 0, 0, 0), 1),
];

/// What should be installed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Want {
    pub subnets: BTreeSet<(Ipv4Addr, u8)>,
    /// All IPv4 traffic goes into the tunnel (an exit node is in use).
    pub exit: bool,
    /// `exit_strict`: while no exit route is up, IPv4 traffic that would use
    /// it is dropped (Linux only).
    pub blackhole: bool,
    /// An exit node is in use, whether or not its route can be in right now
    /// (macOS: there may be no IPv4 network at the moment).
    pub exit_chosen: bool,
    /// The exit node carries IPv6: global IPv6 goes into the tunnel too
    /// (Linux; macOS goes on refusing it).
    pub exit6: bool,
    /// The other computers known here, by mesh address. Each address gets a
    /// route of its own into the tunnel, ahead of the local network: a
    /// network that hands out addresses of the mesh range must not be able to
    /// answer in their names.
    pub members: BTreeMap<Ipv4Addr, String>,
}

/// What a backend found installed (and effective) after a sync.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Installed {
    pub subnets: BTreeSet<(Ipv4Addr, u8)>,
    pub exit: bool,
    pub blackhole: bool,
    /// Wanted routes that were not installed on purpose, with the reason
    /// (macOS: the route exists and is not ours).
    pub skipped: Vec<(String, String)>,
    /// The exit route (and the blackhole) were wanted and were *not*
    /// installed, because installing them would strand the machine: why.
    pub refused: Option<String>,
    /// Exit routes that should be gone and could not be removed (macOS):
    /// whatever else is said, that traffic is not going out directly.
    pub stuck: bool,
    /// Another interface holds the mesh network's route (another VPN's), and
    /// what that means, in one line for the status and the log.
    pub mesh_route: Option<String>,
    /// IPv6 beyond the local networks is refused, because IPv4 goes to an
    /// exit node (or `exit_strict` holds it).
    pub ipv6_blocked: bool,
    /// IPv6 goes to the exit node as IPv4 does.
    pub ipv6_carried: bool,
    /// It should be refused and could not be, on a host that has IPv6: that
    /// traffic goes out directly.
    pub ipv6_open: bool,
    /// The exit route is in, and IPv4 to the internet leads through this
    /// interface all the same: somebody else's more specific routes.
    pub bypass4: Option<String>,
    /// The same for IPv6 while it is refused.
    pub bypass6: Option<String>,
    /// Routes of the local network (or of anything else that is not meshd)
    /// that take some public addresses past the exit node, named.
    pub around: Option<String>,
    /// Name servers that systemd-resolved asks by their link, past the exit
    /// node, named (Linux; see [`crate::platform::resolved`]).
    pub dns: Option<String>,
    /// IPv6 is left open on purpose: IPv4 itself goes through this
    /// translator, which needs IPv6 to carry it (Linux, clatd).
    pub clat: Option<String>,
    /// Something keeps removing a route of meshd's (macOS): one line, and no
    /// repairs but at the regular refresh.
    pub contested: Option<String>,
    /// The route fought over is a half of the exit route: it is in for a
    /// moment now and then only.
    pub exit_contested: bool,
    /// The exit route is in: whether the connections opened before it could
    /// be ended (macOS).
    pub ended: Ended,
}

/// So many repairs of one route within [`FIGHT_WINDOW`] are a fight.
const FIGHT_REPAIRS: usize = 3;
const FIGHT_WINDOW: Duration = Duration::from_secs(60);
/// After a failed check of the exit route, it is not tried again on the same
/// network before this: a little under the refresh interval.
const PROBE_HOLD: Duration = Duration::from_secs(25);
/// After the first failure it is tried again sooner.
const PROBE_FIRST_HOLD: Duration = Duration::from_secs(2);

/// Addresses nobody has (for documentation), to ask the kernel where the
/// internet leads.
const PROBE4: &str = "192.0.2.1";
const PROBE6: &str = "2001:db8::1";

/// Is some address of `net/p` one of the public internet?
fn public4(net: Ipv4Addr, p: u8) -> bool {
    const NOT: [(Ipv4Addr, u8); 8] = [
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        // multicast and what is reserved
        (Ipv4Addr::new(224, 0, 0, 0), 3),
    ];
    !NOT.iter().any(|&(n, l)| p >= l && net_contains(n, l, net))
}

/// The same for IPv6: `2000::/3`, and what NAT64 leads to it by.
fn public6(net: Ipv6Addr, p: u8) -> bool {
    let first = net.segments();
    let global = (first[0] ^ 0x2000) >> (16 - u32::from(p.min(3))).min(15) == 0 || p == 0;
    global || (p >= 96 && first[..6] == [0x64, 0xff9b, 0, 0, 0, 0])
}

/// The routes of `ip route show table main` that take public addresses past
/// the exit node: those with a next hop, and those that call a large piece of
/// the public internet a local network. (IPv6 routes shorter than /16 lose to
/// the refusal's rules.)
fn linux_around(text: &str, mesh_if: &str, v6: bool) -> Vec<String> {
    // a route over several next hops goes on in indented lines
    let mut routes: Vec<String> = Vec::new();
    for line in text.lines() {
        match routes.last_mut() {
            Some(last) if line.starts_with(char::is_whitespace) => *last += line,
            _ => routes.push(line.to_owned()),
        }
    }
    let round = |route: &String| {
        let words: Vec<&str> = route.split_whitespace().collect();
        let dest = *words.first()?;
        let (addr, len) = match dest.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
            None => (dest, None),
        };
        let after = |key: &str| words.iter().skip_while(|w| **w != key).nth(1).copied();
        let next_hop = words.contains(&"via");
        let (public, p) = if v6 {
            let p = len.unwrap_or(128);
            let public = public6(addr.parse().ok()?, p) && p >= 16;
            (public && (next_hop || p < 64), p)
        } else {
            let p = len.unwrap_or(32);
            (public4(addr.parse().ok()?, p) && (next_hop || p < 16), p)
        };
        let dev = after("dev");
        (public && p > 0 && dev != Some(mesh_if)).then(|| {
            let via = if words.contains(&"via") {
                // (`via inet6 fe80::1`)
                match after("via") {
                    Some("inet6") => format!(" via {}", after("inet6").unwrap_or("?")),
                    hop => format!(" via {}", hop.unwrap_or("?")),
                }
            } else {
                String::new()
            };
            format!("{dest}{via} dev {}", dev.unwrap_or("?"))
        })
    };
    routes.iter().filter_map(round).collect()
}

/// The same from `netstat -rn`: the routes with a gateway (flag `G`) that
/// are neither bound to an interface (`I`), copies of another (`W`) nor
/// refusals (`R`, `B`).
fn macos_around(text: &str, mesh_if: &str, v6: bool) -> Vec<String> {
    let round = |line: &str| {
        let mut w = line.split_whitespace();
        let (dest, gateway, flags, iface) = (w.next()?, w.next()?, w.next()?, w.next()?);
        if !flags.contains('G') || flags.contains(['I', 'W', 'R', 'B']) || iface == mesh_if {
            return None;
        }
        let public = if v6 {
            let (addr, len) = dest.split_once('/').unwrap_or((dest, "128"));
            let len = len.parse().ok()?;
            len > 0 && public6(addr.split('%').next()?.parse().ok()?, len)
        } else {
            let r = parse_macos_routes(line);
            let r = r.first()?;
            r.prefix > 0 && public4(r.net, r.prefix)
        };
        public.then(|| format!("{dest} via {gateway} dev {iface}"))
    };
    text.lines().filter_map(round).collect()
}

/// Those of the servers that are public and that no line of `around` leads
/// to; an IPv6 one only while the exit node carries IPv6 (else it is refused,
/// by whatever link).
fn name_servers(asked: &[(IpAddr, String)], around: &[String], v6: bool) -> Option<String> {
    let public = |ip: &IpAddr| match ip {
        IpAddr::V4(a) => public4(*a, 32),
        IpAddr::V6(a) => v6 && public6(*a, 128),
    };
    let named = |ip: &IpAddr| {
        let (bare, host) = (format!("{ip} "), format!("{ip}/32 "));
        around
            .iter()
            .any(|r| r.starts_with(&bare) || r.starts_with(&host))
    };
    let found: Vec<String> = asked
        .iter()
        .filter(|(ip, _)| public(ip) && !named(ip))
        .map(|(ip, dev)| format!("{ip} on {dev}"))
        .collect();
    name_routes(&found)
}

fn dns_beside(servers: &str) -> String {
    format!(
        "warning: exit: systemd-resolved asks these name servers by their link, past the exit \
         node, with this computer's own address: {servers} (see INSTALL.md)"
    )
}

/// A few of the `routes`, and how many more there are.
fn name_routes(routes: &[String]) -> Option<String> {
    const SHOWN: usize = 4;
    let more = routes.len().saturating_sub(SHOWN);
    let mut text = routes[..routes.len() - more].join(", ");
    if more > 0 {
        text += &format!(" and {more} more");
    }
    (!routes.is_empty()).then_some(text)
}

fn exit_around(routes: &str) -> String {
    format!(
        "warning: exit: these routes of this network go round the exit node, and what they cover \
         leaves DIRECTLY: {routes}"
    )
}

/// The two halves of a network.
fn halves((net, p): (Ipv4Addr, u8)) -> Option<[(Ipv4Addr, u8); 2]> {
    (p < 31).then(|| {
        let upper = u32::from(net) | 1 << (31 - p);
        [(net, p + 1), (Ipv4Addr::from(upper), p + 1)]
    })
}

/// A tunnel of some VPN, by its macOS name; anything else is a real network.
fn is_tunnel(iface: &str) -> bool {
    ["utun", "ipsec", "ppp", "tun", "tap", "feth"]
        .iter()
        .any(|p| iface.starts_with(p))
}

/// The priority of the Linux rule for the mesh network: ahead of the rules
/// that other VPNs put before `main` (Tailscale's start at 5210). 5100 with
/// the default `rule_priority`; another instance with a lower one has another.
/// Never later than 5100, whatever `rule_priority` says.
pub fn mesh_rule_priority(rule_priority: u32) -> u32 {
    match rule_priority.checked_sub(26800) {
        Some(p) if p > 0 => p,
        _ => rule_priority.saturating_sub(2).max(1),
    }
    .min(5100)
}

/// `ip -4 rule add|del priority P to NET table main suppress_prefixlength 0`:
/// what goes to the mesh network is looked up in `main`, where the mesh
/// interface's own route is, whatever a later rule of somebody else says.
pub fn linux_mesh_rule_cmd(action: &str, net: (Ipv4Addr, u8), prio: u32) -> Cmd {
    Cmd::with_args(
        "ip",
        [
            "-4",
            "rule",
            action,
            "priority",
            &prio.to_string(),
            "to",
            &cidr_text(net.0, net.1),
            "table",
            "main",
            "suppress_prefixlength",
            "0",
        ]
        .map(String::from)
        .to_vec(),
    )
}

/// The same for the mesh's IPv6 /48: names lead to both addresses, and a
/// program that tries IPv6 first would else wait on the other VPN.
pub fn linux_mesh_rule6_cmd(action: &str, net: Ipv6Addr, prio: u32) -> Cmd {
    let mut c = linux_mesh_rule_cmd(action, (Ipv4Addr::UNSPECIFIED, 0), prio);
    c.args[0] = "-6".into();
    c.args[6] = format!("{net}/48");
    c
}

/// `ip -4 rule add|del priority P not fwmark M to NET table T
/// suppress_prefixlength 0`, `P` one ahead of [`mesh_rule_priority`]: the
/// routes of meshd's table (the members, each a /32) come before whatever
/// `main` says about the mesh network. meshd's own packets carry the mark.
pub fn linux_member_rule_cmd(
    action: &str,
    net: (Ipv4Addr, u8),
    prio: u32,
    fwmark: u32,
    table: u32,
) -> Cmd {
    Cmd::with_args(
        "ip",
        [
            "-4",
            "rule",
            action,
            "priority",
            &prio.to_string(),
            "not",
            "fwmark",
            &fwmark.to_string(),
            "to",
            &cidr_text(net.0, net.1),
            "table",
            &table.to_string(),
            "suppress_prefixlength",
            "0",
        ]
        .map(String::from)
        .to_vec(),
    )
}

/// The network of the known computers' rule, if the line of `ip rule show` is
/// one with this table and mark.
fn member_rule_net(text: &str, fwmark: u32, table: u32) -> Option<(Ipv4Addr, u8)> {
    let tok: Vec<&str> = text.split_whitespace().collect();
    let &["not", "from", "all", "to", net, "fwmark", mark, "lookup", t, "suppress_prefixlength", "0"] =
        tok.as_slice()
    else {
        return None;
    };
    let mark = u32::from_str_radix(mark.strip_prefix("0x")?, 16).ok()?;
    (mark == fwmark && t.parse() == Ok(table))
        .then(|| crate::cert::parse_cidr(net).ok())
        .flatten()
}

fn member_rule_prio(rule_priority: u32) -> u32 {
    mesh_rule_priority(rule_priority).saturating_sub(1).max(1)
}

fn mesh_rule_text((net, p): (Ipv4Addr, u8)) -> String {
    format!(
        "from all to {} lookup main suppress_prefixlength 0",
        cidr_text(net, p)
    )
}

/// What macOS refuses with one reject route each: global IPv6, and the prefix
/// by which an IPv6-only network with NAT64 reaches IPv4 addresses, which lies
/// outside it.
pub const MAC_BLOCK6: [&str; 2] = ["2000::/3", "64:ff9b::/32"];

/// The operating system side. Implementations keep no important state of
/// their own beyond what they can read back from the machine.
pub trait RouteNet: Send + Sync {
    /// The machine's real default route (never the mesh interface's).
    fn default_gateway(&self) -> Result<Option<Gateway>>;
    /// macOS: the interface to bind IPv6 sockets to, `v4` being the one of
    /// IPv4's default route. `None`: IPv6 has no default of its own.
    fn ipv6_interface(&self, _v4: Option<&str>) -> Result<Option<String>> {
        Ok(None)
    }
    /// Make the machine match `want`; return what is installed afterwards.
    /// Must be safe to call at any time, any number of times.
    fn sync(&self, want: &Want) -> Installed;
    /// This run has `exit_strict`: what a killed run's strict mode left in
    /// place stays through `remove_stale`, until this run's own takes over.
    fn hold_strict(&self) {}
    /// At start: remove what a crashed earlier run left (`prev` is its state
    /// file, if any; without one, what is recognisably ours is removed).
    /// Returns whether something was found.
    fn remove_stale(&self, prev: Option<&Changes>) -> bool;
    /// After `remove_stale`: can this instance run here? (Linux: none of
    /// its rule priorities is taken by somebody else's rule.)
    fn preflight(&self) -> Result<()> {
        Ok(())
    }
    /// At shutdown: remove everything installed. Returns whether the
    /// machine is clean afterwards.
    fn remove_all(&self) -> bool;
    /// The same on the second signal's emergency path: takes no lock that
    /// another thread might hold for good.
    fn remove_all_forced(&self) -> bool {
        self.remove_all()
    }
    /// The last `sync` could not tell how things stand and changed nothing
    /// on that account: ask again within a second or two.
    fn retry_soon(&self) -> bool {
        false
    }
    /// The machine's addresses changed: what failed before may work now.
    fn forget_failures(&self) {}
    /// A route that must always be there, in addition to the wanted ones
    /// (macOS: the whole mesh network through the interface).
    fn set_base_route(&self, _net: (Ipv4Addr, u8)) {}
    /// The mesh's IPv6 /48, on a computer that has IPv6 inside the mesh: kept
    /// the way the network of [`set_base_route`](RouteNet::set_base_route) is.
    fn set_base_route6(&self, _net: Ipv6Addr) {}
    /// The port of meshd's bound UDP socket (Linux: for the connmark rules).
    fn set_socket_port(&self, _port: u16) {}
    /// Where meshd's TCP connection to the lighthouse may go (macOS: the
    /// rules that end old connections leave it alone).
    fn set_lighthouse(&self, _at: &[SocketAddr]) {}
    /// Called several times a second, for what is due by the clock.
    fn tick(&self) {}
    /// TCP connections that were open before the exit route went in go on
    /// by the way they had (macOS), so status and log speak of new ones.
    fn keeps_open_connections(&self) -> bool {
        false
    }
    /// How many times the backend had to install its own firewall rules
    /// again because something removed them.
    fn repairs(&self) -> u32 {
        0
    }
}

fn cidr_text(net: Ipv4Addr, p: u8) -> String {
    format_cidr(net, p)
}

// ---------------------------------------------------------------------------
// Linux
// ---------------------------------------------------------------------------

/// A route in meshd's table.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Entry {
    Subnet(Ipv4Addr, u8),
    /// `default dev <mesh>`
    Default,
}

/// `ip -4 route add|del ... table T` for an entry.
pub fn linux_route_cmd(action: &str, e: &Entry, mesh_if: &str, table: u32) -> Cmd {
    let mut a: Vec<String> = vec!["-4".into(), "route".into(), action.into()];
    match e {
        Entry::Subnet(n, p) => a.extend([cidr_text(*n, *p), "dev".into(), mesh_if.into()]),
        Entry::Default => a.extend(["default".into(), "dev".into(), mesh_if.into()]),
    }
    a.extend(["table".into(), table.to_string()]);
    Cmd::with_args("ip", a)
}

/// The policy rules, in the order they are consulted. All are
/// `not fwmark <mark>`: that, with the table, is what says a rule is ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleKind {
    /// `rule_priority - 1`: meshd's table without its default route (the
    /// subnet routes), so that they win against the main table.
    TableSuppress,
    /// `rule_priority`: the main table without its default route, so that
    /// its specific routes (the LAN) win against the exit route.
    MainSuppress,
    /// `rule_priority + 1`: meshd's table in full.
    Table,
    /// `rule_priority + 2` (`exit_strict` only): `blackhole`, for what
    /// the table has no route for. It is a rule, not a route in the table:
    /// the kernel does not apply `suppress_prefixlength` to a blackhole
    /// route (the lookup ends with an error, which is not a result that
    /// can be suppressed), so a blackhole default route in the table would
    /// swallow everything at the first rule, the LAN included.
    Blackhole,
}

impl RuleKind {
    pub const ALL: [RuleKind; 4] = [
        RuleKind::TableSuppress,
        RuleKind::MainSuppress,
        RuleKind::Table,
        RuleKind::Blackhole,
    ];

    pub fn priority(self, base: u32) -> u32 {
        match self {
            RuleKind::TableSuppress => base - 1,
            RuleKind::MainSuppress => base,
            RuleKind::Table => base + 1,
            RuleKind::Blackhole => base + 2,
        }
    }

    fn suppresses(self) -> bool {
        matches!(self, RuleKind::TableSuppress | RuleKind::MainSuppress)
    }
}

/// `ip -4 rule add|del priority P not fwmark M table T [suppress_prefixlength
/// 0]`. Deleting names every selector, so that it can only ever remove the
/// rule that was added, never another one at the same priority.
pub fn linux_rule_cmd(action: &str, kind: RuleKind, prio: u32, fwmark: u32, table: u32) -> Cmd {
    let mut a: Vec<String> = vec![
        "-4".into(),
        "rule".into(),
        action.into(),
        "priority".into(),
        prio.to_string(),
        "not".into(),
        "fwmark".into(),
        format!("{fwmark:#x}"),
    ];
    if kind == RuleKind::Blackhole {
        a.push("blackhole".into());
        return Cmd::with_args("ip", a);
    }
    a.extend([
        "table".into(),
        if kind == RuleKind::MainSuppress {
            "main".into()
        } else {
            table.to_string()
        },
    ]);
    if kind.suppresses() {
        a.extend(["suppress_prefixlength".into(), "0".into()]);
    }
    Cmd::with_args("ip", a)
}

/// How short a route in `main` is no local network's, for IPv6: up to this it
/// is suppressed. VPNs take the IPv6 internet by halves and quarters (`::/1`,
/// `2000::/3`, `fc00::/7`), which would otherwise win over the refusal.
const SUPPRESS6: &str = "15";

/// The IPv6 twin of the rules, in while IPv4 goes to an exit node: with an
/// exit node that carries IPv6, [`RuleKind::Table`] leads to the default route
/// in meshd's table. [`RuleKind::MainSuppress`] lets link-local, the LAN and every other
/// route of at least /16 go on, and [`RuleKind::Blackhole`] (here `unreachable`, so
/// that programs fall back to IPv4 at once) refuses the rest. meshd's marked
/// sockets pass both.
pub fn linux_rule6_cmd(action: &str, kind: RuleKind, prio: u32, fwmark: u32, table: u32) -> Cmd {
    let mut c = linux_rule_cmd(action, kind, prio, fwmark, table);
    c.args[0] = "-6".into();
    if kind.suppresses() {
        c.args.pop();
        c.args.push(SUPPRESS6.into());
    }
    if let Some(a) = c.args.iter_mut().find(|a| *a == "blackhole") {
        *a = "unreachable".into();
    }
    c
}

/// [`classify_rule`] for a line of `ip -6 rule show`.
pub fn classify_rule6(text: &str, fwmark: u32, table: u32) -> Option<RuleKind> {
    if text.split_whitespace().any(|t| t == "blackhole") {
        return None;
    }
    let ours = format!("suppress_prefixlength {SUPPRESS6}");
    if text.contains("suppress_prefixlength") && !text.ends_with(&ours) {
        return None;
    }
    let text = text
        .replace("unreachable", "blackhole")
        .replace(&ours, "suppress_prefixlength 0");
    classify_rule(&text, fwmark, table).filter(|k| *k != RuleKind::TableSuppress)
}

/// The rules of `ip -4 rule show` as `(priority, rest of the line)`.
pub fn parse_rules(text: &str) -> Vec<(u32, String)> {
    text.lines()
        .filter_map(|l| {
            let (p, rest) = l.split_once(':')?;
            let rest = rest.trim();
            let rest = rest.strip_suffix(" proto kernel").unwrap_or(rest);
            Some((p.trim().parse().ok()?, rest.to_owned()))
        })
        .collect()
}

/// Which of meshd's rules is `text` (a line of `ip rule show` after the
/// priority), for this table and mark? `None`: it is somebody else's. A rule
/// is ours when it says `not ... fwmark <our mark>`, looks in our table (or,
/// for the main-table rule, in `main` with `suppress_prefixlength 0`), and
/// has nothing else to it.
pub fn classify_rule(text: &str, fwmark: u32, table: u32) -> Option<RuleKind> {
    let tok: Vec<&str> = text.split_whitespace().collect();
    if tok.first() != Some(&"not") {
        return None;
    }
    let after = |key: &str| -> Option<&str> {
        let i = tok.iter().position(|t| *t == key)?;
        tok.get(i + 1).copied()
    };
    let mark = after("fwmark")?;
    let mark = mark.split('/').next()?;
    let mark = u32::from_str_radix(mark.strip_prefix("0x")?, 16).ok()?;
    if mark != fwmark {
        return None;
    }
    // nothing but these words: `from all`, no `iif`, `to`, `ipproto`...
    let known = [
        "not",
        "from",
        "all",
        "fwmark",
        "lookup",
        "suppress_prefixlength",
        "blackhole",
    ];
    let mut i = 0;
    while i < tok.len() {
        let t = tok[i];
        if t == "fwmark" || t == "lookup" || t == "suppress_prefixlength" {
            i += 2;
            continue;
        }
        if !known.contains(&t) {
            return None;
        }
        i += 1;
    }
    if tok.contains(&"blackhole") {
        return (tok.len() == 6 && !tok.contains(&"lookup")).then_some(RuleKind::Blackhole);
    }
    let lookup = after("lookup")?;
    let suppressed = match after("suppress_prefixlength") {
        None => false,
        Some("0") => true,
        Some(_) => return None,
    };
    match (lookup, suppressed) {
        ("main", true) => Some(RuleKind::MainSuppress),
        (t, true) if t == table.to_string() => Some(RuleKind::TableSuppress),
        (t, false) if t == table.to_string() => Some(RuleKind::Table),
        _ => None,
    }
}

/// `cmd` (an `ip rule add|del`) with `protocol kernel`. systemd-networkd, when
/// it starts, deletes every policy rule it did not make, except those of the
/// kernel: meshd's rules say they are.
pub fn with_protocol(cmd: &Cmd) -> Cmd {
    let mut c = cmd.clone();
    c.args.extend(["protocol".into(), "kernel".into()]);
    c
}

/// Family and priority of an `ip rule add|del` command.
fn rule_key(cmd: &Cmd) -> Option<(bool, u32)> {
    let prio = cmd.args.get(4)?.parse().ok()?;
    Some((cmd.args.first()? == "-6", prio))
}

/// The routes of `ip -4 route show table T`, and whether there was a line
/// that is not one of ours.
pub fn parse_table(text: &str, mesh_if: &str) -> (Vec<Entry>, bool) {
    let mut out = Vec::new();
    let mut foreign = false;
    for line in text.lines() {
        let tok: Vec<&str> = line.split_whitespace().collect();
        let Some(&first) = tok.first() else {
            continue;
        };
        let dev = tok
            .iter()
            .position(|t| *t == "dev")
            .and_then(|i| tok.get(i + 1))
            .copied();
        let entry = if first == "default" && dev == Some(mesh_if) {
            Some(Entry::Default)
        } else if dev == Some(mesh_if) {
            // (`ip` leaves out the /32 of a single address)
            first
                .parse()
                .map(|a| (a, 32))
                .or_else(|_| crate::cert::parse_cidr(first))
                .ok()
                .map(|(n, p)| Entry::Subnet(n, p))
        } else {
            None
        };
        match entry {
            Some(e) => out.push(e),
            None => foreign = true,
        }
    }
    (out, foreign)
}

/// The reverse-path filter value that applies to replies arriving on the
/// uplink: the larger of `all` and the interface's own value.
pub fn effective_rp_filter(proc_root: &std::path::Path, uplink: Option<&str>) -> u32 {
    let read = |p: String| -> u32 {
        std::fs::read_to_string(proc_root.join(p))
            .ok()
            .and_then(|t| t.trim().parse().ok())
            .unwrap_or(0)
    };
    let all = read("sys/net/ipv4/conf/all/rp_filter".into());
    let dev = uplink.map_or(0, |i| read(format!("sys/net/ipv4/conf/{i}/rp_filter")));
    all.max(dev)
}

/// A rule of an earlier strict run that is left in place for now.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Held {
    v6: bool,
    prio: u32,
    text: String,
    kind: RuleKind,
    fwmark: u32,
    table: u32,
}

pub struct LinuxNet {
    pub runner: Arc<dyn Runner>,
    pub mesh_if: String,
    pub table: u32,
    pub fwmark: u32,
    /// Base priority of the rules (`rule_priority` in the configuration).
    pub rule_priority: u32,
    pub state: Arc<StateFile>,
    /// `/proc`, replaceable in tests.
    pub proc_root: PathBuf,
    /// `/`, where the resolver's files are read; replaceable in tests.
    pub root: PathBuf,
    marks: Marks,
    /// Things already said, so that a refresh does not say them again.
    said: Mutex<BTreeSet<String>>,
    /// `ip -6 rule` said it is not supported: there are no rules to look for.
    no_rules6: AtomicBool,
    /// See [`RouteNet::hold_strict`].
    hold_strict: AtomicBool,
    /// Rules of an earlier strict run, kept until this run's blackhole is in.
    held: Mutex<Vec<Held>>,
    /// The mesh network.
    base: Mutex<Option<(Ipv4Addr, u8)>>,
    /// The rules this run has in place, as [`rule_key`] names them.
    in_place: Mutex<BTreeSet<(bool, u32)>>,
    /// How often one of them had gone without meshd and was added again.
    put_back: AtomicU32,
    /// The mesh's IPv6 /48.
    base6: Mutex<Option<Ipv6Addr>>,
}

impl LinuxNet {
    pub fn new(
        runner: Arc<dyn Runner>,
        mesh_if: &str,
        table: u32,
        fwmark: u32,
        rule_priority: u32,
        state: Arc<StateFile>,
    ) -> LinuxNet {
        LinuxNet {
            marks: Marks::new(runner.clone(), mesh_if, fwmark, state.clone()),
            runner,
            mesh_if: mesh_if.to_owned(),
            table,
            fwmark,
            rule_priority,
            state,
            proc_root: PathBuf::from("/proc"),
            root: PathBuf::from("/"),
            said: Mutex::new(BTreeSet::new()),
            no_rules6: AtomicBool::new(false),
            hold_strict: AtomicBool::new(false),
            held: Mutex::new(Vec::new()),
            base: Mutex::new(None),
            in_place: Mutex::new(BTreeSet::new()),
            put_back: AtomicU32::new(0),
            base6: Mutex::new(None),
        }
    }

    /// Where the connmark rules and the sysctl are read from (tests).
    pub fn set_proc_root(&mut self, p: PathBuf) {
        self.marks.proc_root = p.clone();
        self.proc_root = p;
    }

    /// Run, logging a failure.
    fn run(&self, cmd: &Cmd) -> Option<crate::platform::cmd::Output> {
        match self.runner.run(cmd) {
            Ok(o) if o.ok => Some(o),
            Ok(o) => {
                crate::errln!("meshd: `{cmd}` failed: {}", failure_text(&o));
                None
            }
            Err(e) => {
                crate::errln!("meshd: cannot run `{}`: {e}", cmd.prog);
                None
            }
        }
    }

    fn quiet(&self, cmd: &Cmd) -> Option<crate::platform::cmd::Output> {
        self.runner.run(cmd).ok().filter(|o| o.ok)
    }

    /// Say something once.
    fn say_once(&self, key: &str, msg: impl FnOnce() -> String) {
        let mut g = self.said.lock().unwrap_or_else(PoisonError::into_inner);
        if g.insert(key.to_owned()) {
            crate::errln!("meshd: {}", msg());
        }
    }

    fn rules(&self) -> Option<Vec<(u32, String)>> {
        let o = self.run(&Cmd::new("ip", &["-4", "rule", "show"]))?;
        Some(parse_rules(&o.stdout))
    }

    fn table_text(&self, table: u32) -> Option<String> {
        let t = table.to_string();
        let cmd = Cmd::new("ip", &["-4", "route", "show", "table", &t]);
        match self.runner.run(&cmd) {
            Ok(o) if o.ok => Some(o.stdout),
            // A table that has never held a route does not exist yet: empty.
            Ok(o) if o.stderr.contains("FIB table does not exist") => Some(String::new()),
            _ => self.run(&cmd).map(|o| o.stdout),
        }
    }

    fn flush_table(&self, table: u32) -> bool {
        let t = table.to_string();
        self.run(&Cmd::new("ip", &["-4", "route", "flush", "table", &t]))
            .is_some()
    }

    /// Add a rule, without the protocol where `ip` does not know the word.
    fn add_rule(&self, cmd: &Cmd) -> bool {
        let added = self.quiet(&with_protocol(cmd)).is_some() || self.run(cmd).is_some();
        if let (true, Some(key)) = (added, rule_key(cmd)) {
            if !lock_set(&self.in_place).insert(key) {
                self.put_back.fetch_add(1, Ordering::Relaxed);
                crate::errln!(
                    "meshd: the {} policy rule at priority {} had been removed (systemd-networkd \
                     does that to rules it did not make); it is back",
                    if key.0 { "IPv6" } else { "IPv4" },
                    key.1
                );
            }
        }
        added
    }

    /// Delete a rule by the words it was added with, or else without the
    /// protocol: the rules of an earlier version have none.
    fn del_rule(&self, cmd: &Cmd) -> bool {
        if let Some(key) = rule_key(cmd) {
            lock_set(&self.in_place).remove(&key);
        }
        self.quiet(&with_protocol(cmd)).is_some() || self.quiet(cmd).is_some()
    }

    /// Delete one rule of ours, naming all of its selectors.
    fn delete_rule(&self, prio: u32, kind: RuleKind, fwmark: u32, table: u32) -> bool {
        self.del_rule(&linux_rule_cmd("del", kind, prio, fwmark, table))
    }

    /// Delete every rule that is ours (this table and mark, whatever its
    /// priority) from `rules`. Returns (found, failed to delete).
    fn delete_own_rules(&self, rules: &[(u32, String)], fwmark: u32, table: u32) -> (usize, usize) {
        let (mut found, mut failed) = (0, 0);
        for (prio, text) in rules {
            if let Some(kind) = classify_rule(text, fwmark, table) {
                found += 1;
                if !self.delete_rule(*prio, kind, fwmark, table) {
                    failed += 1;
                }
            }
        }
        (found, failed)
    }

    /// Hold back from `rules` what keeps a strict start closed: the
    /// blackhole (IPv6: the refusal) of an earlier run, at whatever priority
    /// and mark it had, and the rule ahead of it that keeps the local networks
    /// reachable. Nothing without a blackhole, or when this run is not strict.
    fn hold(&self, rules: &mut Vec<(u32, String)>, pairs: &[(u32, u32)], v6: bool) {
        if !self.hold_strict.load(Ordering::Relaxed) {
            return;
        }
        let classify = if v6 { classify_rule6 } else { classify_rule };
        let found: Vec<Held> = rules
            .iter()
            .filter_map(|(prio, text)| {
                pairs.iter().find_map(|&(table, fwmark)| {
                    let kind = classify(text, fwmark, table)?;
                    matches!(kind, RuleKind::MainSuppress | RuleKind::Blackhole).then(|| Held {
                        v6,
                        prio: *prio,
                        text: text.clone(),
                        kind,
                        fwmark,
                        table,
                    })
                })
            })
            .collect();
        if !found.iter().any(|h| h.kind == RuleKind::Blackhole) {
            return;
        }
        // one without the protocol (an earlier version's) gets a twin that has
        // it and then goes: without the word, the older of the two is deleted.
        // Where the rule has it already, the twin is refused.
        for h in &found {
            let cmd = |action| {
                let rule = if h.v6 {
                    linux_rule6_cmd
                } else {
                    linux_rule_cmd
                };
                rule(action, h.kind, h.prio, h.fwmark, h.table)
            };
            if self.quiet(&with_protocol(&cmd("add"))).is_some() {
                self.quiet(&cmd("del"));
            }
        }
        rules.retain(|(p, t)| !found.iter().any(|h| h.prio == *p && h.text == *t));
        lock_set(&self.held).extend(found);
    }

    /// Is the rule at `prio` one that is being held back?
    fn is_held(&self, v6: bool, prio: u32, text: &str) -> bool {
        lock_set(&self.held)
            .iter()
            .any(|h| h.v6 == v6 && h.prio == prio && h.text == text)
    }

    /// Delete the held rules, but not one that is this run's own by now.
    /// Returns whether all went.
    fn release_held(&self) -> bool {
        let mut clean = true;
        // the refusing rules first, as ever
        let mut held = std::mem::take(&mut *lock_set(&self.held));
        held.sort_by_key(|h| h.kind != RuleKind::Blackhole);
        for h in held {
            if h.prio == h.kind.priority(self.rule_priority) && h.fwmark == self.fwmark {
                continue;
            }
            clean &= if h.v6 {
                let del = linux_rule6_cmd("del", h.kind, h.prio, h.fwmark, h.table);
                self.del_rule(&del)
            } else {
                self.delete_rule(h.prio, h.kind, h.fwmark, h.table)
            };
        }
        clean
    }

    /// Note in the state file that our table and mark are in use (before
    /// they are).
    fn record_table(&self) -> bool {
        let (t, m) = (self.table, self.fwmark);
        match self.state.update(|c| {
            c.policy_table = Some(t);
            c.policy_fwmark = Some(m);
        }) {
            Ok(()) => true,
            Err(e) => {
                crate::errln!("meshd: not installing routes: {e}");
                false
            }
        }
    }

    /// Make sure the rule of `kind` is present exactly when `wanted`. Only
    /// rules that are ours are ever deleted; a rule of somebody else at the
    /// priority is left alone, and then ours is not installed.
    fn ensure_rule(&self, rules: &[(u32, String)], kind: RuleKind, wanted: bool) -> bool {
        let prio = kind.priority(self.rule_priority);
        let mut ours = 0;
        let mut foreign: Vec<&str> = Vec::new();
        for (_, t) in rules.iter().filter(|(p, _)| *p == prio) {
            if classify_rule(t, self.fwmark, self.table) == Some(kind) {
                ours += 1;
            } else if !self.is_held(false, prio, t) {
                foreign.push(t);
            }
        }
        if !wanted {
            for _ in 0..ours {
                self.delete_rule(prio, kind, self.fwmark, self.table);
            }
            return false;
        }
        if let Some(t) = foreign.first() {
            self.say_once(&format!("foreign-rule-{prio}"), || {
                format!(
                    "WARNING: not installing the policy rule at priority {prio}: another rule \
                     is there (`{t}`). Give this meshd another `rule_priority`"
                )
            });
            return false;
        }
        // one too many goes; never all of them and one back, which would
        // leave a moment without the rule
        if ours > 0 {
            for _ in 1..ours {
                self.delete_rule(prio, kind, self.fwmark, self.table);
            }
            lock_set(&self.in_place).insert((false, prio));
            return true;
        }
        if !self.record_table() {
            return false;
        }
        self.add_rule(&linux_rule_cmd("add", kind, prio, self.fwmark, self.table))
    }

    /// Keep the rule for the mesh network in. `Some`: traffic for it leads
    /// somewhere else all the same.
    fn keep_mesh_rule(&self, rules: &[(u32, String)]) -> Option<String> {
        let net = (*lock_set(&self.base))?;
        let prio = mesh_rule_priority(self.rule_priority);
        let text = mesh_rule_text(net);
        if !rules.iter().any(|(p, t)| *p == prio && *t == text) {
            let recorded = self.state.update(|c| {
                c.mesh_rule = Some(cidr_text(net.0, net.1));
                c.mesh_rule_priority = Some(prio);
            });
            let add = linux_mesh_rule_cmd("add", net, prio);
            if recorded.is_err() || !self.add_rule(&add) {
                self.say_once("mesh-rule", || {
                    format!(
                        "warning: cannot install the policy rule for the mesh network (`{add}`); \
                         another VPN may take its traffic"
                    )
                });
            }
        }
        self.keep_member_rule(rules, net);
        // one address in each half: a VPN may hold only a part of the network
        let parts = halves(net).map_or_else(|| vec![net], |h| h.to_vec());
        let taken: Vec<((Ipv4Addr, u8), String)> = parts
            .iter()
            .filter_map(|&part| Some((part, self.led_elsewhere(part)?)))
            .collect();
        let (first, dev) = taken.first()?;
        let whole = taken.len() == parts.len() && taken.iter().all(|t| t.1 == *dev);
        let (what, who) = if whole {
            (net, "the mesh is")
        } else {
            (*first, "the computers with those addresses are")
        };
        Some(format!(
            "warning: {} leads through {dev}, not through {} (another VPN?): {who} NOT reachable \
             from this computer",
            cidr_text(what.0, what.1),
            self.mesh_if
        ))
    }

    /// The rule of [`linux_member_rule_cmd`]. (The mesh network and the
    /// priority are in the state file with the mesh rule's.)
    fn keep_member_rule(&self, rules: &[(u32, String)], net: (Ipv4Addr, u8)) {
        let prio = member_rule_prio(self.rule_priority);
        let to = format!("to {} ", cidr_text(net.0, net.1));
        let ours = |t: &String| {
            t.starts_with("not ")
                && t.contains(&to)
                && t.contains(&format!("fwmark {:#x} ", self.fwmark))
                && t.ends_with("suppress_prefixlength 0")
        };
        if rules.iter().any(|(p, t)| *p == prio && ours(t)) {
            lock_set(&self.in_place).insert((false, prio));
            return;
        }
        let add = linux_member_rule_cmd("add", net, prio, self.fwmark, self.table);
        if !(self.record_table() && self.add_rule(&add)) {
            self.say_once("member-rule", || {
                format!(
                    "warning: cannot install the policy rule for the computers of the mesh \
                     (`{add}`); a local network with addresses of the mesh could answer for them"
                )
            });
        }
    }

    fn delete_member_rule(
        &self,
        net: (Ipv4Addr, u8),
        mesh_prio: u32,
        fwmark: u32,
        table: u32,
    ) -> bool {
        let prio = mesh_prio.saturating_sub(1).max(1);
        self.del_rule(&linux_member_rule_cmd("del", net, prio, fwmark, table))
    }

    /// The other interface that an address of `net` leads through, if one
    /// does. Asked for the last host address, or the one below it if that is
    /// this computer's own.
    fn led_elsewhere(&self, (net, p): (Ipv4Addr, u8)) -> Option<String> {
        let last = u32::from(net) | ((u32::MAX >> p) & !1);
        for addr in [last, last - 1] {
            let addr = Ipv4Addr::from(addr).to_string();
            let out = self
                .quiet(&Cmd::new("ip", &["-4", "route", "get", &addr]))?
                .stdout;
            let mut words = out.split_whitespace();
            if words.clone().next() == Some("local") {
                continue;
            }
            words.find(|w| *w == "dev")?;
            let dev = words.next()?;
            return (dev != self.mesh_if).then(|| dev.to_owned());
        }
        None
    }

    /// [`keep_mesh_rule`](LinuxNet::keep_mesh_rule) for the /48.
    fn keep_mesh_rule6(&self) -> Option<String> {
        let net = (*lock_set(&self.base6))?;
        let (v4, p) = (*lock_set(&self.base))?;
        if !self.ipv6_stack() || self.no_rules6.load(Ordering::Relaxed) {
            return None;
        }
        let rules = self.rules6()?;
        let prio = mesh_rule_priority(self.rule_priority);
        let text = format!("from all to {net}/48 lookup main suppress_prefixlength 0");
        if !rules.iter().any(|(p, t)| *p == prio && *t == text) {
            let recorded = self.state.update(|c| {
                c.mesh_rule6 = Some(format!("{net}/48"));
                c.mesh_rule_priority = Some(prio);
            });
            let add = linux_mesh_rule6_cmd("add", net, prio);
            if recorded.is_err() || !self.add_rule(&add) {
                self.say_once("mesh-rule6", || {
                    format!(
                        "warning: cannot install the policy rule for the mesh network (`{add}`); \
                         another VPN may take its traffic"
                    )
                });
            }
        }
        // the address of the network's last computer (the /48 has only those
        // of the /24's computers that anything is sent to)
        let last = u32::from(v4) | ((u32::MAX >> p) & !1);
        let mut prefix = [0u8; 6];
        prefix.copy_from_slice(&net.octets()[..6]);
        let addr = mesh6_addr(prefix, Ipv4Addr::from(last)).to_string();
        let out = self
            .quiet(&Cmd::new("ip", &["-6", "route", "get", &addr]))?
            .stdout;
        let mut words = out.split_whitespace();
        if words.clone().next() == Some("local") {
            return None;
        }
        words.find(|w| *w == "dev")?;
        let dev = words.next().filter(|d| *d != self.mesh_if)?;
        Some(format!(
            "warning: {net}/48 leads through {dev}, not through {} (another VPN?): the mesh is \
             NOT reachable by IPv6 from this computer, nor by name where a program tries IPv6 \
             first",
            self.mesh_if
        ))
    }

    /// Delete the rule for `net`, naming all of it. `true`: it was there.
    fn delete_mesh_rule(&self, net: (Ipv4Addr, u8), prio: u32) -> bool {
        self.del_rule(&linux_mesh_rule_cmd("del", net, prio))
    }

    /// Does the host have a global IPv6 address or a default IPv6 route?
    fn has_ipv6(&self) -> bool {
        let nonempty = |args: &[&str]| {
            self.quiet(&Cmd::new("ip", args))
                .is_some_and(|o| !o.stdout.trim().is_empty())
        };
        nonempty(&["-6", "route", "show", "default"])
            || nonempty(&["-6", "addr", "show", "scope", "global"])
    }

    /// False on a kernel without IPv6: there is nothing to refuse.
    fn ipv6_stack(&self) -> bool {
        self.proc_root.join("sys/net/ipv6").exists()
    }

    /// The IPv6 rules; none, for good, on a kernel that has IPv6 and no
    /// policy rules for it.
    fn rules6(&self) -> Option<Vec<(u32, String)>> {
        if self.no_rules6.load(Ordering::Relaxed) {
            return Some(Vec::new());
        }
        let cmd = Cmd::new("ip", &["-6", "rule", "show"]);
        match self.runner.run(&cmd) {
            Ok(o) if !o.ok && o.stderr.contains("not supported") => {
                self.no_rules6.store(true, Ordering::Relaxed);
                Some(Vec::new())
            }
            Ok(o) if o.ok => Some(parse_rules(&o.stdout)),
            // asked again, to say what went wrong
            _ => self.run(&cmd).map(|o| parse_rules(&o.stdout)),
        }
    }

    /// Delete the IPv6 rules that are ours. Returns (found, failed).
    fn delete_own_rules6(
        &self,
        rules: &[(u32, String)],
        fwmark: u32,
        table: u32,
    ) -> (usize, usize) {
        let (mut found, mut failed) = (0, 0);
        // the refusing rule first: it is never in without the one before it
        for (prio, text) in rules.iter().rev() {
            if let Some(kind) = classify_rule6(text, fwmark, table) {
                found += 1;
                let del = linux_rule6_cmd("del", kind, *prio, fwmark, table);
                if !self.del_rule(&del) {
                    failed += 1;
                }
            }
        }
        (found, failed)
    }

    /// Refuse IPv6 beyond the local networks exactly while `wanted`. `false`:
    /// it is wanted and not in place.
    fn block_ipv6(&self, wanted: bool) -> bool {
        if !self.ipv6_stack() {
            return true;
        }
        let Some(rules) = self.rules6() else {
            return !wanted;
        };
        if !wanted {
            self.delete_own_rules6(&rules, self.fwmark, self.table);
            return true;
        }
        if self.no_rules6.load(Ordering::Relaxed) {
            self.say_once("no-rules6", || {
                "WARNING: this kernel has no policy rules for IPv6, so IPv6 cannot be refused \
                 while the exit node is in use"
                    .to_owned()
            });
            return false;
        }
        for kind in [RuleKind::MainSuppress, RuleKind::Blackhole] {
            let prio = kind.priority(self.rule_priority);
            let (mut ours, mut foreign) = (0, None);
            for (_, t) in rules.iter().filter(|(p, _)| *p == prio) {
                if classify_rule6(t, self.fwmark, self.table) == Some(kind) {
                    ours += 1;
                } else if !self.is_held(true, prio, t) {
                    foreign = Some(t);
                }
            }
            if ours > 0 && foreign.is_none() {
                for _ in 1..ours {
                    self.del_rule(&linux_rule6_cmd("del", kind, prio, self.fwmark, self.table));
                }
                lock_set(&self.in_place).insert((true, prio));
                continue;
            }
            let ok = if let Some(t) = foreign {
                self.say_once(&format!("foreign-rule6-{prio}"), || {
                    format!(
                        "WARNING: not installing the IPv6 policy rule at priority {prio}: \
                         another rule is there (`{t}`). Give this meshd another `rule_priority`"
                    )
                });
                false
            } else {
                self.record_table()
                    && self.add_rule(&linux_rule6_cmd("add", kind, prio, self.fwmark, self.table))
            };
            if !ok {
                // never the refusal without the rule that spares the LAN
                if kind == RuleKind::MainSuppress {
                    let prio = RuleKind::Blackhole.priority(self.rule_priority);
                    self.del_rule(&linux_rule6_cmd(
                        "del",
                        RuleKind::Blackhole,
                        prio,
                        self.fwmark,
                        self.table,
                    ));
                }
                return false;
            }
        }
        true
    }

    /// Lead IPv6 into the tunnel exactly while `wanted`: a default route in
    /// meshd's table and the rule that sends to it, between the two of
    /// [`block_ipv6`](LinuxNet::block_ipv6), which stay. `true`: it goes there.
    fn carry_ipv6(&self, wanted: bool) -> bool {
        if !self.ipv6_stack() || self.no_rules6.load(Ordering::Relaxed) {
            return false;
        }
        let Some(rules) = self.rules6() else {
            return false;
        };
        let prio = RuleKind::Table.priority(self.rule_priority);
        let at: Vec<&String> = rules
            .iter()
            .filter(|(p, _)| *p == prio)
            .map(|(_, t)| t)
            .collect();
        let ours =
            |t: &&String| classify_rule6(t, self.fwmark, self.table) == Some(RuleKind::Table);
        let have_rule = at.iter().any(ours);
        let t = self.table.to_string();
        // (an error: the table is not there yet)
        let have_route = self
            .quiet(&Cmd::new("ip", &["-6", "route", "show", "table", &t]))
            .is_some_and(|o| o.stdout.contains(&format!("default dev {} ", self.mesh_if)));
        let rule = |action| linux_rule6_cmd(action, RuleKind::Table, prio, self.fwmark, self.table);
        let route = |action| {
            let args = [
                "-6",
                "route",
                action,
                "default",
                "dev",
                &self.mesh_if,
                "table",
                &t,
            ];
            Cmd::new("ip", &args)
        };
        if !wanted {
            if have_rule {
                self.del_rule(&rule("del"));
            }
            if have_route {
                self.quiet(&route("del"));
            }
            return false;
        }
        if !have_route && !(self.record_table() && self.run(&route("add")).is_some()) {
            return false;
        }
        if have_rule {
            lock_set(&self.in_place).insert((true, prio));
            return true;
        }
        if let Some(t) = at.iter().find(|t| !self.is_held(true, prio, t)) {
            self.say_once(&format!("foreign-rule6-{prio}"), || {
                format!(
                    "WARNING: not installing the IPv6 policy rule at priority {prio}: another \
                     rule is there (`{t}`). Give this meshd another `rule_priority`"
                )
            });
            return false;
        }
        self.add_rule(&rule("add"))
    }

    /// Where the kernel would send a packet of meshd's users to `addr`;
    /// `None` if nowhere (refused), or if it cannot be asked.
    fn leads_to(&self, family: &str, addr: &str) -> Option<String> {
        let o = self.quiet(&Cmd::new("ip", &[family, "route", "get", addr]))?;
        let mut words = o.stdout.split_whitespace();
        let first = words.clone().next()?;
        if ["unreachable", "blackhole", "prohibit"].contains(&first) {
            return None;
        }
        words.find(|w| *w == "dev")?;
        words.next().map(str::to_owned)
    }

    fn uplink(&self) -> Option<String> {
        self.default_gateway().ok().flatten().map(|g| g.iface)
    }

    /// Connmark rules and `src_valid_mark` for an exit route. `Err(why)`: the
    /// routes must not go in.
    fn marks_ready(&self, want: &Want) -> std::result::Result<(), String> {
        let Err(e) = self.marks.ensure() else {
            return Ok(());
        };
        let rp = effective_rp_filter(&self.proc_root, self.uplink().as_deref());
        if want.blackhole {
            Err(format!(
                "exit_strict cannot be enforced: its blackhole route needs the connmark rules \
                 (without them the replies to meshd's own packets are dropped by the \
                 reverse-path filter), and they could not be installed: {e}"
            ))
        } else if rp == 1 {
            Err(format!(
                "the reverse-path filter is strict (rp_filter=1) and would drop the replies to \
                 meshd's own packets once the exit route is in, and the connmark rules that \
                 prevent that could not be installed: {e}. Install nftables or iptables, or set \
                 net.ipv4.conf.all.rp_filter and the uplink's to 2"
            ))
        } else {
            self.say_once("marks-unavailable", || {
                format!(
                    "WARNING: the connmark rules could not be installed ({e}); continuing, \
                     because the reverse-path filter is not strict"
                )
            });
            Ok(())
        }
    }
}

impl RouteNet for LinuxNet {
    fn default_gateway(&self) -> Result<Option<Gateway>> {
        let o = crate::platform::cmd::run_checked(
            &*self.runner,
            &Cmd::new("ip", &["-4", "route", "show", "default"]),
        )?;
        Ok(parse_linux_default(&o.stdout, &self.mesh_if))
    }

    fn set_base_route(&self, net: (Ipv4Addr, u8)) {
        *lock_set(&self.base) = Some(net);
    }

    fn set_base_route6(&self, net: Ipv6Addr) {
        *lock_set(&self.base6) = Some(net);
    }

    fn set_socket_port(&self, port: u16) {
        self.marks.set_port(port);
    }

    fn repairs(&self) -> u32 {
        self.marks.repairs()
    }

    fn sync(&self, want: &Want) -> Installed {
        let mut have = Installed::default();
        // ---- the connmark rules come first: with an exit route in, the
        // replies to meshd's packets need them
        let exit_routes = want.exit || want.blackhole;
        let mut want = want.clone();
        if exit_routes {
            if let Err(why) = self.marks_ready(&want) {
                self.say_once(&format!("refused-{why}"), || {
                    format!("WARNING: not installing the exit route: {why}")
                });
                // nothing half-way: the sysctl goes back too
                self.marks.remove();
                have.refused = Some(why);
                want.exit = false;
                want.blackhole = false;
            }
        }
        let routes_wanted = !want.subnets.is_empty() || want.exit || want.blackhole;
        let suppress_wanted = want.exit || want.blackhole;

        // ---- the routes in meshd's table
        let mut wanted: BTreeSet<Entry> = want
            .subnets
            .iter()
            .map(|&(n, p)| Entry::Subnet(n, p))
            .collect();
        wanted.extend(want.members.keys().map(|&ip| Entry::Subnet(ip, 32)));
        if want.exit {
            wanted.insert(Entry::Default);
        }
        let Some(text) = self.table_text(self.table) else {
            return have;
        };
        let (cur, foreign) = parse_table(&text, &self.mesh_if);
        let mut present: BTreeSet<Entry> = cur.into_iter().collect();
        if foreign {
            // the table is ours; other lines in it are leftovers
            crate::errln!(
                "meshd: table {} holds routes meshd did not put there; flushing it",
                self.table
            );
            if self.flush_table(self.table) {
                present.clear();
            }
        }
        // what is no longer wanted goes first: a default route must never
        // outlive the rules that keep the LAN out of it
        for e in present.difference(&wanted).cloned().collect::<Vec<_>>() {
            if self
                .run(&linux_route_cmd("del", &e, &self.mesh_if, self.table))
                .is_some()
            {
                present.remove(&e);
            }
        }

        // ---- the rules, suppressing ones first
        let Some(rules) = self.rules() else {
            return have;
        };
        let line4 = self.keep_mesh_rule(&rules);
        have.mesh_route = mesh_line(line4, self.keep_mesh_rule6());
        let mut ok = [false; 4];
        for (i, kind) in RuleKind::ALL.into_iter().enumerate() {
            let wanted = match kind {
                RuleKind::Table => routes_wanted,
                RuleKind::Blackhole => want.blackhole,
                _ => suppress_wanted,
            };
            // the blackhole goes in last, and only behind the rules that
            // keep the LAN and the subnet routes ahead of it
            let wanted_now = wanted && (kind != RuleKind::Blackhole || (ok[0] && ok[1] && ok[2]));
            ok[i] = self.ensure_rule(&rules, kind, wanted_now);
        }
        let table_rule = ok[2];
        let suppress = ok[0] && ok[1];
        have.blackhole = ok[3];

        // ---- add the routes. The exit route only goes in
        // behind the rules that keep the LAN and the subnet routes ahead of
        // them: if those are not in place, nothing is steered into the
        // tunnel and the machine stays on its normal path.
        // (many at once at a start: one `ip` for all)
        let mut missing: Vec<Entry> = wanted.difference(&present).cloned().collect();
        let members: Vec<Entry> = missing
            .iter()
            .filter(|e| matches!(e, Entry::Subnet(n, 32) if want.members.contains_key(n)))
            .cloned()
            .collect();
        if members.len() > 1 && self.record_table() {
            let mut batch = String::new();
            for e in &members {
                let cmd = linux_route_cmd("add", e, &self.mesh_if, self.table);
                batch += &(cmd.args[1..].join(" ") + "\n");
            }
            let cmd = Cmd::new("ip", &["-4", "-force", "-batch", "-"]).stdin(batch);
            if self.run(&cmd).is_some() {
                missing.retain(|e| !members.contains(e));
                present.extend(members);
            }
        }
        for e in missing {
            if matches!(e, Entry::Default) && !(suppress && table_rule) {
                continue;
            }
            if !self.record_table() {
                break;
            }
            if self
                .run(&linux_route_cmd("add", &e, &self.mesh_if, self.table))
                .is_some()
            {
                present.insert(e);
            }
        }
        // Without the table rule nothing sends traffic to the routes.
        for e in &present {
            match e {
                Entry::Subnet(n, p) if table_rule && want.subnets.contains(&(*n, *p)) => {
                    have.subnets.insert((*n, *p));
                }
                Entry::Default => have.exit = table_rule && suppress,
                Entry::Subnet(..) => {}
            }
        }
        // ---- IPv6 goes around the tunnel: refused while IPv4 goes in
        let mut block = have.exit || have.blackhole;
        if block {
            // behind a 464XLAT translator meshd's own packets leave it as
            // unmarked IPv6: refused, the tunnel would have no carrier
            have.clat = self.uplink().filter(|i| i.starts_with("clat"));
            block = have.clat.is_none();
        }
        // a firewall's reverse-path check must see meshd's replies marked
        // before the refusal is there to meet
        if block && self.ipv6_stack() {
            if let Err(e) = self.marks.ensure6() {
                self.say_once("marks6-unavailable", || {
                    format!(
                        "WARNING: the IPv6 mark rule could not be installed ({e}). A firewall \
                         that checks the reverse path (firewalld's IPv6_rpfilter) would drop the \
                         replies to meshd's own IPv6 packets while the exit node is in use"
                    )
                });
            }
        }
        let done = self.block_ipv6(block);
        if !(block && done) {
            self.marks.remove6();
        }
        // only behind the rule that keeps the LAN out of the tunnel
        have.ipv6_carried = self.carry_ipv6(want.exit6 && have.exit && block && done);
        have.ipv6_blocked = block && done && !have.ipv6_carried && self.ipv6_stack();
        have.ipv6_open = block && !done && self.has_ipv6();
        // ---- the earlier strict run's rules go once ours hold (or this run
        // has given up on holding)
        if have.blackhole || !want.blackhole {
            self.release_held();
        }
        // ---- and does the kernel do what was asked for?
        if have.exit {
            have.bypass4 = self.leads_to("-4", PROBE4).filter(|i| *i != self.mesh_if);
        }
        if have.ipv6_blocked {
            have.bypass6 = self.leads_to("-6", PROBE6);
        }
        if have.ipv6_carried {
            have.bypass6 = self.leads_to("-6", PROBE6).filter(|i| *i != self.mesh_if);
        }
        // ---- nor do routes of the local network lead round it?
        if have.exit || have.blackhole {
            let mut around = Vec::new();
            for (family, v6) in [("-4", false), ("-6", true)] {
                if v6 && !(have.ipv6_blocked || have.ipv6_carried) {
                    continue;
                }
                let args = [family, "route", "show", "table", "main"];
                if let Some(o) = self.quiet(&Cmd::new("ip", &args)) {
                    around.extend(linux_around(&o.stdout, &self.mesh_if, v6));
                }
            }
            // and no name server that is asked by its link? (not one that a
            // route named above leads to anyway)
            if have.exit {
                let asked = resolved::servers_of_links(&self.root, &self.mesh_if);
                have.dns = name_servers(&asked, &around, have.ipv6_carried);
            }
            have.around = name_routes(&around);
        }
        // ---- no exit route any more: the connmark rules can go
        if !exit_routes {
            self.marks.remove();
        }
        have
    }

    fn hold_strict(&self) {
        self.hold_strict.store(true, Ordering::Relaxed);
    }

    fn remove_stale(&self, prev: Option<&Changes>) -> bool {
        let mut found = false;
        // an earlier run's leftovers, found by what it recorded: its
        // connmark objects and its table
        let mut pairs = vec![(self.table, self.fwmark)];
        if let Some(c) = prev {
            if let (Some(t), Some(m)) = (c.policy_table, c.policy_fwmark) {
                if (t, m) != (self.table, self.fwmark) {
                    pairs.push((t, m));
                }
            }
            if let Some(t) = c.policy_table {
                if t != self.table {
                    if let Some(text) = self.table_text(t) {
                        if !text.trim().is_empty() {
                            found = true;
                            self.flush_table(t);
                        }
                    }
                }
            }
        }
        if let Some(c) = prev {
            if let (Some(net), Some(prio)) = (&c.mesh_rule, c.mesh_rule_priority) {
                if let Ok(net) = crate::cert::parse_cidr(net) {
                    found |= self.delete_mesh_rule(net, prio);
                    let mark = c.policy_fwmark.unwrap_or(self.fwmark);
                    let table = c.policy_table.unwrap_or(self.table);
                    found |= self.delete_member_rule(net, prio, mark, table);
                }
            }
            let net6 = c.mesh_rule6.as_ref().and_then(|n| n.strip_suffix("/48"));
            if let (Some(Ok(net)), Some(prio)) =
                (net6.map(str::parse::<Ipv6Addr>), c.mesh_rule_priority)
            {
                found |= self.del_rule(&linux_mesh_rule6_cmd("del", net, prio));
            }
        }
        // rules: ours by table and mark, at whatever priority; nobody
        // else's, even at one of our priorities
        if let Some(mut rules) = self.rules() {
            self.hold(&mut rules, &pairs, false);
            for &(t, m) in &pairs {
                let (n, _) = self.delete_own_rules(&rules, m, t);
                found |= n > 0;
                // one that an older release left when it cleared up after a
                // killed run: there is no record of it then
                for (prio, text) in &rules {
                    if let Some(net) = member_rule_net(text, m, t) {
                        found |= self.del_rule(&linux_member_rule_cmd("del", net, *prio, m, t));
                    }
                }
            }
        }
        if self.ipv6_stack() {
            if let Some(mut rules) = self.rules6() {
                self.hold(&mut rules, &pairs, true);
                for (t, m) in pairs {
                    let (n, _) = self.delete_own_rules6(&rules, m, t);
                    found |= n > 0;
                }
            }
        }
        if let Some(text) = self.table_text(self.table) {
            if !text.trim().is_empty() {
                found = true;
                self.flush_table(self.table);
            }
        }
        if found {
            crate::errln!(
                "meshd: removed stale policy rules and routes (table {}) from an earlier run",
                self.table
            );
        }
        found
    }

    fn preflight(&self) -> Result<()> {
        let Some(rules) = self.rules() else {
            return Ok(());
        };
        for kind in RuleKind::ALL {
            let prio = kind.priority(self.rule_priority);
            if let Some((_, text)) = rules
                .iter()
                .find(|(p, t)| *p == prio && !self.is_held(false, prio, t))
            {
                return Err(Error::state(format!(
                    "the policy rule priority {prio} is already used by another rule (`{prio}: \
                     {text}`); meshd needs {}, {}, {} and {}. Set another `rule_priority` in \
                     config.toml. (Two meshd instances on one host need their own runtime_dir, \
                     interface, route_table, fwmark and rule_priority.)",
                    RuleKind::TableSuppress.priority(self.rule_priority),
                    RuleKind::MainSuppress.priority(self.rule_priority),
                    RuleKind::Table.priority(self.rule_priority),
                    RuleKind::Blackhole.priority(self.rule_priority),
                )));
            }
        }
        Ok(())
    }

    fn remove_all(&self) -> bool {
        let mut clean = true;
        let base = *lock_set(&self.base);
        if let Some(net) = base {
            let prio = mesh_rule_priority(self.rule_priority);
            self.delete_mesh_rule(net, prio);
            self.delete_member_rule(net, prio, self.fwmark, self.table);
        }
        let base6 = *lock_set(&self.base6);
        if let Some(net) = base6 {
            let prio = mesh_rule_priority(self.rule_priority);
            self.del_rule(&linux_mesh_rule6_cmd("del", net, prio));
        }
        match self.rules() {
            Some(rules) => {
                let (_, failed) = self.delete_own_rules(&rules, self.fwmark, self.table);
                if failed > 0 {
                    clean = false;
                }
            }
            None => clean = false,
        }
        self.carry_ipv6(false);
        if self.ipv6_stack() {
            match self.rules6() {
                Some(rules) => {
                    clean &= self.delete_own_rules6(&rules, self.fwmark, self.table).1 == 0;
                }
                None => clean = false,
            }
        }
        match self.table_text(self.table) {
            Some(t) if t.trim().is_empty() => {}
            Some(_) => clean &= self.flush_table(self.table),
            None => clean = false,
        }
        clean &= self.release_held();
        clean &= self.marks.remove();
        clean
    }
}

// ---------------------------------------------------------------------------
// macOS
// ---------------------------------------------------------------------------

/// `route -n add|delete -net net/prefix -interface <mesh>`. Never `change`:
/// a route that exists is somebody's, and is left alone.
pub fn macos_route_cmd(action: &str, net: Ipv4Addr, p: u8, mesh_if: &str) -> Cmd {
    Cmd::with_args(
        "route",
        vec![
            "-n".into(),
            action.into(),
            "-net".into(),
            cidr_text(net, p),
            "-interface".into(),
            mesh_if.into(),
        ],
    )
}

/// Does the output of `route -n get -net X/p` describe exactly that route,
/// out of `iface`?
pub fn macos_route_is(text: &str, net: Ipv4Addr, p: u8, iface: &str) -> bool {
    let mut dest = None;
    let mut mask = None;
    let mut ifc = None;
    for l in text.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("destination:") {
            // `route` prints 0.0.0.0 as `default`; the mask tells them apart
            dest = match v.trim() {
                "default" => Some(Ipv4Addr::UNSPECIFIED),
                v => v.parse::<Ipv4Addr>().ok(),
            };
        } else if let Some(v) = l.strip_prefix("mask:") {
            mask = v.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(v) = l.strip_prefix("interface:") {
            ifc = Some(v.trim().to_owned());
        }
    }
    dest == Some(net) && mask == Some(prefix_to_netmask(p)) && ifc.as_deref() == Some(iface)
}

/// The index to bind to. `None` is an error: binding to "no interface" takes
/// the binding away, and a probe without it goes through the tunnel and
/// succeeds.
#[cfg(any(target_os = "macos", test))]
fn probe_index(iface: &str) -> std::io::Result<std::num::NonZeroU32> {
    crate::platform::sys::if_index(iface)
        .and_then(std::num::NonZeroU32::new)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("there is no interface {iface}"),
            )
        })
}

/// Can a socket bound to `iface` (as meshd's are) reach an address outside
/// the local networks? A UDP `connect` does the route lookup and sends
/// nothing. `192.0.2.1` is a documentation address: nobody routes it
/// specifically, and it falls into the `128/1` half of the exit route.
fn bound_probe(iface: &str) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let index = probe_index(iface)?;
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        s.bind_device_by_index_v4(Some(index))?;
        s.connect(&std::net::SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9).into())?;
    }
    let _ = iface;
    Ok(())
}

/// The probe's answer is "no", not "could not find out".
fn is_unreachable(e: &std::io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH)
    )
}

/// `route -n add|delete -ifscope <if> [-proto1] -net default <gateway>`;
/// `-interface <if>` for a link without a next hop (PPP, another VPN's
/// `utun`). macOS ignores the gateway when deleting, so a delete must be
/// checked first. `-proto1` marks the one meshd adds: macOS replaces it with
/// an unmarked one of its own when it wants that route itself.
pub fn macos_scoped_cmd(action: &str, route: &Gateway) -> Cmd {
    let mut a: Vec<String> = ["-n", action, "-ifscope", &route.iface]
        .map(String::from)
        .to_vec();
    if action == "add" {
        a.push("-proto1".into());
    }
    a.extend(["-net".into(), "default".into()]);
    match route.ip {
        Some(ip) => a.push(ip.to_string()),
        None => a.extend(["-interface".into(), route.iface.clone()]),
    }
    Cmd::with_args("route", a)
}

// (for fuzz/ only: a way in to what has none; not in any build of meshd)
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_macos_parsers(text: &str, route: &Gateway, net: &str) {
    let _ = macos_scoped_is_ours(text, route);
    let _ = macos_block6_of(text, net);
}

/// Does the output of `route -n get -ifscope <if> default` show `route` as
/// meshd adds it? A lookup that finds no scoped default answers with the
/// unscoped one, which has neither flag.
fn macos_scoped_is_ours(text: &str, route: &Gateway) -> bool {
    let field = |name: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(name))
            .map(str::trim)
    };
    let flags: Vec<&str> = field("flags:")
        .map(|f| f.trim_matches(['<', '>']).split(',').collect())
        .unwrap_or_default();
    field("destination:") == Some("default")
        && field("interface:") == Some(route.iface.as_str())
        && field("gateway:").and_then(|g| g.parse().ok()) == route.ip
        && flags.contains(&"IFSCOPE")
        && flags.contains(&"PROTO1")
}

/// A whole answer of `netstat -rn -f inet`: a working system has at least the
/// loopback route, so there is always a section with its header.
fn is_routing_table(o: &Output) -> bool {
    o.stdout.lines().any(|l| l.trim() == "Internet:")
        && o.stdout.lines().any(|l| l.starts_with("Destination"))
        && !o.stderr.lines().any(|l| l.starts_with("netstat:"))
}

/// Apple's `route` exits 0 when the kernel refuses a change and only says so
/// in text. What it says is not the last word: the table is read back.
fn route_said_ok(o: &Output) -> bool {
    let text = o.combined();
    o.ok && !text.contains("File exists") && !text.contains("route: ")
}

type Probe = Box<dyn Fn(&str) -> std::io::Result<()> + Send + Sync>;

/// What `netstat` shows for one of [`MAC_BLOCK6`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Block6 {
    Absent,
    /// A reject route via `::1`, as meshd adds it.
    Reject,
    /// Some other route for it (another VPN's).
    Other,
    Unknown,
}

fn macos_block6_of(text: &str, net: &str) -> Block6 {
    let line = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.first() == Some(&net));
    match line.as_deref() {
        None => Block6::Absent,
        Some([_, "::1", flags, ..]) if flags.contains('R') => Block6::Reject,
        Some(_) => Block6::Other,
    }
}

/// `route -n add|delete -inet6 -net NET ::1 [-reject]`.
pub fn macos_block6_cmd(action: &str, net: &str) -> Cmd {
    let mut c = Cmd::new("route", &["-n", action, "-inet6", "-net", net, "::1"]);
    if action == "add" {
        c.args.push("-reject".into());
    }
    c
}

/// The routes of `netstat -rn -f inet6` as `(destination, length, interface)`,
/// without the scoped and the cloned ones; `None` if it is no table.
fn macos_routes6(text: &str) -> Option<Vec<(Ipv6Addr, u8, String)>> {
    text.lines().find(|l| l.trim() == "Internet6:")?;
    let line = |l: &str| {
        let mut w = l.split_whitespace();
        let (dest, len) = w.next()?.split_once('/')?;
        let dest = dest.split('%').next()?.parse().ok()?;
        let (_gateway, flags, iface) = (w.next()?, w.next()?, w.next()?);
        (!flags.contains(['I', 'W'])).then(|| (dest, len.parse().ok(), iface.to_owned()))
    };
    let routes = text.lines().filter_map(line);
    Some(routes.filter_map(|(d, l, i)| Some((d, l?, i))).collect())
}

/// The /48 and its two halves, as `(network, length)`.
fn mesh6_routes(net: Ipv6Addr) -> [(Ipv6Addr, u8); 3] {
    let mut upper = net.octets();
    upper[6] |= 0x80;
    [(net, 48), (net, 49), (Ipv6Addr::from(upper), 49)]
}

/// `route -n add|delete -inet6 -net NET/LEN -interface <mesh>`.
pub fn macos_mesh6_cmd(action: &str, (net, len): (Ipv6Addr, u8), mesh_if: &str) -> Cmd {
    let net = format!("{net}/{len}");
    Cmd::new(
        "route",
        &["-n", action, "-inet6", "-net", &net, "-interface", mesh_if],
    )
}

/// The one line to say of the mesh network's two routes, IPv4's and IPv6's:
/// a warning goes before a note.
fn mesh_line(v4: Option<String>, v6: Option<String>) -> Option<String> {
    let bad = |l: &Option<String>| l.as_ref().is_some_and(|l| l.starts_with("warning"));
    if bad(&v6) && !bad(&v4) {
        v6
    } else {
        v4.or(v6)
    }
}

/// What meshd has added.
#[derive(Default)]
struct Mine {
    /// An IPv6 reject route of meshd's is, or may be, in.
    block6: bool,
    /// Routes through the mesh interface.
    routes: BTreeSet<(Ipv4Addr, u8)>,
    /// Those of them that are there for a known computer of the mesh only.
    members: BTreeSet<(Ipv4Addr, u8)>,
    /// The scoped default on the uplink, if it is meshd's.
    scoped: Option<Gateway>,
    /// The last reading failed and nothing was changed for it.
    unreadable: bool,
    /// The same for the probe.
    unprobed: bool,
    /// The last line about the mesh network's route.
    mesh_route: Option<String>,
    /// Routes of the mesh's /48 that meshd added (the system adds the /48
    /// with the address). They go with the interface.
    routes6: BTreeSet<(Ipv6Addr, u8)>,
    /// The last line about the /48.
    mesh_route6: Option<String>,
    /// Halves that should be gone were still in at the last look.
    stuck: bool,
    /// When each route that had vanished was last put back.
    repaired: BTreeMap<(Ipv4Addr, u8), Vec<Instant>>,
    /// The last failed check of the exit route.
    probe_failed: Option<ProbeFailure>,
}

/// What `netstat` shows.
struct Table {
    defaults: Vec<MacDefault>,
    routes: Vec<MacRoute>,
}

impl Table {
    /// The interface that the route to `net/p` leads through.
    fn holder(&self, (net, p): (Ipv4Addr, u8)) -> Option<&str> {
        self.routes
            .iter()
            .find(|r| r.net == net && r.prefix == p)
            .map(|r| r.iface.as_str())
    }

    fn has_ours(&self, route: &Gateway) -> bool {
        self.defaults
            .iter()
            .any(|d| d.scoped && d.proto1 && d.route == *route)
    }
}

/// Why `ensure_scoped` did not succeed.
enum NoScoped {
    /// The exit route must not go in.
    Refused(String),
    /// The table could not be read.
    Unknown(String),
}

/// What became of a scoped default that was to be removed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Removal {
    Deleted,
    /// Not there, or not meshd's: nothing to remember.
    Gone,
    Stays,
    Unknown,
}

pub struct MacNet {
    pub runner: Arc<dyn Runner>,
    pub mesh_if: String,
    pub state: Arc<StateFile>,
    /// The mesh network's own route (not reported as an accepted route; an
    /// existing one is expected and not worth a warning).
    base: Mutex<Option<(Ipv4Addr, u8)>>,
    /// The mesh's IPv6 /48.
    base6: Mutex<Option<Ipv6Addr>>,
    mine: Mutex<Mine>,
    /// [`bound_probe`], replaceable in tests.
    probe: Probe,
    /// Wanted routes that another interface holds, and which.
    foreign: Mutex<BTreeMap<(Ipv4Addr, u8), String>>,
    retry: AtomicBool,
    /// [`PROBE_HOLD`], replaceable in tests.
    probe_hold: Duration,
    /// The addresses of this machine's interfaces, replaceable in tests.
    local: Box<dyn Fn() -> Vec<Ipv4Addr> + Send + Sync>,
    /// The rules that end what was open before the exit route.
    pf: ExitPf,
}

/// The addresses of the cards, for [`ExitPf`]. A debug build, as the tests
/// use it, takes the cards to put rules on from `MESHD_TEST_PF_CARDS` (names
/// with commas between, or `none`): a test must not end the connections of
/// the machine it runs on.
fn pf_cards() -> Cards {
    let all = || list_addrs().unwrap_or_default();
    #[cfg(debug_assertions)]
    if let Ok(only) = std::env::var("MESHD_TEST_PF_CARDS") {
        return Box::new(move || {
            let mut all = all();
            all.retain(|a| only.split(',').any(|n| n == a.name));
            all
        });
    }
    Box::new(all)
}

/// Another VPN's interface: a route it has for one address stays.
fn is_vpn(iface: &str) -> bool {
    ["utun", "ipsec", "tun", "tap"]
        .iter()
        .any(|p| iface.starts_with(p))
}

/// `route -n delete -host <ip>`: whatever leads to that one address.
fn macos_forget_cmd(ip: Ipv4Addr) -> Cmd {
    Cmd::new("route", &["-n", "delete", "-host", &ip.to_string()])
}

/// `10.77.0.3 (studio), 10.77.0.4 (nas)`: the known computers in `net/p`.
fn held_names(
    members: &BTreeMap<Ipv4Addr, String>,
    routed: &BTreeSet<(Ipv4Addr, u8)>,
    net: (Ipv4Addr, u8),
) -> String {
    let held: Vec<String> = members
        .iter()
        .filter(|(ip, _)| routed.contains(&(**ip, 32)) && net_contains(net.0, net.1, **ip))
        .map(|(ip, name)| format!("{ip} ({name})"))
        .collect();
    match held.len() {
        0 => "none".to_owned(),
        1..=8 => held.join(", "),
        more => format!("{} and {} more", held[..8].join(", "), more - 8),
    }
}

fn fought_over(times: &[Instant]) -> bool {
    times.iter().filter(|t| t.elapsed() < FIGHT_WINDOW).count() >= FIGHT_REPAIRS
}

/// The line about a route that something keeps removing.
fn contested(mine: &Mine) -> Option<String> {
    let (&(n, p), _) = mine.repaired.iter().find(|(_, times)| fought_over(times))?;
    Some(format!(
        "warning: something keeps removing the route {} (another VPN?); meshd puts it back only \
         every 30 s now",
        cidr_text(n, p)
    ))
}

/// A failed check of the exit route.
struct ProbeFailure {
    at: Instant,
    /// The uplink it was made on: every Wi-Fi is `en0`, so its gateway too.
    uplink: Gateway,
    why: String,
    /// The one before it failed too, on the same uplink.
    again: bool,
}

fn lock_set<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A scoped default that is not meshd's will do if it leads where the default
/// route does. Without a gateway on an uplink that has one, every address
/// would look like a neighbour, and nothing would arrive.
fn check_foreign_scoped(theirs: &Gateway, primary: &Gateway) -> std::result::Result<(), NoScoped> {
    let Some(gw) = primary.ip else {
        return Ok(());
    };
    if theirs.ip == Some(gw) {
        return Ok(());
    }
    let iface = &primary.iface;
    let how = theirs.ip.map_or_else(
        || "has no gateway".to_owned(),
        |ip| format!("goes via {ip}"),
    );
    Err(NoScoped::Refused(format!(
        "the scoped default route on {iface} {how}, but the network's gateway is {gw}; it is \
         not meshd's, so meshd leaves it alone. Remove it with `sudo route -n delete -ifscope \
         {iface} -net default`"
    )))
}

/// Does the output of `ifconfig <if>` list the address `ip`?
pub fn macos_interface_has_addr(text: &str, ip: &str) -> bool {
    text.lines().any(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("inet") && w.next() == Some(ip)
    })
}

impl MacNet {
    /// Delete everything in `mine` and record that: the routes through the
    /// mesh interface (the exit halves first), then the scoped default. That
    /// one stays, and stays recorded, while a half may still be in: the
    /// halves are never in without it.
    fn delete_all(&self, mine: &mut Mine) -> bool {
        // (the rules are never in without the exit route)
        self.pf.down();
        self.remove_mesh6(mine);
        let mut all: Vec<(Ipv4Addr, u8)> = mine.routes.iter().copied().collect();
        all.sort_by_key(|r| u8::from(!EXIT_HALVES.contains(r)));
        for r in all {
            if self.delete_route(r, &self.mesh_if) {
                mine.routes.remove(&r);
            }
        }
        let recorded = self.record(&mine.routes);
        let scoped = !EXIT_HALVES.iter().any(|h| mine.routes.contains(h))
            && matches!(self.drop_scoped(mine), Removal::Deleted | Removal::Gone);
        // IPv6 stays refused while IPv4 still goes into the tunnel
        let block6 = EXIT_HALVES.iter().any(|h| mine.routes.contains(h)) || {
            self.block_ipv6(mine, false);
            !mine.block6
        };
        recorded && scoped && block6 && mine.routes.is_empty()
    }

    fn read_block6(&self) -> [Block6; 2] {
        match self
            .runner
            .run(&Cmd::new("netstat", &["-rn", "-f", "inet6"]))
        {
            Ok(o) if o.ok && o.stdout.lines().any(|l| l.trim() == "Internet6:") => {
                MAC_BLOCK6.map(|net| macos_block6_of(&o.stdout, net))
            }
            _ => [Block6::Unknown; 2],
        }
    }

    fn record_block6(&self, on: bool) -> bool {
        match self.state.update(|c| c.mac_block6 = on) {
            Ok(()) => true,
            Err(e) => {
                crate::errln!("meshd: not changing routes: {e}");
                false
            }
        }
    }

    /// Refuse IPv6 beyond the local networks exactly while `wanted`, with the
    /// reject routes of [`MAC_BLOCK6`]. Only a route that looks as meshd adds
    /// it is removed. `false`: wanted, and not all in place.
    fn block_ipv6(&self, mine: &mut Mine, wanted: bool) -> bool {
        if !wanted && !mine.block6 {
            return true;
        }
        let now = self.read_block6();
        if !wanted {
            if now.contains(&Block6::Unknown) {
                return true;
            }
            for (net, was) in MAC_BLOCK6.iter().zip(now) {
                if was == Block6::Reject {
                    let _ = self.runner.run(&macos_block6_cmd("delete", net));
                }
            }
            if !now.contains(&Block6::Reject) || !self.read_block6().contains(&Block6::Reject) {
                mine.block6 = false;
                self.record_block6(false);
            }
            return true;
        }
        if now.contains(&Block6::Unknown) {
            return mine.block6;
        }
        if now.contains(&Block6::Absent) {
            // record first: a crash right after the `add` must leave a note
            if !self.record_block6(true) {
                return false;
            }
            let mut done = true;
            for (net, was) in MAC_BLOCK6.iter().zip(now) {
                if was != Block6::Absent {
                    done &= was == Block6::Reject;
                    continue;
                }
                let add = macos_block6_cmd("add", net);
                let out = self.runner.run(&add);
                let index = usize::from(*net != MAC_BLOCK6[0]);
                let added = match self.read_block6()[index] {
                    Block6::Reject => true,
                    Block6::Unknown => out.as_ref().is_ok_and(route_said_ok),
                    Block6::Absent | Block6::Other => false,
                };
                if added {
                    mine.block6 = true;
                } else if let Ok(o) = out {
                    crate::errln!("meshd: `{add}` failed: {}", failure_text(&o));
                }
                done &= added;
            }
            mine.block6 |= now.contains(&Block6::Reject);
            if !mine.block6 {
                self.record_block6(false);
            }
            return done;
        }
        mine.block6 |= now.contains(&Block6::Reject);
        now == [Block6::Reject; 2]
    }

    /// [`block_ipv6`](MacNet::block_ipv6), and what to say about it.
    ///
    /// Between two networks (`waiting`: an exit node is in use, and IPv4 has
    /// no network to go to it through) it stays: IPv6 is often back seconds
    /// before IPv4, and would go out directly.
    fn sync_block6(&self, mine: &mut Mine, waiting: bool, have: &mut Installed) {
        let wanted =
            EXIT_HALVES.iter().all(|h| mine.routes.contains(h)) || (waiting && mine.block6);
        let done = self.block_ipv6(mine, wanted);
        have.ipv6_blocked = wanted && done;
        have.ipv6_open = wanted && !done && self.has_ipv6();
    }

    /// What `route -n get` says of `addr`: the interface it leads through;
    /// `None` if it is refused, or if nothing can be told.
    fn leads_to(&self, inet6: bool, addr: &str) -> Option<String> {
        let mut args = vec!["-n", "get"];
        args.extend(inet6.then_some("-inet6"));
        args.push(addr);
        let o = self.runner.run(&Cmd::new("route", &args)).ok()?;
        let field = |name: &str| {
            o.stdout
                .lines()
                .find_map(|l| l.trim().strip_prefix(name))
                .map(str::trim)
        };
        let refused =
            field("flags:").is_some_and(|f| f.contains("REJECT") || f.contains("BLACKHOLE"));
        (!refused).then(|| field("interface:").map(str::to_owned))?
    }

    /// Does the kernel do what was asked for?
    fn check_bypass(&self, have: &mut Installed) {
        if have.exit {
            have.bypass4 = self.leads_to(false, PROBE4).filter(|i| *i != self.mesh_if);
        }
        if have.ipv6_blocked {
            have.bypass6 = self.leads_to(true, PROBE6);
        }
        if have.exit {
            let mut around = Vec::new();
            for (family, v6) in [("inet", false), ("inet6", true)] {
                if v6 && !have.ipv6_blocked {
                    continue;
                }
                let cmd = Cmd::new("netstat", &["-rn", "-f", family]);
                if let Ok(o) = self.runner.run(&cmd) {
                    around.extend(macos_around(&o.stdout, &self.mesh_if, v6));
                }
            }
            have.around = name_routes(&around);
        }
    }

    /// The exit route failed its check a moment ago on this very uplink:
    /// trying again at once would only send everything into it for a moment,
    /// over and over.
    fn held_back(&self, mine: &Mine, table: &Table) -> Option<String> {
        let f = mine.probe_failed.as_ref()?;
        let now = macos_primary(&table.defaults, &self.mesh_if)?;
        // one failure may be a moment of a change of network
        let hold = if f.again {
            self.probe_hold
        } else {
            self.probe_hold.min(PROBE_FIRST_HOLD)
        };
        if f.at.elapsed() >= hold || now != f.uplink {
            return None;
        }
        if !f.again {
            self.retry.store(true, Ordering::Relaxed);
        }
        Some(f.why.clone())
    }

    fn has_ipv6(&self) -> bool {
        self.runner
            .run(&Cmd::new("route", &["-n", "get", "-inet6", "default"]))
            .ok()
            .is_some_and(|o| o.ok && o.stdout.contains("interface:"))
    }

    fn table(&self) -> Result<Table> {
        match self
            .runner
            .run(&Cmd::new("netstat", &["-rn", "-f", "inet"]))
        {
            // it exits 0 also when it cannot read the table: then there is a
            // warning, and no `Internet:` section
            Ok(o) if o.ok && is_routing_table(&o) => Ok(Table {
                defaults: parse_macos_defaults(&o.stdout),
                routes: parse_macos_routes(&o.stdout),
            }),
            Ok(o) => Err(Error::state(format!(
                "`netstat -rn` failed: {}",
                failure_text(&o)
            ))),
            Err(e) => Err(Error::state(format!("cannot run `netstat`: {e}"))),
        }
    }

    /// No route of ours for `r` through `iface`, by `table`. A route that is
    /// only missing there is asked for a second way; `false` if the two
    /// disagree: nothing is then known, and it stays in the record.
    fn not_ours(&self, table: &Table, r: (Ipv4Addr, u8), iface: &str) -> bool {
        match table.holder(r) {
            Some(i) => i != iface,
            None => !self.present(r.0, r.1, iface),
        }
    }

    /// The scoped default `route`, meshd's own, is in the table, by either of
    /// the two ways of asking.
    fn scoped_in(&self, table: &Table, route: &Gateway) -> bool {
        table.has_ours(route) || self.scoped_present(route)
    }

    fn scoped_present(&self, route: &Gateway) -> bool {
        let get = Cmd::new("route", &["-n", "get", "-ifscope", &route.iface, "default"]);
        self.runner
            .run(&get)
            .ok()
            .is_some_and(|o| macos_scoped_is_ours(&o.stdout, route))
    }

    /// Delete the route `r` if it leads through `iface`. `true`: no route of
    /// ours for it is left (deleted, gone already, or somebody else's).
    /// macOS deletes by destination alone, so the interface is checked first.
    fn delete_route(&self, r: (Ipv4Addr, u8), iface: &str) -> bool {
        match self.table() {
            Ok(t) if t.holder(r) != Some(iface) => return self.not_ours(&t, r, iface),
            Ok(_) => {}
            // the other way of asking; a "no" from it proves nothing
            Err(_) if self.present(r.0, r.1, iface) => {}
            Err(e) => {
                crate::errln!("meshd: cannot check the route {}: {e}", cidr_text(r.0, r.1));
                return false;
            }
        }
        let cmd = macos_route_cmd("delete", r.0, r.1, iface);
        let out = self.runner.run(&cmd);
        let gone = match self.table() {
            Ok(t) => self.not_ours(&t, r, iface),
            Err(_) => out.as_ref().is_ok_and(route_said_ok) && !self.present(r.0, r.1, iface),
        };
        if !gone {
            let why = match out {
                Ok(o) => failure_text(&o),
                Err(e) => e.to_string(),
            };
            crate::errln!("meshd: `{cmd}` failed: {why}");
        }
        gone
    }

    fn record_scoped(&self, route: Option<&Gateway>) -> bool {
        let done = self.state.update(|c| {
            c.mac_scoped_if = route.map(|r| r.iface.clone());
            c.mac_scoped_gw = route.and_then(|r| r.ip).map(|ip| ip.to_string());
        });
        done.map_err(|e| crate::errln!("meshd: not changing routes: {e}"))
            .is_ok()
    }

    /// Delete the scoped default `route` if it is still what is in the table
    /// (same interface, same next hop, and marked `-proto1`); anything else
    /// there is somebody else's.
    fn delete_scoped(&self, route: &Gateway) -> Removal {
        match self.table() {
            Ok(t) if t.has_ours(route) => {}
            Ok(_) if self.scoped_present(route) => return Removal::Unknown,
            Ok(_) => return Removal::Gone,
            Err(e) => {
                crate::errln!("meshd: cannot check the scoped default route: {e}");
                return Removal::Unknown;
            }
        }
        let cmd = macos_scoped_cmd("delete", route);
        let out = self.runner.run(&cmd);
        match self.table() {
            Ok(t) if !self.scoped_in(&t, route) => Removal::Deleted,
            Ok(_) => {
                let why = match out {
                    Ok(o) => failure_text(&o),
                    Err(e) => e.to_string(),
                };
                crate::errln!("meshd: `{cmd}` failed: {why}");
                Removal::Stays
            }
            Err(_) => Removal::Unknown,
        }
    }

    /// Remove our scoped default, if we have one. After `Stays` or `Unknown`
    /// it is, or may be, still there, and it stays in the record to be tried
    /// again.
    fn drop_scoped(&self, mine: &mut Mine) -> Removal {
        let Some(route) = mine.scoped.clone() else {
            return Removal::Gone;
        };
        let what = self.delete_scoped(&route);
        if matches!(what, Removal::Deleted | Removal::Gone) {
            mine.scoped = None;
            // a record that cannot be written only keeps a stale note
            self.record_scoped(None);
        }
        what
    }

    /// Make sure that the default route's interface has a scoped default
    /// route, so that meshd's bound sockets can still send once the exit
    /// route is in. One that is there already is used and never touched.
    fn ensure_scoped(
        &self,
        mine: &mut Mine,
        table: &Table,
    ) -> std::result::Result<String, NoScoped> {
        use NoScoped::{Refused, Unknown};
        let Some(primary) = macos_primary(&table.defaults, &self.mesh_if) else {
            return Err(Refused(
                "there is no default route to send meshd's own packets through".into(),
            ));
        };
        let iface = primary.iface.clone();
        if mine.scoped.as_ref() == Some(&primary) && self.scoped_in(table, &primary) {
            return Ok(iface);
        }
        // one that is not the record's: somebody else's
        let there = table.defaults.iter().find(|d| {
            d.scoped
                && d.route.iface == iface
                && !(d.proto1 && mine.scoped.as_ref() == Some(&d.route))
        });
        if let Some(d) = there {
            check_foreign_scoped(&d.route, &primary)?;
            // ours, on an interface that was the uplink before, can go
            self.drop_scoped(mine);
            return Ok(iface);
        }
        // ours for another network, another next hop, or gone
        if let Some(old) = mine.scoped.clone() {
            let why = format!(
                "the old scoped default route on {} could not be removed",
                old.iface
            );
            match self.drop_scoped(mine) {
                Removal::Deleted | Removal::Gone => {}
                Removal::Stays => return Err(Refused(why)),
                Removal::Unknown => return Err(Unknown(why)),
            }
        }
        // record first: a crash right after the `add` must leave a note
        if !self.record_scoped(Some(&primary)) {
            return Err(Refused("the state file cannot be written".into()));
        }
        let add = macos_scoped_cmd("add", &primary);
        let out = self.runner.run(&add);
        let ours = match self.table() {
            Ok(t) => self.scoped_in(&t, &primary),
            Err(_) => out.as_ref().is_ok_and(route_said_ok),
        };
        if ours {
            mine.scoped = Some(primary);
            return Ok(iface);
        }
        self.record_scoped(None);
        let why = match out {
            Ok(o) => failure_text(&o),
            Err(e) => e.to_string(),
        };
        Err(Refused(format!(
            "meshd's own packets could not get past the exit route: `{add}` failed: {why}"
        )))
    }

    /// What `sync` does when the table cannot be read. Nothing is added. A
    /// working exit stays for one such reading; an exit that is not wanted,
    /// or a second failure in a row, takes the halves out.
    fn unknown(&self, mine: &mut Mine, want: &Want, why: &str) -> Installed {
        let first = !mine.unreadable;
        mine.unreadable = true;
        self.retry.store(first, Ordering::Relaxed);
        let mut refused = None;
        if !want.exit || !first {
            // the rules go out before the exit route does
            self.pf.down();
            for h in EXIT_HALVES {
                if mine.routes.contains(&h) && self.delete_route(h, &self.mesh_if) {
                    mine.routes.remove(&h);
                }
            }
            self.record(&mine.routes);
        }
        if want.exit && !first {
            refused = Some(format!("cannot tell what is routed where: {why}"));
        }
        crate::errln!("meshd: cannot read the routing table: {why}");
        let mut have = self.installed(mine, want.exit, refused, Vec::new());
        self.sync_block6(mine, want.exit_chosen && !want.exit, &mut have);
        self.check_bypass(&mut have);
        have
    }

    fn installed(
        &self,
        mine: &mut Mine,
        wanted: bool,
        refused: Option<String>,
        skipped: Vec<(String, String)>,
    ) -> Installed {
        let base = *lock_set(&self.base);
        let both = EXIT_HALVES.iter().all(|h| mine.routes.contains(h));
        // not wanted or refused, yet a half is still in: say so, and look
        // again soon, but only once
        let any = EXIT_HALVES.iter().any(|h| mine.routes.contains(h));
        let stuck = any && !(wanted && refused.is_none() && both);
        if stuck && !mine.stuck {
            self.retry.store(true, Ordering::Relaxed);
        }
        mine.stuck = stuck;
        // refused, yet `route delete` did not take it out: say that too
        let exit = both && refused.is_none();
        let refused = refused.map(|why| {
            if both {
                format!("{why}; and its routes could not be removed")
            } else {
                why
            }
        });
        let split = base.and_then(halves);
        Installed {
            mesh_route: mine.mesh_route.clone(),
            subnets: mine
                .routes
                .iter()
                .filter(|r| !split.is_some_and(|h| h.contains(r)))
                .filter(|r| !mine.members.contains(r))
                .filter(|r| !EXIT_HALVES.contains(r) && Some(**r) != base)
                .copied()
                .collect(),
            exit,
            blackhole: false,
            skipped,
            refused,
            stuck,
            ipv6_blocked: false,
            ipv6_carried: false,
            ipv6_open: false,
            ended: Ended::Not,
            bypass4: None,
            bypass6: None,
            around: None,
            dns: None,
            clat: None,
            contested: contested(mine),
            exit_contested: EXIT_HALVES
                .iter()
                .any(|h| mine.repaired.get(h).is_some_and(|t| fought_over(t))),
        }
    }

    pub fn new(runner: Arc<dyn Runner>, mesh_if: &str, state: Arc<StateFile>) -> MacNet {
        MacNet {
            pf: ExitPf::new(runner.clone(), state.clone(), mesh_if, pf_cards()),
            runner,
            mesh_if: mesh_if.to_owned(),
            state,
            base: Mutex::new(None),
            base6: Mutex::new(None),
            mine: Mutex::new(Mine::default()),
            probe: Box::new(bound_probe),
            foreign: Mutex::new(BTreeMap::new()),
            retry: AtomicBool::new(false),
            probe_hold: PROBE_HOLD,
            local: Box::new(|| {
                let all = list_interfaces().unwrap_or_default();
                all.iter().map(|e| e.ip).collect()
            }),
        }
    }

    /// The route for each known computer of the mesh: it goes in whatever a
    /// local network has for that one address (a router's route, or an ARP
    /// entry). All of them are added before one look at the table.
    fn take_members(
        &self,
        mine: &mut BTreeSet<(Ipv4Addr, u8)>,
        table: &Table,
        members: &BTreeSet<(Ipv4Addr, u8)>,
        skipped: &mut Vec<(String, String)>,
    ) {
        let mut missing = Vec::new();
        for &r in members.difference(mine) {
            match table.holder(r) {
                Some(other) if other != self.mesh_if && is_vpn(other) => skipped.push((
                    cidr_text(r.0, r.1),
                    format!("another VPN has a route for this address of the mesh through {other}"),
                )),
                holder => missing.push((r, holder.filter(|i| *i != self.mesh_if))),
            }
        }
        if missing.is_empty() {
            return;
        }
        // record first: a crash right after an `add` must leave a note
        let mut next = mine.clone();
        next.extend(missing.iter().map(|m| m.0));
        if !self.record(&next) {
            return;
        }
        let add = |r: (Ipv4Addr, u8)| {
            let out = self
                .runner
                .run(&macos_route_cmd("add", r.0, r.1, &self.mesh_if));
            out.as_ref().is_ok_and(route_said_ok)
        };
        let mut said_ok = BTreeSet::new();
        for &(r, holder) in &missing {
            if let Some(other) = holder {
                crate::errln!(
                    "meshd: removing the route for {} through {other}: it is an address of a \
                     computer of the mesh",
                    r.0
                );
                let _ = self.runner.run(&macos_forget_cmd(r.0));
            }
            if add(r) {
                said_ok.insert(r);
            }
        }
        let mut after = self.table().ok();
        let ours = |after: &Option<Table>, said_ok: &BTreeSet<_>, r| match after {
            Some(t) => t.holder(r) == Some(self.mesh_if.as_str()),
            None => said_ok.contains(&r),
        };
        // an entry that `netstat` does not count as a route was in the way
        let again: Vec<(Ipv4Addr, u8)> = missing
            .iter()
            .map(|m| m.0)
            .filter(|r| !ours(&after, &said_ok, *r))
            .collect();
        if !again.is_empty() {
            for &r in &again {
                let _ = self.runner.run(&macos_forget_cmd(r.0));
                if add(r) {
                    said_ok.insert(r);
                }
            }
            after = self.table().ok();
        }
        for (r, _) in missing {
            if ours(&after, &said_ok, r) {
                mine.insert(r);
            } else {
                skipped.push((
                    cidr_text(r.0, r.1),
                    "the route for this computer of the mesh could not be added".to_owned(),
                ));
            }
        }
        self.record(mine);
    }

    fn table6(&self) -> Option<Vec<(Ipv6Addr, u8, String)>> {
        let cmd = Cmd::new("netstat", &["-rn", "-f", "inet6"]);
        let out = self.runner.run(&cmd).ok().filter(|o| o.ok)?;
        macos_routes6(&out.stdout)
    }

    /// Keep the /48 and its halves, as is done for the IPv4 mesh network:
    /// added where no route is, somebody else's left alone, the halves not
    /// beside a real network that has the same range.
    fn keep_mesh6(&self, mine: &mut Mine) -> Option<String> {
        let net = (*lock_set(&self.base6))?;
        let Some(table) = self.table6() else {
            return mine.mesh_route6.clone();
        };
        let holder = |table: &[(Ipv6Addr, u8, String)], (n, l): (Ipv6Addr, u8)| {
            let found = table.iter().find(|r| (r.0, r.1) == (n, l));
            found.map(|r| r.2.clone())
        };
        let [whole, low, high] = mesh6_routes(net);
        let real = holder(&table, whole).is_some_and(|i| i != self.mesh_if && !is_tunnel(&i));
        let halves: &[(Ipv6Addr, u8)] = if real { &[] } else { &[low, high] };
        for &r in [whole].iter().chain(halves) {
            if holder(&table, r).is_some() {
                continue;
            }
            let add = macos_mesh6_cmd("add", r, &self.mesh_if);
            match self.runner.run(&add) {
                Ok(o) if route_said_ok(&o) => {
                    mine.routes6.insert(r);
                }
                Ok(o) => crate::errln!("meshd: `{add}` failed: {}", failure_text(&o)),
                Err(e) => crate::errln!("meshd: cannot run `route`: {e}"),
            }
        }
        let table = self.table6().unwrap_or(table);
        let theirs = |r| holder(&table, r).filter(|i| *i != self.mesh_if);
        let name = |(n, l): (Ipv6Addr, u8)| format!("{n}/{l}");
        let taken = [low, high].into_iter().find_map(|r| Some((r, theirs(r)?)));
        mine.mesh_route6 = match (taken, theirs(whole)) {
            (Some((half, other)), _) => Some(format!(
                "warning: {} leads through {other} (another VPN?): the computers with those \
                 addresses are NOT reachable by IPv6 from this computer",
                name(half)
            )),
            (None, Some(other)) if !real => Some(format!(
                "mesh route: {} leads through {other} (another VPN?); meshd reaches the mesh by \
                 its two halves through {}",
                name(whole),
                self.mesh_if
            )),
            (None, Some(other)) => Some(format!(
                "warning: {} leads through {other} (a local network with the same range?): the \
                 mesh is NOT reachable by IPv6 from this computer",
                name(whole)
            )),
            (None, None) => None,
        };
        mine.mesh_route6.clone()
    }

    /// Take out the routes of [`keep_mesh6`](MacNet::keep_mesh6) that still
    /// are meshd's.
    fn remove_mesh6(&self, mine: &mut Mine) {
        if mine.routes6.is_empty() {
            return;
        }
        let table = self.table6().unwrap_or_default();
        for r in std::mem::take(&mut mine.routes6) {
            if table.iter().any(|t| (t.0, t.1) == r && t.2 == self.mesh_if) {
                let _ = self
                    .runner
                    .run(&macos_mesh6_cmd("delete", r, &self.mesh_if));
            }
        }
    }

    fn present(&self, net: Ipv4Addr, p: u8, iface: &str) -> bool {
        let get = Cmd::with_args(
            "route",
            vec!["-n".into(), "get".into(), "-net".into(), cidr_text(net, p)],
        );
        self.runner
            .run(&get)
            .ok()
            .is_some_and(|o| macos_route_is(&o.combined(), net, p, iface))
    }

    /// The routes through the mesh interface that a dead run left.
    fn remove_stale_routes(&self, prev: &Changes) -> bool {
        if prev.mac_routes.is_empty() {
            return false;
        }
        // A `utunN` name is reused, and other VPNs add the same `0/1` routes
        // through their own interface. Routes are only ours if the interface
        // still carries the address meshd gave it.
        let ifc = Cmd::new("ifconfig", &[&prev.interface]);
        let Some(out) = self.runner.run(&ifc).ok().filter(|o| o.ok) else {
            // the interface is gone, and the kernel took its routes along
            return false;
        };
        let ours = prev
            .interface_ip
            .as_deref()
            .is_some_and(|ip| macos_interface_has_addr(&out.combined(), ip));
        if !ours {
            crate::errln!(
                "meshd: not removing the routes an earlier run left: {} is not that run's \
                 interface any more (it does not carry the address the run recorded), so the \
                 routes through it belong to somebody else",
                prev.interface
            );
            return false;
        }
        let mut found = false;
        for r in &prev.mac_routes {
            let Ok((n, p)) = crate::cert::parse_cidr(r) else {
                continue;
            };
            // only a route that still leads out of the old interface is ours
            let ours = match self.table() {
                Ok(t) => t.holder((n, p)) == Some(prev.interface.as_str()),
                Err(_) => self.present(n, p, &prev.interface),
            };
            if ours {
                found = true;
                self.delete_route((n, p), &prev.interface);
            }
        }
        if found {
            crate::errln!("meshd: removed stale routes from an earlier run");
        }
        found
    }

    /// A reject route for exactly one of [`MAC_BLOCK6`] via `::1` is meshd's,
    /// whether or not a record says so (the state file can be lost): there is
    /// no interface to go by. One that cannot be removed now is this run's to
    /// remove, and in its record.
    fn remove_stale_block6(&self) -> bool {
        if !self.read_block6().contains(&Block6::Reject) {
            return false;
        }
        let mut mine = lock_set(&self.mine);
        mine.block6 = true;
        self.block_ipv6(&mut mine, false);
        if mine.block6 {
            self.record_block6(true);
        }
        true
    }

    fn record(&self, mine: &BTreeSet<(Ipv4Addr, u8)>) -> bool {
        let list: Vec<String> = mine.iter().map(|&(n, p)| cidr_text(n, p)).collect();
        match self.state.update(|c| c.mac_routes = list) {
            Ok(()) => true,
            Err(e) => {
                crate::errln!("meshd: not changing routes: {e}");
                false
            }
        }
    }
}

impl RouteNet for MacNet {
    fn keeps_open_connections(&self) -> bool {
        true
    }

    fn default_gateway(&self) -> Result<Option<Gateway>> {
        Ok(macos_primary(&self.table()?.defaults, &self.mesh_if))
    }

    fn ipv6_interface(&self, v4: Option<&str>) -> Result<Option<String>> {
        let o = crate::platform::cmd::run_checked(
            &*self.runner,
            &Cmd::new("netstat", &["-rn", "-f", "inet6"]),
        )?;
        let defaults = parse_macos_defaults(&o.stdout);
        Ok(macos_ipv6_interface(&defaults, v4, &self.mesh_if))
    }

    fn retry_soon(&self) -> bool {
        self.retry.load(Ordering::Relaxed)
    }

    fn forget_failures(&self) {
        lock_set(&self.mine).probe_failed = None;
    }

    fn set_socket_port(&self, port: u16) {
        self.pf.add_udp_port(port);
    }

    fn set_lighthouse(&self, at: &[SocketAddr]) {
        self.pf.set_lighthouse(at);
    }

    fn tick(&self) {
        self.pf.tick();
    }

    fn sync(&self, want: &Want) -> Installed {
        let mut all = lock_set(&self.mine);
        self.retry.store(false, Ordering::Relaxed);
        let table = match self.table() {
            Ok(t) => t,
            Err(e) => return self.unknown(&mut all, want, &e.to_string()),
        };
        let was_in = EXIT_HALVES.iter().all(|h| all.routes.contains(h));
        // the scoped default goes in before the exit route does
        let mut refused = None;
        let mut uplink = None;
        if want.exit {
            let held = EXIT_HALVES.iter().find_map(|&h| {
                let ifc = table.holder(h).filter(|i| *i != self.mesh_if)?;
                Some((h, ifc))
            });
            if let Some(((n, p), ifc)) = held {
                refused = Some(format!(
                    "the route {} already leads through {ifc} and is not meshd's (another \
                     VPN?); meshd leaves it alone",
                    cidr_text(n, p)
                ));
            } else if let Some(why) = self.held_back(&all, &table) {
                refused = Some(why);
            } else {
                match self.ensure_scoped(&mut all, &table) {
                    Ok(iface) => uplink = Some(iface),
                    Err(NoScoped::Refused(why)) => refused = Some(why),
                    Err(NoScoped::Unknown(why)) => return self.unknown(&mut all, want, &why),
                }
            }
        }
        all.unreadable = false;
        // the rules go out before the exit route does
        if uplink.is_none() {
            self.pf.down();
        }
        let mut skipped = Vec::new();
        let mut wanted: BTreeSet<(Ipv4Addr, u8)> = BTreeSet::new();
        for &(n, p) in &want.subnets {
            // macOS finds the default route, also the scoped one, by looking
            // up 0.0.0.0: any route that contains it gets in the way
            if EXIT_HALVES.contains(&(n, p)) && !n.is_unspecified() {
                skipped.push((
                    cidr_text(n, p),
                    "it is one half of the exit route; use an exit node".to_owned(),
                ));
            } else if n.is_unspecified() {
                skipped.push((
                    cidr_text(n, p),
                    "it contains 0.0.0.0, which macOS uses to find the default route of \
                     meshd's own packets"
                        .to_owned(),
                ));
            } else {
                wanted.insert((n, p));
            }
        }
        if uplink.is_some() {
            wanted.extend(EXIT_HALVES);
        }
        let base = *lock_set(&self.base);
        wanted.extend(base);
        // and its two halves, always: more specific, so another VPN that
        // takes the whole network's route (or removes it) does not take the
        // mesh along. Not beside a real network that has the same range.
        let held_by = base
            .and_then(|b| table.holder(b))
            .filter(|i| *i != self.mesh_if)
            .map(str::to_owned);
        let split: Vec<(Ipv4Addr, u8)> = base.and_then(halves).into_iter().flatten().collect();
        if held_by.as_deref().is_none_or(is_tunnel) {
            wanted.extend(&split);
        }
        let mesh: Vec<(Ipv4Addr, u8)> = base.into_iter().chain(split.clone()).collect();
        // a known computer's address is that computer's: a route of its own,
        // more specific than anything a local network has
        let mut members = BTreeSet::new();
        let local = if want.members.is_empty() {
            Vec::new()
        } else {
            (self.local)()
        };
        for (&ip, name) in &want.members {
            let router = table
                .defaults
                .iter()
                .any(|d| d.route.ip == Some(ip) && d.route.iface != self.mesh_if);
            if router {
                // (a route into the tunnel would take this Mac off the net)
                skipped.push((
                    cidr_text(ip, 32),
                    format!(
                        "the local router has the address of {name}: what is sent to {ip} goes \
                         to the router and not to {name}"
                    ),
                ));
            } else if local.contains(&ip) {
                skipped.push((
                    cidr_text(ip, 32),
                    format!(
                        "this Mac itself was given the address of {name}: what is sent to {ip} \
                         stays here and does not reach {name}"
                    ),
                ));
            } else if wanted.insert((ip, 32)) {
                members.insert((ip, 32));
            }
        }
        let mut repaired = std::mem::take(&mut all.repaired);
        let mine = &mut all.routes;
        let mut foreign = lock_set(&self.foreign);
        // what we put in may have been taken out, or taken over
        for r in mine.clone() {
            if !wanted.contains(&r) || !self.not_ours(&table, r, &self.mesh_if) {
                continue;
            }
            match table.holder(r) {
                // said in one line, below
                Some(_) if mesh.contains(&r) => {}
                // said when it is taken back
                Some(other) if members.contains(&r) && !is_vpn(other) => {}
                None => {
                    let times = repaired.entry(r).or_default();
                    times.retain(|t| t.elapsed() < FIGHT_WINDOW);
                    times.push(Instant::now());
                    // (in a fight, the one line of `contested` says it)
                    if times.len() < FIGHT_REPAIRS {
                        crate::errln!(
                            "meshd: the route {} is gone; adding it again",
                            cidr_text(r.0, r.1)
                        );
                    }
                }
                Some(other) => crate::errln!(
                    "meshd: the route {} now leads through {other}; it is not meshd's any more",
                    cidr_text(r.0, r.1)
                ),
            }
            mine.remove(&r);
            self.record(mine);
        }
        all.repaired = repaired;
        let mine = &mut all.routes;
        for r in mine.clone().difference(&wanted) {
            if self.delete_route(*r, &self.mesh_if) {
                mine.remove(r);
                self.record(mine);
            }
        }
        foreign.retain(|r, _| wanted.contains(r));
        let note =
            |foreign: &mut BTreeMap<(Ipv4Addr, u8), String>, r: (Ipv4Addr, u8), ifc: &str| {
                // the mesh network's own route is not worth a warning
                if !mesh.contains(&r) && foreign.insert(r, ifc.to_owned()).is_none() {
                    crate::errln!(
                        "meshd: warning: skipping the route {}: one already exists through {ifc} \
                     and is not meshd's",
                        cidr_text(r.0, r.1)
                    );
                }
            };
        self.take_members(mine, &table, &members, &mut skipped);
        for &r in wanted.difference(&mine.clone()) {
            if members.contains(&r) {
                continue;
            }
            if let Some(other) = table.holder(r).filter(|i| *i != self.mesh_if) {
                note(&mut foreign, r, other);
                continue;
            }
            // record first: a crash right after the `add` must leave a note
            let mut next = mine.clone();
            next.insert(r);
            if !self.record(&next) {
                continue;
            }
            let add = macos_route_cmd("add", r.0, r.1, &self.mesh_if);
            let out = self.runner.run(&add);
            let after = self.table().ok();
            let holder = after.as_ref().and_then(|t| t.holder(r));
            let ours = match &after {
                Some(t) => !self.not_ours(t, r, &self.mesh_if),
                None => out.as_ref().is_ok_and(route_said_ok),
            };
            if ours {
                mine.insert(r);
                foreign.remove(&r);
                continue;
            }
            self.record(mine);
            match (holder, out) {
                (Some(other), _) => note(&mut foreign, r, other),
                (None, Ok(o)) => crate::errln!("meshd: `{add}` failed: {}", failure_text(&o)),
                (None, Err(e)) => crate::errln!("meshd: cannot run `route`: {e}"),
            }
        }
        // both halves, or neither
        if uplink.is_some() && !EXIT_HALVES.iter().all(|h| mine.contains(h)) {
            let ifc = EXIT_HALVES.iter().find_map(|h| foreign.get(h));
            refused = Some(match ifc {
                Some(ifc) => format!(
                    "a half of the exit route already leads through {ifc} and is not meshd's"
                ),
                None => "the exit route could not be added".to_owned(),
            });
            uplink = None;
        }
        // check that it worked, the way meshd's sockets will find out
        if let Some(iface) = &uplink {
            match (self.probe)(iface) {
                Ok(()) => (all.unprobed, all.probe_failed) = (false, None),
                Err(e) if was_in && !all.unprobed && !is_unreachable(&e) => {
                    crate::errln!("meshd: cannot check the exit route, will try again: {e}");
                    all.unprobed = true;
                    self.retry.store(true, Ordering::Relaxed);
                }
                Err(e) => {
                    let why = format!(
                        "with the exit route in, a socket bound to {iface} cannot send: {e}"
                    );
                    if let Some(on) = macos_primary(&table.defaults, &self.mesh_if) {
                        let again = all.probe_failed.as_ref().is_some_and(|f| f.uplink == on);
                        all.probe_failed = Some(ProbeFailure {
                            at: Instant::now(),
                            uplink: on,
                            why: why.clone(),
                            again,
                        });
                        if !again {
                            self.retry.store(true, Ordering::Relaxed);
                        }
                    }
                    refused = Some(why);
                    uplink = None;
                }
            }
        }
        let mine = &mut all.routes;
        if uplink.is_none() {
            self.pf.down();
            for h in EXIT_HALVES {
                if mine.contains(&h) && self.delete_route(h, &self.mesh_if) {
                    mine.remove(&h);
                }
            }
            self.record(mine);
        }
        // no half of ours in: our scoped default is not needed
        if !EXIT_HALVES.iter().any(|h| mine.contains(h)) {
            self.drop_scoped(&mut all);
        }
        skipped.extend(
            foreign
                .iter()
                .filter(|(r, _)| !EXIT_HALVES.contains(r))
                .map(|(&(n, p), ifc)| {
                    (
                        cidr_text(n, p),
                        format!("a route for it already exists through {ifc} and is not meshd's"),
                    )
                }),
        );
        // a half is the more specific route: whoever holds one has that part
        // of the mesh, whatever holds the whole
        let half_taken = split.iter().find_map(|&(n, p)| {
            let other = table.holder((n, p)).filter(|i| *i != self.mesh_if)?;
            Some((cidr_text(n, p), other.to_owned()))
        });
        all.mesh_route = match (half_taken, base.zip(held_by)) {
            (Some((half, other)), _) => Some(format!(
                "warning: {half} leads through {other} (another VPN?): the computers with those \
                 addresses are NOT reachable from this computer"
            )),
            (None, Some(((n, p), other))) => {
                let net = cidr_text(n, p);
                Some(if !is_vpn(&other) && !members.is_empty() {
                    format!(
                        "warning: {net} leads through {other} (a local network with the \
                             same range): it has the addresses there. Held for the computers of \
                             the mesh, whatever is there: {}. An address of a computer not yet \
                             known here may be answered by somebody else",
                        held_names(&want.members, &all.routes, (n, p))
                    )
                } else if !split.is_empty() && split.iter().all(|h| all.routes.contains(h)) {
                    format!(
                        "mesh route: {net} leads through {other} (another VPN?); meshd \
                             reaches the mesh by its two halves through {}",
                        self.mesh_if
                    )
                } else {
                    format!(
                        "warning: {net} leads through {other} (another VPN, or a local \
                             network with the same range): the mesh is NOT reachable from this \
                             computer"
                    )
                })
            }
            (None, None) => None,
        };
        // networks of the mesh range here, and routes that take a part of a
        // subnet route's traffic
        let lan = |r: &&MacRoute| r.iface != self.mesh_if && !is_vpn(&r.iface) && r.iface != "lo0";
        let inside =
            |r: &MacRoute, (n, p): (Ipv4Addr, u8)| r.prefix > p && net_contains(n, p, r.net);
        let mut lines: Vec<String> = all.mesh_route.take().into_iter().collect();
        if let Some(b) = base {
            for r in table.routes.iter().filter(lan) {
                if r.prefix < 32 && inside(r, b) {
                    lines.push(format!(
                        "warning: a network of {} ({}) lies inside the mesh network ({}). Held \
                         for the computers of the mesh, whatever is there: {}. An address of a \
                         computer not yet known here may be answered by somebody else",
                        r.iface,
                        cidr_text(r.net, r.prefix),
                        cidr_text(b.0, b.1),
                        held_names(&want.members, &all.routes, (r.net, r.prefix))
                    ));
                }
            }
        }
        let narrower = want.subnets.iter().find(|s| {
            let taken = table.routes.iter().filter(lan).any(|r| inside(r, **s));
            s.1 > 0 && taken
        });
        if let Some(&(n, p)) = narrower {
            lines.push(format!(
                "warning: the local network has a narrower route inside {}, which takes that \
                 traffic from the mesh",
                cidr_text(n, p)
            ));
        }
        let line6 = self.keep_mesh6(&mut all);
        all.mesh_route = mesh_line((!lines.is_empty()).then(|| lines.join("\n")), line6);
        all.members = members
            .into_iter()
            .filter(|r| !want.subnets.contains(r))
            .collect();
        let mut have = self.installed(&mut all, want.exit, refused, skipped);
        let waiting = want.exit_chosen
            && (!want.exit || macos_primary(&table.defaults, &self.mesh_if).is_none());
        self.sync_block6(&mut all, waiting, &mut have);
        self.check_bypass(&mut have);
        // after the routes: what is reset connects again through them
        if have.exit {
            have.ended = self.pf.up(uplink.as_deref().unwrap_or_default());
        }
        have
    }

    fn set_base_route(&self, net: (Ipv4Addr, u8)) {
        *lock_set(&self.base) = Some(net);
        self.pf.add_mesh(net.0.into(), net.1);
    }

    fn set_base_route6(&self, net: Ipv6Addr) {
        *lock_set(&self.base6) = Some(net);
        self.pf.add_mesh(net.into(), 48);
    }

    fn remove_stale(&self, prev: Option<&Changes>) -> bool {
        let token = prev.and_then(|p| p.mac_exit_pf_token.as_deref());
        let pf = self.pf.remove_stale(token);
        let Some(prev) = prev else {
            return self.remove_stale_block6() || pf;
        };
        let routes = self.remove_stale_routes(prev);
        // the scoped default is on the uplink: it outlives the interface
        let scoped = prev.mac_scoped_if.as_ref().is_some_and(|iface| {
            let route = Gateway {
                ip: prev.mac_scoped_gw.as_ref().and_then(|g| g.parse().ok()),
                iface: iface.clone(),
            };
            match self.delete_scoped(&route) {
                Removal::Deleted => {
                    crate::errln!("meshd: removed the scoped default route of an earlier run");
                    true
                }
                Removal::Gone => false,
                // this run's to remove now, and in its record
                Removal::Stays | Removal::Unknown => {
                    self.record_scoped(Some(&route));
                    lock_set(&self.mine).scoped = Some(route);
                    true
                }
            }
        });
        let block6 = self.remove_stale_block6();
        routes || scoped || block6 || pf
    }

    fn remove_all(&self) -> bool {
        let mut mine = lock_set(&self.mine);
        self.delete_all(&mut mine)
    }

    fn remove_all_forced(&self) -> bool {
        match self.mine.try_lock() {
            Ok(mut mine) => self.delete_all(&mut mine),
            Err(std::sync::TryLockError::Poisoned(p)) => self.delete_all(&mut p.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) => {
                // another thread is in the middle of changing routes: go by
                // what the state file says we added
                self.pf.down_forced();
                let changes = self.state.snapshot();
                let routes = changes.mac_routes;
                let mut all: Vec<(Ipv4Addr, u8)> = routes
                    .iter()
                    .filter_map(|r| crate::cert::parse_cidr(r).ok())
                    .collect();
                all.sort_by_key(|r| u8::from(!EXIT_HALVES.contains(r)));
                let mut halves_gone = true;
                for r in all {
                    let gone = self.delete_route(r, &self.mesh_if);
                    halves_gone &= gone || !EXIT_HALVES.contains(&r);
                }
                if changes.mac_block6 && halves_gone {
                    for (net, now) in MAC_BLOCK6.iter().zip(self.read_block6()) {
                        if now == Block6::Reject {
                            let _ = self.runner.run(&macos_block6_cmd("delete", net));
                        }
                    }
                }
                if let Some(iface) = changes.mac_scoped_if.filter(|_| halves_gone) {
                    let ip = changes.mac_scoped_gw.and_then(|g| g.parse().ok());
                    self.delete_scoped(&Gateway { ip, iface });
                }
                false
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the Hooks implementation
// ---------------------------------------------------------------------------

/// How the exit node is configured.
#[derive(Clone, Debug, Default)]
pub struct ExitConfig {
    /// `exit_node` from the configuration or `--exit-node`.
    pub configured: Option<String>,
    /// `exit_strict`.
    pub strict: bool,
    /// macOS: the exit route may only be installed while the UDP socket is
    /// bound to the default interface (`set_bound(true)`); otherwise meshd's
    /// own packets would follow the route into the tunnel and loop.
    pub needs_bound: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ExitState {
    NotConfigured,
    /// Configured, and nothing is known yet: the first answer is always logged.
    Unknown,
    Active,
    Inactive,
}

struct Inner {
    net: Arc<dyn RouteNet>,
    exit_cfg: ExitConfig,
    /// What the engine accepted.
    subnets: BTreeSet<(Ipv4Addr, u8)>,
    exit: Option<ExitInfo>,
    /// The accepted routes with their peers, for messages.
    via: Vec<RouteEntry>,
    /// The lighthouse and proven direct peer addresses.
    endpoints: BTreeSet<Ipv4Addr>,
    /// See [`Want::members`].
    members: BTreeMap<Ipv4Addr, String>,
    gateway: Option<Gateway>,
    have: Installed,
    closed: bool,
    /// The UDP socket is bound to the default interface (macOS; always true
    /// where that is not needed).
    bound: bool,
    waiting_logged: bool,
    exit_state: ExitState,
    /// Routes already reported as refused, so that each is logged once.
    refused_logged: BTreeSet<(Ipv4Addr, u8)>,
    refused: Vec<(Ipv4Addr, u8, String)>,
}

const IPV6_OPEN: &str = "IPv6 could NOT be blocked: IPv6 traffic keeps going out directly \
                         while the exit node is in use (see \"IPv6 and exit nodes\" in \
                         INSTALL.md)";

const IPV6_WAITING: &str = "IPv6 stays refused while IPv4 has no network to reach the exit \
                            node through (to have IPv6 without the exit node, take \
                            `exit_node` out of config.toml and restart meshd)";

const OPENED_BEFORE: &str = "connections opened before it came up may still go out directly: \
                             restart those programs";

/// After what was ended.
const OPENED_OTHER: &str = "other UDP opened before may go on directly";

const EXIT_CONTESTED: &str = "warning: exit: NOT ACTIVE all the time: something keeps removing \
     meshd's exit routes (another VPN?), and in between IPv4 goes out DIRECTLY";

fn exit_bypassed(other: &str) -> String {
    format!(
        "warning: exit: NOT all IPv4 traffic goes through the exit node: routes through {other} \
         (another VPN?) win over meshd's"
    )
}

fn ipv6_translated(dev: &str) -> String {
    format!(
        "IPv6 is NOT refused while the exit node is in use: IPv4 goes through {dev}, which needs \
         IPv6 to carry it, so IPv6 goes out directly"
    )
}

fn ipv6_bypassed(other: &str) -> String {
    format!(
        "warning: IPv6 is NOT all refused: routes through {other} (another VPN?) win over \
         meshd's, and it goes out there"
    )
}

/// The [`Hooks`] implementation of the platform layer.
pub struct OsRoutes {
    inner: Mutex<Inner>,
    board: Arc<StatusBoard>,
    /// The same backend as in `inner`, reachable without its lock.
    net: Arc<dyn RouteNet>,
    also_on_members: std::sync::OnceLock<MembersHook>,
}

/// Who else is told of the members, after their routes.
pub type MembersHook = Box<dyn Fn(&[(Ipv4Addr, String)]) + Send + Sync>;

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl OsRoutes {
    pub fn new(
        net: Arc<dyn RouteNet>,
        exit_cfg: ExitConfig,
        board: Arc<StatusBoard>,
    ) -> Arc<OsRoutes> {
        let exit_state = if exit_cfg.configured.is_some() {
            ExitState::Unknown
        } else {
            ExitState::NotConfigured
        };
        let bound = !exit_cfg.needs_bound;
        let os = Arc::new(OsRoutes {
            net: net.clone(),
            inner: Mutex::new(Inner {
                net,
                exit_cfg,
                subnets: BTreeSet::new(),
                exit: None,
                via: Vec::new(),
                endpoints: BTreeSet::new(),
                members: BTreeMap::new(),
                gateway: None,
                have: Installed::default(),
                closed: false,
                bound,
                waiting_logged: false,
                exit_state,
                refused_logged: BTreeSet::new(),
                refused: Vec::new(),
            }),
            board,
            also_on_members: Default::default(),
        });
        lock(&os.inner).publish(&os.board);
        os
    }

    /// macOS: a route that must always be there (the mesh network).
    pub fn add_base_route(&self, net: (Ipv4Addr, u8)) {
        lock(&self.inner).net.set_base_route(net);
    }

    /// The same for the mesh's IPv6 /48.
    pub fn add_base_route6(&self, net: Ipv6Addr) {
        lock(&self.inner).net.set_base_route6(net);
    }

    /// Install what is wanted before the engine has said anything: with
    /// `exit_strict` the blackhole goes in at start. An error if
    /// `exit_strict` cannot be enforced on this machine (meshd then refuses
    /// to run rather than run unprotected).
    /// Tell `also` too of every new list of members.
    pub fn also_on_members(&self, also: MembersHook) {
        let _ = self.also_on_members.set(also);
    }

    pub fn start(&self) -> Result<()> {
        let mut g = lock(&self.inner);
        g.reconcile(&self.board);
        if g.exit_cfg.strict && g.exit_cfg.configured.is_some() {
            if let Some(why) = &g.have.refused {
                return Err(Error::state(format!("cannot start: {why}")));
            }
        }
        Ok(())
    }

    /// macOS: the UDP socket is (not) bound to the default interface. The
    /// exit route is only installed while it is; losing the binding removes
    /// it at once, before anything else can loop.
    pub fn set_bound(&self, bound: bool) {
        let mut g = lock(&self.inner);
        if g.closed || g.bound == bound || !g.exit_cfg.needs_bound {
            return;
        }
        g.bound = bound;
        if !bound {
            crate::errln!(
                "meshd: the UDP socket is no longer bound to a default interface; removing the \
                 exit route until it is"
            );
        }
        g.reconcile(&self.board);
    }

    /// Called every refresh interval (and whenever the network changed):
    /// re-read the default gateway, re-check that our rules and routes are
    /// still there, and put back what is missing.
    pub fn refresh(&self) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.read_gateway();
        g.reconcile(&self.board);
    }

    /// Something keeps removing a route: changes of the table are not to
    /// trigger a repair.
    pub fn contested(&self) -> bool {
        lock(&self.inner).have.contested.is_some()
    }

    /// The last look at the routes could not tell: `refresh` soon.
    pub fn forget_failures(&self) {
        self.net.forget_failures();
    }

    pub fn retry_soon(&self) -> bool {
        self.net.retry_soon()
    }

    /// Remove everything installed and ignore later events. Safe to call
    /// twice. Returns whether the machine is clean.
    pub fn cleanup(&self) -> bool {
        let mut g = lock(&self.inner);
        g.closed = true;
        let clean = g.net.remove_all();
        g.have = Installed::default();
        if !clean {
            crate::errln!("meshd: some routes or rules could not be removed");
        }
        clean
    }

    /// [`cleanup`](OsRoutes::cleanup) for the second signal's emergency path:
    /// it takes no lock that a hung thread may hold (a state it cannot get
    /// is skipped; the backend removes what it can without it).
    pub fn cleanup_forced(&self) -> bool {
        if let Ok(mut g) = self.inner.try_lock() {
            g.closed = true;
            g.have = Installed::default();
        }
        let clean = self.net.remove_all_forced();
        if !clean {
            crate::errln!("meshd: some routes or rules could not be removed");
        }
        clean
    }

    /// What is installed right now (for tests and diagnostics).
    pub fn installed(&self) -> Installed {
        lock(&self.inner).have.clone()
    }
}

impl Inner {
    fn read_gateway(&mut self) {
        match self.net.default_gateway() {
            Ok(gw) => {
                if gw != self.gateway {
                    if let Some(g) = &gw {
                        crate::errln!("meshd: default gateway is {g}");
                    }
                    self.gateway = gw;
                }
            }
            Err(e) => crate::errln!("meshd: cannot read the default gateway: {e}"),
        }
    }

    /// Accepted routes that would cover the lighthouse, a proven peer
    /// endpoint or the default gateway are refused. Without this, meshd's own
    /// datagrams could take them: on Linux subnet routes go where its marked
    /// packets look too (only the exit's are kept from them), and a macOS
    /// socket is not always bound. The engine drops such a packet when it
    /// comes out of the device, and reports these addresses before the routes
    /// so that none is in even for a moment.
    fn effective_subnets(&mut self) -> BTreeSet<(Ipv4Addr, u8)> {
        let mut ok = BTreeSet::new();
        let mut refused = Vec::new();
        let gw_ip = self.gateway.as_ref().and_then(|g| g.ip);
        for &(n, p) in &self.subnets {
            let covers = |ip: Ipv4Addr| net_contains(n, p, ip);
            let why = if let Some(ip) = self.endpoints.iter().copied().find(|ip| covers(*ip)) {
                Some(format!(
                    "it contains {ip}, which meshd reaches outside the tunnel (the \
                     lighthouse or a direct peer)"
                ))
            } else {
                gw_ip
                    .filter(|ip| covers(*ip))
                    .map(|ip| format!("it contains the default gateway {ip}"))
            };
            match why {
                None => {
                    ok.insert((n, p));
                }
                Some(why) => {
                    if self.refused_logged.insert((n, p)) {
                        let peer = self
                            .via
                            .iter()
                            .find(|r| (r.net, r.prefix) == (n, p))
                            .map_or(String::new(), |r| format!(" (advertised by {})", r.peer));
                        crate::errln!(
                            "meshd: warning: not installing the route {}{peer}: {why}",
                            cidr_text(n, p)
                        );
                    }
                    refused.push((n, p, why));
                }
            }
        }
        self.refused_logged
            .retain(|r| refused.iter().any(|(n, p, _)| (*n, *p) == *r));
        self.refused = refused;
        ok
    }

    fn reconcile(&mut self, board: &StatusBoard) {
        if self.closed {
            return;
        }
        if self.gateway.is_none() {
            self.read_gateway();
        }
        let subnets = self.effective_subnets();
        let strict = self.exit_cfg.strict && self.exit_cfg.configured.is_some();
        // macOS: never an exit route while the socket is unbound
        let can_exit = self.bound;
        if !can_exit && self.exit_cfg.configured.is_some() && !self.waiting_logged {
            self.waiting_logged = true;
            crate::errln!(
                "meshd: exit: waiting for network (the UDP socket is not bound to a default \
                 interface yet); the exit route goes in once it is, and until then nothing \
                 goes through the exit node"
            );
        }
        if can_exit {
            self.waiting_logged = false;
        }
        let want = Want {
            subnets,
            exit: self.exit.is_some() && can_exit,
            blackhole: strict && can_exit,
            exit_chosen: self.exit.is_some(),
            exit6: can_exit && self.exit.as_ref().is_some_and(|e| e.ipv6),
            members: self.members.clone(),
        };
        let before = std::mem::take(&mut self.have.mesh_route);
        let was_open = self.have.ipv6_open;
        let was_waiting = self.ipv6_waiting();
        let before6 = self.have.bypass6.clone();
        let around = self.have.around.clone();
        let dns = self.have.dns.clone();
        let clat = self.have.clat.is_some();
        let was_carried = self.have.ipv6_carried;
        let fought = self.have.contested.is_some();
        self.have = self.net.sync(&want);
        if let Some(line) = self.have.contested.as_ref().filter(|_| !fought) {
            crate::errln!("meshd: {line}");
        }
        if let Some(other) = self
            .have
            .bypass6
            .as_ref()
            .filter(|_| self.have.bypass6 != before6)
        {
            crate::errln!("meshd: {}", ipv6_bypassed(other));
        }
        if self.have.around != around {
            match &self.have.around {
                Some(routes) => crate::errln!("meshd: {}", exit_around(routes)),
                None => crate::errln!("meshd: exit: no route goes round the exit node any more"),
            }
        }
        if let Some(servers) = self.have.dns.as_deref() {
            if dns.as_deref() != Some(servers) {
                crate::errln!("meshd: {}", dns_beside(servers));
            }
        }
        if let Some(dev) = self.have.clat.as_deref().filter(|_| !clat) {
            crate::errln!("meshd: WARNING: {}", ipv6_translated(dev));
        }
        if self.ipv6_waiting() != was_waiting {
            if !was_waiting {
                crate::errln!("meshd: exit: {IPV6_WAITING}");
            } else if !self.have.ipv6_blocked {
                crate::errln!("meshd: exit: IPv6 is not refused any more");
            }
        }
        if self.have.ipv6_open && !was_open {
            crate::errln!("meshd: WARNING: {IPV6_OPEN}");
        }
        if self.have.mesh_route != before {
            match &self.have.mesh_route {
                Some(line) => crate::errln!("meshd: {line}"),
                None => crate::errln!("meshd: the mesh network's route is meshd's own again"),
            }
        }
        self.note_exit_transition();
        if self.have.ipv6_carried && !was_carried {
            crate::errln!("meshd: exit: IPv6 goes through the exit node too");
        }
        self.publish(board);
    }

    /// IPv6 is refused for an exit node that nothing goes through right now,
    /// for lack of an IPv4 network (not `exit_strict`'s doing).
    fn ipv6_waiting(&self) -> bool {
        self.have.ipv6_blocked && !self.have.exit && !self.have.blackhole
    }

    fn note_exit_transition(&mut self) {
        let Some(name) = self.exit_cfg.configured.clone() else {
            return;
        };
        let now = if self.have.exit
            && self.exit.is_some()
            && self.have.bypass4.is_none()
            && !self.have.exit_contested
        {
            ExitState::Active
        } else {
            ExitState::Inactive
        };
        if now == self.exit_state {
            return;
        }
        self.exit_state = now;
        match now {
            ExitState::Active => {
                let whole = self.have.around.is_none() && self.have.dns.is_none();
                if self.net.keeps_open_connections() {
                    let but = if whole { "" } else { " (not all: see above)" };
                    let old = match self.have.ended {
                        Ended::Yes => format!("{ENDED_ALL}; {OPENED_OTHER}"),
                        Ended::ButApples => format!("{ENDED_BUT_APPLES}; {OPENED_OTHER}"),
                        Ended::Not | Ended::Failed(_) => OPENED_BEFORE.to_owned(),
                    };
                    crate::errln!(
                        "meshd: EXIT NODE ACTIVE: new IPv4 connections{but} now go through \
                         {name}; {old}"
                    );
                } else {
                    let what = if whole {
                        "all IPv4 traffic"
                    } else {
                        "IPv4 traffic (not all: see above)"
                    };
                    crate::errln!("meshd: EXIT NODE ACTIVE: {what} now goes through {name}");
                }
                if self.have.ipv6_blocked && self.have.bypass6.is_none() {
                    crate::errln!(
                        "meshd: exit: IPv6 beyond the local networks is refused while the exit \
                         node is in use"
                    );
                }
            }
            ExitState::Inactive => {
                if self.have.exit_contested {
                    crate::errln!("meshd: {EXIT_CONTESTED}");
                } else if let Some(other) = &self.have.bypass4 {
                    crate::errln!("meshd: {}", exit_bypassed(other));
                } else if self.have.stuck {
                    crate::errln!(
                        "meshd: EXIT NODE NOT ACTIVE, but its routes could not be removed{}: \
                         traffic for them still goes into the tunnel",
                        self.have
                            .refused
                            .as_ref()
                            .map_or(String::new(), |why| format!(" (refused: {why})"))
                    );
                } else if let Some(why) = &self.have.refused {
                    let what = if self.have.ipv6_blocked {
                        "IPv4 traffic"
                    } else {
                        "traffic"
                    };
                    crate::errln!(
                        "meshd: EXIT NODE NOT ACTIVE (refused: {why}): {what} is going out \
                         DIRECTLY, not through the tunnel"
                    );
                } else if !self.bound {
                    // already said: waiting for network
                } else if self.exit_cfg.strict && self.have.blackhole {
                    crate::errln!(
                        "meshd: EXIT NODE NOT ACTIVE ({name} is unavailable): exit_strict is \
                         on, so IPv4 traffic that would use it is BLOCKED"
                    );
                } else {
                    crate::errln!(
                        "meshd: EXIT NODE NOT ACTIVE ({name} is unavailable or its route could \
                         not be installed): traffic is going out DIRECTLY, not through the tunnel"
                    );
                }
            }
            ExitState::NotConfigured | ExitState::Unknown => {}
        }
    }

    fn publish(&self, board: &StatusBoard) {
        let mut lines = Vec::new();
        if let Some(name) = &self.exit_cfg.configured {
            lines.push(if self.have.exit_contested {
                EXIT_CONTESTED.to_owned()
            } else if let Some(other) = &self.have.bypass4 {
                exit_bypassed(other)
            } else if self.have.exit && self.exit.is_some() {
                if self.have.around.is_none() && self.have.dns.is_none() {
                    if self.net.keeps_open_connections() {
                        format!("exit: ACTIVE (new IPv4 connections go through {name})")
                    } else {
                        format!("exit: ACTIVE (all IPv4 traffic goes through {name})")
                    }
                } else {
                    format!("exit: ACTIVE (through {name}), BUT NOT for all traffic")
                }
            } else if self.have.stuck {
                let why = self.have.refused.as_ref();
                format!(
                    "exit: NOT ACTIVE, but its routes could not be removed: traffic for them \
                     still goes into the tunnel{}",
                    why.map_or(String::new(), |why| format!(" (refused: {why})"))
                )
            } else if let Some(why) = &self.have.refused {
                format!("exit: NOT ACTIVE (refused: {why})")
            } else if !self.bound {
                "exit: waiting for network (the socket is not bound to a default interface yet)"
                    .to_owned()
            } else if self.exit_cfg.strict && self.have.blackhole {
                "exit: NOT ACTIVE (strict: IPv4 traffic that would use it is blocked)".to_owned()
            } else {
                "exit: NOT ACTIVE (traffic is going out directly)".to_owned()
            });
        }
        if self.net.keeps_open_connections() && lines.iter().any(|l| l.starts_with("exit: ACTIVE"))
        {
            lines.push(match &self.have.ended {
                Ended::Yes => format!("exit: {ENDED_ALL}; {OPENED_OTHER}"),
                Ended::ButApples => format!("exit: {ENDED_BUT_APPLES}; {OPENED_OTHER}"),
                Ended::Not => format!("exit: {OPENED_BEFORE}"),
                Ended::Failed(why) => {
                    format!("exit: {OPENED_BEFORE} (they could not be ended: {why})")
                }
            });
        }
        lines.extend(self.have.around.as_deref().map(exit_around));
        lines.extend(self.have.dns.as_deref().map(dns_beside));
        lines.extend(self.have.mesh_route.clone());
        lines.extend(self.have.contested.clone());
        for (n, p, why) in &self.refused {
            lines.push(format!("skipped route {}: {why}", cidr_text(*n, *p)));
        }
        for (r, why) in &self.have.skipped {
            lines.push(format!("skipped route {r}: {why}"));
        }
        if let Some(other) = &self.have.bypass6 {
            lines.push(ipv6_bypassed(other));
        } else if self.have.ipv6_carried {
            lines.push("ipv6: through the exit node too".to_owned());
        } else if self.have.ipv6_blocked {
            lines.push(if self.have.exit && self.exit.is_some() {
                "ipv6: refused while the exit node is in use".to_owned()
            } else if self.ipv6_waiting() {
                format!("ipv6: {IPV6_WAITING}")
            } else {
                "ipv6: refused (exit_strict)".to_owned()
            });
        }
        if self.have.ipv6_open {
            lines.push(format!("warning: {IPV6_OPEN}"));
        }
        if let Some(dev) = &self.have.clat {
            lines.push(format!("warning: {}", ipv6_translated(dev)));
        }
        let repairs = self.net.repairs();
        if repairs > 0 {
            lines.push(format!(
                "warning: meshd's connmark rules were removed behind its back and had to be \
                 installed again {repairs} time(s) (a firewall reload or flush?)"
            ));
        }
        board.set("routes", lines);
    }
}

impl Hooks for OsRoutes {
    fn on_routes_changed(&self, routes: &[RouteEntry]) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        let mut set = BTreeSet::new();
        for r in routes {
            if r.prefix == 0 {
                crate::errln!(
                    "meshd: refusing the default route {}/0 advertised by {}; use an exit node",
                    r.net,
                    r.peer
                );
                continue;
            }
            set.insert((r.net, r.prefix));
        }
        g.subnets = set;
        g.via = routes.to_vec();
        g.reconcile(&self.board);
    }

    fn on_members_changed(&self, members: &[(Ipv4Addr, String)]) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.members = members.iter().cloned().collect();
        g.reconcile(&self.board);
        drop(g);
        if let Some(tell) = self.also_on_members.get() {
            tell(members);
        }
    }

    fn on_exit_changed(&self, exit: Option<&ExitInfo>) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        match exit {
            // only its word about IPv6 changed: said when the route follows
            Some(e)
                if g.exit
                    .as_ref()
                    .is_some_and(|x| (&x.name, x.ip) == (&e.name, e.ip)) => {}
            Some(e) => crate::errln!("meshd: exit node is {} ({})", e.name, e.ip),
            None if g.exit.is_some() => crate::errln!("meshd: the exit node is gone"),
            None => {}
        }
        g.exit = exit.cloned();
        g.read_gateway();
        g.reconcile(&self.board);
    }

    fn on_endpoints_changed(&self, ips: &[Ipv4Addr]) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.endpoints = ips.iter().copied().collect();
        // only the refusal of subnet routes depends on the endpoints
        if !g.subnets.is_empty() || !g.refused.is_empty() {
            g.reconcile(&self.board);
        }
    }

    fn on_lighthouse_changed(&self, at: &[SocketAddr]) {
        // (without the lock: a reconcile must not hold this back)
        self.net.set_lighthouse(at);
    }

    fn status_lines(&self) -> Vec<String> {
        self.board.lines()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::FakeRunner;
    use crate::platform::exitpf::CardAddr;
    use std::time::Duration;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn cidr(s: &str) -> (Ipv4Addr, u8) {
        crate::cert::parse_cidr(s).unwrap()
    }

    // ---- pure helpers ----

    #[test]
    fn linux_command_lines() {
        let t = |e: Entry, a: &str| linux_route_cmd(a, &e, "mesh0", 51900).to_string();
        assert_eq!(
            t(Entry::Subnet(ip("192.168.50.0"), 24), "add"),
            "ip -4 route add 192.168.50.0/24 dev mesh0 table 51900"
        );
        assert_eq!(
            t(Entry::Default, "add"),
            "ip -4 route add default dev mesh0 table 51900"
        );
        let r = |a: &str, k: RuleKind, p: u32| linux_rule_cmd(a, k, p, 0xca6c, 51900).to_string();
        assert_eq!(
            r("add", RuleKind::TableSuppress, 31899),
            "ip -4 rule add priority 31899 not fwmark 0xca6c table 51900 suppress_prefixlength 0"
        );
        assert_eq!(
            r("add", RuleKind::MainSuppress, 31900),
            "ip -4 rule add priority 31900 not fwmark 0xca6c table main suppress_prefixlength 0"
        );
        assert_eq!(
            r("add", RuleKind::Table, 31901),
            "ip -4 rule add priority 31901 not fwmark 0xca6c table 51900"
        );
        assert_eq!(
            r("add", RuleKind::Blackhole, 31902),
            "ip -4 rule add priority 31902 not fwmark 0xca6c blackhole"
        );
        // deleting names every selector, never just the priority
        assert_eq!(
            r("del", RuleKind::Table, 31901),
            "ip -4 rule del priority 31901 not fwmark 0xca6c table 51900"
        );
        assert_eq!(
            r("del", RuleKind::MainSuppress, 31900),
            "ip -4 rule del priority 31900 not fwmark 0xca6c table main suppress_prefixlength 0"
        );
        // priorities derive from the base
        assert_eq!(
            RuleKind::ALL.map(|k| k.priority(31900)),
            [31899, 31900, 31901, 31902]
        );
        assert_eq!(RuleKind::ALL.map(|k| k.priority(100)), [99, 100, 101, 102]);
        // never `replace`: a route that is there is somebody's
        assert!(!t(Entry::Default, "add").contains("replace"));
    }

    #[test]
    fn rules_are_ours_only_by_table_and_mark() {
        let text = "0:\tfrom all lookup local\n\
                    31899:\tnot from all fwmark 0xca6c lookup 51900 suppress_prefixlength 0\n\
                    31900:\tnot from all fwmark 0xca6c lookup main suppress_prefixlength 0\n\
                    31901:\tnot from all fwmark 0xca6c lookup 51900\n\
                    31902:\tnot from all fwmark 0xca6c blackhole\n\
                    32766:\tfrom all lookup main\n\
                    32767:\tfrom all lookup default\n";
        let rules = parse_rules(text);
        assert_eq!(rules.len(), 7);
        let k = |i: usize, m: u32, t: u32| classify_rule(&rules[i].1, m, t);
        assert_eq!(k(1, 0xca6c, 51900), Some(RuleKind::TableSuppress));
        assert_eq!(k(2, 0xca6c, 51900), Some(RuleKind::MainSuppress));
        assert_eq!(k(3, 0xca6c, 51900), Some(RuleKind::Table));
        // another mark or another table: not ours
        assert_eq!(k(3, 0x1234, 51900), None);
        assert_eq!(k(3, 0xca6c, 100), None);
        assert_eq!(k(1, 0xca6c, 100), None);
        // whole words only: table 5190 is not table 51900
        assert_eq!(k(3, 0xca6c, 5190), None);
        // the main table's own rule and the system's are never ours
        assert_eq!(k(0, 0xca6c, 51900), None);
        assert_eq!(k(4, 0xca6c, 51900), Some(RuleKind::Blackhole));
        assert_eq!(k(4, 0x1234, 51900), None);
        assert_eq!(k(5, 0xca6c, 51900), None);
        assert_eq!(k(6, 0xca6c, 51900), None);
        let c = |t: &str| classify_rule(t, 0xca6c, 51900);
        assert_eq!(c("not from all iif eth0 fwmark 0xca6c blackhole"), None);
        assert_eq!(c("from all fwmark 0xca6c blackhole"), None, "no `not`");
        // the unmarked suppress rule of wg-quick and friends is not ours
        assert_eq!(c("from all lookup main suppress_prefixlength 0"), None);
        assert_eq!(c("from all fwmark 0xca6c lookup 51900"), None, "no `not`");
        // extra selectors make it somebody else's rule
        assert_eq!(c("not from all iif eth0 fwmark 0xca6c lookup 51900"), None);
        assert_eq!(c("not from 10.0.0.0/8 fwmark 0xca6c lookup 51900"), None);
        assert_eq!(
            c("not from all fwmark 0xca6c lookup 51900 suppress_prefixlength 3"),
            None
        );
        // a mask on the mark is how some iproute2 versions print it
        assert_eq!(
            c("not from all fwmark 0xca6c/0xffffffff lookup 51900"),
            Some(RuleKind::Table)
        );
    }

    #[test]
    fn table_text_is_parsed() {
        let table = "default dev mesh0 scope link \n\
                     192.168.50.0/24 dev mesh0 scope link \n";
        let (e, foreign) = parse_table(table, "mesh0");
        assert!(!foreign);
        assert_eq!(
            e,
            vec![Entry::Default, Entry::Subnet(ip("192.168.50.0"), 24)]
        );
        let (_, foreign) = parse_table("10.0.0.0/8 via 192.0.2.1 dev eth0\n", "mesh0");
        assert!(foreign, "a route out of another device is not ours");
        let (_, foreign) = parse_table("blackhole default metric 4096 \n", "mesh0");
        assert!(
            foreign,
            "the blackhole route of an older meshd is a leftover"
        );
        let (_, foreign) = parse_table("default dev oldmesh0 scope link\n", "mesh0");
        assert!(foreign);
        assert_eq!(parse_table("", "mesh0"), (vec![], false));
    }

    #[test]
    fn macos_route_commands_and_checks() {
        assert_eq!(
            macos_route_cmd("add", ip("192.168.50.0"), 24, "utun4").to_string(),
            "route -n add -net 192.168.50.0/24 -interface utun4"
        );
        assert_eq!(
            macos_route_cmd("delete", ip("128.0.0.0"), 1, "utun4").to_string(),
            "route -n delete -net 128.0.0.0/1 -interface utun4"
        );
        let out = "   route to: 0.0.0.0\ndestination: 0.0.0.0\n       mask: 128.0.0.0\n  interface: utun4\n";
        assert!(macos_route_is(out, ip("0.0.0.0"), 1, "utun4"));
        assert!(!macos_route_is(out, ip("0.0.0.0"), 1, "en0"));
        assert!(!macos_route_is(out, ip("0.0.0.0"), 2, "utun4"));
        // a longest-prefix match on some other route is not ours
        let other = "destination: default\n       mask: default\n  interface: en0\n";
        assert!(!macos_route_is(other, ip("0.0.0.0"), 1, "utun4"));
    }

    // ---- LinuxNet over a simulated kernel ----

    #[derive(Clone, Default)]
    struct Kernel {
        rules: Arc<Mutex<Vec<(u32, String)>>>,
        /// The IPv6 rules.
        rules6: Arc<Mutex<Vec<(u32, String)>>>,
        /// The host has an IPv6 default route.
        global6: Arc<Mutex<bool>>,
        /// The interface of the IPv6 default route in meshd's table.
        default6: Arc<Mutex<Option<String>>>,
        /// Somebody else's routes take the internet: `ip -4|-6 route get`
        /// names this interface.
        stolen: Arc<Mutex<[Option<String>; 2]>>,
        tables: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
        /// Where mesh addresses lead, if not into the mesh.
        taken_by: Arc<Mutex<Option<String>>>,
        /// Somebody else's route for one address, and its interface.
        taken_addr: Arc<Mutex<Option<(String, String)>>>,
        /// The connmark nft table, as `nft list table` would show it.
        nft_marks: Arc<Mutex<Option<String>>>,
        /// The IPv6 mark table, the same way.
        nft_marks6: Arc<Mutex<Option<String>>>,
        /// nft and iptables refuse to install the connmark rules.
        marks_broken: Arc<Mutex<bool>>,
        /// `ip rule add` of a rule for this priority fails.
        fail_rule_prio: Arc<Mutex<Option<u32>>>,
        /// The rules that have `protocol kernel`: the command without
        /// `add|del`.
        protected: Arc<Mutex<Vec<String>>>,
        /// `ip` does not know the word `protocol`.
        no_protocol_word: Arc<Mutex<bool>>,
    }

    impl Kernel {
        fn rules(&self) -> Vec<(u32, String)> {
            let mut r = self.rules.lock().unwrap().clone();
            r.sort();
            r
        }
        fn table(&self, t: &str) -> Vec<String> {
            self.tables
                .lock()
                .unwrap()
                .get(t)
                .cloned()
                .unwrap_or_default()
        }
        /// The rules as `protocol kernel` leaves them: what networkd's start
        /// does to the others.
        fn networkd_starts(&self) {
            let kept = self.protected.lock().unwrap().clone();
            let has = |family: &str, p: u32| {
                let start = format!("{family} rule priority {p} ");
                kept.iter().any(|k| k.starts_with(&start))
            };
            self.rules.lock().unwrap().retain(|r| has("-4", r.0));
            self.rules6.lock().unwrap().retain(|r| has("-6", r.0));
        }
        fn handler(
            &self,
        ) -> impl Fn(&Cmd) -> Option<std::io::Result<Output>> + Send + Sync + 'static {
            let k = self.clone();
            let rules = self.handler_without_protocol();
            move |c| {
                if c.prog != "ip" || c.args.get(1).map(String::as_str) != Some("rule") {
                    return rules(c);
                }
                let err = |s: &str| Some(Ok(Output::failure(s)));
                let mut c = c.clone();
                let with = c.args.ends_with(&["protocol".into(), "kernel".into()]);
                if with {
                    if *k.no_protocol_word.lock().unwrap() {
                        return err("Error: argument \"protocol\" is wrong");
                    }
                    c.args.truncate(c.args.len() - 2);
                }
                let add = c.args.get(2).map(String::as_str) == Some("add");
                let del = c.args.get(2).map(String::as_str) == Some("del");
                let mut key = c.args.clone();
                if add || del {
                    key.remove(2);
                }
                let key = key.join(" ");
                let has = k.protected.lock().unwrap().contains(&key);
                if with && add && has {
                    return err("RTNETLINK answers: File exists");
                }
                if with && del && !has {
                    return err("RTNETLINK answers: No such file or directory");
                }
                let out = rules(&c);
                let done = matches!(&out, Some(Ok(o)) if o.ok);
                if done && with && add {
                    k.protected.lock().unwrap().push(key);
                } else if done && with && del {
                    k.protected.lock().unwrap().retain(|p| *p != key);
                }
                out
            }
        }
        fn handler_without_protocol(
            &self,
        ) -> impl Fn(&Cmd) -> Option<std::io::Result<Output>> + Send + Sync + 'static {
            let k = self.clone();
            move |c| {
                let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
                let ok = |s: &str| Some(Ok(Output::success(s)));
                let err = |s: &str| Some(Ok(Output::failure(s)));
                if c.prog == "iptables" || c.prog == "ip6tables" {
                    return if *k.marks_broken.lock().unwrap() {
                        err("iptables: no such table")
                    } else {
                        None
                    };
                }
                if c.prog == "nft" {
                    return match a.as_slice() {
                        ["-f", "-"] => {
                            if *k.marks_broken.lock().unwrap() {
                                return err("nft: not available");
                            }
                            let text = c.stdin.clone().unwrap_or_default();
                            let body: Vec<&str> = text
                                .lines()
                                .filter(|l| {
                                    !l.starts_with("add table") && !l.starts_with("delete table")
                                })
                                .collect();
                            let table = if text.starts_with("add table ip6 ") {
                                &k.nft_marks6
                            } else {
                                &k.nft_marks
                            };
                            *table.lock().unwrap() = Some(body.join("\n"));
                            ok("")
                        }
                        ["list", "table", "ip", _] => match &*k.nft_marks.lock().unwrap() {
                            Some(t) => ok(t),
                            None => err("Error: No such file or directory"),
                        },
                        ["delete", "table", "ip", _] => match k.nft_marks.lock().unwrap().take() {
                            Some(_) => ok(""),
                            None => err("Error: No such file or directory"),
                        },
                        ["list", "table", "ip6", _] => match &*k.nft_marks6.lock().unwrap() {
                            Some(t) => ok(t),
                            None => err("Error: No such file or directory"),
                        },
                        ["delete", "table", "ip6", _] => {
                            match k.nft_marks6.lock().unwrap().take() {
                                Some(_) => ok(""),
                                None => err("Error: No such file or directory"),
                            }
                        }
                        _ => None,
                    };
                }
                if c.prog != "ip" {
                    return None;
                }
                // `rule add|del priority P not fwmark M table T [suppress_prefixlength 0]`
                let rule_text = |m: &str, t: &str, tail: &[&str]| {
                    format!(
                        "not from all fwmark {m} lookup {t}{}",
                        if tail.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", tail.join(" "))
                        }
                    )
                };
                if let ["-4", "rule", action @ ("add" | "del"), "priority", p, "to", net, "table", "main", "suppress_prefixlength", "0"] =
                    a.as_slice()
                {
                    let rule = (
                        p.parse::<u32>().unwrap(),
                        format!("from all to {net} lookup main suppress_prefixlength 0"),
                    );
                    let mut g = k.rules.lock().unwrap();
                    if *action == "add" {
                        g.push(rule);
                        return ok("");
                    }
                    return match g.iter().position(|r| *r == rule) {
                        Some(i) => {
                            g.remove(i);
                            ok("")
                        }
                        None => err("RTNETLINK answers: No such file or directory"),
                    };
                }
                if let [family, "route", "get", to @ (PROBE4 | PROBE6)] = a.as_slice() {
                    let v6 = *family == "-6";
                    return match &k.stolen.lock().unwrap()[usize::from(v6)] {
                        Some(dev) => ok(&format!("{to} dev {dev} src 10.0.0.1\n")),
                        None if v6 => err("RTNETLINK answers: Network is unreachable"),
                        None => ok(&format!("{to} dev mesh0 table 51900 src 10.77.0.2\n")),
                    };
                }
                if let ["-6", "route", "get", to] = a.as_slice() {
                    return match &k.stolen.lock().unwrap()[1] {
                        Some(dev) => ok(&format!("{to} dev {dev} src 10.0.0.1\n")),
                        None => ok(&format!("{to} from :: dev mesh0 proto kernel\n")),
                    };
                }
                if let ["-6", "rule", action, "priority", p, "to", net, "table", "main", "suppress_prefixlength", "0"] =
                    a.as_slice()
                {
                    let rule = (
                        p.parse::<u32>().unwrap(),
                        format!("from all to {net} lookup main suppress_prefixlength 0"),
                    );
                    let mut g = k.rules6.lock().unwrap();
                    if *action == "add" {
                        g.push(rule);
                        return ok("");
                    }
                    return match g.iter().position(|r| *r == rule) {
                        Some(i) => {
                            g.remove(i);
                            ok("")
                        }
                        None => err("RTNETLINK answers: No such file or directory"),
                    };
                }
                if let ["-6", "rule", action, rest @ ..] = a.as_slice() {
                    let mut g = k.rules6.lock().unwrap();
                    if *action == "show" {
                        let mut r = g.clone();
                        r.sort();
                        let mut out = String::from("0:\tfrom all lookup local\n");
                        for (p, t) in r {
                            out.push_str(&format!("{p}:\t{t}\n"));
                        }
                        out.push_str("32766:\tfrom all lookup main\n");
                        return ok(&out);
                    }
                    let (p, m, text) = match rest {
                        ["priority", p, "not", "fwmark", m, "unreachable"] => {
                            (p, m, "unreachable".to_owned())
                        }
                        ["priority", p, "not", "fwmark", m, "table", "main", tail @ ..] => {
                            (p, m, format!("lookup main {}", tail.join(" ")))
                        }
                        ["priority", p, "not", "fwmark", m, "table", t] => {
                            (p, m, format!("lookup {t}"))
                        }
                        _ => return err("bad rule"),
                    };
                    let p: u32 = p.parse().unwrap();
                    let rule = (p, format!("not from all fwmark {m} {text}"));
                    if *action == "add" {
                        if *k.fail_rule_prio.lock().unwrap() == Some(p) {
                            return err("RTNETLINK answers: Invalid argument");
                        }
                        g.push(rule);
                        return ok("");
                    }
                    return match g.iter().position(|r| *r == rule) {
                        Some(i) => {
                            g.remove(i);
                            ok("")
                        }
                        None => err("RTNETLINK answers: No such file or directory"),
                    };
                }
                // meshd's IPv6 table holds nothing but its default route
                if let ["-6", "route", action, "default", "dev", dev, "table", _] = a.as_slice() {
                    let mut g = k.default6.lock().unwrap();
                    return match *action {
                        "add" if g.is_none() => {
                            *g = Some((*dev).to_owned());
                            ok("")
                        }
                        "del" if g.take().is_some() => ok(""),
                        _ => err("RTNETLINK answers: File exists"),
                    };
                }
                if let ["-6", "route", "show", "table", _] = a.as_slice() {
                    return match &*k.default6.lock().unwrap() {
                        Some(dev) => ok(&format!("default dev {dev} metric 1024 pref medium\n")),
                        None => err("Error: ipv6: FIB table does not exist."),
                    };
                }
                match a.as_slice() {
                    ["-4", "route", "get", addr]
                        if k.taken_addr
                            .lock()
                            .unwrap()
                            .as_ref()
                            .is_some_and(|t| t.0 == *addr) =>
                    {
                        let dev = k.taken_addr.lock().unwrap().clone().unwrap().1;
                        ok(&format!("{addr} dev {dev} src 10.0.0.1\n"))
                    }
                    ["-4", "route", "get", addr] => match &*k.taken_by.lock().unwrap() {
                        // somebody's rule is consulted before ours
                        Some(dev) => ok(&format!("{addr} dev {dev} table 52 src 10.0.0.1\n")),
                        None => ok(&format!("{addr} dev mesh0 src 10.77.0.2\n")),
                    },
                    ["-4", "rule", "show"] => {
                        let mut out = String::from("0:\tfrom all lookup local\n");
                        for (p, t) in k.rules() {
                            out.push_str(&format!("{p}:\t{t}\n"));
                        }
                        out.push_str(
                            "32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n",
                        );
                        ok(&out)
                    }
                    ["-4", "rule", "add", "priority", p, "not", "fwmark", m, "blackhole"] => {
                        let p: u32 = p.parse().unwrap();
                        if *k.fail_rule_prio.lock().unwrap() == Some(p) {
                            return err("RTNETLINK answers: Invalid argument");
                        }
                        k.rules
                            .lock()
                            .unwrap()
                            .push((p, format!("not from all fwmark {m} blackhole")));
                        ok("")
                    }
                    ["-4", "rule", "del", "priority", p, "not", "fwmark", m, "blackhole"] => {
                        let want = (
                            p.parse::<u32>().unwrap(),
                            format!("not from all fwmark {m} blackhole"),
                        );
                        let mut g = k.rules.lock().unwrap();
                        match g.iter().position(|r| *r == want) {
                            Some(i) => {
                                g.remove(i);
                                ok("")
                            }
                            None => err("RTNETLINK answers: No such file or directory"),
                        }
                    }
                    ["-4", "rule", action @ ("add" | "del"), "priority", p, "not", "fwmark", m, "to", to, "table", t, ..] =>
                    {
                        let m: u32 = m.parse().unwrap();
                        let want = (
                            p.parse::<u32>().unwrap(),
                            format!(
                                "not from all to {to} fwmark {m:#x} lookup {t} \
                                 suppress_prefixlength 0"
                            ),
                        );
                        let mut g = k.rules.lock().unwrap();
                        match g.iter().position(|r| *r == want) {
                            Some(i) if *action == "del" => {
                                g.remove(i);
                                ok("")
                            }
                            None if *action == "add" => {
                                g.push(want);
                                ok("")
                            }
                            _ => err("RTNETLINK answers: No such file or directory"),
                        }
                    }
                    ["-4", "rule", "add", "priority", p, "not", "fwmark", m, "table", t, tail @ ..] =>
                    {
                        let p: u32 = p.parse().unwrap();
                        if *k.fail_rule_prio.lock().unwrap() == Some(p) {
                            return err("RTNETLINK answers: Invalid argument");
                        }
                        k.rules.lock().unwrap().push((p, rule_text(m, t, tail)));
                        ok("")
                    }
                    ["-4", "rule", "del", "priority", p, "not", "fwmark", m, "table", t, tail @ ..] =>
                    {
                        let want = (p.parse::<u32>().unwrap(), rule_text(m, t, tail));
                        let mut g = k.rules.lock().unwrap();
                        match g.iter().position(|r| *r == want) {
                            Some(i) => {
                                g.remove(i);
                                ok("")
                            }
                            None => err("RTNETLINK answers: No such file or directory"),
                        }
                    }
                    ["-4", "rule", "del", ..] => {
                        err("RTNETLINK answers: No such file or directory")
                    }
                    ["-4", "route", "show", "table", t] => {
                        let mut out = k.table(t).join("\n").replace("/32 ", " ");
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        ok(&out)
                    }
                    ["-4", "route", "flush", "table", t] => {
                        k.tables.lock().unwrap().remove(*t);
                        ok("")
                    }
                    ["-4", "-force", "-batch", "-"] => {
                        for line in c.stdin.as_deref().unwrap_or_default().lines() {
                            let w: Vec<&str> = line.split_whitespace().collect();
                            let ["route", "add", dest, "dev", d, "table", t] = w.as_slice() else {
                                return err("bad batch");
                            };
                            let mut g = k.tables.lock().unwrap();
                            let tab = g.entry((*t).to_owned()).or_default();
                            tab.push(format!("{dest} dev {d} scope link "));
                        }
                        ok("")
                    }
                    ["-4", "route", "add", spec @ .., "table", t] => {
                        let line = match spec {
                            [dest, "dev", d] => format!("{dest} dev {d} scope link "),
                            ["blackhole", "default", "metric", m] => {
                                format!("blackhole default metric {m} ")
                            }
                            _ => return err("bad route"),
                        };
                        let mut g = k.tables.lock().unwrap();
                        let tab = g.entry((*t).to_owned()).or_default();
                        if tab.contains(&line) {
                            return err("RTNETLINK answers: File exists");
                        }
                        tab.push(line);
                        ok("")
                    }
                    ["-4", "route", "del", spec @ .., "table", t] => {
                        let line = match spec {
                            [dest, "dev", d] => format!("{dest} dev {d} scope link "),
                            ["blackhole", "default", "metric", m] => {
                                format!("blackhole default metric {m} ")
                            }
                            _ => return err("bad route"),
                        };
                        let mut g = k.tables.lock().unwrap();
                        let tab = g.entry((*t).to_owned()).or_default();
                        match tab.iter().position(|l| *l == line) {
                            Some(i) => {
                                tab.remove(i);
                                ok("")
                            }
                            None => err("RTNETLINK answers: No such process"),
                        }
                    }
                    ["-4", "route", "show", "default"] => {
                        ok("default via 192.168.1.1 dev eth0 proto dhcp metric 100\n")
                    }
                    ["-6", "route", "show", "default"] if *k.global6.lock().unwrap() => {
                        ok("default via fe80::1 dev eth0 metric 1024\n")
                    }
                    ["-6", ..] => ok(""),
                    _ => None,
                }
            }
        }
    }

    const MARK: u32 = 0xca6c;

    /// A fake `/proc` with the reverse-path filter and `src_valid_mark`.
    fn proc_with(rp_all: &str, rp_eth0: &str, svm: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-proc-{:016x}", rand::random::<u64>()));
        let conf = d.join("sys/net/ipv4/conf");
        for (dir, v) in [("all", rp_all), ("eth0", rp_eth0)] {
            std::fs::create_dir_all(conf.join(dir)).unwrap();
            std::fs::write(conf.join(dir).join("rp_filter"), v).unwrap();
        }
        std::fs::write(conf.join("all/src_valid_mark"), svm).unwrap();
        d
    }

    fn svm(proc: &std::path::Path) -> String {
        std::fs::read_to_string(proc.join("sys/net/ipv4/conf/all/src_valid_mark"))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn linux_on(
        k: &Kernel,
        runner: &Arc<FakeRunner>,
        proc: &std::path::Path,
        table: u32,
        mark: u32,
        prio: u32,
        mesh_if: &str,
    ) -> LinuxNet {
        runner.on(k.handler());
        let mut net = LinuxNet::new(
            runner.clone(),
            mesh_if,
            table,
            mark,
            prio,
            Arc::new(StateFile::memory()),
        );
        net.set_proc_root(proc.to_path_buf());
        // not this machine's resolver
        net.root = proc.to_path_buf();
        net.set_socket_port(41000);
        net
    }

    fn linux() -> (LinuxNet, Kernel, Arc<FakeRunner>) {
        let (net, k, r, _) = linux_rp("2", "2");
        (net, k, r)
    }

    fn linux_rp(rp_all: &str, rp_eth0: &str) -> (LinuxNet, Kernel, Arc<FakeRunner>, PathBuf) {
        let runner = Arc::new(FakeRunner::new());
        let k = Kernel::default();
        let proc = proc_with(rp_all, rp_eth0, "0\n");
        let net = linux_on(&k, &runner, &proc, 51900, MARK, 31900, "mesh0");
        (net, k, runner, proc)
    }

    fn want(subnets: &[&str], exit: bool, blackhole: bool) -> Want {
        Want {
            subnets: subnets.iter().map(|s| cidr(s)).collect(),
            exit,
            blackhole,
            exit_chosen: exit,
            exit6: false,
            members: BTreeMap::new(),
        }
    }

    #[test]
    fn a_table_that_does_not_exist_yet_reads_as_empty() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(|c| {
            c.to_string().contains("route show table").then(|| {
                Ok(Output::failure(
                    "Error: ipv4: FIB table does not exist.\nDump terminated",
                ))
            })
        });
        let net = LinuxNet::new(
            runner,
            "mesh0",
            51900,
            0xca6c,
            31900,
            Arc::new(StateFile::memory()),
        );
        assert_eq!(net.table_text(51900).as_deref(), Some(""));
    }

    const TABLE_SUPPRESS: &str = "not from all fwmark 0xca6c lookup 51900 suppress_prefixlength 0";
    const MAIN_SUPPRESS: &str = "not from all fwmark 0xca6c lookup main suppress_prefixlength 0";
    const TABLE_RULE: &str = "not from all fwmark 0xca6c lookup 51900";

    const BLACKHOLE_RULE: &str = "not from all fwmark 0xca6c blackhole";

    fn all_three() -> Vec<(u32, String)> {
        vec![
            (31899, TABLE_SUPPRESS.to_owned()),
            (31900, MAIN_SUPPRESS.to_owned()),
            (31901, TABLE_RULE.to_owned()),
        ]
    }

    #[test]
    fn linux_subnet_routes_go_in_meshds_table_behind_one_rule() {
        let (net, k, runner) = linux();
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert_eq!(have.subnets.len(), 1);
        assert!(!have.exit);
        assert_eq!(
            k.table("51900"),
            vec!["192.168.50.0/24 dev mesh0 scope link "]
        );
        // only the table rule: no suppress rules without an exit route, and
        // nothing is added to the main table
        assert_eq!(k.rules(), vec![(31901, TABLE_RULE.to_owned())]);
        assert!(k.table("main").is_empty());
        // and no connmark rules or sysctl: those are for the exit route
        assert!(!runner.lines().iter().any(|l| l.starts_with("nft ")));
    }

    #[test]
    fn linux_exit_adds_marks_then_three_rules_then_the_default_route() {
        let (net, k, runner, proc) = linux_rp("2", "2");
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(have.exit && have.refused.is_none());
        assert_eq!(
            k.table("51900"),
            vec![
                "192.168.50.0/24 dev mesh0 scope link ",
                "default dev mesh0 scope link "
            ]
        );
        assert_eq!(k.rules(), all_three());
        // the sysctl and the connmark rules are in
        assert_eq!(svm(&proc), "1");
        assert!(k.nft_marks.lock().unwrap().is_some());
        let lines = runner.lines();
        let pos = |pat: &str| lines.iter().position(|l| l.contains(pat)).unwrap();
        let rpos = |pat: &str| lines.iter().rposition(|l| l.contains(pat)).unwrap();
        // order: connmark, then the rules (both suppressing ones before the
        // full table), then the default route (N10)
        assert!(pos("nft -f -") < pos("rule add"), "{lines:?}");
        assert!(pos("priority 31899") < pos("priority 31900"));
        assert!(pos("priority 31900") < pos("priority 31901"));
        assert!(rpos("rule add") < pos("route add default"), "{lines:?}");
        // never a bypass route, never a route in the main table
        assert!(!lines
            .iter()
            .any(|l| l.contains("replace") || l.contains(" via ")));
        assert!(lines
            .iter()
            .filter(|l| l.contains("route add"))
            .all(|l| l.ends_with("table 51900")));
    }

    #[test]
    fn linux_sync_is_idempotent_and_runs_only_reads_the_second_time() {
        let (net, _, runner) = linux();
        let w = want(&["192.168.50.0/24"], true, false);
        net.sync(&w);
        runner.clear();
        let have = net.sync(&w);
        assert!(have.exit);
        let lines = runner.lines();
        assert!(
            lines.iter().all(|l| l.ends_with(" show")
                || l.contains(" show ")
                || l.contains(" route get ")
                || l.starts_with("nft list ")),
            "no changes expected: {lines:?}"
        );
        assert_eq!(net.repairs(), 0);
    }

    #[test]
    fn linux_sync_puts_back_rules_and_routes_that_were_removed() {
        // B2: whatever happened to the machine's addresses and routes, a
        // refresh makes meshd's own state right again
        let (net, k, _) = linux();
        let w = want(&["192.168.50.0/24"], true, false);
        net.sync(&w);
        k.rules.lock().unwrap().clear(); // `ip rule flush`
        let have = net.sync(&w);
        assert!(have.exit);
        assert_eq!(k.rules(), all_three());
        k.tables.lock().unwrap().clear(); // `ip route flush table all`
        let have = net.sync(&w);
        assert!(have.exit && have.subnets.len() == 1);
        assert_eq!(k.table("51900").len(), 2);
        // a duplicate of ours is cleaned up
        k.rules
            .lock()
            .unwrap()
            .push((31900, MAIN_SUPPRESS.to_owned()));
        net.sync(&w);
        assert_eq!(k.rules(), all_three());
    }

    #[test]
    fn a_rule_of_somebody_else_at_our_priority_is_never_deleted() {
        let (net, k, _) = linux();
        let theirs = "from all lookup main suppress_prefixlength 0".to_owned();
        k.rules.lock().unwrap().push((31900, theirs.clone()));
        let w = want(&[], true, false);
        let have = net.sync(&w);
        assert!(!have.exit, "ours is not installed next to theirs");
        assert!(k.rules().contains(&(31900, theirs.clone())));
        assert!(!k.table("51900").iter().any(|l| l.starts_with("default")));
        // nor by the stale cleanup, nor at shutdown
        net.remove_stale(None);
        net.remove_all();
        assert_eq!(k.rules(), vec![(31900, theirs)]);
    }

    #[test]
    fn linux_exit_off_removes_the_default_the_suppress_rules_and_the_marks() {
        let (net, k, _, proc) = linux_rp("2", "2");
        net.sync(&want(&["192.168.50.0/24"], true, false));
        assert_eq!(svm(&proc), "1");
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(!have.exit && have.subnets.len() == 1);
        assert_eq!(k.rules(), vec![(31901, TABLE_RULE.to_owned())]);
        assert_eq!(
            k.table("51900"),
            vec!["192.168.50.0/24 dev mesh0 scope link "]
        );
        assert!(k.nft_marks.lock().unwrap().is_none(), "connmark table gone");
        assert_eq!(svm(&proc), "0", "the sysctl is back to what it was");
        let have = net.sync(&want(&[], false, false));
        assert_eq!(have, Installed::default());
        assert!(k.rules().is_empty() && k.table("51900").is_empty());
    }

    #[test]
    fn linux_strict_mode_blackholes_until_the_exit_route_is_up() {
        // the blackhole is a rule behind the table's, not a route in it: the
        // kernel does not suppress a blackhole route (see RuleKind::Blackhole)
        let (net, k, _) = linux();
        let have = net.sync(&want(&[], false, true));
        assert!(have.blackhole && !have.exit);
        assert!(k.table("51900").is_empty(), "no route in the table at all");
        let mut four = all_three();
        four.push((31902, BLACKHOLE_RULE.to_owned()));
        assert_eq!(k.rules(), four);
        assert!(k.nft_marks.lock().unwrap().is_some());
        let have = net.sync(&want(&[], true, true));
        assert!(have.exit && have.blackhole);
        assert_eq!(k.table("51900").len(), 1, "the exit route");
        let have = net.sync(&want(&[], false, true));
        assert!(!have.exit && have.blackhole);
        // strict off again: the blackhole goes, nothing else is needed
        let have = net.sync(&want(&[], false, false));
        assert!(!have.blackhole);
        assert!(k.rules().is_empty());
    }

    #[test]
    fn linux_a_strict_start_after_a_kill_is_never_open() {
        // the same settings, the priority moved by one and far, another mark
        for (mark, prio) in [(MARK, 31900), (MARK, 31901), (MARK, 400), (0x777, 31900)] {
            let (old, k, _, proc) = linux6();
            old.sync(&want(&[], true, true));
            k.tables.lock().unwrap().clear(); // the routes died with the run
            let before = [k.rules(), k.rules6.lock().unwrap().clone()];
            let runner = Arc::new(FakeRunner::new());
            let net = linux_on(&k, &runner, &proc, 51900, mark, prio, "mesh0");
            net.hold_strict();
            let prev = Changes {
                policy_table: Some(51900),
                policy_fwmark: Some(MARK),
                ..Changes::default()
            };
            assert!(net.remove_stale(Some(&prev)));
            net.preflight().expect("held rules are not somebody else's");
            let have = net.sync(&want(&[], true, true));
            assert!(have.exit && have.blackhole && have.ipv6_blocked, "{have:?}");
            // at every step there was a rule that drops, for both families
            for (family, rules, drops) in [
                ("-4", &before[0], "blackhole"),
                ("-6", &before[1], "unreachable"),
            ] {
                let mut count = rules
                    .iter()
                    .filter(|(_, t)| t.ends_with("blackhole") || t.ends_with("unreachable"))
                    .count();
                assert_eq!(count, 1, "{family}: {rules:?}");
                for line in runner.lines() {
                    let is = |action| line.starts_with(&format!("ip {family} rule {action} "));
                    if line.ends_with(drops) && is("add") {
                        count += 1;
                    } else if line.ends_with(drops) && is("del") {
                        count -= 1;
                    }
                    assert!(count > 0, "{mark:#x} {prio}: open after `{line}`");
                }
                assert_eq!(count, 1, "{family} {mark:#x} {prio}: the old one is gone");
            }
            // and what is left is what a fresh start would have
            let mut left = k.rules();
            left.sort();
            net.remove_all();
            assert!(k.rules().is_empty() && k.rules6.lock().unwrap().is_empty());
            let (_, k2, runner2, proc2) = linux6();
            let fresh = linux_on(&k2, &runner2, &proc2, 51900, mark, prio, "mesh0");
            fresh.sync(&want(&[], true, true));
            let mut expected = k2.rules();
            expected.sort();
            assert_eq!(left, expected, "{mark:#x} {prio}");
        }
        // without strict everything of the earlier run goes
        let (net, k, _) = linux();
        net.sync(&want(&[], true, true));
        assert!(net.remove_stale(None));
        assert!(k.rules().is_empty());
    }

    #[test]
    fn linux_a_doubled_rule_loses_the_extra_one_only() {
        let (net, k, runner, _) = linux6();
        net.sync(&want(&[], true, true));
        let (four, six) = (k.rules(), rules6(&k));
        for rules in [&k.rules, &k.rules6] {
            let mut rules = rules.lock().unwrap();
            let twice = rules.clone();
            rules.extend(twice);
        }
        runner.clear();
        net.sync(&want(&[], true, true));
        let mut now = k.rules();
        now.sort();
        let mut before = four;
        before.sort();
        assert_eq!(now, before);
        assert_eq!(rules6(&k), six);
        let added: Vec<String> = runner
            .lines()
            .into_iter()
            .filter(|l| l.contains(" rule add "))
            .collect();
        assert!(added.is_empty(), "{added:?}");
    }

    #[test]
    fn linux_foreign_lines_in_our_table_are_flushed() {
        let (net, k, _) = linux();
        k.tables.lock().unwrap().insert(
            "51900".into(),
            vec!["10.0.0.0/8 via 192.0.2.1 dev eth0 ".into()],
        );
        net.sync(&want(&["192.168.50.0/24"], false, false));
        assert_eq!(
            k.table("51900"),
            vec!["192.168.50.0/24 dev mesh0 scope link "]
        );
    }

    #[test]
    fn linux_remove_all_and_stale_cleanup_go_by_table_and_mark() {
        let (net, k, _) = linux();
        net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(net.remove_all());
        assert!(k.rules().is_empty() && k.table("51900").is_empty());
        assert!(k.nft_marks.lock().unwrap().is_none());
        // a crash leaves the rules (the routes died with the interface)
        net.sync(&want(&["192.168.50.0/24"], true, false));
        k.tables.lock().unwrap().clear();
        assert_eq!(k.rules().len(), 3);
        // at a priority this run would not use: found all the same
        k.rules.lock().unwrap().push((12345, TABLE_RULE.to_owned()));
        // and a rule with our table but another mark, and one with our mark
        // and another table, are left alone
        let other_mark = "not from all fwmark 0x1234 lookup 51900".to_owned();
        let other_table = "not from all fwmark 0xca6c lookup 777".to_owned();
        k.rules.lock().unwrap().push((31902, other_mark.clone()));
        k.rules.lock().unwrap().push((31903, other_table.clone()));
        assert!(net.remove_stale(None));
        assert_eq!(k.rules(), vec![(31902, other_mark), (31903, other_table)]);
        assert!(!net.remove_stale(None), "nothing left of ours");
        // the table and mark of a run with another configuration are cleaned
        // up from what it recorded
        k.tables.lock().unwrap().insert(
            "777".into(),
            vec!["192.168.9.0/24 dev mesh0 scope link ".into()],
        );
        k.rules
            .lock()
            .unwrap()
            .push((500, "not from all fwmark 0x777 lookup 777".to_owned()));
        let prev = Changes {
            policy_table: Some(777),
            policy_fwmark: Some(0x777),
            ..Changes::default()
        };
        assert!(net.remove_stale(Some(&prev)));
        assert!(k.table("777").is_empty());
        assert!(!k.rules().iter().any(|(p, _)| *p == 500));
    }

    #[test]
    fn linux_never_touches_routes_or_rules_it_does_not_own() {
        let (net, k, runner) = linux();
        k.rules
            .lock()
            .unwrap()
            .push((100, "from 10.0.0.0/8 lookup 200".into()));
        k.tables
            .lock()
            .unwrap()
            .insert("200".into(), vec!["default via 10.0.0.1 dev eth9 ".into()]);
        net.sync(&want(&["192.168.50.0/24"], true, false));
        net.remove_stale(None);
        net.remove_all();
        assert_eq!(
            k.rules(),
            vec![(100, "from 10.0.0.0/8 lookup 200".to_owned())]
        );
        assert_eq!(k.table("200").len(), 1);
        let lines = runner.lines();
        assert!(!lines
            .iter()
            .any(|l| l.contains("priority 100") || l.contains("table 200")));
    }

    #[test]
    fn preflight_refuses_a_priority_that_somebody_else_uses() {
        let (net, k, _) = linux();
        assert!(net.preflight().is_ok());
        for (prio, text) in [
            (31899, "from all lookup 4711"),
            (31900, "from all lookup main suppress_prefixlength 0"),
            (31901, "not from all fwmark 0x1 lookup 51900"),
            (31902, "not from all fwmark 0x1 blackhole"),
        ] {
            k.rules.lock().unwrap().clear();
            k.rules.lock().unwrap().push((prio, text.to_owned()));
            let e = net.preflight().unwrap_err().to_string();
            assert!(
                e.contains(&format!("priority {prio}")) && e.contains("rule_priority"),
                "{e}"
            );
            assert!(
                e.contains("runtime_dir"),
                "the advice names what a second one needs: {e}"
            );
        }
        // a rule nearby is no problem
        k.rules.lock().unwrap().clear();
        k.rules
            .lock()
            .unwrap()
            .push((31898, "from all lookup 1".into()));
        k.rules
            .lock()
            .unwrap()
            .push((31903, "from all lookup 2".into()));
        assert!(net.preflight().is_ok());
    }

    #[test]
    fn two_instances_with_their_own_settings_coexist() {
        let k = Kernel::default();
        let r1 = Arc::new(FakeRunner::new());
        let r2 = Arc::new(FakeRunner::new());
        let proc = proc_with("2", "2", "0");
        let one = linux_on(&k, &r1, &proc, 51900, 0xca6c, 31900, "mesh0");
        let two = linux_on(&k, &r2, &proc, 51901, 0xcabd, 200, "mesh1");
        // the second one starts while the first one runs
        assert!(two.preflight().is_ok());
        one.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(two.preflight().is_ok(), "different priorities");
        assert!(
            !two.remove_stale(None),
            "it does not find the first one's rules"
        );
        two.sync(&want(&["192.168.60.0/24"], true, false));
        assert_eq!(k.rules().len(), 6);
        // each one refreshes: nothing flips
        for _ in 0..2 {
            assert!(one.sync(&want(&["192.168.50.0/24"], true, false)).exit);
            assert!(two.sync(&want(&["192.168.60.0/24"], true, false)).exit);
        }
        assert_eq!(k.rules().len(), 6);
        assert_eq!(k.table("51900").len(), 2);
        assert_eq!(k.table("51901").len(), 2);
        // one leaves: the other is untouched
        assert!(one.remove_all());
        assert_eq!(k.rules().len(), 3);
        assert!(k.rules().iter().all(|(_, t)| t.contains("0xcabd")));
        assert_eq!(k.table("51901").len(), 2);
        assert!(two.sync(&want(&["192.168.60.0/24"], true, false)).exit);
    }

    #[test]
    fn linux_records_its_table_and_mark_in_the_state_file_before_the_first_change() {
        let dir = std::env::temp_dir().join(format!("meshd-rt-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("state");
        let state = Arc::new(StateFile::new(sp.clone(), "mesh0"));
        let runner = Arc::new(FakeRunner::new());
        let k = Kernel::default();
        // the first `ip ... add` finds the state file already written
        let sp2 = sp.clone();
        let seen = Arc::new(Mutex::new(None));
        let seen2 = seen.clone();
        let inner = k.handler();
        runner.on(move |c| {
            if c.args.iter().any(|a| a == "add") && seen2.lock().unwrap().is_none() {
                *seen2.lock().unwrap() = Some(StateFile::read(&sp2).unwrap());
            }
            inner(c)
        });
        let net = LinuxNet::new(runner, "mesh0", 51900, 0xca6c, 31900, state);
        net.sync(&want(&["192.168.50.0/24"], false, false));
        let at_first_change = seen.lock().unwrap().clone().unwrap().unwrap();
        assert_eq!(at_first_change.policy_table, Some(51900));
        assert_eq!(at_first_change.policy_fwmark, Some(0xca6c));
    }

    /// What the next start needs to remove the mesh network's rule.
    #[test]
    fn linux_records_the_mesh_rule() {
        let dir = std::env::temp_dir().join(format!("meshd-mr-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("state");
        let state = Arc::new(StateFile::new(sp.clone(), "mesh0"));
        let runner = Arc::new(FakeRunner::new());
        runner.on(Kernel::default().handler());
        let net = LinuxNet::new(runner, "mesh0", 51900, 0xca6c, 31900, state);
        net.set_base_route(cidr("10.77.0.0/24"));
        net.sync(&want(&[], false, false));
        let c = StateFile::read(&sp).unwrap().unwrap();
        assert_eq!(c.mesh_rule.as_deref(), Some("10.77.0.0/24"));
        assert_eq!(c.mesh_rule_priority, Some(5100));
    }

    #[test]
    fn linux_without_state_file_access_changes_nothing() {
        let runner = Arc::new(FakeRunner::new());
        let k = Kernel::default();
        runner.on(k.handler());
        let state = Arc::new(StateFile::new(
            PathBuf::from("/nonexistent-dir/state"),
            "mesh0",
        ));
        let net = LinuxNet::new(runner, "mesh0", 51900, 0xca6c, 31900, state);
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(!have.exit && have.subnets.is_empty());
        assert!(k.rules().is_empty() && k.table("51900").is_empty());
    }

    const MESH_RULE: &str = "from all to 10.77.0.0/24 lookup main suppress_prefixlength 0";

    #[test]
    fn linux_keeps_a_rule_for_the_mesh_network_ahead_of_other_vpns() {
        assert_eq!(mesh_rule_priority(31900), 5100);
        assert_eq!(mesh_rule_priority(31800), 5000);
        assert_eq!(mesh_rule_priority(1000), 998);
        // behind 5210 it would not help; on one of meshd's own priorities it
        // would be taken for somebody else's rule
        for p in crate::config::MIN_RULE_PRIORITY..=crate::config::MAX_RULE_PRIORITY {
            let m = mesh_rule_priority(p);
            assert!((1..=5100).contains(&m), "{p}: {m}");
            assert!(!(p - 1..=p + 2).contains(&m), "{p}: {m}");
        }
        let (net, k, _) = linux();
        net.set_base_route(cidr("10.77.0.0/24"));
        let have = net.sync(&want(&[], false, false));
        // (and the members' rule ahead of it)
        assert_eq!(k.rules().len(), 2);
        assert!(k.rules().contains(&(5100, MESH_RULE.to_owned())));
        assert_eq!(have.mesh_route, None);
        // once only; and back when removed
        net.sync(&want(&[], false, false));
        assert_eq!(k.rules().len(), 2);
        k.rules.lock().unwrap().clear();
        net.sync(&want(&[], false, false));
        assert_eq!(k.rules().len(), 2);
        // a rule ahead of ours still takes it: said
        *k.taken_by.lock().unwrap() = Some("tailscale0".into());
        let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
        assert!(
            line.contains("10.77.0.0/24 leads through tailscale0"),
            "{line}"
        );
        assert!(net.remove_all());
        assert!(k.rules().is_empty());
    }

    #[test]
    fn linux_says_when_only_a_part_of_the_mesh_network_is_taken() {
        let (net, k, _) = linux();
        net.set_base_route(cidr("10.77.0.0/24"));
        for (addr, part) in [
            ("10.77.0.126", "10.77.0.0/25"),
            ("10.77.0.254", "10.77.0.128/25"),
        ] {
            *k.taken_addr.lock().unwrap() = Some((addr.into(), "wg9".into()));
            let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
            assert!(
                line.contains(&format!("{part} leads through wg9")),
                "{line}"
            );
        }
        *k.taken_addr.lock().unwrap() = None;
        assert_eq!(net.sync(&want(&[], false, false)).mesh_route, None);
    }

    #[test]
    fn linux_removes_the_mesh_rule_of_a_dead_run() {
        let (net, k, _) = linux();
        k.rules.lock().unwrap().push((5100, MESH_RULE.to_owned()));
        let prev = Changes {
            mesh_rule: Some("10.77.0.0/24".into()),
            mesh_rule_priority: Some(5100),
            ..Changes::default()
        };
        assert!(net.remove_stale(Some(&prev)));
        assert!(k.rules().is_empty());
    }

    const MAIN6: &str = "not from all fwmark 0xca6c lookup main suppress_prefixlength 15";
    const REFUSE6: &str = "not from all fwmark 0xca6c unreachable";

    /// [`linux`] on a kernel that has IPv6.
    fn linux6() -> (LinuxNet, Kernel, Arc<FakeRunner>, PathBuf) {
        let (net, k, runner, proc) = linux_rp("2", "2");
        std::fs::create_dir_all(proc.join("sys/net/ipv6")).unwrap();
        *k.global6.lock().unwrap() = true;
        (net, k, runner, proc)
    }

    fn rules6(k: &Kernel) -> Vec<(u32, String)> {
        let mut r = k.rules6.lock().unwrap().clone();
        r.sort();
        r
    }

    const MESH6: &str = "from all to fd01:203:405::/48 lookup main suppress_prefixlength 0";

    fn mesh6() -> Ipv6Addr {
        "fd01:203:405::".parse().unwrap()
    }

    #[test]
    fn linux_the_ipv6_mesh_network_has_its_rule_too() {
        let (net, k, _, _) = linux6();
        net.set_base_route((Ipv4Addr::new(10, 77, 0, 0), 24));
        net.set_base_route6(mesh6());
        assert_eq!(net.sync(&want(&[], false, false)).mesh_route, None);
        assert_eq!(rules6(&k), vec![(5100, MESH6.to_owned())]);
        assert_eq!(
            net.state.snapshot().mesh_rule6.as_deref(),
            Some("fd01:203:405::/48")
        );
        // another VPN's rule is consulted before ours
        *k.stolen.lock().unwrap() = [None, Some("tun9".into())];
        let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
        assert!(
            line.starts_with("warning: fd01:203:405::/48 leads through tun9"),
            "{line}"
        );
        assert!(net.remove_all());
        assert!(rules6(&k).is_empty());
        // and after a crash
        *k.stolen.lock().unwrap() = [None, None];
        net.sync(&want(&[], false, false));
        let prev = net.state.snapshot();
        net.set_base_route6(Ipv6Addr::UNSPECIFIED);
        assert!(net.remove_stale(Some(&prev)));
        assert!(rules6(&k).is_empty());
    }

    fn blocked6() -> Vec<(u32, String)> {
        vec![(31900, MAIN6.to_owned()), (31902, REFUSE6.to_owned())]
    }

    #[test]
    fn linux_ipv6_rule_command_lines_and_reading() {
        let r = |a: &str, k: RuleKind, p: u32| linux_rule6_cmd(a, k, p, 0xca6c, 51900).to_string();
        assert_eq!(
            r("add", RuleKind::MainSuppress, 31900),
            "ip -6 rule add priority 31900 not fwmark 0xca6c table main suppress_prefixlength 15"
        );
        assert_eq!(
            r("del", RuleKind::Blackhole, 31902),
            "ip -6 rule del priority 31902 not fwmark 0xca6c unreachable"
        );
        let c = |t: &str| classify_rule6(t, 0xca6c, 51900);
        assert_eq!(c(MAIN6), Some(RuleKind::MainSuppress));
        assert_eq!(c(REFUSE6), Some(RuleKind::Blackhole));
        assert_eq!(c("not from all fwmark 0x1 unreachable"), None);
        assert_eq!(c("from all fwmark 0xca6c unreachable"), None);
        assert_eq!(c("not from all fwmark 0xca6c blackhole"), None);
        assert_eq!(c("not from all fwmark 0xca6c iif lo unreachable"), None);
    }

    #[test]
    fn routes_that_go_round_the_exit_are_found() {
        let v4 = "default via 192.168.1.1 dev wlan0 proto dhcp\n\
                  0.0.0.0/1 via 192.168.1.1 dev wlan0\n\
                  8.8.8.8 via 192.168.1.1 dev wlan0\n\
                  100.64.0.0/10 via 192.168.1.1 dev wlan0\n\
                  10.0.0.0/8 via 192.168.1.1 dev wlan0\n\
                  192.168.1.0/24 dev wlan0 proto kernel scope link\n\
                  203.0.113.0/24 dev eth0 proto kernel scope link\n\
                  128.0.0.0/2 dev wlan0 scope link\n\
                  198.51.100.0/24 proto static\n\tnexthop via 192.168.1.2 dev wlan0 weight 1\n\
                  unreachable 9.9.9.9\n\
                  1.1.1.0/24 via 10.77.0.3 dev mesh0\n";
        assert_eq!(
            linux_around(v4, "mesh0", false),
            [
                "0.0.0.0/1 via 192.168.1.1 dev wlan0",
                "8.8.8.8 via 192.168.1.1 dev wlan0",
                "128.0.0.0/2 dev wlan0",
                "198.51.100.0/24 via 192.168.1.2 dev wlan0",
            ]
        );
        let v6 = "2001:db9::/32 dev wlan0 proto ra metric 600\n\
                  2a00:1450::1 via fe80::1 dev wlan0\n\
                  2001:db8:1::/64 dev wlan0 proto ra\n\
                  2000::/3 via fe80::1 dev wlan0\n\
                  fd00::/8 via fe80::1 dev wlan0\n\
                  fe80::/64 dev wlan0 proto kernel\n\
                  default via fe80::1 dev wlan0\n";
        assert_eq!(
            linux_around(v6, "mesh0", true),
            [
                "2001:db9::/32 dev wlan0",
                "2a00:1450::1 via fe80::1 dev wlan0",
            ]
        );
        let mac = "Destination Gateway Flags Netif\n\
                   default 192.168.1.1 UGScg en0\n\
                   8.8.8.8/32 192.168.1.1 UGSc en0\n\
                   9.9.9.9 192.168.1.1 UGHWIig en0\n\
                   17 192.168.1.1 UGSc en0\n\
                   192.168.1 link#6 UCS en0\n\
                   10 192.168.1.1 UGSc en0\n\
                   0/1 utun4 USc utun4\n";
        assert_eq!(
            macos_around(mac, "utun4", false),
            [
                "8.8.8.8/32 via 192.168.1.1 dev en0",
                "17 via 192.168.1.1 dev en0"
            ]
        );
        let mac6 = "2000::/3 ::1 UGRSc lo0\n\
                    2a00:1450::/32 fe80::1%en0 UGc en0\n\
                    2001:db8::/64 link#6 UC en0\n";
        assert_eq!(
            macos_around(mac6, "utun4", true),
            ["2a00:1450::/32 via fe80::1%en0 dev en0"]
        );
        let many: Vec<String> = (1..7).map(|i| i.to_string()).collect();
        assert_eq!(name_routes(&many).as_deref(), Some("1, 2, 3, 4 and 2 more"));
        assert_eq!(name_routes(&[]), None);
    }

    #[test]
    fn linux_says_when_other_routes_win_over_the_exit() {
        let (net, k, _, _) = linux6();
        let have = net.sync(&want(&[], true, false));
        assert!(have.bypass4.is_none() && have.bypass6.is_none(), "{have:?}");
        *k.stolen.lock().unwrap() = [Some("tun9".into()), Some("tun9".into())];
        let have = net.sync(&want(&[], true, false));
        assert_eq!(have.bypass4.as_deref(), Some("tun9"));
        assert_eq!(have.bypass6.as_deref(), Some("tun9"));
        // and the status claims neither
        let os = OsRoutes::new(
            Arc::new(net),
            ExitConfig {
                configured: Some("c".into()),
                ..ExitConfig::default()
            },
            Arc::new(StatusBoard::new()),
        );
        os.on_exit_changed(Some(&exit_info()));
        let lines = os.status_lines();
        assert!(
            !lines.iter().any(|l| l.starts_with("exit: ACTIVE")),
            "{lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("ipv6: refused")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("NOT all IPv4")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|l| l.contains("IPv6 is NOT all refused")),
            "{lines:?}"
        );
        *k.stolen.lock().unwrap() = [None, None];
        os.refresh();
        let lines = os.status_lines();
        assert!(
            lines.iter().any(|l| l.starts_with("exit: ACTIVE")),
            "{lines:?}"
        );
    }

    #[test]
    fn linux_behind_a_translator_leaves_ipv6_open_and_says_so() {
        let (net, k, runner, _) = linux6();
        let kernel = k.handler();
        runner.on(move |c| {
            if c.args == ["-4", "route", "show", "default"] {
                Some(Ok(Output::success("default dev clat scope link\n")))
            } else {
                kernel(c)
            }
        });
        let have = net.sync(&want(&[], true, false));
        assert_eq!(have.clat.as_deref(), Some("clat"), "{have:?}");
        assert!(!have.ipv6_blocked && !have.ipv6_open && rules6(&k).is_empty());
        let os = OsRoutes::new(
            Arc::new(net),
            ExitConfig {
                configured: Some("c".into()),
                ..ExitConfig::default()
            },
            Arc::new(StatusBoard::new()),
        );
        os.on_exit_changed(Some(&exit_info()));
        let lines = os.status_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("warning: IPv6 is NOT refused")),
            "{lines:?}"
        );
        assert!(!lines.iter().any(|l| l.starts_with("ipv6: refused")));
    }

    #[test]
    fn linux_without_ipv6_policy_rules_stops_cleanly_and_says_so() {
        let (net, k, runner, _) = linux6();
        let kernel = k.handler();
        runner.on(move |c| {
            let rules6 = c.args.first().map(String::as_str) == Some("-6")
                && c.args.get(1).map(String::as_str) == Some("rule");
            if rules6 {
                let why = "RTNETLINK answers: Address family not supported by protocol";
                Some(Ok(Output::failure(why)))
            } else {
                kernel(c)
            }
        });
        for _ in 0..3 {
            net.sync(&want(&[], false, false));
        }
        assert!(net.remove_all(), "a clean stop without an exit");
        let have = net.sync(&want(&[], true, false));
        assert!(
            have.exit && have.ipv6_open && !have.ipv6_blocked,
            "{have:?}"
        );
        net.sync(&want(&[], true, false));
        assert!(net.remove_all());
        let asked = runner
            .lines()
            .iter()
            .filter(|l| l.contains("-6 rule"))
            .count();
        assert_eq!(asked, 1, "asked once: {:?}", runner.lines());
    }

    #[test]
    fn linux_exit_refuses_ipv6_and_gives_it_back() {
        let (net, k, runner, _) = linux6();
        // nothing without an exit
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(!have.ipv6_blocked && rules6(&k).is_empty(), "{have:?}");
        let have = net.sync(&want(&[], true, false));
        assert!(
            have.exit && have.ipv6_blocked && !have.ipv6_open,
            "{have:?}"
        );
        assert_eq!(rules6(&k), blocked6());
        // the rule that spares the LAN goes in first
        let lines = runner.lines();
        let pos = |pat: &str| lines.iter().position(|l| l.contains(pat)).unwrap();
        assert!(pos("-6 rule add priority 31900") < pos("-6 rule add priority 31902"));
        // nothing changes at a second look
        let n = runner.lines().len();
        net.sync(&want(&[], true, false));
        assert!(!runner.lines()[n..]
            .iter()
            .any(|l| l.contains(" add ") || l.contains(" del ")));
        // somebody removes a rule: back
        k.rules6.lock().unwrap().retain(|r| r.0 != 31902);
        assert!(net.sync(&want(&[], true, false)).ipv6_blocked);
        assert_eq!(rules6(&k), blocked6());
        let have = net.sync(&want(&[], false, false));
        assert!(!have.ipv6_blocked && rules6(&k).is_empty(), "{have:?}");
    }

    #[test]
    fn linux_ipv6_goes_through_an_exit_that_carries_it() {
        let (net, k, runner, _) = linux6();
        let carry = |exit: bool, exit6: bool| Want {
            exit6,
            ..want(&[], exit, false)
        };
        let through = || {
            let mut r = blocked6();
            r.insert(1, (31901, TABLE_RULE.to_owned()));
            r
        };
        let have = net.sync(&carry(true, true));
        assert!(
            have.exit && have.ipv6_carried && !have.ipv6_blocked && !have.ipv6_open,
            "{have:?}"
        );
        assert_eq!(rules6(&k), through());
        assert_eq!(k.default6.lock().unwrap().as_deref(), Some("mesh0"));
        // the refusal and the LAN's rule are in before anything is led away
        let lines = runner.lines();
        let pos = |pat: &str| lines.iter().position(|l| l.contains(pat)).unwrap();
        assert!(pos("-6 rule add priority 31902") < pos("-6 route add default"));
        assert!(pos("-6 rule add priority 31900") < pos("-6 rule add priority 31901"));
        let n = runner.lines().len();
        assert!(net.sync(&carry(true, true)).ipv6_carried);
        assert!(!runner.lines()[n..]
            .iter()
            .any(|l| l.contains(" add ") || l.contains(" del ")));
        // somebody removes the route or the rule: back
        *k.default6.lock().unwrap() = None;
        k.rules6.lock().unwrap().retain(|r| r.0 != 31901);
        assert!(net.sync(&carry(true, true)).ipv6_carried);
        assert_eq!(rules6(&k), through());
        assert!(k.default6.lock().unwrap().is_some());
        // the exit node stops carrying it: refused again
        let have = net.sync(&carry(true, false));
        assert!(have.ipv6_blocked && !have.ipv6_carried, "{have:?}");
        assert_eq!(rules6(&k), blocked6());
        assert!(k.default6.lock().unwrap().is_none());
        // without the exit route there is nothing, whatever the exit node says
        assert!(net.sync(&carry(true, true)).ipv6_carried);
        let have = net.sync(&carry(false, true));
        assert!(!have.ipv6_carried && !have.ipv6_blocked, "{have:?}");
        assert!(rules6(&k).is_empty() && k.default6.lock().unwrap().is_none());
        // at a stop
        assert!(net.sync(&carry(true, true)).ipv6_carried);
        assert!(net.remove_all());
        assert!(rules6(&k).is_empty() && k.default6.lock().unwrap().is_none());
        // and after a kill, by the next start
        assert!(net.sync(&carry(true, true)).ipv6_carried);
        net.remove_stale(None);
        assert!(rules6(&k).is_empty(), "{:?}", rules6(&k));
    }

    #[test]
    fn linux_marks_ipv6_replies_exactly_while_ipv6_is_refused() {
        let (net, k, runner, _) = linux6();
        net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(k.nft_marks6.lock().unwrap().is_none());
        assert!(net.sync(&want(&[], true, false)).ipv6_blocked);
        let table = k.nft_marks6.lock().unwrap().clone().unwrap();
        assert!(
            table.contains("socket mark 0xca6c meta mark set 0xca6c"),
            "{table}"
        );
        // it is there before the refusal is
        let lines = runner.lines();
        let refusal = lines
            .iter()
            .position(|l| l.contains("-6 rule add priority 31902"))
            .unwrap();
        let load = lines
            .iter()
            .enumerate()
            .filter(|(i, l)| *i < refusal && l.starts_with("nft -f -"))
            .count();
        assert_eq!(load, 2, "both tables: {lines:?}");
        // `nft flush ruleset`: back at the next look
        *k.nft_marks6.lock().unwrap() = None;
        net.sync(&want(&[], true, false));
        assert!(k.nft_marks6.lock().unwrap().is_some());
        net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(
            k.nft_marks6.lock().unwrap().is_none(),
            "gone with the refusal"
        );
        // and at a stop with the exit in use
        net.sync(&want(&[], true, false));
        assert!(net.remove_all());
        assert!(k.nft_marks6.lock().unwrap().is_none());
    }

    #[test]
    fn linux_an_exit_goes_in_when_only_the_ipv6_mark_rule_cannot() {
        let (net, k, runner, _) = linux6();
        let kernel = k.handler();
        runner.on(move |c| {
            let ipv6 = c.stdin.as_deref().is_some_and(|t| t.contains("table ip6 "));
            if ipv6 || c.prog == "ip6tables" {
                return Some(Ok(Output::failure("Error: no socket match")));
            }
            kernel(c)
        });
        let have = net.sync(&want(&[], true, false));
        assert!(have.exit && have.ipv6_blocked, "{have:?}");
        assert!(have.refused.is_none());
    }

    #[test]
    fn linux_exit_strict_refuses_ipv6_without_an_exit() {
        let (net, k, _, _) = linux6();
        let have = net.sync(&want(&[], false, true));
        assert!(have.blackhole && have.ipv6_blocked, "{have:?}");
        assert_eq!(rules6(&k), blocked6());
    }

    #[test]
    fn linux_each_known_computer_has_a_route_of_its_own_ahead_of_main() {
        let (net, k, runner, _) = linux6();
        net.set_base_route((Ipv4Addr::new(10, 77, 0, 0), 24));
        let with = |members: std::ops::Range<u8>| Want {
            members: members
                .map(|d| (Ipv4Addr::new(10, 77, 0, d), format!("n{d}")))
                .collect(),
            ..want(&[], false, false)
        };
        let calls = |want: &Want| {
            let before = runner.lines().len();
            let have = net.sync(want);
            // (a member's route is no subnet route)
            assert_eq!(have.subnets, want.subnets, "{have:?}");
            runner.lines()[before..].to_vec()
        };
        calls(&with(3..3));
        let without = calls(&with(3..3));
        // fifty at once: one `ip`
        let first = calls(&with(3..53));
        let adds = first
            .iter()
            .filter(|l| l.contains("route add") || l.contains("-batch"));
        assert_eq!(adds.count(), 1, "{first:?}");
        assert_eq!(k.table("51900").len(), 50, "{:?}", k.table("51900"));
        let rule = "not from all to 10.77.0.0/24 fwmark 0xca6c lookup 51900 \
                    suppress_prefixlength 0";
        assert!(
            k.rules().iter().any(|r| r.0 == 5099 && r.1.contains(rule)),
            "{:?}",
            k.rules()
        );
        // and a refresh starts no program more than without them
        assert_eq!(calls(&with(3..53)), without);
        // one is revoked
        calls(&with(3..52));
        assert_eq!(k.table("51900").len(), 49);
        // a single address that was asked for as a subnet is no foreign line
        let one = want(&["192.168.50.7/32"], false, false);
        calls(&one);
        assert!(!calls(&one).iter().any(|l| l.contains("flush")));
        calls(&with(3..52));
        assert!(net.remove_all());
        assert!(
            k.rules().is_empty() && k.table("51900").is_empty(),
            "{:?}",
            k.rules()
        );
    }

    #[test]
    fn linux_removes_a_members_rule_that_an_older_release_left() {
        let (net, k, _, _) = linux6();
        let rule = |mark: &str, table: u32| {
            format!(
                "not from all to 10.77.0.0/24 fwmark {mark} lookup {table} suppress_prefixlength 0"
            )
        };
        let left = (5099, rule("0xca6c", 51900));
        let theirs = [(5099, rule("0x1", 51900)), (5098, rule("0xca6c", 77))];
        k.rules.lock().unwrap().extend(theirs.iter().cloned());
        k.rules.lock().unwrap().push(left.clone());
        // no record of it: the older release has removed the state file
        assert!(net.remove_stale(None));
        assert!(!k.rules().contains(&left), "{:?}", k.rules());
        assert!(
            theirs.iter().all(|r| k.rules().contains(r)),
            "{:?}",
            k.rules()
        );
    }

    #[test]
    fn linux_rules_are_the_kernels_own_and_come_back_with_a_word() {
        let (net, k, runner, _) = linux6();
        net.set_base_route((Ipv4Addr::new(10, 77, 0, 0), 24));
        net.sync(&want(&["192.168.50.0/24"], true, true));
        assert_eq!(k.rules().len(), 6);
        assert_eq!(rules6(&k).len(), 2);
        let lines = runner.lines();
        assert!(lines
            .iter()
            .filter(|l| l.contains(" rule add "))
            .all(|l| l.ends_with(" protocol kernel")));
        // systemd-networkd starts: it takes the others' rules only
        k.networkd_starts();
        assert_eq!((k.rules().len(), rules6(&k).len()), (6, 2));
        // somebody takes them all the same: back at the next look, and said
        assert_eq!(net.put_back.load(Ordering::Relaxed), 0);
        k.rules.lock().unwrap().clear();
        k.rules6.lock().unwrap().clear();
        k.protected.lock().unwrap().clear();
        net.sync(&want(&["192.168.50.0/24"], true, true));
        assert_eq!((k.rules().len(), rules6(&k).len()), (6, 2));
        assert_eq!(net.put_back.load(Ordering::Relaxed), 8);
        // taken out on purpose is not "had been removed"
        net.sync(&want(&[], false, false));
        net.sync(&want(&["192.168.50.0/24"], true, true));
        assert_eq!(net.put_back.load(Ordering::Relaxed), 8);
        let n = runner.lines().len();
        assert!(net.remove_all());
        assert!(k.rules().is_empty() && rules6(&k).is_empty());
        assert!(runner.lines()[n..]
            .iter()
            .filter(|l| l.contains(" rule del "))
            .all(|l| l.ends_with(" protocol kernel")));
    }

    #[test]
    fn linux_rules_where_ip_does_not_know_the_protocol() {
        let (net, k, _, _) = linux6();
        *k.no_protocol_word.lock().unwrap() = true;
        let have = net.sync(&want(&[], true, false));
        assert!(have.exit && have.ipv6_blocked, "{have:?}");
        assert_eq!((k.rules().len(), rules6(&k).len()), (3, 2));
        assert!(net.remove_all());
        assert!(k.rules().is_empty() && rules6(&k).is_empty());
    }

    /// The rules of an earlier version have no protocol.
    #[test]
    fn linux_rules_of_an_earlier_version() {
        let old = |k: &Kernel| {
            *k.rules.lock().unwrap() = all_three();
            k.rules
                .lock()
                .unwrap()
                .push((31902, BLACKHOLE_RULE.to_owned()));
            *k.rules6.lock().unwrap() = blocked6();
        };
        let (net, k, _, _) = linux6();
        old(&k);
        assert!(net.remove_stale(None));
        assert!(k.rules().is_empty() && rules6(&k).is_empty());
        // a strict start keeps what holds it closed: from then on as its own
        let (net, k, _, _) = linux6();
        old(&k);
        net.hold_strict();
        net.remove_stale(None);
        assert_eq!((k.rules().len(), rules6(&k).len()), (2, 2));
        k.networkd_starts();
        assert_eq!((k.rules().len(), rules6(&k).len()), (2, 2));
        net.sync(&want(&[], false, true));
        k.networkd_starts();
        assert_eq!((k.rules().len(), rules6(&k).len()), (4, 2));
    }

    #[test]
    fn linux_ipv6_refusal_never_stands_without_the_lan_rule() {
        let (net, k, _, _) = linux6();
        assert!(net.sync(&want(&[], true, false)).ipv6_blocked);
        // somebody else takes the first priority
        *k.rules6.lock().unwrap() = vec![
            (31900, "from all lookup 7".to_owned()),
            (31902, REFUSE6.to_owned()),
        ];
        let have = net.sync(&want(&[], true, false));
        assert!(
            have.exit && !have.ipv6_blocked && have.ipv6_open,
            "{have:?}"
        );
        assert_eq!(rules6(&k), vec![(31900, "from all lookup 7".to_owned())]);
    }

    #[test]
    fn linux_ipv6_rules_of_a_dead_run_are_removed() {
        let (net, k, _, _) = linux6();
        net.sync(&want(&[], true, false));
        let theirs = (31899, "from all fwmark 0x7 unreachable".to_owned());
        k.rules6.lock().unwrap().push(theirs.clone());
        assert!(net.remove_stale(None));
        assert_eq!(rules6(&k), vec![theirs.clone()]);
        net.sync(&want(&[], true, false));
        assert!(net.remove_all());
        assert_eq!(rules6(&k), vec![theirs]);
    }

    #[test]
    fn linux_without_ipv6_in_the_kernel_runs_no_ipv6_rule() {
        let (net, _, runner) = linux();
        let have = net.sync(&want(&[], true, false));
        assert!(have.exit && !have.ipv6_blocked && !have.ipv6_open);
        assert!(!runner.lines().iter().any(|l| l.contains("-6")));
    }

    #[test]
    fn linux_ipv6_detection() {
        let (net, _, runner) = linux();
        assert!(!net.has_ipv6());
        runner.on({
            let k = Kernel::default();
            let h = k.handler();
            move |c| {
                if c.args.first().map(String::as_str) == Some("-6")
                    && c.args.contains(&"default".to_owned())
                {
                    return Some(Ok(Output::success(
                        "default via fe80::1 dev eth0 metric 1024\n",
                    )));
                }
                h(c)
            }
        });
        assert!(net.has_ipv6());
    }

    #[test]
    fn the_effective_rp_filter_is_the_larger_of_all_and_the_uplink() {
        let proc = proc_with("0\n", "1\n", "0");
        assert_eq!(effective_rp_filter(&proc, Some("eth0")), 1);
        assert_eq!(effective_rp_filter(&proc, None), 0);
        std::fs::write(proc.join("sys/net/ipv4/conf/eth0/rp_filter"), "2\n").unwrap();
        assert_eq!(effective_rp_filter(&proc, Some("eth0")), 2);
        // the kernel uses the larger of "all" and the interface's value
        std::fs::write(proc.join("sys/net/ipv4/conf/all/rp_filter"), "1\n").unwrap();
        assert_eq!(effective_rp_filter(&proc, Some("eth0")), 2, "max(1, 2)");
        std::fs::write(proc.join("sys/net/ipv4/conf/eth0/rp_filter"), "0\n").unwrap();
        assert_eq!(effective_rp_filter(&proc, Some("eth0")), 1, "max(1, 0)");
    }

    #[test]
    fn strict_rp_filter_with_connmark_rules_is_fine() {
        // N1: the exit goes in under rp_filter=1, with the replies marked
        let (net, k, _, proc) = linux_rp("1", "1");
        let have = net.sync(&want(&[], true, false));
        assert!(have.exit && have.refused.is_none());
        assert!(k.nft_marks.lock().unwrap().is_some());
        assert_eq!(svm(&proc), "1");
    }

    #[test]
    fn strict_rp_filter_without_a_way_to_mark_refuses_the_exit() {
        let (net, k, _, proc) = linux_rp("1", "1");
        *k.marks_broken.lock().unwrap() = true;
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(!have.exit);
        let why = have.refused.expect("refused, not half-way");
        assert!(
            why.contains("rp_filter=1") && why.contains("connmark"),
            "{why}"
        );
        // nothing of the exit is in: no default route, no suppress rules; the
        // subnet route still is
        assert_eq!(k.rules(), vec![(31901, TABLE_RULE.to_owned())]);
        assert_eq!(
            k.table("51900"),
            vec!["192.168.50.0/24 dev mesh0 scope link "]
        );
        assert_eq!(have.subnets.len(), 1);
        assert_eq!(
            svm(&proc),
            "0",
            "the sysctl it had set is put back: nothing half-way"
        );
        // `all` loose but the uplink strict is strict, too
        let (net, k, _, _) = linux_rp("0", "1");
        *k.marks_broken.lock().unwrap() = true;
        assert!(net.sync(&want(&[], true, false)).refused.is_some());
    }

    #[test]
    fn loose_rp_filter_without_marks_still_installs_the_exit_with_a_warning() {
        let (net, k, _) = linux();
        *k.marks_broken.lock().unwrap() = true;
        let have = net.sync(&want(&[], true, false));
        assert!(have.exit && have.refused.is_none());
    }

    #[test]
    fn exit_strict_without_connmark_rules_is_refused_whatever_the_rp_filter() {
        // a bare blackhole is not a route the reverse-path check accepts:
        // without the marks, meshd's own replies would be dropped
        let (net, k, _) = linux();
        *k.marks_broken.lock().unwrap() = true;
        let have = net.sync(&want(&[], false, true));
        assert!(!have.blackhole);
        assert!(have.refused.unwrap().contains("exit_strict"));
        assert!(k.table("51900").is_empty() && k.rules().is_empty());
    }

    #[test]
    fn connmark_rules_that_were_removed_are_installed_again_and_counted() {
        // N3 for the client side
        let (net, k, _) = linux();
        let w = want(&[], true, false);
        net.sync(&w);
        assert_eq!(net.repairs(), 0);
        *k.nft_marks.lock().unwrap() = None; // `nft flush ruleset`
        let have = net.sync(&w);
        assert!(have.exit);
        assert!(k.nft_marks.lock().unwrap().is_some());
        assert_eq!(net.repairs(), 1);
        net.sync(&w);
        assert_eq!(net.repairs(), 1, "only when something had to be repaired");
    }

    #[test]
    fn the_default_route_never_goes_in_without_the_rules_that_hold_the_lan_back() {
        // N10
        let (net, k, _) = linux();
        *k.fail_rule_prio.lock().unwrap() = Some(31900);
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(!have.exit, "the suppress rule could not be added");
        assert!(
            !k.table("51900").iter().any(|l| l.starts_with("default")),
            "{:?}",
            k.table("51900")
        );
        // heals when the rule can be added
        *k.fail_rule_prio.lock().unwrap() = None;
        assert!(net.sync(&want(&["192.168.50.0/24"], true, false)).exit);
    }

    #[test]
    fn subnet_routes_have_the_same_precedence_with_and_without_an_exit() {
        // N4: the rule that consults the subnet routes before the main
        // table is there whenever the main-table suppress rule is
        let (net, k, _) = linux();
        net.sync(&want(&["10.5.0.0/16"], false, false));
        let before: Vec<u32> = k.rules().iter().map(|r| r.0).collect();
        assert_eq!(before, vec![31901]);
        net.sync(&want(&["10.5.0.0/16"], true, false));
        let after = k.rules();
        assert_eq!(after, all_three());
        // order of consultation: subnets (table without default), the main
        // table's specifics, then the exit's default
        assert!(after[0].1.contains("lookup 51900 suppress_prefixlength 0"));
        assert!(after[1].1.contains("lookup main suppress_prefixlength 0"));
        assert!(after[2].1.ends_with("lookup 51900"));
    }

    // ---- OsRoutes over a recording backend ----

    #[derive(Default)]
    struct FakeNet {
        wants: Mutex<Vec<Want>>,
        gateway: Mutex<Option<Gateway>>,
        /// `sync` cannot refuse IPv6.
        ipv6_open: Mutex<bool>,
        /// What `sync` reports as installed: exit works unless this is set.
        fail_exit: Mutex<bool>,
        /// `sync` refuses the exit route and the blackhole with this reason.
        refuse: Mutex<Option<String>>,
        cleaned: Mutex<u32>,
        forced: Mutex<u32>,
        /// As on macOS.
        keeps_open: Mutex<bool>,
        ended: Mutex<Ended>,
    }

    impl RouteNet for FakeNet {
        fn keeps_open_connections(&self) -> bool {
            *self.keeps_open.lock().unwrap()
        }
        fn default_gateway(&self) -> Result<Option<Gateway>> {
            Ok(self.gateway.lock().unwrap().clone())
        }
        fn sync(&self, want: &Want) -> Installed {
            self.wants.lock().unwrap().push(want.clone());
            let fail = *self.fail_exit.lock().unwrap();
            let refuse = self.refuse.lock().unwrap().clone();
            let refused = refuse.is_some() && (want.exit || want.blackhole);
            let open = *self.ipv6_open.lock().unwrap();
            let held = (want.exit && !fail || want.blackhole) && !refused;
            Installed {
                ipv6_blocked: held && !open,
                ipv6_open: held && open,
                ipv6_carried: false,
                bypass4: None,
                bypass6: None,
                around: None,
                dns: None,
                clat: None,
                contested: None,
                exit_contested: false,
                subnets: want.subnets.clone(),
                exit: want.exit && !fail && !refused,
                blackhole: want.blackhole && !refused,
                skipped: Vec::new(),
                refused: refuse.filter(|_| refused),
                stuck: false,
                mesh_route: None,
                ended: self.ended.lock().unwrap().clone(),
            }
        }
        fn remove_stale(&self, _: Option<&Changes>) -> bool {
            false
        }
        fn remove_all(&self) -> bool {
            *self.cleaned.lock().unwrap() += 1;
            true
        }
        fn remove_all_forced(&self) -> bool {
            *self.forced.lock().unwrap() += 1;
            true
        }
    }

    fn os_routes(
        exit: Option<&str>,
        strict: bool,
    ) -> (Arc<OsRoutes>, Arc<FakeNet>, Arc<StatusBoard>) {
        os_routes_bound(exit, strict, false)
    }

    /// `needs_bound`: the macOS rule that the socket must be bound first.
    fn os_routes_bound(
        exit: Option<&str>,
        strict: bool,
        needs_bound: bool,
    ) -> (Arc<OsRoutes>, Arc<FakeNet>, Arc<StatusBoard>) {
        let net = Arc::new(FakeNet::default());
        *net.gateway.lock().unwrap() = Some(Gateway {
            ip: Some(ip("10.1.0.1")),
            iface: "eth0".into(),
        });
        let board = Arc::new(StatusBoard::new());
        let os = OsRoutes::new(
            net.clone(),
            ExitConfig {
                configured: exit.map(str::to_owned),
                strict,
                needs_bound,
            },
            board.clone(),
        );
        (os, net, board)
    }

    fn entry(net: &str, p: u8, peer: &str) -> RouteEntry {
        RouteEntry {
            net: ip(net),
            prefix: p,
            via: ip("10.77.0.4"),
            peer: peer.into(),
        }
    }

    fn exit_info() -> ExitInfo {
        ExitInfo {
            name: "c".into(),
            ip: ip("10.77.0.4"),
            ipv6: false,
        }
    }

    #[test]
    fn a_link_s_name_server_that_goes_past_the_exit_is_named() {
        let (net, _, _, proc) = linux_rp("2", "2");
        let put = |file: &str, text: &str| {
            let f = proc.join(file);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, text).unwrap();
        };
        put("etc/resolv.conf", "nameserver 127.0.0.53\n");
        put("sys/class/net/eth0/ifindex", "2\n");
        // (the private one is asked by the link too, but stays in the house)
        put("run/systemd/netif/links/2", "DNS=192.168.1.1 1.1.1.1\n");
        let os = OsRoutes::new(
            Arc::new(net),
            ExitConfig {
                configured: Some("c".into()),
                ..ExitConfig::default()
            },
            Arc::new(StatusBoard::new()),
        );
        os.on_exit_changed(None);
        assert!(!os.status_lines().iter().any(|l| l.contains("1.1.1.1")));
        os.on_exit_changed(Some(&exit_info()));
        let lines = os.status_lines();
        assert_eq!(
            lines[0], "exit: ACTIVE (through c), BUT NOT for all traffic",
            "{lines:?}"
        );
        let warned = "past the exit node, with this computer's own address: 1.1.1.1 on eth0 (see";
        assert!(lines.iter().any(|l| l.contains(warned)), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("192.168.1.1")));
    }

    #[test]
    fn os_routes_pass_accepted_subnets_and_refuse_a_default_route() {
        let (os, net, _) = os_routes(None, false);
        os.on_routes_changed(&[entry("0.0.0.0", 0, "evil"), entry("10.9.0.0", 16, "c")]);
        let w = net.wants.lock().unwrap().last().unwrap().clone();
        assert_eq!(w, want(&["10.9.0.0/16"], false, false));
    }

    #[test]
    fn os_routes_refuse_a_route_that_covers_the_lighthouse_a_peer_or_the_gateway() {
        // S1
        let (os, net, board) = os_routes(None, false);
        os.on_endpoints_changed(&[ip("203.0.113.1"), ip("198.51.100.7")]);
        os.on_routes_changed(&[
            entry("203.0.113.0", 24, "b"),
            entry("198.51.100.0", 24, "b"),
            entry("10.1.0.0", 16, "b"),
            entry("192.168.50.0", 24, "c"),
        ]);
        let w = net.wants.lock().unwrap().last().unwrap().clone();
        assert_eq!(w, want(&["192.168.50.0/24"], false, false));
        let lines = board.lines();
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines
            .iter()
            .any(|l| l.starts_with("skipped route 203.0.113.0/24: it contains 203.0.113.1")));
        assert!(lines
            .iter()
            .any(|l| l.contains("198.51.100.0/24") && l.contains("direct peer")));
        assert!(lines
            .iter()
            .any(|l| l.contains("10.1.0.0/16") && l.contains("default gateway 10.1.0.1")));
        // the endpoint goes away (peer no longer direct): the route is accepted
        os.on_endpoints_changed(&[ip("203.0.113.1")]);
        let w = net.wants.lock().unwrap().last().unwrap().clone();
        assert!(w.subnets.contains(&cidr("198.51.100.0/24")));
        assert!(!w.subnets.contains(&cidr("203.0.113.0/24")));
        assert_eq!(board.lines().len(), 2);
    }

    #[test]
    fn where_open_connections_go_on_the_status_speaks_of_new_ones() {
        let (os, net, board) = os_routes(Some("c"), false);
        *net.keeps_open.lock().unwrap() = true;
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(
            board.lines(),
            vec![
                "exit: ACTIVE (new IPv4 connections go through c)",
                "exit: connections opened before it came up may still go out directly: restart \
                 those programs",
                "ipv6: refused while the exit node is in use"
            ]
        );
        // nothing of it without an exit route
        os.on_exit_changed(None);
        let lines = board.lines();
        assert!(
            !lines.iter().any(|l| l.contains("opened before")),
            "{lines:?}"
        );
    }

    #[test]
    fn the_status_says_when_the_open_connections_were_ended() {
        let (os, net, board) = os_routes(Some("c"), false);
        *net.keeps_open.lock().unwrap() = true;
        *net.ended.lock().unwrap() = Ended::Yes;
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(
            board.lines()[..2],
            [
                "exit: ACTIVE (new IPv4 connections go through c)",
                "exit: TCP and QUIC connections opened before it came up were ended; other UDP \
                 opened before may go on directly",
            ]
        );
        // before macOS 26
        *net.ended.lock().unwrap() = Ended::ButApples;
        os.refresh();
        assert_eq!(
            board.lines()[1],
            "exit: TCP and QUIC connections opened before it came up were ended, but not \
             those of programs on macOS's own network code (Safari, Mail): restart these; \
             other UDP opened before may go on directly"
        );
        *net.ended.lock().unwrap() = Ended::Failed("`pfctl -E` failed: no".into());
        os.refresh();
        assert_eq!(
            board.lines()[1],
            "exit: connections opened before it came up may still go out directly: restart \
             those programs (they could not be ended: `pfctl -E` failed: no)"
        );
    }

    #[test]
    fn os_routes_exit_lifecycle_and_status_text() {
        let (os, net, board) = os_routes(Some("c"), false);
        // configured, node not seen yet
        assert_eq!(
            board.lines(),
            vec!["exit: NOT ACTIVE (traffic is going out directly)"]
        );
        os.on_exit_changed(Some(&exit_info()));
        assert!(net.wants.lock().unwrap().last().unwrap().exit);
        assert_eq!(
            board.lines(),
            vec![
                "exit: ACTIVE (all IPv4 traffic goes through c)",
                "ipv6: refused while the exit node is in use"
            ]
        );
        assert!(os.installed().exit);
        // the exit node disappears: fail open, loudly in the status
        os.on_exit_changed(None);
        assert!(!net.wants.lock().unwrap().last().unwrap().exit);
        assert_eq!(
            board.lines(),
            vec!["exit: NOT ACTIVE (traffic is going out directly)"]
        );
        // its route cannot be installed: also "not active", not "active"
        *net.fail_exit.lock().unwrap() = true;
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(
            board.lines(),
            vec!["exit: NOT ACTIVE (traffic is going out directly)"]
        );
        // and it heals at the next refresh
        *net.fail_exit.lock().unwrap() = false;
        os.refresh();
        assert!(board.lines()[0].starts_with("exit: ACTIVE"));
    }

    #[test]
    fn os_routes_without_a_configured_exit_say_nothing_about_it() {
        let (os, _, board) = os_routes(None, false);
        os.on_routes_changed(&[entry("10.9.0.0", 16, "c")]);
        assert!(board.lines().is_empty());
    }

    #[test]
    fn os_routes_strict_blackholes_from_the_start() {
        let (os, net, board) = os_routes(Some("c"), true);
        os.start().unwrap();
        let w = net.wants.lock().unwrap().last().unwrap().clone();
        assert!(
            w.blackhole && !w.exit,
            "the blackhole stands alone (no sink route into the tunnel)"
        );
        assert_eq!(
            board.lines(),
            vec![
                "exit: NOT ACTIVE (strict: IPv4 traffic that would use it is blocked)",
                "ipv6: refused (exit_strict)"
            ]
        );
        os.on_exit_changed(Some(&exit_info()));
        assert!(board.lines()[0].starts_with("exit: ACTIVE"));
        // without a configured exit, strict means nothing
        let (os, net, _) = os_routes(None, true);
        os.start().unwrap();
        assert!(!net.wants.lock().unwrap().last().unwrap().blackhole);
    }

    #[test]
    fn a_refused_exit_is_said_in_the_status_and_strict_will_not_start() {
        // N1: never half-way
        let (os, net, board) = os_routes(Some("c"), false);
        *net.refuse.lock().unwrap() = Some("rp_filter=1 and no connmark".into());
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(
            board.lines(),
            vec!["exit: NOT ACTIVE (refused: rp_filter=1 and no connmark)"]
        );
        assert!(!os.installed().exit);
        // when it can be done, it is
        *net.refuse.lock().unwrap() = None;
        os.refresh();
        assert!(board.lines()[0].starts_with("exit: ACTIVE"));
        // strict: the daemon refuses to run unprotected
        let (os, net, _) = os_routes(Some("c"), true);
        *net.refuse.lock().unwrap() = Some("cannot mark".into());
        let e = os.start().unwrap_err().to_string();
        assert!(
            e.contains("cannot start") && e.contains("cannot mark"),
            "{e}"
        );
        // not strict: no complaint at start
        let (os, net, _) = os_routes(Some("c"), false);
        *net.refuse.lock().unwrap() = Some("cannot mark".into());
        assert!(os.start().is_ok());
    }

    #[test]
    fn the_exit_route_waits_for_the_socket_to_be_bound() {
        // N7 (macOS): a state machine, tested without a Mac
        let (os, net, board) = os_routes_bound(Some("c"), false, true);
        let last = |net: &FakeNet| net.wants.lock().unwrap().last().unwrap().clone();
        os.add_base_route((ip("10.77.0.0"), 24));
        os.start().unwrap();
        assert_eq!(
            board.lines(),
            vec!["exit: waiting for network (the socket is not bound to a default interface yet)"]
        );
        // the exit node is known, but the socket is not bound: no exit route
        os.on_exit_changed(Some(&exit_info()));
        assert!(!last(&net).exit, "{:?}", last(&net));
        assert!(board.lines()[0].starts_with("exit: waiting for network"));
        os.refresh();
        assert!(!last(&net).exit, "still waiting at the refresh");
        // the socket gets bound: the route goes in
        os.set_bound(true);
        assert!(last(&net).exit);
        assert!(board.lines()[0].starts_with("exit: ACTIVE"));
        // the default interface is lost: the route goes out at once
        os.set_bound(false);
        assert!(!last(&net).exit);
        assert!(board.lines()[0].starts_with("exit: waiting for network"));
        os.refresh();
        assert!(!last(&net).exit);
        // and comes back with the binding
        os.set_bound(true);
        assert!(last(&net).exit);
        // saying the same twice changes nothing
        let n = net.wants.lock().unwrap().len();
        os.set_bound(true);
        assert_eq!(net.wants.lock().unwrap().len(), n);
        // where binding is not needed (Linux) `set_bound` is not a thing
        let (os, net, _) = os_routes(Some("c"), false);
        os.on_exit_changed(Some(&exit_info()));
        os.set_bound(false);
        assert!(last(&net).exit);
    }

    #[test]
    fn the_forced_cleanup_does_not_wait_for_the_lock() {
        // N11
        let (os, net, _) = os_routes(Some("c"), false);
        os.on_exit_changed(Some(&exit_info()));
        // a hung thread holds the lock
        let guard = os.inner.lock().unwrap();
        let t0 = std::time::Instant::now();
        assert!(os.cleanup_forced());
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(*net.forced.lock().unwrap(), 1);
        assert_eq!(*net.cleaned.lock().unwrap(), 0, "no lock, no ordinary path");
        drop(guard);
        // and it works as the normal cleanup does when nobody holds it
        os.cleanup_forced();
        assert_eq!(*net.forced.lock().unwrap(), 2);
        assert_eq!(os.installed(), Installed::default());
    }

    #[test]
    fn os_routes_say_what_became_of_ipv6() {
        let (os, net, board) = os_routes(Some("c"), false);
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(
            board.lines()[1],
            "ipv6: refused while the exit node is in use"
        );
        // it could not be: a warning instead
        *net.ipv6_open.lock().unwrap() = true;
        os.refresh();
        let lines = board.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].starts_with("warning: IPv6 could NOT be blocked"));
        assert!(lines[1].contains("INSTALL.md"));
        // gone with the exit
        os.on_exit_changed(None);
        assert_eq!(board.lines().len(), 1);
    }

    #[test]
    fn os_routes_refresh_resyncs_every_time() {
        let (os, net, _) = os_routes(None, false);
        os.on_routes_changed(&[entry("10.9.0.0", 16, "c")]);
        let n = net.wants.lock().unwrap().len();
        os.refresh();
        os.refresh();
        assert_eq!(
            net.wants.lock().unwrap().len(),
            n + 2,
            "re-asserted each time"
        );
    }

    #[test]
    fn os_routes_cleanup_removes_everything_and_ignores_later_events() {
        let (os, net, _) = os_routes(Some("c"), false);
        os.on_routes_changed(&[entry("10.9.0.0", 16, "c")]);
        os.on_exit_changed(Some(&exit_info()));
        assert!(os.cleanup());
        assert_eq!(os.installed(), Installed::default());
        let n = net.wants.lock().unwrap().len();
        os.on_routes_changed(&[entry("10.8.0.0", 16, "c")]);
        os.on_exit_changed(Some(&exit_info()));
        os.refresh();
        assert_eq!(net.wants.lock().unwrap().len(), n);
        assert!(os.cleanup(), "twice is fine");
    }

    // ---- MacNet ----

    /// Gateway, scoped, interface, `-proto1`.
    type DefaultLine = (String, bool, String, bool);

    /// Routes through an interface: `net/prefix` to its name.
    type Routes = Arc<Mutex<BTreeMap<String, String>>>;

    /// The parts of a macOS routing table that matter here, behaving as
    /// Apple's `route` does: it exits 0 when the kernel refuses a change and
    /// only says so in text, and a delete takes whatever has that destination,
    /// whichever interface the command names.
    #[derive(Clone, Default)]
    struct MacKernel {
        /// Unscoped routes, and the interface that holds each.
        routes: Routes,
        /// `default` lines of `netstat`.
        defaults: Arc<Mutex<Vec<DefaultLine>>>,
        /// A bound socket cannot send even with a scoped default.
        bound_broken: Arc<Mutex<bool>>,
        /// `route add -ifscope` fails.
        scoped_add_fails: Arc<Mutex<bool>>,
        /// `route delete` changes nothing (and still exits 0).
        deletes_fail: Arc<Mutex<bool>>,
        /// That many of the next `netstat` runs fail.
        netstat_fails: Arc<Mutex<u32>>,
        /// These `netstat` runs fail (the first is number 1).
        netstat_fail_runs: Arc<Mutex<BTreeSet<u32>>>,
        netstat_runs: Arc<Mutex<u32>>,
        /// `netstat` complains on stderr beside what looks like a table.
        netstat_warns: Arc<Mutex<bool>>,
        /// Entries `netstat` leaves out, though they are there: a route's
        /// `net/prefix`, or `scoped`.
        netstat_hides: Arc<Mutex<BTreeSet<String>>>,
        /// The next probes fail with these OS errors.
        probe_errors: Arc<Mutex<Vec<i32>>>,
        /// The gateway and flags of the `2000::/3` route, if there is one.
        block6: Arc<Mutex<Option<(String, String)>>>,
        /// The same for `64:ff9b::/32`.
        nat64: Arc<Mutex<Option<(String, String)>>>,
        /// Somebody else's routes take the internet: `route get` of an
        /// address there names this interface, for IPv4 and IPv6.
        stolen: Arc<Mutex<[Option<String>; 2]>>,
        /// IPv6 routes of the mesh network, and the interface of each.
        routes6: Routes,
        /// Neighbour entries that stand in the way of a route `add`, and
        /// that `netstat` leaves out of the routes.
        neighbours: Arc<Mutex<BTreeSet<String>>>,
    }

    fn refusal(what: &str) -> Option<std::io::Result<Output>> {
        Some(Ok(Output::success(&format!(
            "route: writing to routing socket: {what}\n"
        ))))
    }

    impl MacKernel {
        fn reject_route(&self, net: &str) -> &Mutex<Option<(String, String)>> {
            match MAC_BLOCK6.iter().position(|n| *n == net) {
                Some(0) => &self.block6,
                Some(_) => &self.nat64,
                None => panic!("an IPv6 route for {net}"),
            }
        }
        fn set_defaults(&self, d: &[(&str, bool, &str)]) {
            *self.defaults.lock().unwrap() = d
                .iter()
                .map(|&(g, s, i)| (g.into(), s, i.into(), false))
                .collect();
        }
        /// A scoped default as meshd adds it.
        fn add_ours(&self, gw: &str, ifc: &str) {
            let mut d = self.defaults.lock().unwrap();
            d.push((gw.into(), true, ifc.into(), true));
        }
        fn scoped(&self) -> Vec<(String, String)> {
            self.defaults
                .lock()
                .unwrap()
                .iter()
                .filter(|d| d.1)
                .map(|d| (d.2.clone(), d.0.clone()))
                .collect()
        }
        fn hold(&self, net: &str, ifc: &str) {
            self.routes.lock().unwrap().insert(net.into(), ifc.into());
        }
        fn holder(&self, net: &str) -> Option<String> {
            self.routes.lock().unwrap().get(net).cloned()
        }
        fn run(&self, c: &Cmd) -> Option<std::io::Result<Output>> {
            let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
            // (pf itself is acted out in `exitpf`'s tests)
            if c.prog == "pfctl" {
                return Some(Ok(Output::success(match a[..] {
                    ["-s", "rules"] => "anchor \"com.apple/*\" all\n",
                    ["-E"] => "Token : 42000000000000\n",
                    _ => "",
                })));
            }
            if c.prog == "netstat" && a.last() == Some(&"inet6") {
                let mut out = String::from(
                    "Routing tables\n\nInternet6:\nDestination Gateway Flags Netif\n\
                     default fe80::1%en0 UGcg en0\n",
                );
                for (net, r) in MAC_BLOCK6.iter().zip([&self.block6, &self.nat64]) {
                    if let Some((gw, flags)) = &*r.lock().unwrap() {
                        out.push_str(&format!("{net} {gw} {flags} lo0\n"));
                    }
                }
                for (net, ifc) in self.routes6.lock().unwrap().iter() {
                    out.push_str(&format!("{net} {ifc} USc {ifc}\n"));
                }
                return Some(Ok(Output::success(&out)));
            }
            if c.prog == "netstat" {
                let mut runs = self.netstat_runs.lock().unwrap();
                *runs += 1;
                let mut fails = self.netstat_fails.lock().unwrap();
                if *fails > 0 || self.netstat_fail_runs.lock().unwrap().contains(&runs) {
                    *fails = fails.saturating_sub(1);
                    // like Apple's, which warns and exits 0
                    return Some(Ok(Output::success("Routing tables\n")));
                }
                let hidden = self.netstat_hides.lock().unwrap();
                let mut out = String::from(
                    "Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\n",
                );
                for (g, s, i, ours) in self.defaults.lock().unwrap().iter() {
                    if *s && hidden.contains("scoped") {
                        continue;
                    }
                    let one = if *ours { "1" } else { "" };
                    let f = if *s { "cIg" } else { "cg" };
                    out.push_str(&format!("default {g} UGS{one}{f} {i}\n"));
                }
                for (net, i) in self.routes.lock().unwrap().iter() {
                    if !hidden.contains(net) {
                        out.push_str(&format!("{net} {i} USc {i}\n"));
                    }
                }
                let mut o = Output::success(&out);
                if *self.netstat_warns.lock().unwrap() {
                    o.stderr = "netstat: sysctl: Cannot allocate memory\n".into();
                }
                return Some(Ok(o));
            }
            match a.as_slice() {
                ["-n", "add", "-ifscope", ifc, rest @ ..] => {
                    if *self.scoped_add_fails.lock().unwrap() {
                        return refusal("Network is unreachable");
                    }
                    let ours = rest.contains(&"-proto1");
                    let gw = match rest.last() {
                        Some(last) if rest.contains(&"-interface") => {
                            assert_eq!(last, ifc);
                            "link#9".to_owned()
                        }
                        Some(last) => (*last).to_owned(),
                        None => return refusal("Invalid argument"),
                    };
                    let mut d = self.defaults.lock().unwrap();
                    if d.iter().any(|d| d.1 && d.2 == *ifc) {
                        return refusal("File exists");
                    }
                    d.push((gw, true, (*ifc).to_owned(), ours));
                    Some(Ok(Output::success("add net default\n")))
                }
                ["-n", "delete", "-ifscope", ifc, ..] => {
                    if *self.deletes_fail.lock().unwrap() {
                        return refusal("Operation not permitted");
                    }
                    let mut d = self.defaults.lock().unwrap();
                    let n = d.len();
                    d.retain(|d| !(d.1 && d.2 == *ifc));
                    if d.len() == n {
                        return refusal("not in table");
                    }
                    Some(Ok(Output::success("delete net default\n")))
                }
                ["-n", "add", "-inet6", "-net", net, "-interface", ifc] => {
                    let mut r = self.routes6.lock().unwrap();
                    r.insert((*net).to_owned(), (*ifc).to_owned());
                    Some(Ok(Output::success("add net\n")))
                }
                ["-n", "delete", "-inet6", "-net", net, "-interface", _] => {
                    self.routes6.lock().unwrap().remove(*net);
                    Some(Ok(Output::success("delete net\n")))
                }
                ["-n", "delete", "-host", ip] => {
                    let key = format!("{ip}/32");
                    let cached = self.neighbours.lock().unwrap().remove(&key);
                    let routed = self.routes.lock().unwrap().remove(&key).is_some();
                    if cached || routed {
                        return Some(Ok(Output::success("delete host\n")));
                    }
                    refusal("not in table")
                }
                ["-n", "add", "-net", net, "-interface", ifc] => {
                    let mut r = self.routes.lock().unwrap();
                    if r.contains_key(*net) || self.neighbours.lock().unwrap().contains(*net) {
                        return refusal("File exists");
                    }
                    r.insert((*net).to_owned(), (*ifc).to_owned());
                    Some(Ok(Output::success("add net\n")))
                }
                ["-n", "delete", "-net", net, "-interface", _] => {
                    if *self.deletes_fail.lock().unwrap() {
                        return refusal("Operation not permitted");
                    }
                    if self.routes.lock().unwrap().remove(*net).is_none() {
                        return refusal("not in table");
                    }
                    Some(Ok(Output::success("delete net\n")))
                }
                // as macOS prints them: `0.0.0.0` is `default`
                ["-n", "get", "-net", net] => {
                    let (n, p) = crate::cert::parse_cidr(net).unwrap();
                    let dest = if n.is_unspecified() {
                        "default".to_owned()
                    } else {
                        n.to_string()
                    };
                    Some(Ok(Output::success(&match self.holder(net) {
                        Some(i) => format!(
                            "destination: {dest}\n       mask: {}\n  interface: {i}\n",
                            prefix_to_netmask(p)
                        ),
                        None => "destination: default\n       mask: default\n  interface: en0\n"
                            .to_owned(),
                    })))
                }
                ["-n", "get", "-inet6", to] if *to != "default" => Some(Ok(Output::success(
                    &match &self.stolen.lock().unwrap()[1] {
                        Some(i) => format!("  interface: {i}\n      flags: <UP,DONE,STATIC>\n"),
                        None => {
                            "  interface: lo0\n      flags: <UP,GATEWAY,REJECT,DONE>\n".to_owned()
                        }
                    },
                ))),
                ["-n", "get", "192.0.2.1"] => {
                    let theirs = self.stolen.lock().unwrap()[0].clone();
                    let i = theirs.or_else(|| self.holder("0.0.0.0/1"));
                    Some(Ok(Output::success(&format!(
                        "  interface: {}\n      flags: <UP,DONE,STATIC>\n",
                        i.as_deref().unwrap_or("en0")
                    ))))
                }
                ["-n", "get", "-inet6", "default"] => Some(Ok(Output::success(
                    "destination: default\n  interface: en0\n",
                ))),
                ["-n", "get", "-ifscope", ifc, "default"] => {
                    let d = self.defaults.lock().unwrap();
                    let scoped = d.iter().find(|d| d.1 && d.2 == *ifc);
                    let (gw, flags) = match scoped {
                        Some(d) if d.3 => (d.0.clone(), "UP,GATEWAY,STATIC,PROTO1,IFSCOPE"),
                        Some(d) => (d.0.clone(), "UP,GATEWAY,STATIC,IFSCOPE"),
                        None => ("192.168.1.1".to_owned(), "UP,GATEWAY,STATIC"),
                    };
                    let gateway = if gw.starts_with("link#") {
                        String::new()
                    } else {
                        format!("    gateway: {gw}\n")
                    };
                    Some(Ok(Output::success(&format!(
                        "destination: default\n       mask: default\n{gateway}  interface: \
                         {ifc}\n      flags: <{flags}>\n"
                    ))))
                }
                ["-n", "add", "-inet6", "-net", net, "::1", "-reject"] => {
                    let mut b = self.reject_route(net).lock().unwrap();
                    if b.is_some() {
                        return refusal("File exists");
                    }
                    *b = Some(("::1".into(), "UGRSc".into()));
                    Some(Ok(Output::success("add net\n")))
                }
                ["-n", "delete", "-inet6", "-net", net, "::1"] => {
                    if *self.deletes_fail.lock().unwrap() {
                        return refusal("Operation not permitted");
                    }
                    if self.reject_route(net).lock().unwrap().take().is_none() {
                        return refusal("not in table");
                    }
                    Some(Ok(Output::success("delete net\n")))
                }
                _ => None,
            }
        }
    }

    /// A `MacNet` on that kernel, with a network on `en0`; its bound sockets
    /// behave as on macOS: with the exit route in they need a scoped default.
    fn mac_on(k: &MacKernel, state: Arc<StateFile>) -> (MacNet, Arc<FakeRunner>) {
        let runner = Arc::new(FakeRunner::new());
        let kk = k.clone();
        runner.on(move |c| kk.run(c));
        let mut net = MacNet::new(runner.clone(), "utun4", state);
        // most tests look again at once; one checks the wait
        net.probe_hold = Duration::ZERO;
        net.local = Box::new(|| vec![ip("10.77.0.50")]);
        // (no card to put rules on, but where a test names one)
        net.pf.cards = Box::new(Vec::new);
        let kk = k.clone();
        net.probe = Box::new(move |iface| {
            if let Some(e) = kk.probe_errors.lock().unwrap().pop() {
                return Err(std::io::Error::from_raw_os_error(e));
            }
            let halves = kk.holder("0.0.0.0/1").as_deref() == Some("utun4");
            let scoped = kk.scoped().iter().any(|s| s.0 == iface);
            if *kk.bound_broken.lock().unwrap() || (halves && !scoped) {
                Err(std::io::Error::from_raw_os_error(libc::ENETUNREACH))
            } else {
                Ok(())
            }
        });
        (net, runner)
    }

    fn mac_kernel() -> MacKernel {
        let k = MacKernel::default();
        k.set_defaults(&[("192.168.1.1", false, "en0")]);
        k
    }

    fn mac() -> (MacNet, Arc<FakeRunner>, Routes) {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        (net, runner, k.routes.clone())
    }

    fn mac_state() -> (Arc<StateFile>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("meshd-mac-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("state");
        (Arc::new(StateFile::new(sp.clone(), "utun4")), sp)
    }

    fn exit_want() -> Want {
        want(&[], true, false)
    }

    /// Where the first line that starts with `prefix` is.
    fn at(lines: &[String], prefix: &str) -> usize {
        lines
            .iter()
            .position(|l| l.starts_with(prefix))
            .unwrap_or_else(|| panic!("no `{prefix}` in {lines:#?}"))
    }

    const SCOPED_ADD: &str = "route -n add -ifscope en0 -proto1 -net default 192.168.1.1";
    const SCOPED_DEL: &str = "route -n delete -ifscope en0 -net default 192.168.1.1";

    fn en0(gw: &str) -> (String, String) {
        ("en0".into(), gw.into())
    }

    #[test]
    fn macos_pf_rules_go_in_after_the_exit_route_and_out_before_it() {
        const LOAD: &str = "pfctl -a com.apple/meshd-exit -f -";
        const FLUSH: &str = "pfctl -a com.apple/meshd-exit -F all";
        let k = mac_kernel();
        let (mut net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        net.pf.cards = Box::new(|| {
            vec![CardAddr {
                name: "en0".into(),
                ip: "192.168.1.9".parse().unwrap(),
                prefix: 24,
            }]
        });
        // no exit, nothing of pf, nor at a stop without one
        net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(net.remove_all());
        assert!(!runner.lines().iter().any(|l| l.starts_with("pfctl")));
        runner.script("sysctl -n kern.osrelease", Output::success("25.0.0\n"));
        assert_eq!(net.sync(&exit_want()).ended, Ended::Yes);
        let lines = runner.lines();
        assert!(at(&lines, "route -n add -net 128.0.0.0/1") < at(&lines, LOAD));
        assert!(at(&lines, LOAD) < at(&lines, "pfctl -E"));
        for out in ["exit off", "shutdown"] {
            runner.log.lock().unwrap().clear();
            if out == "shutdown" {
                assert!(net.remove_all());
            } else {
                assert_eq!(net.sync(&want(&[], false, false)).ended, Ended::Not);
            }
            let lines = runner.lines();
            let route = at(&lines, "route -n delete -net 0.0.0.0/1");
            assert!(at(&lines, FLUSH) < route, "{out}: {lines:#?}");
            assert!(at(&lines, "pfctl -X 42000000000000") < route, "{out}");
            net.sync(&exit_want());
        }
        // an exit route that does not pass its check takes the rules with it
        runner.log.lock().unwrap().clear();
        *k.bound_broken.lock().unwrap() = true;
        k.set_defaults(&[("192.168.2.1", false, "en0")]);
        assert!(!net.sync(&exit_want()).exit);
        let lines = runner.lines();
        assert!(at(&lines, FLUSH) < at(&lines, "route -n delete -net 0.0.0.0/1"));
        assert!(!lines.iter().any(|l| l.starts_with(LOAD)), "{lines:#?}");
    }

    #[test]
    fn macos_takes_the_pf_rules_out_before_an_unreadable_table_takes_the_exit() {
        let k = mac_kernel();
        let (mut net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        net.pf.cards = Box::new(|| {
            vec![CardAddr {
                name: "en0".into(),
                ip: "192.168.1.9".parse().unwrap(),
                prefix: 24,
            }]
        });
        // the mesh's network reaches the rules
        net.set_base_route((Ipv4Addr::new(100, 64, 0, 0), 10));
        net.sync(&exit_want());
        let named = |c: &Cmd| {
            c.stdin.as_deref().is_some_and(|t| {
                t.lines()
                    .next()
                    .is_some_and(|l| l.contains(" 100.64.0.0/10,") || l.contains(" 100.64.0.0/10 "))
            })
        };
        assert!(runner.log.lock().unwrap().iter().any(named));
        runner.log.lock().unwrap().clear();
        *k.netstat_fails.lock().unwrap() = 1000;
        net.sync(&exit_want());
        net.sync(&exit_want());
        let lines = runner.lines();
        let flush = at(&lines, "pfctl -a com.apple/meshd-exit -F all");
        assert!(
            flush < at(&lines, "route -n delete -net 0.0.0.0/1"),
            "{lines:#?}"
        );
    }

    #[test]
    fn macos_scoped_default_goes_in_before_the_exit_and_out_after_it() {
        let k = mac_kernel();
        let (state, sp) = mac_state();
        let (net, runner) = mac_on(&k, state);
        // without an exit (subnet routes only) there is none
        net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(k.scoped().is_empty());
        assert!(!runner.lines().iter().any(|l| l.contains("-ifscope")));
        runner.clear();
        let have = net.sync(&exit_want());
        assert!(have.exit && have.refused.is_none(), "{have:?}");
        let lines = runner.lines();
        assert!(at(&lines, SCOPED_ADD) < at(&lines, "route -n add -net 0.0.0.0/1"));
        let saved = StateFile::read(&sp).unwrap().unwrap();
        assert_eq!(saved.mac_scoped_if.as_deref(), Some("en0"));
        assert_eq!(saved.mac_scoped_gw.as_deref(), Some("192.168.1.1"));
        // a second sync changes nothing
        runner.clear();
        assert!(net.sync(&exit_want()).exit);
        assert!(!runner
            .lines()
            .iter()
            .any(|l| l.contains(" add ") || l.contains(" delete ")));
        // taken out behind our back: it comes back
        k.set_defaults(&[("192.168.1.1", false, "en0")]);
        assert!(net.sync(&exit_want()).exit);
        assert_eq!(k.scoped(), [en0("192.168.1.1")]);
        // the exit goes: halves first
        runner.clear();
        net.sync(&want(&[], false, false));
        let lines = runner.lines();
        assert!(at(&lines, "route -n delete -net 128.0.0.0/1") < at(&lines, SCOPED_DEL));
        assert!(k.scoped().is_empty());
        assert_eq!(StateFile::read(&sp).unwrap().unwrap().mac_scoped_if, None);
        // and the same at shutdown
        net.sync(&exit_want());
        runner.clear();
        assert!(net.remove_all());
        let lines = runner.lines();
        assert!(at(&lines, "route -n delete -net 128.0.0.0/1") < at(&lines, SCOPED_DEL));
        assert!(k.scoped().is_empty() && k.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn macos_uses_a_scoped_default_that_is_not_ours_and_never_deletes_it() {
        // added by hand, or by macOS; with a secondary interface beside it
        let k = mac_kernel();
        k.set_defaults(&[
            ("192.168.1.1", false, "en0"),
            ("192.168.1.1", true, "en0"),
            ("10.0.0.1", true, "en5"),
        ]);
        let (state, sp) = mac_state();
        let (net, runner) = mac_on(&k, state);
        let have = net.sync(&exit_want());
        assert!(have.exit && have.refused.is_none(), "{have:?}");
        net.sync(&want(&[], false, false));
        net.sync(&exit_want());
        assert!(net.remove_all());
        net.remove_all_forced();
        assert!(!runner.lines().iter().any(|l| l.contains("-ifscope")));
        assert_eq!(k.scoped().len(), 2);
        assert_eq!(StateFile::read(&sp).unwrap().unwrap().mac_scoped_if, None);
    }

    #[test]
    fn macos_follows_a_change_of_network_and_leaves_a_replaced_route_alone() {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        assert!(net.sync(&exit_want()).exit);
        // the same interface, another network: ours is stale
        k.set_defaults(&[("10.1.0.1", false, "en0")]);
        k.add_ours("192.168.1.1", "en0");
        runner.clear();
        assert!(net.sync(&exit_want()).exit);
        assert_eq!(k.scoped(), [en0("10.1.0.1")]);
        let lines = runner.lines();
        assert!(
            at(&lines, SCOPED_DEL)
                < at(
                    &lines,
                    "route -n add -ifscope en0 -proto1 -net default 10.1.0.1"
                )
        );
        // another interface takes over
        k.set_defaults(&[("172.16.0.1", false, "en5")]);
        k.add_ours("10.1.0.1", "en0");
        assert!(net.sync(&exit_want()).exit);
        assert_eq!(k.scoped(), [("en5".to_owned(), "172.16.0.1".to_owned())]);
        // somebody replaced ours with their own: not ours to delete
        k.set_defaults(&[("172.16.0.1", false, "en5"), ("172.16.0.9", true, "en5")]);
        runner.clear();
        net.remove_all();
        assert!(!runner
            .lines()
            .iter()
            .any(|l| l.contains("-ifscope") && !l.contains(" get ")));
        assert_eq!(k.scoped().len(), 1);
        // the network is gone: no exit route, and our scoped default goes
        let k = mac_kernel();
        let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
        net.sync(&exit_want());
        k.set_defaults(&[]);
        k.add_ours("192.168.1.1", "en0");
        let have = net.sync(&exit_want());
        assert!(!have.exit && have.refused.unwrap().contains("no default route"));
        assert!(k.scoped().is_empty() && k.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn macos_link_without_a_next_hop_gets_an_interface_route() {
        for ifc in ["ppp0", "utun2"] {
            let k = mac_kernel();
            k.set_defaults(&[("link#12", false, ifc)]);
            let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
            assert!(net.sync(&exit_want()).exit);
            let add = format!("route -n add -ifscope {ifc} -proto1 -net default -interface {ifc}");
            assert!(runner.lines().contains(&add), "{:?}", runner.lines());
            assert!(net.remove_all());
            assert!(k.scoped().is_empty());
        }
    }

    #[test]
    fn macos_refuses_the_exit_when_a_bound_socket_could_not_send() {
        let refused = |k: &MacKernel| {
            let (net, _) = mac_on(k, Arc::new(StateFile::memory()));
            let have = net.sync(&exit_want());
            assert!(!have.exit, "{have:?}");
            assert!(k.routes.lock().unwrap().is_empty(), "no half of it stays");
            have.refused.expect("a reason")
        };
        // the scoped default cannot be added
        let k = mac_kernel();
        *k.scoped_add_fails.lock().unwrap() = true;
        assert!(refused(&k).contains("failed"));
        // it is there, and a bound socket still cannot send
        let k = mac_kernel();
        *k.bound_broken.lock().unwrap() = true;
        assert!(refused(&k).contains("cannot send"));
        assert!(k.scoped().is_empty(), "ours does not stay either");
        // somebody else's scoped default, for another gateway: kept, and said
        let k = mac_kernel();
        k.set_defaults(&[("192.168.1.1", false, "en0"), ("10.9.9.9", true, "en0")]);
        let why = refused(&k);
        assert!(
            why.contains("sudo route -n delete -ifscope en0 -net default"),
            "{why}"
        );
        assert_eq!(k.scoped(), [en0("10.9.9.9")]);
    }

    #[test]
    fn macos_recovery_removes_the_scoped_default_of_a_dead_run() {
        let k = mac_kernel();
        k.add_ours("192.168.1.1", "en0");
        let prev = Changes {
            interface: "utun4".into(),
            mac_scoped_if: Some("en0".into()),
            mac_scoped_gw: Some("192.168.1.1".into()),
            ..Changes::default()
        };
        // the utun is gone with its routes; the scoped default is not
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        assert!(net.remove_stale(Some(&prev)));
        assert!(runner.lines().contains(&SCOPED_DEL.to_owned()));
        assert!(k.scoped().is_empty());
        assert!(!net.remove_stale(Some(&prev)), "nothing left");
        // another one is there now: not the dead run's
        k.set_defaults(&[("10.1.0.1", false, "en0")]);
        k.add_ours("10.1.0.1", "en0");
        assert!(!net.remove_stale(Some(&prev)));
        assert_eq!(k.scoped().len(), 1);
        // a state file of an older release records none
        k.set_defaults(&[("192.168.1.1", false, "en0"), ("192.168.1.1", true, "en0")]);
        let old = Changes {
            mac_scoped_if: None,
            mac_scoped_gw: None,
            ..prev
        };
        assert!(!net.remove_stale(Some(&old)));
        assert_eq!(k.scoped().len(), 1);
    }

    #[test]
    fn macos_forced_removal_of_the_scoped_default_while_the_routes_are_busy() {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        net.sync(&exit_want());
        runner.clear();
        let guard = net.mine.lock().unwrap();
        net.remove_all_forced();
        drop(guard);
        let lines = runner.lines();
        assert!(at(&lines, "route -n delete -net 128.0.0.0/1") < at(&lines, SCOPED_DEL));
        assert!(k.scoped().is_empty());
    }

    #[test]
    fn macos_adds_with_add_only_and_removes_exit_halves_first() {
        let (net, runner, table) = mac();
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(have.exit && have.subnets.len() == 1);
        assert_eq!(table.lock().unwrap().len(), 3);
        assert!(runner.lines().iter().all(|l| !l.contains(" change ")));
        runner.clear();
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(!have.exit);
        assert!(runner
            .lines()
            .iter()
            .any(|l| l == "route -n delete -net 0.0.0.0/1 -interface utun4"));
        runner.clear();
        assert!(net.remove_all());
        assert!(table.lock().unwrap().is_empty());
    }

    #[test]
    fn macos_skips_a_route_that_exists_and_is_not_ours_and_never_records_it() {
        let dir = std::env::temp_dir().join(format!("meshd-mac-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("state");
        // the admin already has 10.9.0.0/16
        let k = mac_kernel();
        k.hold("10.9.0.0/16", "en0");
        let state = Arc::new(StateFile::new(sp.clone(), "utun4"));
        let (net, runner) = mac_on(&k, state);
        let have = net.sync(&want(&["10.9.0.0/16", "10.8.0.0/16"], false, false));
        assert_eq!(have.subnets, [cidr("10.8.0.0/16")].into_iter().collect());
        assert_eq!(have.skipped.len(), 1);
        assert!(have.skipped[0].0 == "10.9.0.0/16" && have.skipped[0].1.contains("not meshd's"));
        let saved = StateFile::read(&sp).unwrap().unwrap();
        assert_eq!(saved.mac_routes, vec!["10.8.0.0/16"], "only what is ours");
        // and it is never deleted
        net.sync(&want(&[], false, false));
        net.remove_all();
        assert!(!runner
            .lines()
            .iter()
            .any(|l| l.contains("delete -net 10.9.0.0/16")));
    }

    #[test]
    fn macos_adds_a_route_again_that_vanished() {
        let (net, runner, table) = mac();
        let w = want(&["192.168.50.0/24"], false, false);
        net.sync(&w);
        table.lock().unwrap().clear();
        runner.clear();
        let have = net.sync(&w);
        assert_eq!(have.subnets.len(), 1);
        assert!(runner
            .lines()
            .iter()
            .any(|l| l.starts_with("route -n add -net 192.168.50.0/24")));
    }

    #[test]
    fn macos_recovery_deletes_only_routes_that_still_lead_out_of_the_old_interface() {
        let (net, runner, table) = mac();
        table
            .lock()
            .unwrap()
            .insert("10.99.0.0/24".into(), "utun4".into());
        let prev = Changes {
            interface: "utun4".into(),
            interface_ip: Some("10.77.0.2".into()),
            mac_routes: vec!["10.99.0.0/24".into(), "10.98.0.0/24".into()],
            ..Changes::default()
        };
        // the interface still has the address the dead run gave it
        runner.script(
            "ifconfig utun4",
            Output::success("utun4: flags=8051<UP,POINTOPOINT> mtu 1380\n\tinet 10.77.0.2 --> 10.77.0.2 netmask 0xffffff00\n"),
        );
        assert!(net.remove_stale(Some(&prev)));
        let lines = runner.lines();
        assert!(lines.contains(&"route -n delete -net 10.99.0.0/24 -interface utun4".to_owned()));
        assert!(!lines.iter().any(|l| l.contains("delete -net 10.98.0.0/24")));
        assert!(!net.remove_stale(None));
    }

    #[test]
    fn macos_recovery_leaves_the_routes_of_another_vpn_on_a_reused_utun_name() {
        // N12: WireGuard or OpenVPN took `utun4` and added the same 0/1
        let (net, runner, table) = mac();
        table
            .lock()
            .unwrap()
            .insert("0.0.0.0/1".into(), "utun4".into());
        let prev = Changes {
            interface: "utun4".into(),
            interface_ip: Some("10.77.0.2".into()),
            mac_routes: vec!["0.0.0.0/1".into()],
            ..Changes::default()
        };
        runner.script(
            "ifconfig utun4",
            Output::success("utun4: flags=8051<UP,POINTOPOINT> mtu 1420\n\tinet 10.66.66.2 --> 10.66.66.2 netmask 0xffffffff\n"),
        );
        assert!(!net.remove_stale(Some(&prev)));
        assert!(!runner.lines().iter().any(|l| l.contains("delete")));
        // a state file that does not say which address it was: not provably ours
        let prev = Changes {
            interface_ip: None,
            ..prev
        };
        runner.script(
            "ifconfig utun4",
            Output::success(
                "utun4: flags=8051\n\tinet 10.77.0.2 --> 10.77.0.2 netmask 0xffffff00\n",
            ),
        );
        assert!(!net.remove_stale(Some(&prev)));
        assert!(!runner.lines().iter().any(|l| l.contains("delete")));
        // the interface is gone: its routes went with it, nothing to delete
        runner.script(
            "ifconfig utun4",
            Output::failure("ifconfig: interface utun4 does not exist"),
        );
        let prev = Changes {
            interface_ip: Some("10.77.0.2".into()),
            ..prev
        };
        assert!(!net.remove_stale(Some(&prev)));
        assert!(!runner.lines().iter().any(|l| l.contains("delete")));
    }

    #[test]
    fn macos_forced_removal_goes_by_the_state_file_when_the_routes_are_busy() {
        // N11
        let dir = std::env::temp_dir().join(format!("meshd-mac-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = Arc::new(StateFile::new(dir.join("state"), "utun4"));
        state
            .update(|c| c.mac_routes = vec!["0.0.0.0/1".into(), "10.9.0.0/16".into()])
            .unwrap();
        let k = mac_kernel();
        k.hold("0.0.0.0/1", "utun4");
        k.hold("10.9.0.0/16", "utun4");
        let (net, runner) = mac_on(&k, state);
        let guard = net.mine.lock().unwrap();
        net.remove_all_forced();
        drop(guard);
        let lines: Vec<String> = runner
            .lines()
            .into_iter()
            .filter(|l| l.contains(" delete "))
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            lines[0], "route -n delete -net 0.0.0.0/1 -interface utun4",
            "exit halves first"
        );
    }

    #[test]
    fn macos_mesh_network_route_is_not_reported_as_accepted_and_exists_quietly() {
        let (net, runner, _) = mac();
        net.set_base_route((ip("10.77.0.0"), 24));
        let have = net.sync(&want(&[], false, false));
        assert!(have.subnets.is_empty());
        assert!(runner
            .lines()
            .iter()
            .any(|l| l.contains("add -net 10.77.0.0/24")));
        // a second sync finds it there
        runner.clear();
        net.sync(&want(&[], false, false));
        assert!(!runner.lines().iter().any(|l| l.contains(" add ")));
    }

    /// Routes of the exit that are meshd's own.
    fn ours(k: &MacKernel) -> usize {
        ["0.0.0.0/1", "128.0.0.0/1"]
            .iter()
            .filter(|h| k.holder(h).as_deref() == Some("utun4"))
            .count()
    }

    fn deletes(runner: &FakeRunner) -> Vec<String> {
        runner
            .lines()
            .into_iter()
            .filter(|l| l.contains(" delete "))
            .collect()
    }

    #[test]
    fn macos_refuses_an_exit_whose_routes_another_interface_holds() {
        for held in [&["0.0.0.0/1", "128.0.0.0/1"][..], &["128.0.0.0/1"]] {
            let k = mac_kernel();
            for h in held {
                k.hold(h, "utun7");
            }
            let (state, sp) = mac_state();
            let (net, runner) = mac_on(&k, state);
            let have = net.sync(&exit_want());
            let why = have.refused.expect("refused");
            assert!(!have.exit && why.contains("utun7"), "{why}");
            assert_eq!(ours(&k), 0, "no single half of ours either");
            assert!(k.scoped().is_empty());
            net.remove_all();
            net.remove_all_forced();
            assert!(!deletes(&runner)
                .iter()
                .any(|l| held.iter().any(|h| l.contains(h))));
            for h in held {
                assert_eq!(k.holder(h).as_deref(), Some("utun7"));
            }
            let saved = StateFile::read(&sp).unwrap();
            assert!(saved.is_none_or(|s| s.mac_routes.is_empty() && s.mac_scoped_if.is_none()));
        }
    }

    #[test]
    fn macos_leaves_a_route_that_another_interface_took_over() {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        let w = want(&["192.168.50.0/24"], true, false);
        assert!(net.sync(&w).exit);
        for r in ["0.0.0.0/1", "192.168.50.0/24"] {
            k.hold(r, "utun7");
        }
        runner.clear();
        let have = net.sync(&w);
        assert!(!have.exit && have.subnets.is_empty(), "{have:?}");
        assert!(
            have.skipped.iter().any(|s| s.1.contains("utun7")),
            "{have:?}"
        );
        assert!(k.scoped().is_empty(), "no exit, so no scoped default");
        net.remove_all();
        for r in ["0.0.0.0/1", "192.168.50.0/24"] {
            assert_eq!(k.holder(r).as_deref(), Some("utun7"));
            assert!(!deletes(&runner).iter().any(|l| l.contains(r)));
        }
    }

    #[test]
    fn macos_keeps_the_scoped_default_while_the_halves_cannot_be_removed() {
        let k = mac_kernel();
        let (state, sp) = mac_state();
        let (net, _) = mac_on(&k, state);
        assert!(net.sync(&exit_want()).exit);
        *k.deletes_fail.lock().unwrap() = true;
        let have = net.sync(&want(&[], false, false));
        assert!(have.exit, "it is still in, and said to be: {have:?}");
        assert_eq!(k.scoped(), [en0("192.168.1.1")]);
        assert!(!net.remove_all());
        net.remove_all_forced();
        let saved = StateFile::read(&sp).unwrap().unwrap();
        assert_eq!(saved.mac_scoped_if.as_deref(), Some("en0"));
        assert_eq!(saved.mac_routes.len(), 2, "{saved:?}");
        // the next try
        *k.deletes_fail.lock().unwrap() = false;
        assert!(net.remove_all());
        assert!(k.scoped().is_empty() && ours(&k) == 0);
    }

    #[test]
    fn macos_never_deletes_a_scoped_default_without_its_own_flag() {
        // macOS replaces ours with its own for the same gateway
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        assert!(net.sync(&exit_want()).exit);
        k.set_defaults(&[("192.168.1.1", false, "en0"), ("192.168.1.1", true, "en0")]);
        runner.clear();
        assert!(net.sync(&exit_want()).exit, "it serves as well");
        net.sync(&want(&[], false, false));
        assert!(net.remove_all());
        assert!(!deletes(&runner).iter().any(|l| l.contains("-ifscope")));
        assert_eq!(k.scoped(), [en0("192.168.1.1")]);
        // the same for one found in a dead run's record
        let prev = Changes {
            interface: "utun4".into(),
            mac_scoped_if: Some("en0".into()),
            mac_scoped_gw: Some("192.168.1.1".into()),
            ..Changes::default()
        };
        assert!(!net.remove_stale(Some(&prev)));
        assert_eq!(k.scoped(), [en0("192.168.1.1")]);
    }

    #[test]
    fn macos_refuses_a_scoped_default_without_the_uplinks_gateway() {
        let k = mac_kernel();
        k.set_defaults(&[("192.168.1.1", false, "en0"), ("link#4", true, "en0")]);
        let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
        let have = net.sync(&exit_want());
        let why = have.refused.expect("refused");
        assert!(!have.exit && ours(&k) == 0, "{why}");
        assert!(
            why.contains("sudo route -n delete -ifscope en0 -net default"),
            "{why}"
        );
        assert_eq!(k.scoped().len(), 1);
    }

    #[test]
    fn macos_one_failed_reading_does_not_drop_a_working_exit() {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        assert!(net.sync(&exit_want()).exit);
        assert!(!net.retry_soon());
        // netstat
        runner.clear();
        *k.netstat_fails.lock().unwrap() = 1;
        let have = net.sync(&exit_want());
        assert!(have.exit && have.refused.is_none(), "{have:?}");
        assert!(net.retry_soon() && ours(&k) == 2);
        assert!(!runner
            .lines()
            .iter()
            .any(|l| l.contains(" add ") || l.contains(" delete ")));
        assert!(net.sync(&exit_want()).exit && !net.retry_soon());
        // a probe that could not tell
        k.probe_errors.lock().unwrap().push(libc::ENOBUFS);
        let have = net.sync(&exit_want());
        assert!(have.exit && net.retry_soon(), "{have:?}");
        assert!(net.sync(&exit_want()).exit && !net.retry_soon());
        // twice in a row
        k.probe_errors.lock().unwrap().extend([libc::ENOBUFS; 2]);
        net.sync(&exit_want());
        let have = net.sync(&exit_want());
        assert!(
            !have.exit && have.refused.is_some() && ours(&k) == 0,
            "{have:?}"
        );
        assert!(net.sync(&exit_want()).exit);
        *k.netstat_fails.lock().unwrap() = 1000;
        net.sync(&exit_want());
        let have = net.sync(&exit_want());
        assert!(
            !have.exit && have.refused.is_some() && ours(&k) == 0,
            "{have:?}"
        );
        assert_eq!(
            k.scoped().len(),
            1,
            "cannot be checked, so it stays for now"
        );
        *k.netstat_fails.lock().unwrap() = 0;
        net.sync(&want(&[], false, false));
        assert!(k.scoped().is_empty());
    }

    #[test]
    fn macos_unreachable_is_acted_on_at_once_and_unknown_never_installs() {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        *k.netstat_fails.lock().unwrap() = 1;
        let have = net.sync(&exit_want());
        assert!(!have.exit && net.retry_soon(), "{have:?}");
        assert!(!runner.lines().iter().any(|l| l.contains(" add ")));
        k.probe_errors.lock().unwrap().push(libc::ENOBUFS);
        assert!(!net.sync(&exit_want()).exit, "not put in on a doubt");
        assert_eq!(ours(&k), 0);
        assert!(net.sync(&exit_want()).exit);
        k.probe_errors.lock().unwrap().push(libc::ENETUNREACH);
        let have = net.sync(&exit_want());
        assert!(!have.exit && ours(&k) == 0, "{have:?}");
    }

    #[test]
    fn a_probe_on_a_missing_interface_is_an_error() {
        assert!(probe_index("meshd-no-such-if").is_err());
    }

    #[test]
    fn macos_carries_over_a_scoped_default_it_could_not_remove_at_start() {
        let k = mac_kernel();
        k.add_ours("192.168.1.1", "en0");
        *k.deletes_fail.lock().unwrap() = true;
        let prev = Changes {
            interface: "utun4".into(),
            mac_scoped_if: Some("en0".into()),
            mac_scoped_gw: Some("192.168.1.1".into()),
            ..Changes::default()
        };
        let (state, sp) = mac_state();
        let (net, _) = mac_on(&k, state.clone());
        net.remove_stale(Some(&prev));
        let saved = StateFile::read(&sp).unwrap().unwrap();
        assert_eq!(saved.mac_scoped_if.as_deref(), Some("en0"));
        state.finish();
        assert!(sp.exists(), "the note outlives a run that cannot clean up");
        *k.deletes_fail.lock().unwrap() = false;
        net.sync(&want(&[], false, false));
        assert!(k.scoped().is_empty());
        state.finish();
        assert!(!sp.exists());
    }

    #[test]
    fn macos_skips_a_subnet_route_that_contains_the_default_lookup() {
        let (net, runner, _) = mac();
        let have = net.sync(&want(&["0.0.0.0/2", "0.0.0.0/8"], false, false));
        assert!(have.subnets.is_empty());
        assert_eq!(have.skipped.len(), 2, "{have:?}");
        assert!(!runner.lines().iter().any(|l| l.contains("0.0.0.0/")));
    }

    const MESH: &str = "10.77.0.0/24";
    const HALF_A: &str = "10.77.0.0/25";
    const HALF_B: &str = "10.77.0.128/25";

    /// A `MacNet` that knows its mesh network.
    fn mac_mesh(k: &MacKernel) -> (MacNet, Arc<FakeRunner>, PathBuf) {
        let (state, sp) = mac_state();
        let (net, runner) = mac_on(k, state);
        net.set_base_route((ip("10.77.0.0"), 24));
        (net, runner, sp)
    }

    fn mesh_routes(k: &MacKernel) -> [Option<String>; 3] {
        [MESH, HALF_A, HALF_B].map(|r| k.holder(r))
    }

    fn known(members: &[(u8, &str)]) -> Want {
        Want {
            members: members
                .iter()
                .map(|&(d, name)| (Ipv4Addr::new(10, 77, 0, d), name.to_owned()))
                .collect(),
            ..want(&[], false, false)
        }
    }

    #[test]
    fn macos_gives_each_known_computer_a_route_of_its_own() {
        let k = mac_kernel();
        let (net, runner, sp) = mac_mesh(&k);
        let count = |what: &str| runner.lines().iter().filter(|l| l.contains(what)).count();
        let many: Vec<(u8, &str)> = (60..110).map(|d| (d, "n")).collect();
        let have = net.sync(&known(&many));
        assert!((60..110).all(|d| k.holder(&format!("10.77.0.{d}/32")).as_deref() == Some("utun4")));
        // not reported as accepted routes, but recorded
        assert!(have.subnets.is_empty() && have.skipped.is_empty());
        assert_eq!(recorded(&sp).mac_routes.len(), 53);
        // (the three of the mesh network are looked at one by one)
        assert!(
            count("netstat -rn -f inet") < 20,
            "{}",
            count("netstat -rn -f inet")
        );
        let before = runner.lines().len();
        net.sync(&known(&[]));
        let idle = runner.lines().len() - before;
        net.sync(&known(&many));
        let before = runner.lines().len();
        net.sync(&known(&many));
        let with = runner.lines().len() - before;
        net.sync(&known(&[]));
        let before = runner.lines().len();
        net.sync(&known(&[]));
        assert_eq!(with, runner.lines().len() - before, "{idle}");
        // revoked: gone; and the rest goes at stop
        assert_eq!(k.holder("10.77.0.60/32"), None);
        net.sync(&known(&[(3, "b")]));
        assert_eq!(k.holder("10.77.0.3/32").as_deref(), Some("utun4"));
        assert!(net.remove_all());
        assert_eq!(k.holder("10.77.0.3/32"), None);
    }

    #[test]
    fn macos_takes_a_known_computers_address_back_from_a_local_network() {
        let k = mac_kernel();
        k.hold("10.77.0.3/32", "en0");
        k.neighbours
            .lock()
            .unwrap()
            .insert("10.77.0.4/32".to_owned());
        k.hold("10.77.0.5/32", "utun7");
        k.hold("10.77.0.0/26", "en0");
        let (net, _, _) = mac_mesh(&k);
        let all = [(3, "b"), (4, "c"), (5, "d"), (50, "mine")];
        let have = net.sync(&known(&all));
        let holder = |d: u8| k.holder(&format!("10.77.0.{d}/32"));
        assert_eq!(holder(3).as_deref(), Some("utun4"), "a router's route");
        assert_eq!(holder(4).as_deref(), Some("utun4"), "a neighbour entry");
        assert_eq!(holder(5).as_deref(), Some("utun7"), "another VPN's");
        assert_eq!(holder(50), None, "this Mac's own address");
        assert_eq!(have.skipped.len(), 2, "{:?}", have.skipped);
        assert_eq!(have.skipped[0].0, "10.77.0.50/32");
        assert!(have.skipped[0].1.contains("this Mac itself"));
        assert!(have.skipped[1].1.contains("through utun7"));
        let line = have.mesh_route.unwrap();
        assert!(line.contains("a network of en0 (10.77.0.0/26)"), "{line}");
        assert!(line.contains("10.77.0.3 (b), 10.77.0.4 (c)."), "{line}");
        // the router's route comes back when the Wi-Fi changes
        k.routes
            .lock()
            .unwrap()
            .insert("10.77.0.3/32".into(), "en0".into());
        net.sync(&known(&all));
        assert_eq!(holder(3).as_deref(), Some("utun4"));
        // the local router has a computer's address: no route, and said
        k.set_defaults(&[("10.77.0.3", false, "en0")]);
        let have = net.sync(&known(&all));
        assert_eq!(holder(3), None);
        assert!(
            have.skipped
                .iter()
                .any(|(r, why)| r == "10.77.0.3/32"
                    && why.contains("goes to the router and not to b")),
            "{:?}",
            have.skipped
        );
    }

    #[test]
    fn macos_says_when_a_narrower_local_route_takes_a_part_of_a_subnet_route() {
        let k = mac_kernel();
        let (net, _, _) = mac_mesh(&k);
        let routes = want(&["192.168.50.0/24"], false, false);
        assert_eq!(net.sync(&routes).mesh_route, None);
        k.hold("192.168.50.7/32", "en0");
        let line = net.sync(&routes).mesh_route.unwrap();
        assert!(
            line.contains("narrower route inside 192.168.50.0/24"),
            "{line}"
        );
    }

    #[test]
    fn macos_keeps_the_halves_of_the_mesh_route_beside_it() {
        let k = mac_kernel();
        let (net, _, sp) = mac_mesh(&k);
        let have = net.sync(&want(&[], false, false));
        assert_eq!(mesh_routes(&k), ["utun4"; 3].map(|i| Some(i.to_owned())));
        assert!(have.mesh_route.is_none() && have.subnets.is_empty() && have.skipped.is_empty());
        assert_eq!(recorded(&sp).mac_routes, vec![MESH, HALF_A, HALF_B]);
        assert!(net.remove_all());
        assert_eq!(mesh_routes(&k), [None, None, None]);
    }

    #[test]
    fn macos_another_vpn_takes_the_mesh_route() {
        let k = mac_kernel();
        let (net, runner, _) = mac_mesh(&k);
        net.sync(&want(&[], false, false));
        k.hold(MESH, "utun7");
        let have = net.sync(&want(&[], false, false));
        let line = have.mesh_route.unwrap();
        assert!(
            line.starts_with("mesh route: 10.77.0.0/24 leads through utun7"),
            "{line}"
        );
        assert_eq!(k.holder(HALF_A).as_deref(), Some("utun4"));
        assert_eq!(k.holder(HALF_B).as_deref(), Some("utun4"));
        assert!(have.skipped.is_empty());
        // theirs is left alone, also at stop
        net.remove_all();
        assert_eq!(mesh_routes(&k), [Some("utun7".to_owned()), None, None]);
        assert!(!runner.lines().iter().any(|l| l.contains("change")));
    }

    #[test]
    fn macos_the_other_vpn_was_first() {
        let k = mac_kernel();
        k.hold(MESH, "utun7");
        let (net, _, _) = mac_mesh(&k);
        assert!(net.sync(&want(&[], false, false)).mesh_route.is_some());
        assert_eq!(k.holder(HALF_B).as_deref(), Some("utun4"));
        // and it goes: the whole route is meshd's again
        k.routes.lock().unwrap().remove(MESH);
        assert_eq!(net.sync(&want(&[], false, false)).mesh_route, None);
        assert_eq!(k.holder(MESH).as_deref(), Some("utun4"));
    }

    #[test]
    fn macos_puts_back_mesh_routes_that_vanished() {
        let k = mac_kernel();
        let (net, _, _) = mac_mesh(&k);
        net.sync(&want(&[], false, false));
        k.routes.lock().unwrap().clear();
        net.sync(&want(&[], false, false));
        assert_eq!(mesh_routes(&k), ["utun4"; 3].map(|i| Some(i.to_owned())));
    }

    #[test]
    fn macos_keeps_the_halves_of_the_ipv6_mesh_route_too() {
        const WHOLE: &str = "fd01:203:405::/48";
        const LOW: &str = "fd01:203:405::/49";
        const HIGH: &str = "fd01:203:405:8000::/49";
        let k = mac_kernel();
        let (net, _, _) = mac_mesh(&k);
        net.set_base_route6("fd01:203:405::".parse().unwrap());
        let held = |net: &str| k.routes6.lock().unwrap().get(net).cloned();
        let hold = |net: &str, ifc: &str| {
            k.routes6.lock().unwrap().insert(net.into(), ifc.into());
        };
        // the system added the /48 with the address
        hold(WHOLE, "utun4");
        assert_eq!(net.sync(&want(&[], false, false)).mesh_route, None);
        assert_eq!(held(LOW).as_deref(), Some("utun4"));
        assert_eq!(held(HIGH).as_deref(), Some("utun4"));
        // another VPN takes the whole
        hold(WHOLE, "utun7");
        let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
        assert!(
            line.starts_with("mesh route: fd01:203:405::/48 leads through utun7"),
            "{line}"
        );
        // and a half
        hold(LOW, "utun7");
        let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
        assert!(line.contains("NOT reachable by IPv6"), "{line}");
        // at stop only meshd's own goes
        assert!(net.remove_all());
        assert_eq!(held(WHOLE).as_deref(), Some("utun7"));
        assert_eq!(held(LOW).as_deref(), Some("utun7"));
        assert_eq!(held(HIGH), None);
        // a route that has gone is put back
        k.routes6.lock().unwrap().clear();
        assert_eq!(net.sync(&want(&[], false, false)).mesh_route, None);
        assert_eq!(held(WHOLE).as_deref(), Some("utun4"));
    }

    #[test]
    fn macos_does_not_fight_a_vpn_that_takes_the_halves_too() {
        let k = mac_kernel();
        let (net, runner, _) = mac_mesh(&k);
        for r in [MESH, HALF_A, HALF_B] {
            k.hold(r, "utun7");
        }
        for _ in 0..3 {
            let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
            assert!(line.contains("NOT reachable"), "{line}");
        }
        assert!(!runner.lines().iter().any(|l| l.contains("add -net 10.77")));
    }

    #[test]
    fn macos_says_when_another_holds_a_half_of_the_mesh_network() {
        // beside a whole route that is meshd's, taken before and while running
        for later in [false, true] {
            let k = mac_kernel();
            let (net, _, _) = mac_mesh(&k);
            if later {
                net.sync(&want(&[], false, false));
            }
            k.hold(HALF_B, "utun7");
            let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
            assert!(
                line.contains(&format!("{HALF_B} leads through utun7")) && line.contains("NOT"),
                "{line}"
            );
            assert_eq!(k.holder(MESH).as_deref(), Some("utun4"));
        }
    }

    #[test]
    fn macos_gives_up_fighting_over_a_route_that_keeps_vanishing() {
        let k = mac_kernel();
        let (net, _, _) = mac_mesh(&k);
        net.sync(&want(&[], false, false));
        for round in 1..=4 {
            k.routes.lock().unwrap().remove(HALF_A);
            let have = net.sync(&want(&[], false, false));
            // put back every time it is looked at, and said from the third on
            assert_eq!(k.holder(HALF_A).as_deref(), Some("utun4"));
            assert_eq!(have.contested.is_some(), round >= 3, "{round}: {have:?}");
        }
    }

    #[test]
    fn macos_waits_after_a_failed_check_of_the_exit_route() {
        let k = mac_kernel();
        *k.bound_broken.lock().unwrap() = true;
        let (mut net, runner, _) = mac_mesh(&k);
        net.probe_hold = PROBE_HOLD;
        assert!(net.sync(&exit_want()).refused.is_some());
        runner.clear();
        for _ in 0..3 {
            assert!(net.sync(&exit_want()).refused.is_some());
        }
        let changes = |r: &FakeRunner| {
            r.lines()
                .iter()
                .filter(|l| l.contains(" add ") || l.contains(" delete "))
                .count()
        };
        assert_eq!(changes(&runner), 0, "{:?}", runner.lines());
        // the time is up, or another network: tried again
        net.probe_hold = Duration::ZERO;
        net.sync(&exit_want());
        assert!(changes(&runner) > 0);
        net.probe_hold = PROBE_HOLD;
        runner.clear();
        k.set_defaults(&[("10.0.0.1", false, "en1")]);
        net.sync(&exit_want());
        assert!(changes(&runner) > 0);
    }

    /// One failed check is tried again after 2 s, on the same uplink: the same
    /// interface and the same gateway.
    #[test]
    fn macos_holds_a_failed_check_briefly_and_only_on_that_network() {
        let changes = |r: &FakeRunner| {
            r.lines()
                .iter()
                .filter(|l| l.contains(" add ") || l.contains(" delete "))
                .count()
        };
        let age = |net: &MacNet, by: u64| {
            let mut mine = net.mine.lock().unwrap();
            let f = mine.probe_failed.as_mut().unwrap();
            f.at = f.at.checked_sub(Duration::from_secs(by)).unwrap();
        };
        let k = mac_kernel();
        *k.bound_broken.lock().unwrap() = true;
        let (mut net, runner, _) = mac_mesh(&k);
        net.probe_hold = PROBE_HOLD;
        assert!(net.sync(&exit_want()).refused.is_some());
        assert!(net.retry_soon());
        // another gateway on the same interface: another network
        k.set_defaults(&[("10.0.0.1", false, "en0")]);
        runner.clear();
        net.sync(&exit_want());
        assert!(changes(&runner) > 0);
        // the first failure there holds 2 s, the next one 25 s
        age(&net, 3);
        runner.clear();
        net.sync(&exit_want());
        assert!(changes(&runner) > 0);
        age(&net, 3);
        runner.clear();
        assert!(net.sync(&exit_want()).refused.is_some());
        assert_eq!(changes(&runner), 0, "{:?}", runner.lines());
        // the addresses changed: forgotten
        net.forget_failures();
        net.sync(&exit_want());
        assert!(changes(&runner) > 0);
    }

    #[test]
    fn macos_adds_no_halves_over_a_local_network_of_the_same_range() {
        let k = mac_kernel();
        k.hold(MESH, "en0");
        let (net, runner, _) = mac_mesh(&k);
        let line = net.sync(&want(&[], false, false)).mesh_route.unwrap();
        assert!(line.contains("leads through en0"), "{line}");
        assert!(!runner.lines().iter().any(|l| l.contains("add -net 10.77")));
    }

    #[test]
    fn macos_exit_refuses_global_ipv6_and_gives_it_back() {
        let k = mac_kernel();
        let (state, sp) = mac_state();
        let (net, runner) = mac_on(&k, state);
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(!have.ipv6_blocked && k.block6.lock().unwrap().is_none());
        assert!(!runner.lines().iter().any(|l| l.contains("inet6")));
        let have = net.sync(&exit_want());
        assert!(
            have.exit && have.ipv6_blocked && !have.ipv6_open,
            "{have:?}"
        );
        assert!(k.block6.lock().unwrap().is_some());
        assert!(k.nat64.lock().unwrap().is_some(), "NAT64 goes around");
        assert!(recorded(&sp).mac_block6);
        // somebody removes one: back
        for r in [&k.block6, &k.nat64] {
            *r.lock().unwrap() = None;
            assert!(net.sync(&exit_want()).ipv6_blocked);
            assert!(r.lock().unwrap().is_some());
        }
        assert!(!net.sync(&want(&[], false, false)).ipv6_blocked);
        assert!(k.block6.lock().unwrap().is_none() && k.nat64.lock().unwrap().is_none());
        assert!(!recorded(&sp).mac_block6);
        net.sync(&exit_want());
        assert!(net.remove_all() && k.block6.lock().unwrap().is_none());
    }

    /// IPv6 is not opened while IPv4 may still go into the tunnel.
    #[test]
    fn macos_keeps_refusing_ipv6_while_the_exit_route_will_not_go() {
        let k = mac_kernel();
        let (net, runner) = mac_on(&k, Arc::new(StateFile::memory()));
        assert!(net.sync(&exit_want()).ipv6_blocked);
        *k.deletes_fail.lock().unwrap() = true;
        let have = net.sync(&want(&[], false, false));
        assert!(have.stuck && have.ipv6_blocked, "{have:?}");
        assert!(k.block6.lock().unwrap().is_some());
        // and at stop
        assert!(!net.remove_all());
        assert!(k.block6.lock().unwrap().is_some());
        // (not even tried: that the fake refuses it too proves nothing)
        let lines = runner.lines();
        assert!(
            !lines.iter().any(|l| l.contains("delete -inet6")),
            "{lines:?}"
        );
    }

    /// Nor refused when only a half of the exit route is meshd's.
    #[test]
    fn macos_refuses_no_ipv6_for_half_an_exit_route() {
        let k = mac_kernel();
        let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
        assert!(net.sync(&exit_want()).ipv6_blocked);
        // another takes one half, and the other cannot be taken out
        k.hold("128.0.0.0/1", "utun9");
        *k.deletes_fail.lock().unwrap() = true;
        let have = net.sync(&exit_want());
        assert!(have.stuck && !have.ipv6_blocked, "{have:?}");
    }

    /// The second signal comes while routes are being changed: the state file
    /// says what there is to remove, the reject routes among it.
    #[test]
    fn macos_emergency_path_removes_the_reject_routes_too() {
        let k = mac_kernel();
        let (state, _) = mac_state();
        let (net, _) = mac_on(&k, state);
        net.sync(&exit_want());
        assert!(k.block6.lock().unwrap().is_some());
        let busy = net.mine.lock().unwrap();
        net.remove_all_forced();
        drop(busy);
        assert!(k.block6.lock().unwrap().is_none() && k.nat64.lock().unwrap().is_none());
    }

    #[test]
    fn macos_keeps_refusing_ipv6_while_there_is_no_ipv4_network() {
        let k = mac_kernel();
        let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
        let os = OsRoutes::new(
            Arc::new(net),
            ExitConfig {
                configured: Some("c".into()),
                strict: false,
                needs_bound: true,
            },
            Arc::new(StatusBoard::new()),
        );
        os.set_bound(true);
        os.on_exit_changed(Some(&exit_info()));
        assert!(os.installed().exit && k.block6.lock().unwrap().is_some());
        // the default route is gone and nobody has noticed yet
        k.set_defaults(&[]);
        os.refresh();
        assert!(
            k.block6.lock().unwrap().is_some(),
            "opened before unbinding"
        );
        os.set_bound(false);
        os.refresh();
        assert!(!os.installed().exit && k.block6.lock().unwrap().is_some());
        let lines = os.status_lines();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("ipv6: IPv6 stays refused")),
            "{lines:?}"
        );
        // IPv4 is back
        k.set_defaults(&[("192.168.1.1", false, "en0")]);
        os.set_bound(true);
        assert!(os.installed().exit && k.block6.lock().unwrap().is_some());
        // given up while there is no network: given back
        k.set_defaults(&[]);
        os.set_bound(false);
        os.on_exit_changed(None);
        assert!(k.block6.lock().unwrap().is_none());
        // and a start without IPv4 refuses nothing
        os.on_exit_changed(Some(&exit_info()));
        assert!(k.block6.lock().unwrap().is_none());
    }

    #[test]
    fn macos_says_when_other_routes_win_over_the_exit() {
        let k = mac_kernel();
        let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
        let have = net.sync(&exit_want());
        assert!(have.bypass4.is_none() && have.bypass6.is_none(), "{have:?}");
        *k.stolen.lock().unwrap() = [Some("utun9".into()), Some("utun9".into())];
        let have = net.sync(&exit_want());
        assert_eq!(have.bypass4.as_deref(), Some("utun9"));
        assert_eq!(have.bypass6.as_deref(), Some("utun9"));
    }

    #[test]
    fn macos_removes_only_its_own_ipv6_route() {
        let k = mac_kernel();
        // another VPN's route: said, and left alone
        *k.block6.lock().unwrap() = Some(("utun7".into(), "USc".into()));
        let (state, _) = mac_state();
        let (net, runner) = mac_on(&k, state);
        let have = net.sync(&exit_want());
        assert!(have.ipv6_open && !have.ipv6_blocked, "{have:?}");
        net.remove_all();
        assert!(k.block6.lock().unwrap().is_some());
        assert!(k.nat64.lock().unwrap().is_none(), "meshd's own goes");
        assert!(!runner
            .lines()
            .iter()
            .any(|l| l.contains("delete -inet6 -net 2000::")));
    }

    #[test]
    fn macos_removes_the_ipv6_route_of_a_dead_run() {
        let k = mac_kernel();
        let (state, sp) = mac_state();
        let (net, _) = mac_on(&k, state);
        net.sync(&exit_want());
        let prev = recorded(&sp);
        // kill -9: the route stays until the next start
        drop(net);
        assert!(k.block6.lock().unwrap().is_some());
        let (state, _) = mac_state();
        let (net, _) = mac_on(&k, state);
        assert!(net.remove_stale(Some(&prev)));
        assert!(k.block6.lock().unwrap().is_none());
    }

    #[test]
    fn macos_takes_over_a_reject_route_of_its_own_that_no_record_names() {
        let k = mac_kernel();
        let dead = Some(("::1".to_owned(), "UGRSc".to_owned()));
        let foreign = Some(("utun7".to_owned(), "USc".to_owned()));
        for prev in [None, Some(Changes::default())] {
            *k.block6.lock().unwrap() = dead.clone();
            *k.nat64.lock().unwrap() = foreign.clone();
            let (state, _) = mac_state();
            let (net, _) = mac_on(&k, state);
            assert!(net.remove_stale(prev.as_ref()));
            assert!(k.block6.lock().unwrap().is_none());
            assert_eq!(*k.nat64.lock().unwrap(), foreign);
        }
        // one that cannot be removed now is written down, and removed later
        *k.block6.lock().unwrap() = dead;
        *k.deletes_fail.lock().unwrap() = true;
        let (state, sp) = mac_state();
        let (net, _) = mac_on(&k, state);
        assert!(net.remove_stale(None));
        assert!(recorded(&sp).mac_block6);
        assert!(!net.remove_all());
        *k.deletes_fail.lock().unwrap() = false;
        assert!(net.remove_all() && k.block6.lock().unwrap().is_none());
        assert!(!recorded(&sp).mac_block6);
    }

    fn recorded(sp: &std::path::Path) -> Changes {
        StateFile::read(sp).unwrap().unwrap_or_default()
    }

    #[test]
    fn macos_one_netstat_failure_while_withdrawing_forgets_nothing() {
        for run in 1..=8 {
            let k = mac_kernel();
            let (state, sp) = mac_state();
            let (net, _) = mac_on(&k, state);
            assert!(net.sync(&exit_want()).exit);
            let at = *k.netstat_runs.lock().unwrap() + run;
            k.netstat_fail_runs.lock().unwrap().insert(at);
            net.sync(&want(&[], false, false));
            let saved = recorded(&sp);
            assert_eq!(saved.mac_routes.len(), ours(&k), "run {run}: {saved:?}");
            if ours(&k) > 0 {
                assert_eq!(k.scoped().len(), 1, "run {run}");
                assert!(saved.mac_scoped_if.is_some(), "run {run}");
            }
            net.sync(&want(&[], false, false));
            assert!(net.remove_all());
            assert!(ours(&k) == 0 && k.scoped().is_empty(), "run {run}");
        }
    }

    #[test]
    fn macos_a_netstat_that_warns_is_not_believed() {
        let k = mac_kernel();
        let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
        *k.netstat_warns.lock().unwrap() = true;
        assert!(net.default_gateway().is_err());
        *k.netstat_warns.lock().unwrap() = false;
        *k.netstat_fails.lock().unwrap() = 1;
        assert!(net.default_gateway().is_err());
        assert!(net.default_gateway().unwrap().is_some());
    }

    #[test]
    fn macos_keeps_what_only_netstat_says_is_missing() {
        let k = mac_kernel();
        let (state, sp) = mac_state();
        let (net, runner) = mac_on(&k, state);
        let w = want(&["192.168.50.0/24"], true, false);
        assert!(net.sync(&w).exit);
        k.netstat_hides
            .lock()
            .unwrap()
            .extend(["0.0.0.0/1", "128.0.0.0/1", "192.168.50.0/24", "scoped"].map(String::from));
        runner.clear();
        assert!(net.sync(&w).exit, "still there");
        assert!(!runner.lines().iter().any(|l| l.contains(" add ")));
        net.sync(&want(&[], false, false));
        assert!(!net.remove_all(), "cannot be sure, so not clean");
        let saved = recorded(&sp);
        assert_eq!(saved.mac_routes.len(), 3, "{saved:?}");
        assert_eq!(saved.mac_scoped_if.as_deref(), Some("en0"));
        k.netstat_hides.lock().unwrap().clear();
        assert!(net.remove_all());
        assert!(ours(&k) == 0 && k.scoped().is_empty());
    }

    #[test]
    fn macos_keeps_a_scoped_default_that_only_netstat_says_is_missing() {
        let k = mac_kernel();
        let (state, sp) = mac_state();
        let (net, _) = mac_on(&k, state);
        assert!(net.sync(&exit_want()).exit);
        k.netstat_hides.lock().unwrap().insert("scoped".into());
        net.sync(&want(&[], false, false));
        assert_eq!(k.scoped().len(), 1);
        assert_eq!(recorded(&sp).mac_scoped_if.as_deref(), Some("en0"));
    }

    #[test]
    fn macos_reads_the_first_half_as_route_get_prints_it() {
        let text = "   route to: default\ndestination: default\n       mask: 128.0.0.0\n  \
                    interface: utun4\n";
        assert!(macos_route_is(text, Ipv4Addr::UNSPECIFIED, 1, "utun4"));
        let none = "destination: default\n       mask: default\n  interface: utun4\n";
        assert!(!macos_route_is(none, Ipv4Addr::UNSPECIFIED, 1, "utun4"));
    }

    #[test]
    fn macos_a_subnet_route_that_is_half_of_the_exit_route_is_skipped() {
        let (net, runner, _) = mac();
        let w = want(&["128.0.0.0/1"], false, false);
        let have = net.sync(&w);
        net.sync(&w);
        assert_eq!(have.skipped.len(), 1, "{have:?}");
        assert!(have.subnets.is_empty());
        assert!(!runner.lines().iter().any(|l| l.contains("128.0.0.0/1")));
    }

    #[test]
    fn macos_status_never_says_direct_while_a_half_is_in() {
        for left in [2, 1] {
            let k = mac_kernel();
            let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
            let os = OsRoutes::new(
                Arc::new(net),
                ExitConfig {
                    configured: Some("c".into()),
                    strict: false,
                    needs_bound: false,
                },
                Arc::new(StatusBoard::new()),
            );
            os.on_exit_changed(Some(&exit_info()));
            assert!(os.installed().exit);
            if left == 1 {
                k.routes.lock().unwrap().remove("128.0.0.0/1");
            }
            *k.deletes_fail.lock().unwrap() = true;
            os.on_exit_changed(None);
            assert_eq!(ours(&k), left);
            let status = os.status_lines().join("\n");
            assert!(!status.contains("directly"), "{status}");
            assert!(status.contains("could not be removed"), "{status}");
            assert!(os.retry_soon());
            os.refresh();
            assert!(!os.retry_soon(), "once, not every second");
            *k.deletes_fail.lock().unwrap() = false;
            os.refresh();
            let status = os.status_lines().join("\n");
            assert!(status.contains("going out directly"), "{status}");
        }
    }

    #[test]
    fn macos_one_failed_reading_during_a_gateway_change_keeps_the_exit() {
        // the look before the delete, and the one after it
        for run in [2, 3] {
            let k = mac_kernel();
            let (net, _) = mac_on(&k, Arc::new(StateFile::memory()));
            assert!(net.sync(&exit_want()).exit);
            k.set_defaults(&[("10.1.0.1", false, "en0")]);
            k.add_ours("192.168.1.1", "en0");
            let at = *k.netstat_runs.lock().unwrap() + run;
            k.netstat_fail_runs.lock().unwrap().insert(at);
            let have = net.sync(&exit_want());
            assert!(have.exit && have.refused.is_none(), "run {run}: {have:?}");
            assert!(net.retry_soon() && ours(&k) == 2);
            assert!(net.sync(&exit_want()).exit);
            assert_eq!(k.scoped(), [en0("10.1.0.1")]);
        }
    }
}
