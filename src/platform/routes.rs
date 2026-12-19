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
//!   routes, the exit node's default route) lives in a table of its own;
//!   `ip rule not fwmark <mark> lookup <table>` sends *unmarked* traffic
//!   through it, so marked traffic never consults it. While an exit route is
//!   active, `ip rule lookup main suppress_prefixlength 0` runs first, so
//!   the more specific routes of the main table (the LAN) still win over the
//!   exit's default route. Every route points at the mesh interface, so they
//!   disappear with it if the process is killed; the rules then fall
//!   through to the main table and the machine is back on its normal path.
//! * **macOS**: the socket is bound to the default-route interface
//!   (`IP_BOUND_IF`, see `up.rs`), and the exit route is the usual pair of
//!   `0/1` and `128/1` routes through the interface, added with `route add`
//!   only. A route that already exists and is not ours is left alone.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::cert::{format_cidr, net_contains};
use crate::error::Result;
use crate::node::{ExitInfo, Hooks, RouteEntry};
use crate::platform::cmd::{failure_text, Cmd, Runner};
use crate::platform::net::{parse_linux_default, parse_macos_default, prefix_to_netmask, Gateway};
use crate::platform::state::{Changes, StateFile, StatusBoard};

/// The two halves of the macOS exit route.
pub const EXIT_HALVES: [(Ipv4Addr, u8); 2] = [
    (Ipv4Addr::new(0, 0, 0, 0), 1),
    (Ipv4Addr::new(128, 0, 0, 0), 1),
];

/// Linux policy rule priorities that belong to meshd. Both are below the
/// main table's 32766, so they are consulted first; the first suppresses the
/// default routes of the main table, the second sends unmarked traffic to
/// meshd's table. Anything at these priorities is ours: it is replaced if it
/// differs and removed at shutdown and at the next start after a crash.
pub const RULE_PRIO_SUPPRESS: u32 = 31900;
pub const RULE_PRIO_TABLE: u32 = 31901;
/// Metric of the blackhole default route of `exit_strict`; the exit node's
/// own default route has metric 0 and wins while it exists.
pub const BLACKHOLE_METRIC: u32 = 4096;

/// What should be installed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Want {
    pub subnets: BTreeSet<(Ipv4Addr, u8)>,
    /// All IPv4 traffic goes into the tunnel (an exit node is in use).
    pub exit: bool,
    /// `exit_strict`: while no exit route is up, IPv4 traffic that would use
    /// it is dropped (Linux only).
    pub blackhole: bool,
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
}

/// The operating system side. Implementations keep no important state of
/// their own beyond what they can read back from the machine.
pub trait RouteNet: Send + Sync {
    /// The machine's real default route (never the mesh interface's).
    fn default_gateway(&self) -> Result<Option<Gateway>>;
    /// Does the host have a global IPv6 address or a default IPv6 route?
    fn has_ipv6(&self) -> bool {
        false
    }
    /// Make the machine match `want`; return what is installed afterwards.
    /// Must be safe to call at any time, any number of times.
    fn sync(&self, want: &Want) -> Installed;
    /// At start: remove what a crashed earlier run left (`prev` is its state
    /// file, if any). Returns whether something was found.
    fn remove_stale(&self, prev: Option<&Changes>) -> bool;
    /// At shutdown: remove everything installed. Returns whether the
    /// machine is clean afterwards.
    fn remove_all(&self) -> bool;
    /// Things worth warning about when an exit route goes up.
    fn exit_warnings(&self, _gateway: Option<&Gateway>) -> Vec<String> {
        Vec::new()
    }
    /// A route that must always be there, in addition to the wanted ones
    /// (macOS: the whole mesh network through the interface).
    fn set_base_route(&self, _net: (Ipv4Addr, u8)) {}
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
    /// `blackhole default metric 4096`
    Blackhole,
}

/// `ip -4 route add|del ... table T` for an entry.
pub fn linux_route_cmd(action: &str, e: &Entry, mesh_if: &str, table: u32) -> Cmd {
    let mut a: Vec<String> = vec!["-4".into(), "route".into(), action.into()];
    match e {
        Entry::Subnet(n, p) => a.extend([cidr_text(*n, *p), "dev".into(), mesh_if.into()]),
        Entry::Default => a.extend(["default".into(), "dev".into(), mesh_if.into()]),
        Entry::Blackhole => a.extend([
            "blackhole".into(),
            "default".into(),
            "metric".into(),
            BLACKHOLE_METRIC.to_string(),
        ]),
    }
    a.extend(["table".into(), table.to_string()]);
    Cmd::with_args("ip", a)
}

pub fn linux_rule_add_cmd(prio: u32, fwmark: u32, table: u32) -> Cmd {
    let p = prio.to_string();
    if prio == RULE_PRIO_SUPPRESS {
        Cmd::new(
            "ip",
            &[
                "-4",
                "rule",
                "add",
                "priority",
                &p,
                "table",
                "main",
                "suppress_prefixlength",
                "0",
            ],
        )
    } else {
        Cmd::new(
            "ip",
            &[
                "-4",
                "rule",
                "add",
                "priority",
                &p,
                "not",
                "fwmark",
                &format!("{fwmark:#x}"),
                "table",
                &table.to_string(),
            ],
        )
    }
}

pub fn linux_rule_del_cmd(prio: u32) -> Cmd {
    Cmd::new("ip", &["-4", "rule", "del", "priority", &prio.to_string()])
}

/// The rules of `ip -4 rule show` as `(priority, rest of the line)`.
pub fn parse_rules(text: &str) -> Vec<(u32, String)> {
    text.lines()
        .filter_map(|l| {
            let (p, rest) = l.split_once(':')?;
            Some((p.trim().parse().ok()?, rest.trim().to_owned()))
        })
        .collect()
}

/// Is `text` (a rule at one of our priorities) the rule we want there?
pub fn rule_matches(prio: u32, text: &str, fwmark: u32, table: u32) -> bool {
    if prio == RULE_PRIO_SUPPRESS {
        text.contains("lookup main") && text.contains("suppress_prefixlength 0")
    } else {
        text.starts_with("not ")
            && text.contains(&format!("fwmark {fwmark:#x}"))
            && text.contains(&format!("lookup {table}"))
    }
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
        let entry = if first == "blackhole" && tok.get(1) == Some(&"default") {
            Some(Entry::Blackhole)
        } else if first == "default" && dev == Some(mesh_if) {
            Some(Entry::Default)
        } else if dev == Some(mesh_if) {
            crate::cert::parse_cidr(first)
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

pub struct LinuxNet {
    pub runner: Arc<dyn Runner>,
    pub mesh_if: String,
    pub table: u32,
    pub fwmark: u32,
    pub state: Arc<StateFile>,
    /// `/proc`, replaceable in tests.
    pub proc_root: PathBuf,
}

impl LinuxNet {
    pub fn new(
        runner: Arc<dyn Runner>,
        mesh_if: &str,
        table: u32,
        fwmark: u32,
        state: Arc<StateFile>,
    ) -> LinuxNet {
        LinuxNet {
            runner,
            mesh_if: mesh_if.to_owned(),
            table,
            fwmark,
            state,
            proc_root: PathBuf::from("/proc"),
        }
    }

    /// Run, logging a failure.
    fn run(&self, cmd: &Cmd) -> Option<crate::platform::cmd::Output> {
        match self.runner.run(cmd) {
            Ok(o) if o.ok => Some(o),
            Ok(o) => {
                eprintln!("meshd: `{cmd}` failed: {}", failure_text(&o));
                None
            }
            Err(e) => {
                eprintln!("meshd: cannot run `{}`: {e}", cmd.prog);
                None
            }
        }
    }

    fn quiet(&self, cmd: &Cmd) -> Option<crate::platform::cmd::Output> {
        self.runner.run(cmd).ok().filter(|o| o.ok)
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

    /// Delete the rules at `prio` (there may be several if someone added
    /// duplicates). Returns how many were removed.
    fn delete_rules_at(&self, prio: u32, count: usize) -> usize {
        let mut n = 0;
        for _ in 0..count.max(1) {
            if self.quiet(&linux_rule_del_cmd(prio)).is_some() {
                n += 1;
            } else {
                break;
            }
        }
        n
    }

    /// Note in the state file that our table is in use (before it is).
    fn record_table(&self) -> bool {
        let t = self.table;
        match self.state.update(|c| c.policy_table = Some(t)) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("meshd: not installing routes: {e}");
                false
            }
        }
    }

    /// Make sure the rule at `prio` is present exactly when `wanted`.
    fn ensure_rule(&self, rules: &[(u32, String)], prio: u32, wanted: bool) -> bool {
        let here: Vec<&String> = rules
            .iter()
            .filter(|(p, _)| *p == prio)
            .map(|(_, t)| t)
            .collect();
        let good = here.len() == 1 && rule_matches(prio, here[0], self.fwmark, self.table);
        if wanted && good {
            return true;
        }
        if !here.is_empty() {
            self.delete_rules_at(prio, here.len());
        }
        if !wanted || !self.record_table() {
            return false;
        }
        self.run(&linux_rule_add_cmd(prio, self.fwmark, self.table))
            .is_some()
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

    fn has_ipv6(&self) -> bool {
        let nonempty = |args: &[&str]| {
            self.quiet(&Cmd::new("ip", args))
                .is_some_and(|o| !o.stdout.trim().is_empty())
        };
        nonempty(&["-6", "route", "show", "default"])
            || nonempty(&["-6", "addr", "show", "scope", "global"])
    }

    fn sync(&self, want: &Want) -> Installed {
        let mut have = Installed::default();
        let routes_wanted = !want.subnets.is_empty() || want.exit || want.blackhole;
        let suppress_wanted = want.exit || want.blackhole;

        // ---- the routes in meshd's table
        let mut wanted: BTreeSet<Entry> = want
            .subnets
            .iter()
            .map(|&(n, p)| Entry::Subnet(n, p))
            .collect();
        if want.exit {
            wanted.insert(Entry::Default);
        }
        if want.blackhole {
            wanted.insert(Entry::Blackhole);
        }
        let Some(text) = self.table_text(self.table) else {
            return have;
        };
        let (cur, foreign) = parse_table(&text, &self.mesh_if);
        let mut present: BTreeSet<Entry> = cur.into_iter().collect();
        if foreign {
            // the table is ours; other lines in it are leftovers
            eprintln!(
                "meshd: table {} holds routes meshd did not put there; flushing it",
                self.table
            );
            if self.flush_table(self.table) {
                present.clear();
            }
        }
        for e in present.difference(&wanted).cloned().collect::<Vec<_>>() {
            if self
                .run(&linux_route_cmd("del", &e, &self.mesh_if, self.table))
                .is_some()
            {
                present.remove(&e);
            }
        }
        for e in wanted.difference(&present).cloned().collect::<Vec<_>>() {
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

        // ---- the rules, by priority
        let Some(rules) = self.rules() else {
            return have;
        };
        let table_rule = self.ensure_rule(&rules, RULE_PRIO_TABLE, routes_wanted);
        let suppress = self.ensure_rule(&rules, RULE_PRIO_SUPPRESS, suppress_wanted);
        // Without the table rule nothing sends traffic to the routes.
        for e in &present {
            match e {
                Entry::Subnet(n, p) if table_rule => {
                    have.subnets.insert((*n, *p));
                }
                Entry::Default => have.exit = table_rule && suppress,
                Entry::Blackhole => have.blackhole = table_rule && suppress,
                Entry::Subnet(..) => {}
            }
        }
        have
    }

    fn remove_stale(&self, prev: Option<&Changes>) -> bool {
        let mut found = false;
        if let Some(t) = prev.and_then(|c| c.policy_table) {
            if t != self.table {
                if let Some(text) = self.table_text(t) {
                    if !text.trim().is_empty() {
                        found = true;
                        self.flush_table(t);
                    }
                }
            }
        }
        if let Some(rules) = self.rules() {
            for prio in [RULE_PRIO_SUPPRESS, RULE_PRIO_TABLE] {
                let n = rules.iter().filter(|(p, _)| *p == prio).count();
                if n > 0 {
                    found = true;
                    self.delete_rules_at(prio, n);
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
            eprintln!(
                "meshd: removed stale policy rules and routes (table {}) from an earlier run",
                self.table
            );
        }
        found
    }

    fn remove_all(&self) -> bool {
        let mut clean = true;
        match self.rules() {
            Some(rules) => {
                for prio in [RULE_PRIO_SUPPRESS, RULE_PRIO_TABLE] {
                    let n = rules.iter().filter(|(p, _)| *p == prio).count();
                    if n > 0 && self.delete_rules_at(prio, n) != n {
                        clean = false;
                    }
                }
            }
            None => clean = false,
        }
        match self.table_text(self.table) {
            Some(t) if t.trim().is_empty() => {}
            Some(_) => clean &= self.flush_table(self.table),
            None => clean = false,
        }
        clean
    }

    fn exit_warnings(&self, gateway: Option<&Gateway>) -> Vec<String> {
        // Strict reverse-path filtering drops the replies of peers on the
        // uplink once the default route is in meshd's table.
        let read = |p: String| -> u32 {
            std::fs::read_to_string(self.proc_root.join(p))
                .ok()
                .and_then(|t| t.trim().parse().ok())
                .unwrap_or(0)
        };
        let all = read("sys/net/ipv4/conf/all/rp_filter".into());
        let dev = gateway.map_or(0, |g| {
            read(format!("sys/net/ipv4/conf/{}/rp_filter", g.iface))
        });
        if all.max(dev) == 1 {
            vec![
                "warning: strict reverse-path filtering (rp_filter=1) is on for the uplink; \
                 direct paths to peers may not work while an exit node is in use. Set \
                 net.ipv4.conf.all.rp_filter and the uplink's to 2 (see INSTALL.md)"
                    .to_owned(),
            ]
        } else {
            Vec::new()
        }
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
            dest = v.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(v) = l.strip_prefix("mask:") {
            mask = v.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(v) = l.strip_prefix("interface:") {
            ifc = Some(v.trim().to_owned());
        }
    }
    dest == Some(net) && mask == Some(prefix_to_netmask(p)) && ifc.as_deref() == Some(iface)
}

pub struct MacNet {
    pub runner: Arc<dyn Runner>,
    pub mesh_if: String,
    pub state: Arc<StateFile>,
    /// The mesh network's own route (not reported as an accepted route; an
    /// existing one is expected and not worth a warning).
    base: Mutex<Option<(Ipv4Addr, u8)>>,
    mine: Mutex<BTreeSet<(Ipv4Addr, u8)>>,
    foreign: Mutex<BTreeSet<(Ipv4Addr, u8)>>,
}

fn lock_set<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl MacNet {
    pub fn new(runner: Arc<dyn Runner>, mesh_if: &str, state: Arc<StateFile>) -> MacNet {
        MacNet {
            runner,
            mesh_if: mesh_if.to_owned(),
            state,
            base: Mutex::new(None),
            mine: Mutex::new(BTreeSet::new()),
            foreign: Mutex::new(BTreeSet::new()),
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

    fn record(&self, mine: &BTreeSet<(Ipv4Addr, u8)>) -> bool {
        let list: Vec<String> = mine.iter().map(|&(n, p)| cidr_text(n, p)).collect();
        match self.state.update(|c| c.mac_routes = list) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("meshd: not changing routes: {e}");
                false
            }
        }
    }
}

impl RouteNet for MacNet {
    fn default_gateway(&self) -> Result<Option<Gateway>> {
        // "not in table" (no default route) is an exit status 1, not an error
        match self
            .runner
            .run(&Cmd::new("route", &["-n", "get", "default"]))
        {
            Ok(o) => Ok(parse_macos_default(&o.stdout, &self.mesh_if)),
            Err(e) => Err(crate::Error::state(format!("cannot run `route`: {e}"))),
        }
    }

    fn has_ipv6(&self) -> bool {
        self.runner
            .run(&Cmd::new("route", &["-n", "get", "-inet6", "default"]))
            .ok()
            .is_some_and(|o| o.ok && o.stdout.contains("interface:"))
    }

    fn sync(&self, want: &Want) -> Installed {
        let mut wanted: BTreeSet<(Ipv4Addr, u8)> = want.subnets.clone();
        if want.exit {
            wanted.extend(EXIT_HALVES);
        }
        let base = *lock_set(&self.base);
        wanted.extend(base);
        let mut mine = lock_set(&self.mine);
        let mut foreign = lock_set(&self.foreign);
        // what we put in may have been taken out again
        for &(n, p) in mine.clone().iter() {
            if wanted.contains(&(n, p)) && !self.present(n, p, &self.mesh_if) {
                eprintln!(
                    "meshd: the route {} is gone; adding it again",
                    cidr_text(n, p)
                );
                mine.remove(&(n, p));
            }
        }
        for &(n, p) in mine.clone().difference(&wanted) {
            let _ = self
                .runner
                .run(&macos_route_cmd("delete", n, p, &self.mesh_if));
            mine.remove(&(n, p));
            self.record(&mine);
        }
        foreign.retain(|r| wanted.contains(r));
        for &(n, p) in wanted.difference(&mine.clone()) {
            // record first: a crash right after the `add` must leave a note
            let mut next = mine.clone();
            next.insert((n, p));
            if !self.record(&next) {
                continue;
            }
            let add = macos_route_cmd("add", n, p, &self.mesh_if);
            match self.runner.run(&add) {
                Ok(o) if o.ok => {
                    mine.insert((n, p));
                    foreign.remove(&(n, p));
                }
                Ok(o) => {
                    self.record(&mine);
                    if Some((n, p)) == base {
                        // `ifconfig` already made it, usually
                    } else if o.combined().contains("File exists") {
                        if foreign.insert((n, p)) {
                            eprintln!(
                                "meshd: warning: skipping the route {}: one already exists \
                                 and is not meshd's",
                                cidr_text(n, p)
                            );
                        }
                    } else {
                        eprintln!("meshd: `{add}` failed: {}", failure_text(&o));
                    }
                }
                Err(e) => {
                    self.record(&mine);
                    eprintln!("meshd: cannot run `route`: {e}");
                }
            }
        }
        let skipped = foreign
            .iter()
            .map(|&(n, p)| {
                (
                    cidr_text(n, p),
                    "a route for it already exists and is not meshd's".to_owned(),
                )
            })
            .collect();
        Installed {
            subnets: mine
                .iter()
                .filter(|r| !EXIT_HALVES.contains(r) && Some(**r) != base)
                .copied()
                .collect(),
            exit: EXIT_HALVES.iter().all(|h| mine.contains(h)),
            blackhole: false,
            skipped,
        }
    }

    fn set_base_route(&self, net: (Ipv4Addr, u8)) {
        *lock_set(&self.base) = Some(net);
    }

    fn remove_stale(&self, prev: Option<&Changes>) -> bool {
        let Some(prev) = prev else {
            return false;
        };
        let mut found = false;
        for r in &prev.mac_routes {
            let Ok((n, p)) = crate::cert::parse_cidr(r) else {
                continue;
            };
            // only a route that still leads out of the old interface is ours
            if self.present(n, p, &prev.interface) {
                found = true;
                let _ = self
                    .runner
                    .run(&macos_route_cmd("delete", n, p, &prev.interface));
            }
        }
        if found {
            eprintln!("meshd: removed stale routes from an earlier run");
        }
        found
    }

    fn remove_all(&self) -> bool {
        let mut mine = lock_set(&self.mine);
        // the exit halves first
        let mut all: Vec<(Ipv4Addr, u8)> = mine.iter().copied().collect();
        all.sort_by_key(|r| u8::from(!EXIT_HALVES.contains(r)));
        for (n, p) in all {
            let _ = self
                .runner
                .run(&macos_route_cmd("delete", n, p, &self.mesh_if));
            mine.remove(&(n, p));
        }
        self.record(&mine)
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
    gateway: Option<Gateway>,
    have: Installed,
    closed: bool,
    exit_state: ExitState,
    /// Routes already reported as refused, so that each is logged once.
    refused_logged: BTreeSet<(Ipv4Addr, u8)>,
    refused: Vec<(Ipv4Addr, u8, String)>,
    warnings: Vec<String>,
}

/// The [`Hooks`] implementation of the platform layer.
pub struct OsRoutes {
    inner: Mutex<Inner>,
    board: Arc<StatusBoard>,
}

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
        let os = Arc::new(OsRoutes {
            inner: Mutex::new(Inner {
                net,
                exit_cfg,
                subnets: BTreeSet::new(),
                exit: None,
                via: Vec::new(),
                endpoints: BTreeSet::new(),
                gateway: None,
                have: Installed::default(),
                closed: false,
                exit_state,
                refused_logged: BTreeSet::new(),
                refused: Vec::new(),
                warnings: Vec::new(),
            }),
            board,
        });
        lock(&os.inner).publish(&os.board);
        os
    }

    /// macOS: a route that must always be there (the mesh network).
    pub fn add_base_route(&self, net: (Ipv4Addr, u8)) {
        lock(&self.inner).net.set_base_route(net);
    }

    /// Install what is wanted before the engine has said anything: with
    /// `exit_strict` the blackhole goes in at start.
    pub fn start(&self) {
        lock(&self.inner).reconcile(&self.board);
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

    /// Remove everything installed and ignore later events. Safe to call
    /// twice. Returns whether the machine is clean.
    pub fn cleanup(&self) -> bool {
        let mut g = lock(&self.inner);
        g.closed = true;
        let clean = g.net.remove_all();
        g.have = Installed::default();
        if !clean {
            eprintln!("meshd: some routes or rules could not be removed");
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
                        eprintln!("meshd: default gateway is {g}");
                    }
                    self.gateway = gw;
                }
            }
            Err(e) => eprintln!("meshd: cannot read the default gateway: {e}"),
        }
    }

    /// Accepted routes that would cover the lighthouse, a proven peer
    /// endpoint or the default gateway are refused: the socket is kept off
    /// the tunnel anyway, but nothing good comes of routing the machine's
    /// own uplink into it.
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
                        eprintln!(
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
        // With `exit_strict` and no exit node, the default route into the tunnel
        // is installed anyway, as a sink: the engine drops what it cannot
        // route, so nothing leaks, and (unlike the blackhole below it, which is
        // the fallback after a crash) it is a route the kernel's reverse-path
        // check can find, so replies to meshd's own packets are not dropped.
        let want = Want {
            subnets,
            exit: self.exit.is_some() || strict,
            blackhole: strict,
        };
        self.have = self.net.sync(&want);
        self.note_exit_transition();
        self.publish(board);
    }

    fn note_exit_transition(&mut self) {
        let Some(name) = self.exit_cfg.configured.clone() else {
            return;
        };
        let now = if self.have.exit && self.exit.is_some() {
            ExitState::Active
        } else {
            ExitState::Inactive
        };
        if now == self.exit_state {
            return;
        }
        self.exit_state = now;
        self.warnings.clear();
        match now {
            ExitState::Active => {
                eprintln!("meshd: EXIT NODE ACTIVE: all IPv4 traffic now goes through {name}");
                if self.net.has_ipv6() {
                    let w = "warning: IPv6 is NOT tunnelled: this host has IPv6 connectivity, \
                             and IPv6 traffic keeps going out directly while the exit node is \
                             in use (see \"IPv6 leak\" in INSTALL.md)";
                    eprintln!("meshd: WARNING: {w}");
                    self.warnings.push(w.to_owned());
                }
                for w in self.net.exit_warnings(self.gateway.as_ref()) {
                    eprintln!("meshd: WARNING: {w}");
                    self.warnings.push(w);
                }
            }
            ExitState::Inactive => {
                if self.exit_cfg.strict && self.have.blackhole {
                    eprintln!(
                        "meshd: EXIT NODE NOT ACTIVE ({name} is unavailable): exit_strict is \
                         on, so IPv4 traffic that would use it is BLOCKED"
                    );
                } else {
                    eprintln!(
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
            lines.push(if self.have.exit && self.exit.is_some() {
                format!("exit: ACTIVE (all IPv4 traffic goes through {name})")
            } else if self.exit_cfg.strict && self.have.blackhole {
                "exit: NOT ACTIVE (strict: IPv4 traffic that would use it is blocked)".to_owned()
            } else {
                "exit: NOT ACTIVE (traffic is going out directly)".to_owned()
            });
        }
        for (n, p, why) in &self.refused {
            lines.push(format!("skipped route {}: {why}", cidr_text(*n, *p)));
        }
        for (r, why) in &self.have.skipped {
            lines.push(format!("skipped route {r}: {why}"));
        }
        lines.extend(self.warnings.iter().cloned());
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
                eprintln!(
                    "meshd: refusing the default route {}/0 advertised by {}; use an exit node",
                    r.net, r.peer
                );
                continue;
            }
            set.insert((r.net, r.prefix));
        }
        g.subnets = set;
        g.via = routes.to_vec();
        g.reconcile(&self.board);
    }

    fn on_exit_changed(&self, exit: Option<&ExitInfo>) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        match exit {
            Some(e) => eprintln!("meshd: exit node is {} ({})", e.name, e.ip),
            None if g.exit.is_some() => eprintln!("meshd: the exit node is gone"),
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

    fn status_lines(&self) -> Vec<String> {
        self.board.lines()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::{FakeRunner, Output};
    use std::collections::BTreeMap;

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
        assert_eq!(
            t(Entry::Blackhole, "del"),
            "ip -4 route del blackhole default metric 4096 table 51900"
        );
        assert_eq!(
            linux_rule_add_cmd(RULE_PRIO_SUPPRESS, 0xca6c, 51900).to_string(),
            "ip -4 rule add priority 31900 table main suppress_prefixlength 0"
        );
        assert_eq!(
            linux_rule_add_cmd(RULE_PRIO_TABLE, 0xca6c, 51900).to_string(),
            "ip -4 rule add priority 31901 not fwmark 0xca6c table 51900"
        );
        assert_eq!(
            linux_rule_del_cmd(31901).to_string(),
            "ip -4 rule del priority 31901"
        );
        // never `replace`: a route that is there is somebody's
        assert!(!t(Entry::Default, "add").contains("replace"));
    }

    #[test]
    fn rules_and_table_text_are_parsed() {
        let text = "0:\tfrom all lookup local\n\
                    31900:\tfrom all lookup main suppress_prefixlength 0\n\
                    31901:\tnot from all fwmark 0xca6c lookup 51900\n\
                    32766:\tfrom all lookup main\n\
                    32767:\tfrom all lookup default\n";
        let rules = parse_rules(text);
        assert_eq!(rules.len(), 5);
        assert!(rule_matches(31900, &rules[1].1, 0xca6c, 51900));
        assert!(rule_matches(31901, &rules[2].1, 0xca6c, 51900));
        // a rule at our priority with another mark or table is not ours to keep
        assert!(!rule_matches(31901, &rules[2].1, 0x1234, 51900));
        assert!(!rule_matches(31901, &rules[2].1, 0xca6c, 100));
        assert!(!rule_matches(
            31901,
            "from all fwmark 0xca6c lookup 51900",
            0xca6c,
            51900
        ));
        assert!(!rule_matches(31900, "from all lookup main", 0, 1));

        let table = "default dev mesh0 scope link \n\
                     blackhole default metric 4096 \n\
                     192.168.50.0/24 dev mesh0 scope link \n";
        let (e, foreign) = parse_table(table, "mesh0");
        assert!(!foreign);
        assert_eq!(
            e,
            vec![
                Entry::Default,
                Entry::Blackhole,
                Entry::Subnet(ip("192.168.50.0"), 24)
            ]
        );
        let (_, foreign) = parse_table("10.0.0.0/8 via 192.0.2.1 dev eth0\n", "mesh0");
        assert!(foreign, "a route out of another device is not ours");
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
        tables: Arc<Mutex<BTreeMap<String, Vec<String>>>>,
    }

    impl Kernel {
        fn rules(&self) -> Vec<(u32, String)> {
            self.rules.lock().unwrap().clone()
        }
        fn table(&self, t: &str) -> Vec<String> {
            self.tables
                .lock()
                .unwrap()
                .get(t)
                .cloned()
                .unwrap_or_default()
        }
        fn handler(
            &self,
        ) -> impl Fn(&Cmd) -> Option<std::io::Result<Output>> + Send + Sync + 'static {
            let k = self.clone();
            move |c| {
                if c.prog != "ip" {
                    return None;
                }
                let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
                let ok = |s: &str| Some(Ok(Output::success(s)));
                let err = |s: &str| Some(Ok(Output::failure(s)));
                match a.as_slice() {
                    ["-4", "rule", "show"] => {
                        let mut out = String::from("0:\tfrom all lookup local\n");
                        let mut rs = k.rules.lock().unwrap().clone();
                        rs.sort();
                        for (p, t) in rs {
                            out.push_str(&format!("{p}:\t{t}\n"));
                        }
                        out.push_str(
                            "32766:\tfrom all lookup main\n32767:\tfrom all lookup default\n",
                        );
                        ok(&out)
                    }
                    ["-4", "rule", "add", "priority", p, rest @ ..] => {
                        let text = match rest {
                            ["table", "main", "suppress_prefixlength", "0"] => {
                                "from all lookup main suppress_prefixlength 0".to_owned()
                            }
                            ["not", "fwmark", m, "table", t] => {
                                format!("not from all fwmark {m} lookup {t}")
                            }
                            _ => return err("bad rule"),
                        };
                        k.rules.lock().unwrap().push((p.parse().unwrap(), text));
                        ok("")
                    }
                    ["-4", "rule", "del", "priority", p] => {
                        let p: u32 = p.parse().unwrap();
                        let mut g = k.rules.lock().unwrap();
                        match g.iter().position(|(q, _)| *q == p) {
                            Some(i) => {
                                g.remove(i);
                                ok("")
                            }
                            None => err("RTNETLINK answers: No such file or directory"),
                        }
                    }
                    ["-4", "route", "show", "table", t] => {
                        let mut out = k.table(t).join("\n");
                        if !out.is_empty() {
                            out.push('\n');
                        }
                        ok(&out)
                    }
                    ["-4", "route", "flush", "table", t] => {
                        k.tables.lock().unwrap().remove(*t);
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
                    ["-6", ..] => ok(""),
                    _ => None,
                }
            }
        }
    }

    fn linux() -> (LinuxNet, Kernel, Arc<FakeRunner>) {
        let runner = Arc::new(FakeRunner::new());
        let k = Kernel::default();
        runner.on(k.handler());
        let net = LinuxNet::new(
            runner.clone(),
            "mesh0",
            51900,
            0xca6c,
            Arc::new(StateFile::memory()),
        );
        (net, k, runner)
    }

    fn want(subnets: &[&str], exit: bool, blackhole: bool) -> Want {
        Want {
            subnets: subnets.iter().map(|s| cidr(s)).collect(),
            exit,
            blackhole,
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
            Arc::new(StateFile::memory()),
        );
        assert_eq!(net.table_text(51900).as_deref(), Some(""));
    }

    const SUPPRESS: &str = "from all lookup main suppress_prefixlength 0";
    const TABLE_RULE: &str = "not from all fwmark 0xca6c lookup 51900";

    #[test]
    fn linux_subnet_routes_go_in_meshds_table_behind_one_rule() {
        let (net, k, _) = linux();
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert_eq!(have.subnets.len(), 1);
        assert!(!have.exit);
        assert_eq!(
            k.table("51900"),
            vec!["192.168.50.0/24 dev mesh0 scope link "]
        );
        // only the table rule: no suppress rule without an exit route, and
        // nothing is added to the main table
        assert_eq!(k.rules(), vec![(31901, TABLE_RULE.to_owned())]);
        assert!(k.table("main").is_empty());
    }

    #[test]
    fn linux_exit_adds_the_default_route_and_both_rules_in_order() {
        let (net, k, runner) = linux();
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(have.exit);
        assert_eq!(
            k.table("51900"),
            vec![
                "192.168.50.0/24 dev mesh0 scope link ",
                "default dev mesh0 scope link "
            ]
        );
        let mut rules = k.rules();
        rules.sort();
        assert_eq!(
            rules,
            vec![(31900, SUPPRESS.to_owned()), (31901, TABLE_RULE.to_owned())]
        );
        // routes first, rules after: nothing is steered into an empty table
        let lines = runner.lines();
        let last_route = lines.iter().rposition(|l| l.contains("route add")).unwrap();
        let first_rule = lines.iter().position(|l| l.contains("rule add")).unwrap();
        assert!(last_route < first_rule, "{lines:?}");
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
            lines
                .iter()
                .all(|l| l.ends_with(" show") || l.contains(" show ")),
            "no changes expected: {lines:?}"
        );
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
        assert_eq!(k.rules().len(), 2);
        k.tables.lock().unwrap().clear(); // `ip route flush table all`
        let have = net.sync(&w);
        assert!(have.exit && have.subnets.len() == 1);
        assert_eq!(k.table("51900").len(), 2);
        // a rule at our priority that says something else is replaced
        k.rules.lock().unwrap().retain(|(p, _)| *p != 31901);
        k.rules
            .lock()
            .unwrap()
            .push((31901, "from all lookup 77".to_owned()));
        net.sync(&w);
        let r = k.rules();
        assert!(r.contains(&(31901, TABLE_RULE.to_owned())), "{r:?}");
        assert_eq!(r.iter().filter(|(p, _)| *p == 31901).count(), 1);
        // a duplicate is cleaned up too
        k.rules.lock().unwrap().push((31900, SUPPRESS.to_owned()));
        net.sync(&w);
        assert_eq!(k.rules().iter().filter(|(p, _)| *p == 31900).count(), 1);
    }

    #[test]
    fn linux_exit_off_removes_the_default_and_the_suppress_rule_but_keeps_subnets() {
        let (net, k, _) = linux();
        net.sync(&want(&["192.168.50.0/24"], true, false));
        let have = net.sync(&want(&["192.168.50.0/24"], false, false));
        assert!(!have.exit && have.subnets.len() == 1);
        assert_eq!(k.rules(), vec![(31901, TABLE_RULE.to_owned())]);
        assert_eq!(
            k.table("51900"),
            vec!["192.168.50.0/24 dev mesh0 scope link "]
        );
        let have = net.sync(&want(&[], false, false));
        assert_eq!(have, Installed::default());
        assert!(k.rules().is_empty() && k.table("51900").is_empty());
    }

    #[test]
    fn linux_strict_mode_blackholes_until_the_exit_route_is_up() {
        let (net, k, _) = linux();
        let have = net.sync(&want(&[], false, true));
        assert!(have.blackhole && !have.exit);
        assert_eq!(k.table("51900"), vec!["blackhole default metric 4096 "]);
        assert_eq!(k.rules().len(), 2, "suppress + table rule");
        let have = net.sync(&want(&[], true, true));
        assert!(have.exit && have.blackhole);
        assert_eq!(
            k.table("51900").len(),
            2,
            "the exit route has the lower metric"
        );
        let have = net.sync(&want(&[], false, true));
        assert!(!have.exit && have.blackhole);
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
    fn linux_remove_all_and_stale_cleanup() {
        let (net, k, _) = linux();
        net.sync(&want(&["192.168.50.0/24"], true, false));
        assert!(net.remove_all());
        assert!(k.rules().is_empty() && k.table("51900").is_empty());
        // a crash leaves the rules (the routes died with the interface)
        net.sync(&want(&["192.168.50.0/24"], true, false));
        k.tables.lock().unwrap().clear();
        let before = k.rules();
        assert_eq!(before.len(), 2);
        assert!(net.remove_stale(None));
        assert!(k.rules().is_empty());
        assert!(!net.remove_stale(None), "nothing left: nothing found");
        // the table of a run with another configuration is flushed as well
        k.tables.lock().unwrap().insert(
            "777".into(),
            vec!["192.168.9.0/24 dev mesh0 scope link ".into()],
        );
        let prev = Changes {
            policy_table: Some(777),
            ..Changes::default()
        };
        assert!(net.remove_stale(Some(&prev)));
        assert!(k.table("777").is_empty());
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
    fn linux_records_its_table_in_the_state_file_before_the_first_change() {
        let dir = std::env::temp_dir().join(format!("meshd-rt-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let sp = dir.join("state");
        let state = Arc::new(StateFile::new(sp.clone(), "mesh0"));
        let runner = Arc::new(FakeRunner::new());
        let k = Kernel::default();
        // the first `ip route add` finds the state file already written
        let k2 = k.clone();
        let sp2 = sp.clone();
        let seen = Arc::new(Mutex::new(None));
        let seen2 = seen.clone();
        let inner = k.handler();
        runner.on(move |c| {
            if c.args.iter().any(|a| a == "add") && seen2.lock().unwrap().is_none() {
                *seen2.lock().unwrap() = Some(StateFile::read(&sp2).unwrap());
            }
            let _ = &k2;
            inner(c)
        });
        let net = LinuxNet::new(runner, "mesh0", 51900, 0xca6c, state);
        net.sync(&want(&["192.168.50.0/24"], false, false));
        let at_first_change = seen.lock().unwrap().clone().unwrap();
        assert_eq!(at_first_change.unwrap().policy_table, Some(51900));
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
        let net = LinuxNet::new(runner, "mesh0", 51900, 0xca6c, state);
        let have = net.sync(&want(&["192.168.50.0/24"], true, false));
        assert_eq!(have, Installed::default());
        assert!(k.rules().is_empty() && k.table("51900").is_empty());
    }

    #[test]
    fn linux_ipv6_and_rp_filter_detection() {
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
        // rp_filter
        let proc = std::env::temp_dir().join(format!("meshd-proc-{:016x}", rand::random::<u64>()));
        let conf = proc.join("sys/net/ipv4/conf");
        std::fs::create_dir_all(conf.join("all")).unwrap();
        std::fs::create_dir_all(conf.join("eth0")).unwrap();
        std::fs::write(conf.join("all/rp_filter"), "0\n").unwrap();
        std::fs::write(conf.join("eth0/rp_filter"), "1\n").unwrap();
        let mut net = net;
        net.proc_root = proc.clone();
        let gw = Gateway {
            ip: Some(ip("192.168.1.1")),
            iface: "eth0".into(),
        };
        assert_eq!(net.exit_warnings(Some(&gw)).len(), 1);
        std::fs::write(conf.join("eth0/rp_filter"), "2\n").unwrap();
        assert!(net.exit_warnings(Some(&gw)).is_empty());
        // the kernel uses the larger of "all" and the interface's value
        std::fs::write(conf.join("all/rp_filter"), "1\n").unwrap();
        assert!(
            net.exit_warnings(Some(&gw)).is_empty(),
            "max(1, 2) is loose"
        );
        std::fs::write(conf.join("eth0/rp_filter"), "0\n").unwrap();
        assert_eq!(net.exit_warnings(Some(&gw)).len(), 1, "max(1, 0) is strict");
    }

    // ---- OsRoutes over a recording backend ----

    #[derive(Default)]
    struct FakeNet {
        wants: Mutex<Vec<Want>>,
        gateway: Mutex<Option<Gateway>>,
        ipv6: Mutex<bool>,
        /// What `sync` reports as installed: exit works unless this is set.
        fail_exit: Mutex<bool>,
        cleaned: Mutex<u32>,
    }

    impl RouteNet for FakeNet {
        fn default_gateway(&self) -> Result<Option<Gateway>> {
            Ok(self.gateway.lock().unwrap().clone())
        }
        fn has_ipv6(&self) -> bool {
            *self.ipv6.lock().unwrap()
        }
        fn sync(&self, want: &Want) -> Installed {
            self.wants.lock().unwrap().push(want.clone());
            let fail = *self.fail_exit.lock().unwrap();
            Installed {
                subnets: want.subnets.clone(),
                exit: want.exit && !fail,
                blackhole: want.blackhole,
                skipped: Vec::new(),
            }
        }
        fn remove_stale(&self, _: Option<&Changes>) -> bool {
            false
        }
        fn remove_all(&self) -> bool {
            *self.cleaned.lock().unwrap() += 1;
            true
        }
    }

    fn os_routes(
        exit: Option<&str>,
        strict: bool,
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
        }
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
            vec!["exit: ACTIVE (all IPv4 traffic goes through c)"]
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
        os.start();
        let w = net.wants.lock().unwrap().last().unwrap().clone();
        assert!(
            w.blackhole && w.exit,
            "the sink route into the tunnel is in, with the blackhole behind it"
        );
        assert_eq!(
            board.lines(),
            vec!["exit: NOT ACTIVE (strict: IPv4 traffic that would use it is blocked)"]
        );
        os.on_exit_changed(Some(&exit_info()));
        assert!(board.lines()[0].starts_with("exit: ACTIVE"));
        // without a configured exit, strict means nothing
        let (os, net, _) = os_routes(None, true);
        os.start();
        assert!(!net.wants.lock().unwrap().last().unwrap().blackhole);
    }

    #[test]
    fn os_routes_warn_about_ipv6_when_the_exit_goes_up() {
        let (os, net, board) = os_routes(Some("c"), false);
        *net.ipv6.lock().unwrap() = true;
        os.on_exit_changed(Some(&exit_info()));
        let lines = board.lines();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].starts_with("warning: IPv6 is NOT tunnelled"));
        assert!(lines[1].contains("INSTALL.md"));
        // gone with the exit
        os.on_exit_changed(None);
        assert_eq!(board.lines().len(), 1);
        // no IPv6: no warning
        let (os, _, board) = os_routes(Some("c"), false);
        os.on_exit_changed(Some(&exit_info()));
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

    fn mac() -> (MacNet, Arc<FakeRunner>, Arc<Mutex<BTreeSet<String>>>) {
        let runner = Arc::new(FakeRunner::new());
        let table: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let foreign: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let t = table.clone();
        let f = foreign.clone();
        runner.on(move |c| {
            let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["-n", "add", "-net", net, "-interface", _] => {
                    if f.lock().unwrap().contains(*net) || t.lock().unwrap().contains(*net) {
                        Some(Ok(Output::failure(
                            "route: writing to routing socket: File exists",
                        )))
                    } else {
                        t.lock().unwrap().insert((*net).to_owned());
                        None
                    }
                }
                ["-n", "delete", "-net", net, "-interface", _] => {
                    t.lock().unwrap().remove(*net);
                    None
                }
                ["-n", "get", "-net", net] => {
                    if t.lock().unwrap().contains(*net) {
                        let (n, p) = crate::cert::parse_cidr(net).unwrap();
                        Some(Ok(Output::success(&format!(
                            "destination: {n}\n       mask: {}\n  interface: utun4\n",
                            prefix_to_netmask(p)
                        ))))
                    } else {
                        Some(Ok(Output::success(
                            "destination: default\n       mask: default\n  interface: en0\n",
                        )))
                    }
                }
                _ => None,
            }
        });
        let net = MacNet::new(runner.clone(), "utun4", Arc::new(StateFile::memory()));
        // `foreign` is shared through the closure; tests add to it via the
        // returned set
        let _ = foreign;
        (net, runner, table)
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
        let runner = Arc::new(FakeRunner::new());
        // the admin already has 10.9.0.0/16
        runner.on(|c| {
            let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
            match a.as_slice() {
                ["-n", "add", "-net", "10.9.0.0/16", ..] => Some(Ok(Output::failure(
                    "route: writing to routing socket: File exists",
                ))),
                ["-n", "get", ..] => Some(Ok(Output::failure("not in table"))),
                _ => None,
            }
        });
        let state = Arc::new(StateFile::new(sp.clone(), "utun4"));
        let net = MacNet::new(runner.clone(), "utun4", state);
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
        table.lock().unwrap().insert("10.99.0.0/24".into());
        let prev = Changes {
            interface: "utun4".into(),
            mac_routes: vec!["10.99.0.0/24".into(), "10.98.0.0/24".into()],
            ..Changes::default()
        };
        assert!(net.remove_stale(Some(&prev)));
        let lines = runner.lines();
        assert!(lines.contains(&"route -n delete -net 10.99.0.0/24 -interface utun4".to_owned()));
        assert!(!lines.iter().any(|l| l.contains("delete -net 10.98.0.0/24")));
        assert!(!net.remove_stale(None));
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
}
