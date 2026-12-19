//! OS routes driven by engine events.
//!
//! [`OsRoutes`] implements [`Hooks`]. It keeps a *desired* state (what the
//! engine last asked for) and an *installed* state (what it actually put
//! into the routing table), and [`plan`] turns the difference into an ordered
//! list of operations. Because the plan is computed from both states, every
//! event is idempotent, a failed operation is retried at the next event or
//! refresh, and cleanup knows exactly what to remove.
//!
//! The exit route is `0.0.0.0/1` plus `128.0.0.0/1` through the mesh interface
//! (more specific than the real default route, which stays untouched), with
//! host routes via the original gateway for the lighthouse and every proven
//! peer endpoint so the tunnel's own packets do not enter the tunnel.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::error::Result;
use crate::node::{ExitInfo, Hooks, RouteEntry};
use crate::platform::cmd::{failure_text, run_checked, Cmd, Runner};
use crate::platform::net::{
    in_any_subnet, parse_linux_default, parse_macos_default, prefix_to_netmask, Gateway,
};

/// The two halves of the default route.
pub const EXIT_HALVES: [(Ipv4Addr, u8); 2] = [
    (Ipv4Addr::new(0, 0, 0, 0), 1),
    (Ipv4Addr::new(128, 0, 0, 0), 1),
];

/// A route meshd installs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Route {
    /// `net/prefix` out of the mesh interface.
    Mesh(Ipv4Addr, u8),
    /// A host route to `ip` via the original gateway.
    Bypass(Ipv4Addr, Gateway),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    Add(Route),
    Del(Route),
}

/// What the engine last asked for, plus what we know of the machine.
#[derive(Clone, Debug, Default)]
pub struct Desired {
    pub subnets: BTreeSet<(Ipv4Addr, u8)>,
    pub exit: bool,
    /// Underlay addresses reported by the engine (lighthouse and proven
    /// direct peer endpoints).
    pub endpoints: BTreeSet<Ipv4Addr>,
    /// The machine's real default gateway, as last read.
    pub gateway: Option<Gateway>,
    /// Subnets of the machine's own interfaces.
    pub local_subnets: Vec<(Ipv4Addr, u8)>,
}

/// What is in the routing table because of us.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Installed {
    pub subnets: BTreeSet<(Ipv4Addr, u8)>,
    pub exit: bool,
    pub bypass: BTreeMap<Ipv4Addr, Gateway>,
}

/// The endpoints that need a bypass route: those not inside a local subnet
/// (a connected route already wins there, and a host route would only add
/// state to keep in sync).
pub fn bypass_wanted(d: &Desired) -> BTreeSet<Ipv4Addr> {
    d.endpoints
        .iter()
        .copied()
        .filter(|ip| !in_any_subnet(&d.local_subnets, *ip))
        .collect()
}

/// The operations that bring `have` to `want`, in a safe order: bypass routes
/// go in before the exit halves (so the tunnel's own packets never loop into
/// it) and come out after them.
///
/// Without a default gateway the exit route is never enabled; if it is
/// already up and the gateway vanished, it is left as it is (removing it
/// would not help and the bypass routes may still be valid).
pub fn plan(want: &Desired, have: &Installed) -> Vec<Op> {
    let mut ops = Vec::new();
    for &(net, p) in have.subnets.difference(&want.subnets) {
        ops.push(Op::Del(Route::Mesh(net, p)));
    }
    for &(net, p) in want.subnets.difference(&have.subnets) {
        ops.push(Op::Add(Route::Mesh(net, p)));
    }
    if want.exit {
        let Some(gw) = &want.gateway else {
            return ops;
        };
        let wanted = bypass_wanted(want);
        for ip in have.bypass.keys().filter(|ip| !wanted.contains(ip)) {
            ops.push(Op::Del(Route::Bypass(*ip, have.bypass[ip].clone())));
        }
        for ip in &wanted {
            if have.bypass.get(ip) != Some(gw) {
                ops.push(Op::Add(Route::Bypass(*ip, gw.clone())));
            }
        }
        if !have.exit {
            for (net, p) in EXIT_HALVES {
                ops.push(Op::Add(Route::Mesh(net, p)));
            }
        }
    } else {
        if have.exit {
            for (net, p) in EXIT_HALVES {
                ops.push(Op::Del(Route::Mesh(net, p)));
            }
        }
        for (ip, gw) in &have.bypass {
            ops.push(Op::Del(Route::Bypass(*ip, gw.clone())));
        }
    }
    ops
}

// ---------------------------------------------------------------------------
// the OS side
// ---------------------------------------------------------------------------

/// The operations on the routing table. `add` must be idempotent (replace),
/// `del` should succeed or fail harmlessly when the route is already gone.
pub trait RouteNet: Send + Sync {
    fn default_gateway(&self) -> Result<Option<Gateway>>;
    fn add(&self, route: &Route) -> Result<()>;
    fn del(&self, route: &Route) -> Result<()>;
}

/// `ip` command lines (Linux).
pub fn linux_route_cmd(action: &str, route: &Route, mesh_if: &str) -> Cmd {
    let mut a: Vec<String> = vec!["route".into(), action.into()];
    match route {
        Route::Mesh(net, p) => {
            a.push(format!("{net}/{p}"));
            a.push("dev".into());
            a.push(mesh_if.into());
        }
        Route::Bypass(ip, gw) => {
            a.push(format!("{ip}/32"));
            if let Some(via) = gw.ip {
                a.push("via".into());
                a.push(via.to_string());
            }
            a.push("dev".into());
            a.push(gw.iface.clone());
        }
    }
    Cmd::with_args("ip", a)
}

/// `route` command lines (macOS). `action` is `add`, `change` or `delete`.
pub fn macos_route_cmd(action: &str, route: &Route, mesh_if: &str) -> Cmd {
    let mut a: Vec<String> = vec!["-n".into(), action.into()];
    match route {
        Route::Mesh(net, p) => {
            a.push("-net".into());
            a.push(format!("{net}/{p}"));
            a.push("-interface".into());
            a.push(mesh_if.into());
        }
        Route::Bypass(ip, gw) => {
            a.push("-host".into());
            a.push(ip.to_string());
            match gw.ip {
                Some(via) => a.push(via.to_string()),
                None => {
                    a.push("-interface".into());
                    a.push(gw.iface.clone());
                }
            }
        }
    }
    Cmd::with_args("route", a)
}

/// `ifconfig`/`route` argument for a netmask, used by the interface setup.
pub fn netmask_arg(prefix: u8) -> String {
    prefix_to_netmask(prefix).to_string()
}

pub struct LinuxNet {
    pub runner: Arc<dyn Runner>,
    pub mesh_if: String,
}

impl RouteNet for LinuxNet {
    fn default_gateway(&self) -> Result<Option<Gateway>> {
        let o = run_checked(
            &*self.runner,
            &Cmd::new("ip", &["-4", "route", "show", "default"]),
        )?;
        Ok(parse_linux_default(&o.stdout, &self.mesh_if))
    }

    fn add(&self, route: &Route) -> Result<()> {
        run_checked(
            &*self.runner,
            &linux_route_cmd("replace", route, &self.mesh_if),
        )
        .map(|_| ())
    }

    fn del(&self, route: &Route) -> Result<()> {
        run_checked(&*self.runner, &linux_route_cmd("del", route, &self.mesh_if)).map(|_| ())
    }
}

pub struct MacNet {
    pub runner: Arc<dyn Runner>,
    pub mesh_if: String,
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

    fn add(&self, route: &Route) -> Result<()> {
        let add = macos_route_cmd("add", route, &self.mesh_if);
        match self.runner.run(&add) {
            Ok(o) if o.ok => Ok(()),
            Ok(o) if o.combined().contains("File exists") => run_checked(
                &*self.runner,
                &macos_route_cmd("change", route, &self.mesh_if),
            )
            .map(|_| ()),
            Ok(o) => {
                let msg = format!("`{add}` failed: {}", failure_text(&o));
                eprintln!("meshd: {msg}");
                Err(crate::Error::state(msg))
            }
            Err(e) => Err(crate::Error::state(format!("cannot run `route`: {e}"))),
        }
    }

    fn del(&self, route: &Route) -> Result<()> {
        run_checked(
            &*self.runner,
            &macos_route_cmd("delete", route, &self.mesh_if),
        )
        .map(|_| ())
    }
}

struct Inner {
    net: Arc<dyn RouteNet>,
    want: Desired,
    have: Installed,
    closed: bool,
    /// Whether "no default gateway" was already logged for the current wish.
    warned_no_gateway: bool,
}

/// The [`Hooks`] implementation of the platform layer.
pub struct OsRoutes {
    inner: Mutex<Inner>,
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl OsRoutes {
    pub fn new(net: Arc<dyn RouteNet>, local_subnets: Vec<(Ipv4Addr, u8)>) -> Arc<OsRoutes> {
        Arc::new(OsRoutes {
            inner: Mutex::new(Inner {
                net,
                want: Desired {
                    local_subnets,
                    ..Desired::default()
                },
                have: Installed::default(),
                closed: false,
                warned_no_gateway: false,
            }),
        })
    }

    /// Called every 30 s (and whenever the network changed): record the
    /// machine's current subnets, re-read the default gateway while an exit
    /// route is wanted, and reconcile. A changed gateway re-installs the
    /// bypass routes via the new one; a failed earlier operation is retried.
    pub fn refresh(&self, local_subnets: &[(Ipv4Addr, u8)]) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.want.local_subnets = local_subnets.to_vec();
        g.reconcile(true);
    }

    /// Remove everything installed (exit halves first, then bypass routes,
    /// then subnet routes) and ignore later events. Safe to call twice.
    pub fn cleanup(&self) {
        let mut g = lock(&self.inner);
        g.closed = true;
        g.want.subnets.clear();
        g.want.exit = false;
        g.reconcile(false);
        if g.have != Installed::default() {
            eprintln!("meshd: some routes could not be removed: {:?}", g.have);
        }
    }

    /// What is installed right now (for tests and diagnostics).
    pub fn installed(&self) -> Installed {
        lock(&self.inner).have.clone()
    }
}

impl Inner {
    fn reconcile(&mut self, reread_gateway: bool) {
        if self.want.exit && (reread_gateway || self.want.gateway.is_none()) {
            match self.net.default_gateway() {
                Ok(gw) => {
                    if gw != self.want.gateway {
                        if let Some(g) = &gw {
                            eprintln!("meshd: default gateway is {g}");
                        }
                        self.want.gateway = gw;
                    }
                }
                Err(e) => eprintln!("meshd: cannot read the default gateway: {e}"),
            }
        }
        if self.want.exit && self.want.gateway.is_none() && !self.have.exit {
            if !self.warned_no_gateway {
                eprintln!(
                    "meshd: not enabling the exit route: this machine has no default gateway, \
                     and sending everything into the tunnel could strand it"
                );
                self.warned_no_gateway = true;
            }
        } else {
            self.warned_no_gateway = false;
        }
        for op in plan(&self.want, &self.have) {
            self.apply(op);
        }
    }

    fn apply(&mut self, op: Op) {
        match op {
            Op::Add(r) => match self.net.add(&r) {
                Ok(()) => match r {
                    Route::Mesh(n, p) if (n, p) == EXIT_HALVES[0] || (n, p) == EXIT_HALVES[1] => {
                        // the pair counts as installed once both halves are in
                        if (n, p) == EXIT_HALVES[1] {
                            self.have.exit = true;
                        }
                    }
                    Route::Mesh(n, p) => {
                        self.have.subnets.insert((n, p));
                    }
                    Route::Bypass(ip, gw) => {
                        self.have.bypass.insert(ip, gw);
                    }
                },
                Err(e) => eprintln!("meshd: could not install a route (will retry): {e}"),
            },
            Op::Del(r) => {
                // A route that cannot be removed is most likely already gone
                // (its interface vanished); forget it rather than retry the
                // failure forever. The failure was logged with the command.
                let _ = self.net.del(&r);
                match r {
                    Route::Mesh(n, p) if (n, p) == EXIT_HALVES[0] || (n, p) == EXIT_HALVES[1] => {
                        if (n, p) == EXIT_HALVES[1] {
                            self.have.exit = false;
                        }
                    }
                    Route::Mesh(n, p) => {
                        self.have.subnets.remove(&(n, p));
                    }
                    Route::Bypass(ip, _) => {
                        self.have.bypass.remove(&ip);
                    }
                }
            }
        }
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
        g.want.subnets = set;
        g.reconcile(false);
    }

    fn on_exit_changed(&self, exit: Option<&ExitInfo>) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.want.exit = exit.is_some();
        if let Some(e) = exit {
            eprintln!("meshd: exit node is {} ({})", e.name, e.ip);
        } else if g.have.exit {
            eprintln!("meshd: exit node gone; removing the exit route");
        }
        // reading the gateway afresh is cheap and exactly when it matters
        g.reconcile(true);
    }

    fn on_endpoints_changed(&self, ips: &[Ipv4Addr]) {
        let mut g = lock(&self.inner);
        if g.closed {
            return;
        }
        g.want.endpoints = ips.iter().copied().collect();
        g.reconcile(false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn gw(via: &str, dev: &str) -> Gateway {
        Gateway {
            ip: Some(ip(via)),
            iface: dev.into(),
        }
    }

    fn desired(exit: bool, eps: &[&str], gateway: Option<Gateway>) -> Desired {
        Desired {
            exit,
            endpoints: eps.iter().map(|s| ip(s)).collect(),
            gateway,
            local_subnets: vec![(ip("192.168.1.0"), 24)],
            ..Desired::default()
        }
    }

    fn mesh(net: &str, p: u8) -> Route {
        Route::Mesh(ip(net), p)
    }

    #[test]
    fn plan_subnet_routes_are_diffed() {
        let mut want = Desired::default();
        want.subnets.insert((ip("192.168.50.0"), 24));
        want.subnets.insert((ip("10.9.0.0"), 16));
        let mut have = Installed::default();
        have.subnets.insert((ip("10.9.0.0"), 16));
        have.subnets.insert((ip("172.20.0.0"), 12));
        assert_eq!(
            plan(&want, &have),
            vec![
                Op::Del(mesh("172.20.0.0", 12)),
                Op::Add(mesh("192.168.50.0", 24)),
            ]
        );
        // nothing to do once they agree
        have.subnets = want.subnets.clone();
        assert!(plan(&want, &have).is_empty());
    }

    #[test]
    fn plan_exit_on_installs_bypass_before_the_halves() {
        let g = gw("192.168.1.1", "eth0");
        let want = desired(true, &["203.0.113.1", "198.51.100.7"], Some(g.clone()));
        let ops = plan(&want, &Installed::default());
        assert_eq!(
            ops,
            vec![
                Op::Add(Route::Bypass(ip("198.51.100.7"), g.clone())),
                Op::Add(Route::Bypass(ip("203.0.113.1"), g)),
                Op::Add(mesh("0.0.0.0", 1)),
                Op::Add(mesh("128.0.0.0", 1)),
            ]
        );
    }

    #[test]
    fn plan_exit_off_removes_halves_before_bypass() {
        let g = gw("192.168.1.1", "eth0");
        let mut have = Installed {
            exit: true,
            ..Installed::default()
        };
        have.bypass.insert(ip("203.0.113.1"), g.clone());
        let want = desired(false, &["203.0.113.1"], Some(g.clone()));
        assert_eq!(
            plan(&want, &have),
            vec![
                Op::Del(mesh("0.0.0.0", 1)),
                Op::Del(mesh("128.0.0.0", 1)),
                Op::Del(Route::Bypass(ip("203.0.113.1"), g)),
            ]
        );
    }

    #[test]
    fn plan_no_gateway_refuses_to_enable() {
        let want = desired(true, &["203.0.113.1"], None);
        assert!(plan(&want, &Installed::default()).is_empty());
        // already up: left alone (even though the gateway is gone)
        let g = gw("192.168.1.1", "eth0");
        let mut have = Installed {
            exit: true,
            ..Installed::default()
        };
        have.bypass.insert(ip("203.0.113.1"), g);
        assert!(plan(&want, &have).is_empty());
    }

    #[test]
    fn plan_never_bypasses_local_subnets() {
        let g = gw("192.168.1.1", "eth0");
        // the lighthouse is on the LAN: the connected route already wins
        let want = desired(true, &["192.168.1.77", "203.0.113.1"], Some(g.clone()));
        let ops = plan(&want, &Installed::default());
        assert!(!ops.iter().any(|o| matches!(
            o,
            Op::Add(Route::Bypass(a, _)) if *a == ip("192.168.1.77")
        )));
        assert!(ops.contains(&Op::Add(Route::Bypass(ip("203.0.113.1"), g.clone()))));
        // an existing bypass that became local (we moved networks) goes
        let mut have = Installed {
            exit: true,
            ..Installed::default()
        };
        have.bypass.insert(ip("192.168.1.77"), g.clone());
        have.bypass.insert(ip("203.0.113.1"), g.clone());
        assert_eq!(
            plan(&want, &have),
            vec![Op::Del(Route::Bypass(ip("192.168.1.77"), g))]
        );
    }

    #[test]
    fn plan_endpoint_set_changes_while_exit_is_up() {
        let g = gw("192.168.1.1", "eth0");
        let mut have = Installed {
            exit: true,
            ..Installed::default()
        };
        have.bypass.insert(ip("203.0.113.1"), g.clone());
        have.bypass.insert(ip("198.51.100.7"), g.clone());
        let want = desired(true, &["203.0.113.1", "198.51.100.9"], Some(g.clone()));
        assert_eq!(
            plan(&want, &have),
            vec![
                Op::Del(Route::Bypass(ip("198.51.100.7"), g.clone())),
                Op::Add(Route::Bypass(ip("198.51.100.9"), g)),
            ]
        );
    }

    #[test]
    fn plan_gateway_change_reinstalls_bypass_routes() {
        let old = gw("192.168.1.1", "eth0");
        let new = gw("10.0.0.1", "wlan0");
        let mut have = Installed {
            exit: true,
            ..Installed::default()
        };
        have.bypass.insert(ip("203.0.113.1"), old);
        let want = desired(true, &["203.0.113.1"], Some(new.clone()));
        // the halves stay; only the host route moves
        assert_eq!(
            plan(&want, &have),
            vec![Op::Add(Route::Bypass(ip("203.0.113.1"), new))]
        );
    }

    #[test]
    fn linux_command_lines() {
        assert_eq!(
            linux_route_cmd("replace", &mesh("192.168.50.0", 24), "mesh0").to_string(),
            "ip route replace 192.168.50.0/24 dev mesh0"
        );
        assert_eq!(
            linux_route_cmd("replace", &mesh("0.0.0.0", 1), "mesh0").to_string(),
            "ip route replace 0.0.0.0/1 dev mesh0"
        );
        assert_eq!(
            linux_route_cmd(
                "replace",
                &Route::Bypass(ip("203.0.113.1"), gw("192.168.1.1", "eth0")),
                "mesh0"
            )
            .to_string(),
            "ip route replace 203.0.113.1/32 via 192.168.1.1 dev eth0"
        );
        let direct = Gateway {
            ip: None,
            iface: "ppp0".into(),
        };
        assert_eq!(
            linux_route_cmd("del", &Route::Bypass(ip("203.0.113.1"), direct), "mesh0").to_string(),
            "ip route del 203.0.113.1/32 dev ppp0"
        );
    }

    #[test]
    fn macos_command_lines() {
        assert_eq!(
            macos_route_cmd("add", &mesh("192.168.50.0", 24), "utun4").to_string(),
            "route -n add -net 192.168.50.0/24 -interface utun4"
        );
        assert_eq!(
            macos_route_cmd("add", &mesh("128.0.0.0", 1), "utun4").to_string(),
            "route -n add -net 128.0.0.0/1 -interface utun4"
        );
        assert_eq!(
            macos_route_cmd(
                "add",
                &Route::Bypass(ip("203.0.113.1"), gw("192.168.1.1", "en0")),
                "utun4"
            )
            .to_string(),
            "route -n add -host 203.0.113.1 192.168.1.1"
        );
        let link = Gateway {
            ip: None,
            iface: "en5".into(),
        };
        assert_eq!(
            macos_route_cmd("delete", &Route::Bypass(ip("203.0.113.1"), link), "utun4").to_string(),
            "route -n delete -host 203.0.113.1 -interface en5"
        );
        assert_eq!(netmask_arg(24), "255.255.255.0");
    }

    // ---- OsRoutes over a fake routing table ----

    use crate::platform::cmd::{FakeRunner, Output};

    /// A Linux machine whose routing table is a set of strings, edited by the
    /// `ip route` commands it is given.
    struct Table {
        runner: Arc<FakeRunner>,
        default: Arc<Mutex<String>>,
        routes: Arc<Mutex<BTreeSet<String>>>,
    }

    fn table() -> (Arc<OsRoutes>, Table) {
        let runner = Arc::new(FakeRunner::new());
        let default = Arc::new(Mutex::new(
            "default via 192.168.1.1 dev eth0 proto dhcp metric 100\n".to_owned(),
        ));
        let routes = Arc::new(Mutex::new(BTreeSet::new()));
        {
            let default = default.clone();
            let routes = routes.clone();
            runner.on(move |c| {
                let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
                match a.as_slice() {
                    ["-4", "route", "show", "default"] => {
                        Some(Ok(Output::success(&default.lock().unwrap())))
                    }
                    ["route", "replace", rest @ ..] => {
                        routes.lock().unwrap().insert(rest.join(" "));
                        None
                    }
                    ["route", "del", rest @ ..] => {
                        if routes.lock().unwrap().remove(&rest.join(" ")) {
                            None
                        } else {
                            Some(Ok(Output::failure("RTNETLINK answers: No such process")))
                        }
                    }
                    _ => None,
                }
            });
        }
        let net = Arc::new(LinuxNet {
            runner: runner.clone(),
            mesh_if: "mesh0".into(),
        });
        let os = OsRoutes::new(net, vec![(ip("192.168.1.0"), 24)]);
        (
            os,
            Table {
                runner,
                default,
                routes,
            },
        )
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
    fn os_routes_install_and_remove_subnet_routes_idempotently() {
        let (os, t) = table();
        let r = [entry("192.168.50.0", 24, "c")];
        os.on_routes_changed(&r);
        os.on_routes_changed(&r); // same event again: nothing new happens
        assert_eq!(
            t.runner.lines(),
            vec!["ip route replace 192.168.50.0/24 dev mesh0"]
        );
        os.on_routes_changed(&[entry("10.9.0.0", 16, "c")]);
        assert_eq!(
            t.routes.lock().unwrap().iter().cloned().collect::<Vec<_>>(),
            vec!["10.9.0.0/16 dev mesh0"]
        );
        os.on_routes_changed(&[]);
        assert!(t.routes.lock().unwrap().is_empty());
        assert_eq!(os.installed(), Installed::default());
    }

    #[test]
    fn os_routes_refuse_a_default_route_from_a_peer() {
        let (os, t) = table();
        os.on_routes_changed(&[entry("0.0.0.0", 0, "evil"), entry("10.9.0.0", 16, "c")]);
        assert_eq!(
            t.runner.lines(),
            vec!["ip route replace 10.9.0.0/16 dev mesh0"]
        );
    }

    #[test]
    fn os_routes_exit_lifecycle() {
        let (os, t) = table();
        os.on_endpoints_changed(&[ip("203.0.113.1")]);
        assert!(t.runner.lines().is_empty(), "no exit yet, no bypass yet");
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(
            t.routes.lock().unwrap().iter().cloned().collect::<Vec<_>>(),
            vec![
                "0.0.0.0/1 dev mesh0",
                "128.0.0.0/1 dev mesh0",
                "203.0.113.1/32 via 192.168.1.1 dev eth0",
            ]
        );
        // the bypass is first in the command order
        let lines = t.runner.lines();
        let bypass = lines
            .iter()
            .position(|l| l.contains("203.0.113.1"))
            .unwrap();
        let half = lines.iter().position(|l| l.contains("0.0.0.0/1")).unwrap();
        assert!(bypass < half, "{lines:?}");
        // a new proven endpoint while the exit is up; one inside the LAN is not routed
        os.on_endpoints_changed(&[ip("203.0.113.1"), ip("198.51.100.7"), ip("192.168.1.9")]);
        let set = t.routes.lock().unwrap().clone();
        assert!(set.contains("198.51.100.7/32 via 192.168.1.1 dev eth0"));
        assert!(!set.iter().any(|r| r.starts_with("192.168.1.9")));
        // exit off
        t.runner.clear();
        os.on_exit_changed(None);
        assert!(t.routes.lock().unwrap().is_empty());
        let lines = t.runner.lines();
        assert!(
            lines.iter().take(3).any(|l| l.contains("0.0.0.0/1")),
            "{lines:?}"
        );
        assert_eq!(os.installed(), Installed::default());
    }

    #[test]
    fn os_routes_without_a_gateway_never_enable_the_exit() {
        let (os, t) = table();
        *t.default.lock().unwrap() = String::new();
        os.on_endpoints_changed(&[ip("203.0.113.1")]);
        os.on_exit_changed(Some(&exit_info()));
        assert!(t.routes.lock().unwrap().is_empty());
        assert!(!os.installed().exit);
        // the gateway comes back: the next refresh enables it
        *t.default.lock().unwrap() = "default via 10.0.0.1 dev eth1\n".to_owned();
        os.refresh(&[(ip("10.0.0.0"), 24)]);
        assert!(os.installed().exit);
        assert!(t
            .routes
            .lock()
            .unwrap()
            .contains("203.0.113.1/32 via 10.0.0.1 dev eth1"));
    }

    #[test]
    fn os_routes_follow_a_gateway_change_on_refresh() {
        let (os, t) = table();
        os.on_endpoints_changed(&[ip("203.0.113.1")]);
        os.on_exit_changed(Some(&exit_info()));
        *t.default.lock().unwrap() = "default via 10.0.0.1 dev wlan0 metric 600\n".to_owned();
        t.runner.clear();
        os.refresh(&[(ip("10.0.0.0"), 24)]);
        assert_eq!(
            t.runner.lines().last().unwrap(),
            "ip route replace 203.0.113.1/32 via 10.0.0.1 dev wlan0"
        );
        assert_eq!(
            os.installed().bypass[&ip("203.0.113.1")],
            gw("10.0.0.1", "wlan0")
        );
        // unchanged gateway: a refresh runs nothing but the lookup
        t.runner.clear();
        os.refresh(&[(ip("10.0.0.0"), 24)]);
        assert_eq!(t.runner.lines(), vec!["ip -4 route show default"]);
    }

    #[test]
    fn os_routes_drop_a_bypass_that_became_local() {
        let (os, t) = table();
        os.on_endpoints_changed(&[ip("203.0.113.1")]);
        os.on_exit_changed(Some(&exit_info()));
        assert!(os.installed().bypass.contains_key(&ip("203.0.113.1")));
        // we moved onto the lighthouse's network
        os.refresh(&[(ip("203.0.113.0"), 24)]);
        assert!(os.installed().bypass.is_empty());
        assert!(!t.routes.lock().unwrap().iter().any(|r| r.contains("/32")));
        assert!(os.installed().exit);
    }

    #[test]
    fn os_routes_retry_a_failed_install() {
        let (os, t) = table();
        t.runner.script(
            "ip route replace",
            Output::failure("RTNETLINK answers: Network is unreachable"),
        );
        os.on_routes_changed(&[entry("192.168.50.0", 24, "c")]);
        assert!(os.installed().subnets.is_empty());
        os.refresh(&[(ip("192.168.1.0"), 24)]);
        assert_eq!(os.installed().subnets.len(), 1);
    }

    #[test]
    fn os_routes_cleanup_removes_everything_and_ignores_later_events() {
        let (os, t) = table();
        os.on_routes_changed(&[entry("192.168.50.0", 24, "c")]);
        os.on_endpoints_changed(&[ip("203.0.113.1")]);
        os.on_exit_changed(Some(&exit_info()));
        assert_eq!(t.routes.lock().unwrap().len(), 4);
        os.cleanup();
        assert!(t.routes.lock().unwrap().is_empty());
        assert_eq!(os.installed(), Installed::default());
        t.runner.clear();
        os.on_routes_changed(&[entry("10.9.0.0", 16, "c")]);
        os.on_exit_changed(Some(&exit_info()));
        os.cleanup();
        assert!(t.runner.lines().is_empty());
    }

    #[test]
    fn macos_add_falls_back_to_change_when_the_route_exists() {
        let runner = Arc::new(FakeRunner::new());
        runner.script(
            "route -n add",
            Output::failure("route: writing to routing socket: File exists"),
        );
        let net = MacNet {
            runner: runner.clone(),
            mesh_if: "utun4".into(),
        };
        net.add(&mesh("192.168.50.0", 24)).unwrap();
        assert_eq!(
            runner.lines(),
            vec![
                "route -n add -net 192.168.50.0/24 -interface utun4",
                "route -n change -net 192.168.50.0/24 -interface utun4",
            ]
        );
        runner.script("route -n add", Output::failure("route: bad address: x"));
        assert!(net.add(&mesh("10.0.0.0", 8)).is_err());
    }

    #[test]
    fn macos_default_gateway_reads_route_get() {
        let runner = Arc::new(FakeRunner::new());
        runner.script(
            "route -n get default",
            Output::success("    gateway: 192.168.64.1\n  interface: en0\n"),
        );
        let net = MacNet {
            runner: runner.clone(),
            mesh_if: "utun4".into(),
        };
        assert_eq!(
            net.default_gateway().unwrap(),
            Some(gw("192.168.64.1", "en0"))
        );
        // no default route: `route` exits 1 and says so on stderr
        runner.script(
            "route -n get default",
            Output::failure("route: writing to routing socket: not in table"),
        );
        assert_eq!(net.default_gateway().unwrap(), None);
    }
}
