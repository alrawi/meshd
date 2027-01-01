//! `meshd up` and `meshd lighthouse run`: wiring the pieces together and
//! shutting them down cleanly.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::Cert;
use crate::config::{self, NodeFiles};
use crate::device::Device;
use crate::error::{Error, Result};
use crate::fsutil::{prepare_runtime_dir, try_lock_exclusive, FileLock};
use crate::lighthouse::{self, LighthouseOpts};
use crate::node::{
    bind_node_socket, initial_lighthouse, Bound, Hooks as _, Node, NodeOpts, SocketOpts,
};
use crate::platform::cmd::{self, Phase, Runner, SystemRunner};
use crate::platform::devsel;
use crate::platform::guard::{self, Guard, Protected};
use crate::platform::hosts;
use crate::platform::iface::{configure_interface, configure_ipv6, mesh_mtu};
use crate::platform::ifaddrs::{list_interfaces, list_ipv6};
use crate::platform::loopback::SelfLoop;
use crate::platform::marks;
use crate::platform::nat::{
    release_saved_pf, remove_stale_firewall, restore_saved_forwarding, restore_saved_ipv6,
    Forwarding, Os, LINUX_IPV6_CONF, LINUX_IP_FORWARD,
};
use crate::platform::net::Gateway;
use crate::platform::net::{default_network, local_nets, network_of, LocalNets};
use crate::platform::routes::{ExitConfig, LinuxNet, MacNet, OsRoutes, RouteNet};
use crate::platform::routewatch::RouteWatch;
use crate::platform::signals::Shutdown;
use crate::platform::state::{
    quarantine, Changes, StateFile, StatusBoard, LOCK_FILE, STATE_FILE, STATUS_FILE,
};
use crate::platform::sys;
use crate::platform::teardown::Teardown;
use crate::routing::{mesh6_addr, mesh6_prefix};

/// Does this certificate make the node a router (and not `forward = false`)?
pub fn should_forward(cert: &Cert, forward: Option<bool>) -> bool {
    forward.unwrap_or(cert.exit || !cert.routes.is_empty())
}

pub fn os_net(
    os: Os,
    runner: Arc<dyn Runner>,
    config: &config::Config,
    mesh_if: &str,
    state: Arc<StateFile>,
) -> Arc<dyn RouteNet> {
    match os {
        Os::Linux => Arc::new(LinuxNet::new(
            runner,
            mesh_if,
            config.route_table,
            config.fwmark,
            config.rule_priority,
            state,
        )),
        Os::MacOs => Arc::new(MacNet::new(runner, mesh_if, state)),
    }
}

/// Sets [`Phase::Stop`] when dropped.
struct StopPhase;

impl Drop for StopPhase {
    fn drop(&mut self) {
        cmd::set_phase(Phase::Stop);
    }
}

/// Put the routes right. What meshd just changed itself is not news, or a
/// repair would call for the next one; another may have changed something
/// meanwhile, so one more look follows, and no third.
fn refresh_and_look(
    refresh: impl FnOnce(),
    changed: impl FnOnce() -> bool,
    looks: &mut SecondLook,
    second: bool,
    now: Instant,
) {
    refresh();
    if changed() && !second {
        looks.ask(now);
    }
}

/// One more look at the routes, 2 s after a refresh during which the routing
/// table changed. That look calls for no third one.
#[derive(Default)]
struct SecondLook(Option<Instant>);

impl SecondLook {
    fn ask(&mut self, now: Instant) {
        self.0 = Some(now + Duration::from_secs(2));
    }

    /// Is it time? Then it is taken.
    fn due(&mut self, now: Instant) -> bool {
        let due = self.0.is_some_and(|t| now >= t);
        if due {
            self.0 = None;
        }
        due
    }
}

fn enumerate(mesh_if: &str) -> Result<LocalNets> {
    let all = list_interfaces()?;
    Ok(local_nets(&all, mesh_if))
}

/// The names a veth pair of an earlier run may have.
fn old_names<'a>(config: &'a config::Config, prev: Option<&'a Changes>) -> Vec<&'a str> {
    let mut names = vec![config.interface.as_str()];
    if let Some(p) = prev {
        for n in [p.veth.as_deref(), Some(p.interface.as_str())]
            .into_iter()
            .flatten()
        {
            if !n.is_empty() && !names.contains(&n) {
                names.push(n);
            }
        }
    }
    names
}

/// Remove what a killed `meshd up` or probe left (for `uninstall`): routes,
/// rules (the refusal of IPv6 among them, which stays until then), a router's
/// forwarding and firewall, veth pairs and the names in `/etc/hosts`.
/// Nothing is touched while a meshd runs with this node's runtime directory.
pub fn remove_leftovers(dir: &Path) -> Result<()> {
    remove_leftovers_with(dir, Os::current(), Arc::new(SystemRunner))
}

fn remove_leftovers_with(dir: &Path, os: Os, shared: Arc<dyn Runner>) -> Result<()> {
    let runner = &*shared;
    #[cfg(target_os = "linux")]
    crate::platform::veth::remove_dead_probes(runner);
    let path = config::config_path(dir);
    if !path.exists() {
        return Ok(());
    }
    let config = config::Config::load(&path)?;
    let runtime_dir = &config.runtime_dir;
    let _lock = if runtime_dir.exists() {
        Some(acquire_lock(runtime_dir)?)
    } else {
        None
    };
    // the .mesh names of a meshd that was killed
    let tag = hosts_tag(&config, os);
    drop(hosts::Keeper::new(Path::new(hosts::HOSTS), &tag, true));
    // an unusable state file only means that there are no older names
    let prev = StateFile::read(&runtime_dir.join(STATE_FILE)).unwrap_or(None);
    remove_stale_routes(os, shared.clone(), &config, prev.as_ref());
    // a killed run's forwarding, firewall and settings, as the next start
    // would undo them: after an uninstall there is none
    if let Some(p) = &prev {
        recover(runner, os, p);
    }
    if os != Os::Linux {
        return Ok(());
    }
    guard::remove_stale_guard(runner, &config.interface);
    if let Some(p) = &prev {
        if !p.interface.is_empty() && p.interface != config.interface {
            guard::remove_stale_guard(runner, &p.interface);
        }
    }
    #[cfg(target_os = "linux")]
    let owner = crate::platform::veth::owner_of(runtime_dir);
    #[cfg(not(target_os = "linux"))]
    let owner = String::new();
    devsel::remove_stale(runner, os, &owner, &old_names(&config, prev.as_ref()));
    Ok(())
}

/// The routes and rules of a dead run, as the next start would remove them.
/// The state file is left as it is.
fn remove_stale_routes(
    os: Os,
    runner: Arc<dyn Runner>,
    config: &config::Config,
    prev: Option<&Changes>,
) {
    let state = Arc::new(StateFile::memory());
    os_net(os, runner, config, &config.interface, state).remove_stale(prev);
}

/// What tells the block of this meshd in `/etc/hosts` from another's: the
/// interface name, which each has its own of on Linux; macOS names the
/// interface as it likes, so there the runtime directory.
fn hosts_tag(config: &config::Config, os: Os) -> String {
    match os {
        Os::MacOs => config.runtime_dir.display().to_string(),
        _ => config.interface.clone(),
    }
}

/// Take the instance lock of this runtime directory, or say who has it. The
/// lock is released by the kernel when the process ends, however it ends.
fn acquire_lock(runtime_dir: &Path) -> Result<FileLock> {
    // the state file in it is acted on as root at the next start
    prepare_runtime_dir(runtime_dir, sys::euid(), STATE_FILE).map_err(|e| {
        Error::state(format!(
            "the runtime directory {} cannot be used: {e}",
            runtime_dir.display()
        ))
    })?;
    let path = runtime_dir.join(LOCK_FILE);
    match try_lock_exclusive(&path)? {
        Some(l) => {
            let _ = std::fs::write(&path, format!("{}\n", std::process::id()));
            Ok(l)
        }
        None => {
            let pid = std::fs::read_to_string(&path).unwrap_or_default();
            Err(Error::state(format!(
                "another meshd is already running with the runtime directory {} (pid {}); \
                 two instances would delete each other's rules. Stop it first. To run two \
                 meshd on one host, give each its own `runtime_dir`, `interface`, `route_table`, \
                 `fwmark` and `rule_priority` (and its own node directory)",
                runtime_dir.display(),
                pid.trim()
            )))
        }
    }
}

/// Undo what a run that ended without cleaning up left behind, from the
/// state file it wrote *before* each change. Best effort; every step is
/// idempotent.
fn recover(runner: &dyn Runner, os: Os, prev: &Changes) {
    crate::errln!(
        "meshd: a previous run (pid {}) ended without cleaning up; restoring from its state file",
        prev.pid
    );
    restore_saved_forwarding(runner, os, Path::new(LINUX_IP_FORWARD), prev);
    if os == Os::Linux {
        restore_saved_ipv6(Path::new(LINUX_IPV6_CONF), prev);
    }
    if os == Os::Linux {
        marks::recover(runner, Path::new("/proc"), prev, &prev.interface);
        if prev.guard && !prev.interface.is_empty() {
            guard::remove_stale_guard(runner, &prev.interface);
        }
    }
    if os == Os::MacOs {
        release_saved_pf(runner, prev);
    }
    let firewall = prev.nft_table
        || prev.iptables
        || prev.nft_table6
        || prev.ip6tables
        || prev.iptables_marks
        || prev.nft_marks
        || prev.pf_anchor;
    if firewall && !prev.interface.is_empty() {
        remove_stale_firewall(runner, os, &prev.interface);
    }
}

/// The state file could not be used: remove what is recognisably this
/// instance's (named after its interface), best effort.
fn recover_unidentified(runner: &dyn Runner, os: Os, ifname: &str) {
    if os == Os::Linux {
        marks::remove_stale_marks(runner, ifname);
        guard::remove_stale_guard(runner, ifname);
    }
    remove_stale_firewall(runner, os, ifname);
}

/// Timers of the TCP fallback that tests shorten (`meshd up`'s hidden
/// `--tcp-fallback-secs`, `--tcp-reprobe-secs` and `--tcp-reprobe-cap-secs`).
type TcpTiming = (Option<Duration>, Option<Duration>, Option<Duration>);
static TCP_TIMING: std::sync::OnceLock<TcpTiming> = std::sync::OnceLock::new();

/// Set once, before [`run_up`]: how long without a lighthouse session before
/// TCP is brought up, how often UDP is tried again while on TCP, and the
/// longest that interval grows to after failed returns.
pub fn set_tcp_timing(
    fallback_after: Option<Duration>,
    reprobe_every: Option<Duration>,
    reprobe_cap: Option<Duration>,
) {
    let _ = TCP_TIMING.set((fallback_after, reprobe_every, reprobe_cap));
}

/// Bring the mesh up and run until SIGINT/SIGTERM. Requires root.
pub fn run_up(
    dir: &Path,
    exit_node: Option<String>,
    relay_only: bool,
    stealth: bool,
) -> Result<()> {
    // First of all: a signal during startup is then honoured at the first
    // check, instead of killing us half-configured.
    let shutdown = Shutdown::install()?;
    cmd::set_phase(Phase::Start);
    if !sys::is_root() {
        return Err(Error::state(
            "`meshd up` must run as root (it creates a network interface and changes routes); \
             try `sudo meshd up`",
        ));
    }
    let mut files = config::load_node(dir)?;
    if exit_node.is_some() {
        files.config.exit_node = exit_node;
    }
    if relay_only {
        files.config.relay_only = true;
    }
    if stealth {
        files.config.stealth = true;
    }
    files.config.validate()?;
    if files.config.exit_strict {
        if Os::current() == Os::MacOs {
            return Err(Error::state(
                "exit_strict is not supported on macOS yet (there is no way to block traffic \
                 without policy routing); remove it from config.toml",
            ));
        }
        if files.config.exit_node.is_none() {
            return Err(Error::state(
                "exit_strict needs an exit node: set exit_node in config.toml or pass --exit-node",
            ));
        }
    }
    run_node(dir, files, &shutdown, Arc::new(SystemRunner), Os::current())
}

/// The interface index to be bound to, after looking at the default route
/// again. One that could not be read changes nothing: unbinding takes the
/// exit route out, and `netstat` failing once says nothing about the network.
fn followed_if_index(
    read: Result<Option<Gateway>>,
    index: impl Fn(&str) -> Option<u32>,
    bound: Option<u32>,
) -> Option<u32> {
    match read {
        Ok(gw) => gw.and_then(|g| index(&g.iface)),
        Err(e) => {
            crate::errln!("meshd: cannot read the default gateway: {e}");
            bound
        }
    }
}

/// What IPv6 sockets are bound to: the interface of IPv6's default route,
/// else the one IPv4 uses. A table that could not be read changes nothing.
fn followed_if_index6(
    net: &dyn RouteNet,
    index: impl Fn(&str) -> Option<u32>,
    v4: Option<u32>,
    bound: Option<u32>,
) -> Option<u32> {
    let primary = net.default_gateway().ok().flatten().map(|g| g.iface);
    match net.ipv6_interface(primary.as_deref()) {
        Ok(i) => i.and_then(|i| index(&i)).or(v4),
        Err(_) => bound,
    }
}

/// The interface index of the default route (macOS binds the socket to it).
fn default_if_index(net: &dyn RouteNet) -> Option<u32> {
    net.default_gateway()
        .ok()
        .flatten()
        .and_then(|g| sys::if_index(&g.iface))
}

fn run_node(
    dir: &Path,
    files: NodeFiles,
    shutdown: &Shutdown,
    runner: Arc<dyn Runner>,
    os: Os,
) -> Result<()> {
    let NodeFiles {
        config,
        cert,
        key,
        secrets,
    } = files;
    let runtime_dir: PathBuf = config.runtime_dir.clone();
    // One instance per runtime directory: a second one would remove the
    // first one's rules as "stale".
    let _lock = acquire_lock(&runtime_dir)?;
    let state_path = runtime_dir.join(STATE_FILE);
    let status_path = runtime_dir.join(STATUS_FILE);
    // A state file that cannot be used is kept (as `state.corrupt`), never
    // overwritten; what is recognisably ours is cleaned up below.
    let (prev, unusable) = match StateFile::read(&state_path) {
        Ok(p) => (p, false),
        Err(e) => {
            crate::errln!("meshd: WARNING: the state file of an earlier run is unusable: {e}");
            match quarantine(&state_path) {
                Ok(to) => crate::errln!(
                    "meshd: kept it as {}. meshd cannot tell what that run changed, so it \
                     removes what it can recognise as its own (its nft tables, tagged iptables \
                     rules and policy rules) and cannot put sysctl values back: if the earlier \
                     run was a router or an exit client, check {} yourself{}",
                    to.display(),
                    if os == Os::MacOs {
                        "net.inet.ip.forwarding"
                    } else {
                        "net.ipv4.ip_forward and net.ipv4.conf.all.src_valid_mark"
                    },
                    if os == Os::MacOs {
                        ". It may also have left a default route scoped to one interface \
                         (`netstat -rn -f inet` shows it as `default` with the flags `I` and \
                         `1`): remove it with `sudo route -n delete -ifscope <interface> -net \
                         default`"
                    } else {
                        ""
                    }
                ),
                Err(e2) => {
                    return Err(Error::state(format!(
                        "the state file {} is unusable and cannot be moved away ({e2}); remove \
                         it by hand after checking what an earlier meshd left behind",
                        state_path.display()
                    )))
                }
            }
            (None, true)
        }
    };
    // a status file that is still here is from a run that is gone
    let _ = std::fs::remove_file(&status_path);
    // A veth pair outlives its process: one a dead run of ours left goes
    // first, or its name would be in the way of either kind of device.
    #[cfg(target_os = "linux")]
    let owner = crate::platform::veth::owner_of(&runtime_dir);
    #[cfg(not(target_os = "linux"))]
    let owner = String::new();
    devsel::remove_stale(&*runner, os, &owner, &old_names(&config, prev.as_ref()));
    // Dropped last: closing the descriptor removes the Linux TUN, and a veth
    // pair is deleted (also by the teardown step below).
    // A pair is recorded before it is made, so that it is found again even if
    // `interface` changes after this run is killed.
    let record_veth = || {
        let file = match &prev {
            Some(p) => StateFile::resume(state_path.clone(), p.clone()),
            None => StateFile::new(state_path.clone(), &config.interface),
        };
        file.update(|c| c.veth = Some(config.interface.clone()))
    };
    let opened = devsel::open(
        config.device,
        os,
        &config.interface,
        &owner,
        runner.clone(),
        &record_veth,
    )
    .inspect_err(|_| {
        if prev.is_none() {
            let _ = std::fs::remove_file(&state_path);
        }
    })?;
    let ifname = opened.name.clone();
    let dev = opened.device.clone();
    if let Some(why) = &opened.why {
        crate::errln!(
            "meshd: there is no TUN here ({why}); using a veth pair for {ifname} instead"
        );
    }
    // Cleanup steps registered below run in reverse order, on success, on a
    // startup error and on a panic alike.
    let mut td = Teardown::new();
    // (dropped before `td`: an error on the way up tears down as a stop does)
    let _stopping = StopPhase;

    let saved = Arc::new(StateFile::new(state_path.clone(), &ifname));
    let board = Arc::new(StatusBoard::new());
    let net = os_net(os, runner.clone(), &config, &ifname, saved.clone());
    // forgets the state file once everything registered after it is undone,
    // unless a cleanup step failed (then the next start finishes the job).
    // With the file of a dead run still to be handled, only after that.
    let s = saved.clone();
    let forget = move || {
        s.finish();
    };
    let forget = if prev.is_none() {
        td.push("state file", forget);
        None
    } else {
        Some(forget)
    };
    // With an address to fall back on, the lighthouse is looked up while a
    // killed run's rules are all still in: the lookup can take seconds, and
    // between removing them and putting ours in neither `exit_strict` nor the
    // members' addresses may be open.
    let resolve = || initial_lighthouse(dir, &config.lighthouse, Duration::from_secs(5));
    let early = config::load_last_lighthouse(dir, &config.lighthouse).and_then(|_| resolve());
    if let Some(prev) = &prev {
        recover(&*runner, os, prev);
    }
    if unusable {
        recover_unidentified(&*runner, os, &ifname);
    }
    if config.exit_strict && config.exit_node.is_some() {
        net.hold_strict();
    }
    net.remove_stale(prev.as_ref());
    // another rule at one of our priorities: not ours to remove, so not ours
    // to run beside
    net.preflight()?;
    // everything it listed is handled; from here the new run's own file (which
    // replaces the old one in one step when there is a pair to remember)
    if opened.kind() == "veth" {
        saved.update(|c| c.veth = Some(ifname.clone()))?;
    } else if prev.is_some() {
        // unless it already is the new run's, with a route that could not be
        // removed carried over
        let now = saved.snapshot();
        if now.mac_scoped_if.is_none() && !now.mac_block6 {
            let _ = std::fs::remove_file(&state_path);
        }
    }
    if let Some(forget) = forget {
        td.push("state file", forget);
    }
    if let Some(remove) = opened.remover() {
        let s = saved.clone();
        td.push("veth pair", move || {
            if !remove() {
                s.mark_dirty();
            }
        });
    }
    if os == Os::MacOs {
        let ip = cert.ip.to_string();
        saved.update(|c| c.interface_ip = Some(ip.clone()))?;
    }

    let cert_ca = config.ca_pub()?;
    let mesh_net = (network_of(cert.ip, cert.prefix), cert.prefix);
    // nothing reaches the mesh address but through the mesh: in before the
    // address is, out after it is gone
    let guard = if os == Os::Linux {
        let v6 = sys::has_ipv6().then(|| {
            let prefix = mesh6_prefix(&cert_ca);
            let mut net = [0u8; 16];
            net[..6].copy_from_slice(&prefix);
            (mesh6_addr(prefix, cert.ip), std::net::Ipv6Addr::from(net))
        });
        let protect = Protected {
            ip: cert.ip,
            net: mesh_net,
            v6,
        };
        let mut guard = Guard::new(
            runner.clone(),
            &ifname,
            protect,
            saved.clone(),
            board.clone(),
        );
        guard.veth_owner = (opened.kind() == "veth").then(|| owner.clone());
        let guard = Arc::new(guard);
        let (g, s) = (guard.clone(), saved.clone());
        td.push("inbound guard", move || {
            if !g.remove() {
                s.mark_dirty();
            }
        });
        guard.sync();
        // (steps run last first: the address goes, then the rules)
        let (r, dev) = (runner.clone(), ifname.clone());
        td.push("mesh address", move || {
            let _ = r.run(&cmd::Cmd::new("ip", &["addr", "flush", "dev", &dev]));
        });
        Some(guard)
    } else {
        None
    };

    configure_interface(
        &*runner,
        os,
        &ifname,
        cert.ip,
        cert.prefix,
        mesh_mtu(config.repair),
        opened.kind() == "veth",
    )?;
    // IPv6 inside the mesh, where the machine does IPv6. A veth pair carries
    // IPv4 alone.
    let ipv6_inner = config.ipv6 && opened.kind() != "veth" && sys::has_ipv6() && {
        let ip = mesh6_addr(mesh6_prefix(&config.ca_pub()?), cert.ip);
        configure_ipv6(&*runner, os, &ifname, ip)
            .map_err(|e| crate::errln!("meshd: no IPv6 inside the mesh: {e}"))
            .is_ok()
    };
    let mut local = enumerate(&ifname)?;
    let routes = OsRoutes::new(
        net.clone(),
        ExitConfig {
            configured: config.exit_node.clone(),
            strict: config.exit_strict,
            needs_bound: os == Os::MacOs,
        },
        board.clone(),
    );
    let (r, s) = (routes.clone(), saved.clone());
    td.push("routes", move || {
        if !r.cleanup() {
            s.mark_dirty();
        }
    });

    let mut forwarding = None;
    if should_forward(&cert, config.forward) {
        let fw = Arc::new(Forwarding::start(
            runner.clone(),
            os,
            &ifname,
            mesh_net,
            &*net,
            saved.clone(),
            board.clone(),
        )?);
        let f = fw.clone();
        td.push("forwarding", move || f.stop());
        forwarding = Some(fw);
    }
    if let Some(fw) = &forwarding {
        fw.nat_behind(&cert.routes, &*net);
    }
    // A second signal while one of the steps above hangs: do what can be
    // done, without waiting for any lock the hung thread may hold. The
    // routes go first (a stranded machine is worse than a stray firewall).
    {
        let r = routes.clone();
        let f = forwarding.clone();
        let remove = opened.remover();
        let g = guard.clone();
        shutdown.on_force(move || {
            cmd::set_phase(Phase::Stop);
            r.cleanup_forced();
            if let Some(f) = &f {
                f.stop_forced();
            }
            if let Some(g) = &g {
                g.remove_forced();
            }
            if let Some(remove) = &remove {
                remove();
            }
        });
    }

    // macOS routes our own mesh address into the interface; Linux does not
    let device: Arc<dyn Device> = if os == Os::MacOs {
        Arc::new(SelfLoop::new(dev.clone(), cert.ip))
    } else {
        dev.clone()
    };
    // Bind the UDP socket before any route is installed: a route that
    // exists while the socket is not yet kept off the tunnel would carry
    // meshd's own packets into it.
    let bound_if = if os == Os::MacOs {
        default_if_index(&*net)
    } else {
        None
    };
    let mut bound = Bound {
        v4: bound_if,
        v6: (os == Os::MacOs)
            .then(|| followed_if_index6(&*net, sys::if_index, bound_if, bound_if))
            .flatten(),
    };
    let socket_opts = SocketOpts {
        fwmark: (os == Os::Linux).then_some(config.fwmark),
        bound,
    };
    let sock = bind_node_socket(dir, config.listen_port, socket_opts)
        .map_err(|e| Error::state(format!("cannot bind the UDP socket: {e}")))?;
    let port = sock.local_addr()?.port();
    net.set_socket_port(port);
    // The lighthouse's address, before any route can keep the resolver from
    // answering (its server may only be reachable through the tunnel).
    let lighthouse_hint = early.or_else(resolve);
    let mut opts = NodeOpts::new(
        dir.to_path_buf(),
        config.clone(),
        cert.clone(),
        key,
        secrets,
        device,
    );
    if let Some((fallback, reprobe, cap)) = TCP_TIMING.get() {
        if let Some(d) = fallback {
            opts.timing.tcp_fallback_after = *d;
        }
        if let Some(d) = reprobe {
            opts.timing.tcp_reprobe_every = *d;
        }
        if let Some(d) = cap {
            opts.timing.tcp_reprobe_cap = *d;
        }
    }
    opts.hooks = routes.clone();
    opts.local_ips = local.ips.clone();
    // (without them the lighthouse still has the address it sees)
    let mut local6 = list_ipv6(&ifname).unwrap_or_default();
    opts.local_ips6 = local6.clone();
    opts.ipv6_inner = ipv6_inner;
    opts.local_subnets = local.subnets.clone();
    let network_of_route = |local: &LocalNets| {
        let gateway = net.default_gateway().ok().flatten()?;
        Some(default_network(&gateway, &local.subnets))
    };
    opts.network = config.stealth.then(|| network_of_route(&local)).flatten();
    opts.socket = socket_opts;
    opts.bound_socket = Some(sock);
    opts.lighthouse_hint = lighthouse_hint;
    // what the configuration asks for before any peer is known (the mesh
    // network route on macOS, the blackhole of `exit_strict`)
    routes.add_base_route(mesh_net);
    if ipv6_inner {
        let mut net6 = [0u8; 16];
        net6[..6].copy_from_slice(&mesh6_prefix(&cert_ca));
        routes.add_base_route6(net6.into());
    }
    if os == Os::MacOs {
        routes.set_bound(bound_if.is_some());
    }
    if let Some(g) = &guard {
        let g = g.clone();
        routes.also_on_members(Box::new(move |members| g.set_members(members)));
    }
    routes.start()?;
    board.set("device", opened.status_lines());
    let lighthouse_addr = opts.config.lighthouse.clone();
    let handle = Node::start(opts)?;
    if let (Os::MacOs, Some(port)) = (os, handle.local_port6()) {
        // (its UDP is not what the exit node's rules are for)
        net.set_socket_port(port);
    }
    // the computers that are remembered, before the engine has said anything
    routes.on_members_changed(&handle.members());
    // an exit node with IPv6 of its own carries that too (Linux)
    if let Some(fw) = &forwarding {
        if cert.exit && ipv6_inner && os == Os::Linux {
            fw.carry_ipv6(mesh6_prefix(&config.ca_pub()?), LINUX_IPV6_CONF.into());
            handle.set_carries6(fw.carries_ipv6());
        }
    }
    // `NAME.mesh` in /etc/hosts; a block left by a killed meshd is replaced
    let mut names = handle.names();
    let tag = hosts_tag(&config, os);
    let mut names_file = hosts::Keeper::new(Path::new(hosts::HOSTS), &tag, config.hosts);
    names_file.keep(&names);
    let mut names_looked = Instant::now();
    crate::errln!(
        "meshd: {} is up as {}/{} on {} (lighthouse {}, listening on UDP port {}){}",
        cert.name,
        cert.ip,
        cert.prefix,
        ifname,
        lighthouse_addr,
        handle.local_addr().port(),
        if forwarding.is_some() {
            "; forwarding enabled"
        } else {
            ""
        }
    );

    let every = Duration::from_secs(config.refresh_secs);
    let mut next = Instant::now() + every;
    let mut last_rebind = Instant::now();
    // macOS tells of changed routes; another VPN switched on or off moves or
    // removes them without any address changing
    let mut route_watch = (os == Os::MacOs).then(RouteWatch::open).flatten();
    let mut routes_moved = false;
    let mut last_moved = Instant::now();
    let mut looks = SecondLook::default();
    let mut fatal: Option<String> = None;
    cmd::set_phase(Phase::Run);
    while !shutdown.sleep(Duration::from_millis(250)) {
        net.tick();
        if let Some(e) = handle.fatal_error() {
            crate::errln!(
                "meshd: fatal: {e}; shutting down (a service manager will restart meshd)"
            );
            fatal = Some(e);
            break;
        }
        board.set("device", opened.status_lines());
        let second = looks.due(Instant::now());
        let mut due = Instant::now() >= next || second;
        // macOS: the socket is bound to one interface; a failing send
        // usually means the default route moved
        // (and the routes may have asked to be looked at again)
        if os == Os::MacOs
            && last_rebind.elapsed() >= Duration::from_secs(1)
            && (handle.take_network_error() || routes.retry_soon())
        {
            last_rebind = Instant::now();
            due = true;
        }
        routes_moved |= route_watch.as_mut().is_some_and(RouteWatch::changed);
        // (in a fight over a route only the regular refresh repairs)
        routes_moved &= !routes.contested();
        // (at most once in 2 s: the other program may still be at work)
        if routes_moved && last_moved.elapsed() >= Duration::from_secs(2) {
            routes_moved = false;
            last_moved = Instant::now();
            due = true;
        }
        // The addresses are cheap to list, so that is done on every tick: a
        // change is reported at once, not at the next refresh.
        match enumerate(&ifname) {
            Ok(now) => {
                if now != local {
                    crate::errln!(
                        "meshd: network change: addresses {:?}, subnets {:?}",
                        now.ips,
                        now.subnets
                    );
                    handle.set_local(&now.ips, &now.subnets);
                    local = now;
                    routes.forget_failures();
                    // the new network needs its routes and rules now
                    due = true;
                }
            }
            // said at the refresh pace only, not on every tick
            Err(e) if due => crate::errln!("meshd: cannot list network interfaces: {e}"),
            Err(_) => {}
        }
        // IPv6 addresses are only for the others to try: no route or rule
        // here depends on them
        if let Ok(now) = list_ipv6(&ifname) {
            if now != local6 {
                handle.set_local6(&now);
                local6 = now;
            }
        }
        // a name learned (or revoked) goes in at once; the file itself is
        // looked at with every refresh, as other programs rewrite it
        if due || names_looked.elapsed() >= Duration::from_secs(1) {
            names_looked = Instant::now();
            // a new bridge or default route, at once
            if let Some(g) = &guard {
                g.sync();
            }
            let now = handle.names();
            if due || now != names {
                names = now;
                names_file.keep(&names);
            }
        }
        if !due {
            continue;
        }
        next = Instant::now() + every;
        if let Some(network) = config.stealth.then(|| network_of_route(&local)).flatten() {
            handle.set_network(&network);
        }
        // macOS: follow the default interface. The exit route goes out
        // *before* the socket is unbound and comes back only after it is
        // bound again.
        if os == Os::MacOs {
            let v4 = followed_if_index(net.default_gateway(), sys::if_index, bound.v4);
            let now = Bound {
                v4,
                v6: followed_if_index6(&*net, sys::if_index, v4, bound.v6),
            };
            if now != bound {
                if now.v4.is_none() {
                    routes.set_bound(false);
                }
                match handle.bind_interfaces(now) {
                    Ok(()) => {
                        crate::errln!(
                            "meshd: now sending through interface index {:?} (IPv6: {:?})",
                            now.v4,
                            now.v6
                        );
                        bound = now;
                    }
                    Err(e) => crate::errln!("meshd: cannot bind to interface {:?}: {e}", now.v4),
                }
            }
            routes.set_bound(bound.v4.is_some());
        }
        // re-assert rules and routes, whatever the interfaces did
        refresh_and_look(
            || routes.refresh(),
            || route_watch.as_mut().is_some_and(RouteWatch::changed),
            &mut looks,
            second,
            Instant::now(),
        );
        if let Some(g) = &guard {
            g.refresh();
        }
        if let Some(fw) = &forwarding {
            fw.refresh(&*net);
            handle.set_carries6(fw.carries_ipv6());
        }
    }

    crate::errln!("meshd: shutting down");
    cmd::set_phase(Phase::Stop);
    drop(names_file);
    // engine first (so no hook can run again), then (in this order) NAT and
    // forwarding, the routes and rules, and the state file; the interface
    // itself goes last
    handle.shutdown();
    let _ = std::fs::remove_file(&status_path);
    td.run();
    drop(dev);
    drop(opened);
    match fatal {
        None => {
            crate::errln!("meshd: stopped");
            Ok(())
        }
        Some(e) => Err(Error::state(format!("stopped after a fatal error: {e}"))),
    }
}

/// `meshd lighthouse run`: run the daemon until SIGINT/SIGTERM.
pub fn run_lighthouse(opts: LighthouseOpts) -> Result<()> {
    let shutdown = Shutdown::install()?;
    let dir = opts.dir.clone();
    let handle = lighthouse::start(opts)?;
    crate::outln!(
        "meshd: lighthouse listening on {} (state in {})",
        handle.local_addr(),
        dir.display()
    );
    for a in handle.tcp_addrs() {
        crate::outln!("meshd: lighthouse listening on {a} (TCP fallback)");
    }
    crate::outln!(
        "meshd: lighthouse pad_data: {}",
        match handle.pad_data() {
            crate::pad::PadData::Off => "off".to_owned(),
            p => format!("{p} (also the default for nodes that set none)"),
        }
    );
    // SIGUSR1 prints the counters (drop counters included) to stdout
    let report = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGUSR1, report.clone())?;
    let mut failed: Option<String> = None;
    let mut refused: Option<String> = None;
    while !shutdown.sleep(Duration::from_millis(250)) {
        if report.swap(false, Ordering::Relaxed) {
            crate::outln!("{}", handle.stats().report());
        }
        let failure = handle.worker_failure();
        // (first: the thread that refused the directory has ended too)
        if let Some(why) = handle.refusal() {
            refused = Some(why.to_owned());
            break;
        }
        // A daemon with a dead worker must not go on looking alive: end
        // (after the usual cleanup) with a failure, so that systemd or
        // launchd start a new one.
        if let Some(e) = failure {
            crate::errln!("meshd: lighthouse: fatal: {e}; shutting down");
            failed = Some(e);
            break;
        }
    }
    crate::outln!("meshd: lighthouse shutting down");
    handle.shutdown();
    crate::outln!("meshd: lighthouse stopped");
    // (said once, by `main`, like any command that meets such a directory)
    if let Some(why) = refused {
        return Err(Error::DirFormat(why));
    }
    match failed {
        None => Ok(()),
        Some(e) => Err(Error::state(format!(
            "the lighthouse stopped after a fatal error: {e}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Kind;
    use std::net::Ipv4Addr;

    #[test]
    fn a_change_during_a_refresh_is_looked_at_once_more_and_no_third_time() {
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(60);
        let mut looks = SecondLook::default();
        refresh_and_look(|| (), || true, &mut looks, false, t0);
        assert!(looks.due(later), "asked for");
        refresh_and_look(|| (), || true, &mut looks, true, later);
        assert!(!looks.due(later + Duration::from_secs(60)), "a third look");
    }

    #[test]
    fn one_more_look_after_a_change_during_the_refresh() {
        let now = Instant::now();
        let mut looks = SecondLook::default();
        assert!(!looks.due(now));
        looks.ask(now);
        assert!(!looks.due(now + Duration::from_secs(1)));
        assert!(looks.due(now + Duration::from_secs(2)));
        assert!(!looks.due(now + Duration::from_secs(60)), "taken");
    }

    #[test]
    fn what_uninstall_removes_includes_the_routes_and_rules() {
        let dir = std::env::temp_dir().join(format!("meshd-left-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = config::Config::new("lighthouse.example:51820", &[1; 32]);
        config.runtime_dir = dir.join("run");
        config.save(&config::config_path(&dir)).unwrap();
        let runner = Arc::new(crate::platform::cmd::FakeRunner::new());
        runner.on(|c| {
            (c.args == ["-4", "rule", "show"]).then(|| {
                Ok(crate::platform::cmd::Output::success(
                    "31900:\tnot from all fwmark 0xcabc lookup main suppress_prefixlength 0\n",
                ))
            })
        });
        remove_leftovers_with(&dir, Os::Linux, runner.clone()).unwrap();
        assert!(
            runner
                .lines()
                .iter()
                .any(|l| l.starts_with("ip -4 rule del priority 31900")),
            "{:?}",
            runner.lines()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_uninstall_removes_includes_a_killed_routers_firewall() {
        let dir = std::env::temp_dir().join(format!("meshd-left-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = config::Config::new("lighthouse.example:51820", &[1; 32]);
        config.runtime_dir = dir.join("run");
        config.save(&config::config_path(&dir)).unwrap();
        drop(acquire_lock(&config.runtime_dir).unwrap());
        // (no sysctl values: those would be written to this computer's /proc)
        StateFile::new(config.runtime_dir.join(STATE_FILE), "mesh0")
            .update(|c| {
                c.nft_table = true;
                c.nft_table6 = true;
            })
            .unwrap();
        let runner = Arc::new(crate::platform::cmd::FakeRunner::new());
        remove_leftovers_with(&dir, Os::Linux, runner.clone()).unwrap();
        for table in ["ip", "ip6"] {
            let delete = format!("nft delete table {table} meshd-mesh0");
            assert!(runner.lines().contains(&delete), "{:?}", runner.lines());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cert(exit: bool, routes: Vec<(Ipv4Addr, u8)>) -> Cert {
        Cert {
            version: 1,
            kind: Kind::Node,
            serial: 1,
            name: "n".into(),
            ip: Ipv4Addr::new(10, 77, 0, 2),
            prefix: 24,
            pubkey: [1; 32],
            exit,
            not_before: 0,
            not_after: u64::MAX,
            routes,
            signature: [0; 64],
        }
    }

    #[test]
    fn a_default_route_that_cannot_be_read_does_not_unbind() {
        let index = |i: &str| (i == "en0").then_some(4);
        let gw = |iface: &str| {
            Ok(Some(Gateway {
                ip: None,
                iface: iface.into(),
            }))
        };
        assert_eq!(followed_if_index(gw("en0"), index, None), Some(4));
        assert_eq!(followed_if_index(gw("en9"), index, Some(4)), None, "gone");
        assert_eq!(followed_if_index(Ok(None), index, Some(4)), None);
        let err = Err(Error::state("netstat failed"));
        assert_eq!(followed_if_index(err, index, Some(4)), Some(4));
    }

    #[test]
    fn a_second_instance_in_the_same_runtime_dir_is_refused() {
        let d = std::env::temp_dir().join(format!("meshd-up-{:016x}", rand::random::<u64>()));
        let first = acquire_lock(&d).expect("the first one starts");
        let err = acquire_lock(&d).unwrap_err().to_string();
        assert!(
            err.contains("already running") && err.contains(&std::process::id().to_string()),
            "{err}"
        );
        assert!(err.contains("delete each other"), "{err}");
        drop(first);
        let again = acquire_lock(&d).expect("the lock is released with the first");
        // another runtime directory is another instance
        let d2 = std::env::temp_dir().join(format!("meshd-up-{:016x}", rand::random::<u64>()));
        assert!(acquire_lock(&d2).is_ok());
        drop(again);
    }

    #[test]
    fn forwarding_follows_the_certificate_unless_disabled() {
        let plain = cert(false, vec![]);
        let router = cert(false, vec![(Ipv4Addr::new(192, 168, 50, 0), 24)]);
        let exit = cert(true, vec![]);
        assert!(!should_forward(&plain, None));
        assert!(should_forward(&router, None));
        assert!(should_forward(&exit, None));
        assert!(!should_forward(&router, Some(false)));
        assert!(!should_forward(&exit, Some(false)));
        // `forward = true` does not bypass the engine's certificate checks;
        // here it only turns the OS side on
        assert!(should_forward(&plain, Some(true)));
    }

    #[test]
    fn ipv6_follows_its_own_default_route() {
        use crate::platform::routes::{Installed, Want};
        struct Net(Option<&'static str>, bool);
        impl RouteNet for Net {
            fn default_gateway(&self) -> Result<Option<Gateway>> {
                Ok(self.0.map(|i| Gateway {
                    ip: None,
                    iface: i.to_owned(),
                }))
            }
            fn ipv6_interface(&self, v4: Option<&str>) -> Result<Option<String>> {
                if self.1 {
                    return Err(Error::state("netstat failed"));
                }
                // en0 has IPv6 beside IPv4; else en5 is where IPv6 goes
                Ok(match v4 {
                    Some("en0") => Some("en0".to_owned()),
                    Some("en7") => None,
                    _ => Some("en5".to_owned()),
                })
            }
            fn sync(&self, _: &Want) -> Installed {
                Installed::default()
            }
            fn remove_stale(&self, _: Option<&Changes>) -> bool {
                false
            }
            fn remove_all(&self) -> bool {
                true
            }
        }
        let index = |i: &str| Some(i[2..].parse::<u32>().unwrap() + 10);
        let at = |n: Net, v4, was| followed_if_index6(&n, index, v4, was);
        assert_eq!(at(Net(Some("en0"), false), Some(10), None), Some(10));
        // no IPv4 network at all
        assert_eq!(at(Net(None, false), None, None), Some(15));
        // IPv6 has no default: as IPv4
        assert_eq!(at(Net(Some("en7"), false), Some(17), Some(15)), Some(17));
        // not to be read: nothing changes
        assert_eq!(at(Net(Some("en0"), true), Some(10), Some(15)), Some(15));
    }

    #[test]
    fn two_meshd_on_one_computer_keep_a_block_each() {
        let mut one = config::Config::new("h:1", &[1; 32]);
        let mut two = one.clone();
        two.runtime_dir = "/var/run/meshd2".into();
        assert_ne!(hosts_tag(&one, Os::MacOs), hosts_tag(&two, Os::MacOs));
        one.interface = "mesh1".into();
        assert_ne!(hosts_tag(&one, Os::Linux), hosts_tag(&two, Os::Linux));
    }
}
