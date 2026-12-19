//! `meshd up` and `meshd lighthouse run`: wiring the pieces together and
//! shutting them down cleanly.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::Cert;
use crate::config::{self, NodeFiles};
use crate::device::Device;
use crate::error::{Error, Result};
use crate::fsutil::{ensure_dir, try_lock_exclusive, FileLock};
use crate::lighthouse::{self, LighthouseOpts};
use crate::node::{Node, NodeOpts, SocketOpts};
use crate::platform::cmd::{Runner, SystemRunner};
use crate::platform::iface::configure_interface;
use crate::platform::ifaddrs::list_interfaces;
use crate::platform::loopback::SelfLoop;
use crate::platform::nat::{
    release_saved_pf, remove_stale_firewall, restore_saved_forwarding, Forwarding, Os,
    LINUX_IP_FORWARD,
};
use crate::platform::net::{local_nets, network_of, LocalNets};
use crate::platform::routes::{ExitConfig, LinuxNet, MacNet, OsRoutes, RouteNet};
use crate::platform::signals::Shutdown;
use crate::platform::state::{Changes, StateFile, StatusBoard, LOCK_FILE, STATE_FILE, STATUS_FILE};
use crate::platform::sys;
use crate::platform::teardown::Teardown;
use crate::platform::tun::TunDevice;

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
            state,
        )),
        Os::MacOs => Arc::new(MacNet::new(runner, mesh_if, state)),
    }
}

fn enumerate(mesh_if: &str) -> Result<LocalNets> {
    let all = list_interfaces()?;
    Ok(local_nets(&all, mesh_if))
}

/// Take the instance lock of this runtime directory, or say who has it. The
/// lock is released by the kernel when the process ends, however it ends.
fn acquire_lock(runtime_dir: &Path) -> Result<FileLock> {
    ensure_dir(runtime_dir)
        .map_err(|e| Error::state(format!("cannot create {}: {e}", runtime_dir.display())))?;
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
                 two instances would delete each other's rules. Stop it first, or give this one \
                 its own `runtime_dir`, `interface`, `route_table` and `fwmark`",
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
    eprintln!(
        "meshd: a previous run (pid {}) ended without cleaning up; restoring from its state file",
        prev.pid
    );
    restore_saved_forwarding(runner, os, Path::new(LINUX_IP_FORWARD), prev);
    if os == Os::MacOs {
        release_saved_pf(runner, prev);
    }
    if prev.nft_table || prev.iptables || prev.pf_anchor {
        remove_stale_firewall(runner, os);
    }
}

/// Bring the mesh up and run until SIGINT/SIGTERM. Requires root.
pub fn run_up(dir: &Path, exit_node: Option<String>, relay_only: bool) -> Result<()> {
    // First of all: a signal during startup is then honoured at the first
    // check, instead of killing us half-configured.
    let shutdown = Shutdown::install()?;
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
    let NodeFiles { config, cert, key } = files;
    let runtime_dir: PathBuf = config.runtime_dir.clone();
    // One instance per runtime directory: a second one would remove the
    // first one's rules as "stale".
    let _lock = acquire_lock(&runtime_dir)?;
    let state_path = runtime_dir.join(STATE_FILE);
    let status_path = runtime_dir.join(STATUS_FILE);
    let prev = match StateFile::read(&state_path) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("meshd: ignoring an unreadable state file: {e}");
            None
        }
    };
    // a status file that is still here is from a run that is gone
    let _ = std::fs::remove_file(&status_path);
    // Dropped last: closing the descriptor removes the Linux interface.
    let tun = Arc::new(TunDevice::open(&config.interface)?);
    let ifname = tun.name();
    // Cleanup steps registered below run in reverse order, on success, on a
    // startup error and on a panic alike.
    let mut td = Teardown::new();

    let saved = Arc::new(StateFile::new(state_path.clone(), &ifname));
    let board = Arc::new(StatusBoard::new());
    let net = os_net(os, runner.clone(), &config, &ifname, saved.clone());
    if let Some(prev) = &prev {
        recover(&*runner, os, prev);
    }
    net.remove_stale(prev.as_ref());
    if prev.is_some() {
        // everything it listed is handled; from here the new run's own file
        let _ = std::fs::remove_file(&state_path);
    }
    // forgets the state file once everything below is undone, unless a
    // cleanup step failed (then the next start finishes the job)
    let s = saved.clone();
    td.push("state file", move || {
        s.finish();
    });

    configure_interface(&*runner, os, &ifname, cert.ip, cert.prefix)?;
    let mesh_net = (network_of(cert.ip, cert.prefix), cert.prefix);

    let mut local = enumerate(&ifname)?;
    let routes = OsRoutes::new(
        net.clone(),
        ExitConfig {
            configured: config.exit_node.clone(),
            strict: config.exit_strict,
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
    // a second signal while one of the steps above hangs: do what can be done
    {
        let r = routes.clone();
        let f = forwarding.clone();
        shutdown.on_force(move || {
            if let Some(f) = &f {
                f.stop();
            }
            r.cleanup();
        });
    }

    // macOS routes our own mesh address into the interface; Linux does not
    let device: Arc<dyn Device> = if os == Os::MacOs {
        Arc::new(SelfLoop::new(tun.clone(), cert.ip))
    } else {
        tun.clone()
    };
    let mut bound_if = if os == Os::MacOs {
        default_if_index(&*net)
    } else {
        None
    };
    let mut opts = NodeOpts::new(dir.to_path_buf(), config.clone(), cert.clone(), key, device);
    opts.hooks = routes.clone();
    opts.local_ips = local.ips.clone();
    opts.local_subnets = local.subnets.clone();
    opts.socket = SocketOpts {
        fwmark: (os == Os::Linux).then_some(config.fwmark),
        bound_if,
    };
    // what the configuration asks for before any peer is known (the mesh
    // network route on macOS, the blackhole of `exit_strict`)
    if os == Os::MacOs {
        routes.add_base_route(mesh_net);
    }
    routes.start();
    let lighthouse_addr = opts.config.lighthouse.clone();
    let handle = Node::start(opts)?;
    eprintln!(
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
    let mut fatal: Option<String> = None;
    while !shutdown.sleep(Duration::from_millis(250)) {
        if let Some(e) = handle.fatal_error() {
            eprintln!("meshd: fatal: {e}; shutting down (a service manager will restart meshd)");
            fatal = Some(e);
            break;
        }
        let mut due = Instant::now() >= next;
        // macOS: the socket is bound to one interface; a failing send
        // usually means the default route moved
        if os == Os::MacOs
            && handle.take_network_error()
            && last_rebind.elapsed() >= Duration::from_secs(1)
        {
            last_rebind = Instant::now();
            due = true;
        }
        if !due {
            continue;
        }
        next = Instant::now() + every;
        match enumerate(&ifname) {
            Ok(now) => {
                if now != local {
                    eprintln!(
                        "meshd: network change: addresses {:?}, subnets {:?}",
                        now.ips, now.subnets
                    );
                    handle.set_local(&now.ips, &now.subnets);
                    local = now;
                }
            }
            Err(e) => eprintln!("meshd: cannot list network interfaces: {e}"),
        }
        // re-assert rules and routes, whatever the interfaces did
        routes.refresh();
        if let Some(fw) = &forwarding {
            fw.refresh(&*net);
        }
        if os == Os::MacOs {
            let idx = default_if_index(&*net);
            if idx != bound_if {
                match handle.bind_interface(idx) {
                    Ok(()) => {
                        eprintln!("meshd: now sending through interface index {idx:?}");
                        bound_if = idx;
                    }
                    Err(e) => eprintln!("meshd: cannot bind to interface {idx:?}: {e}"),
                }
            }
        }
    }

    eprintln!("meshd: shutting down");
    // engine first (so no hook can run again), then (in this order) NAT and
    // forwarding, the routes and rules, and the state file; the interface
    // itself goes last
    handle.shutdown();
    let _ = std::fs::remove_file(&status_path);
    td.run();
    drop(tun);
    match fatal {
        None => {
            eprintln!("meshd: stopped");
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
    println!(
        "meshd: lighthouse listening on {} (state in {})",
        handle.local_addr(),
        dir.display()
    );
    while !shutdown.sleep(Duration::from_secs(1)) {}
    println!("meshd: lighthouse shutting down");
    handle.shutdown();
    println!("meshd: lighthouse stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Kind;
    use std::net::Ipv4Addr;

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
}
