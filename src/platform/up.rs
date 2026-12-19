//! `meshd up` and `meshd lighthouse run`: wiring the pieces together and
//! shutting them down cleanly.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::Cert;
use crate::config::{self, NodeFiles};
use crate::device::Device;
use crate::error::{Error, Result};
use crate::lighthouse::{self, LighthouseOpts};
use crate::node::{Node, NodeOpts};
use crate::platform::cmd::{Runner, SystemRunner};
use crate::platform::iface::configure_interface;
use crate::platform::ifaddrs::list_interfaces;
use crate::platform::loopback::SelfLoop;
use crate::platform::nat::{Forwarding, Os};
use crate::platform::net::{local_nets, network_of, LocalNets};
use crate::platform::routes::{LinuxNet, MacNet, OsRoutes, Route, RouteNet};
use crate::platform::signals::Shutdown;
use crate::platform::sys;
use crate::platform::teardown::Teardown;
use crate::platform::tun::TunDevice;

/// How often interface addresses and the default gateway are re-read.
pub const REFRESH_EVERY: Duration = Duration::from_secs(30);

/// Does this certificate make the node a router (and not `forward = false`)?
pub fn should_forward(cert: &Cert, forward: Option<bool>) -> bool {
    forward.unwrap_or(cert.exit || !cert.routes.is_empty())
}

pub fn os_net(os: Os, runner: Arc<dyn Runner>, mesh_if: &str) -> Arc<dyn RouteNet> {
    match os {
        Os::Linux => Arc::new(LinuxNet {
            runner,
            mesh_if: mesh_if.to_owned(),
        }),
        Os::MacOs => Arc::new(MacNet {
            runner,
            mesh_if: mesh_if.to_owned(),
        }),
    }
}

fn enumerate(mesh_if: &str) -> Result<LocalNets> {
    let all = list_interfaces()?;
    Ok(local_nets(&all, mesh_if))
}

/// Bring the mesh up and run until SIGINT/SIGTERM. Requires root.
pub fn run_up(dir: &Path, exit_node: Option<String>, relay_only: bool) -> Result<()> {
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
    // before anything that needs cleanup: a signal during startup is then
    // honoured at the first check instead of killing us half-configured
    let shutdown = Shutdown::install()?;
    run_node(dir, files, &shutdown, Arc::new(SystemRunner), Os::current())
}

fn run_node(
    dir: &Path,
    files: NodeFiles,
    shutdown: &Shutdown,
    runner: Arc<dyn Runner>,
    os: Os,
) -> Result<()> {
    let NodeFiles { config, cert, key } = files;
    // Dropped last: closing the descriptor removes the Linux interface.
    let tun = Arc::new(TunDevice::open(&config.interface)?);
    let ifname = tun.name();
    // Cleanup steps registered below run in reverse order, on success, on a
    // startup error and on a panic alike.
    let mut td = Teardown::new();

    configure_interface(&*runner, os, &ifname, cert.ip, cert.prefix)?;
    let mesh_net = (network_of(cert.ip, cert.prefix), cert.prefix);
    let net = os_net(os, runner.clone(), &ifname);
    if os == Os::MacOs {
        // make sure the whole mesh network, not only our own address, goes
        // out of the interface
        if let Err(e) = net.add(&Route::Mesh(mesh_net.0, mesh_net.1)) {
            eprintln!("meshd: warning: could not add the mesh network route: {e}");
        }
    }

    let mut local = enumerate(&ifname)?;
    let routes = OsRoutes::new(net.clone(), local.subnets.clone());
    let r = routes.clone();
    td.push("routes", move || r.cleanup());

    let mut forwarding = None;
    if should_forward(&cert, config.forward) {
        let fw = Arc::new(Forwarding::start(
            runner.clone(),
            os,
            &ifname,
            mesh_net,
            &*net,
        )?);
        let f = fw.clone();
        td.push("forwarding", move || f.stop());
        forwarding = Some(fw);
    }

    // macOS routes our own mesh address into the interface; Linux does not
    let device: Arc<dyn Device> = if os == Os::MacOs {
        Arc::new(SelfLoop::new(tun.clone(), cert.ip))
    } else {
        tun.clone()
    };
    let mut opts = NodeOpts::new(dir.to_path_buf(), config, cert.clone(), key, device);
    opts.hooks = routes.clone();
    opts.local_ips = local.ips.clone();
    opts.local_subnets = local.subnets.clone();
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

    let mut next = Instant::now() + REFRESH_EVERY;
    while !shutdown.sleep(Duration::from_millis(250)) {
        if Instant::now() < next {
            continue;
        }
        next = Instant::now() + REFRESH_EVERY;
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
                routes.refresh(&local.subnets);
                if let Some(fw) = &forwarding {
                    fw.refresh(&*net);
                }
            }
            Err(e) => eprintln!("meshd: cannot list network interfaces: {e}"),
        }
    }

    eprintln!("meshd: shutting down");
    // engine first (so no hook can run again), then routes, NAT and
    // forwarding, then the interface itself
    handle.shutdown();
    td.run();
    drop(tun);
    eprintln!("meshd: stopped");
    Ok(())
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
