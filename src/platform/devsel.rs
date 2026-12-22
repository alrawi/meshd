//! Which device carries the mesh interface: the kernel's TUN, or (Linux,
//! where there is no TUN) a veth pair. See DESIGN.md, "Without /dev/net/tun".

#[cfg(any(target_os = "linux", test))]
use std::io;
use std::sync::Arc;

use crate::config::DeviceMode;
use crate::device::Device;
use crate::error::{Error, Result};
use crate::platform::cmd::Runner;
use crate::platform::nat::Os;
#[cfg(target_os = "linux")]
use crate::platform::tun::is_unavailable;
use crate::platform::tun::TunDevice;
#[cfg(target_os = "linux")]
use crate::platform::veth::{self, VethDevice, VethLink};

/// A backend that could not be had. `permanent`: trying again will not help.
#[cfg(any(target_os = "linux", test))]
struct Failure {
    permanent: bool,
    msg: String,
}

#[cfg(any(target_os = "linux", test))]
enum Choice<T, V> {
    Tun(T),
    /// With why there is no TUN, when nobody asked for veth.
    Veth(V, Option<String>),
}

/// The selection rule, apart from the system calls: the TUN when it can be
/// had; a veth pair only when `unavailable` says the TUN never can be.
#[cfg(any(target_os = "linux", test))]
fn choose<T, V>(
    mode: DeviceMode,
    advice: &str,
    try_tun: impl FnOnce() -> io::Result<T>,
    unavailable: impl Fn(&io::Error) -> bool,
    try_veth: impl FnOnce() -> std::result::Result<V, Failure>,
) -> Result<Choice<T, V>> {
    let why = match mode {
        DeviceMode::Veth => None,
        DeviceMode::Auto | DeviceMode::Tun => match try_tun() {
            Ok(t) => return Ok(Choice::Tun(t)),
            Err(e) if !unavailable(&e) => return Err(e.into()),
            Err(e) if mode == DeviceMode::Tun => {
                return Err(Error::NoDevice(format!(
                    "no TUN device, and config.toml has device = \"tun\": {e}\n{advice}"
                )))
            }
            Err(e) => Some(e.to_string()),
        },
    };
    match try_veth() {
        Ok(v) => Ok(Choice::Veth(v, why)),
        Err(f) => {
            let tun = why.map(|w| format!("\n  TUN: {w}")).unwrap_or_default();
            let msg = format!(
                "cannot create a network interface.{tun}\n  veth pair: {}",
                f.msg
            );
            if f.permanent {
                Err(Error::NoDevice(format!("{msg}\n{advice}")))
            } else {
                Err(Error::state(msg))
            }
        }
    }
}

/// What to do about a machine that offers neither, for the kind of container
/// this is (`None`: not a container).
pub fn advice(container: Option<&str>) -> String {
    match container {
        Some(k) if k.starts_with("lxc") => "This is an LXC container. On its HOST (Proxmox 8.1 \
             or newer):\n  pct set <CTID> --dev0 /dev/net/tun\n  pct stop <CTID> && pct start \
             <CTID>\nOlder hosts: add these lines to the container's config, then restart it:\n  \
             lxc.cgroup2.devices.allow = c 10:200 rwm\n  lxc.mount.entry = /dev/net/tun \
             dev/net/tun none bind,create=file"
            .to_owned(),
        Some("docker" | "podman") => "This is a container. Create it again with:\n  --device \
             /dev/net/tun --cap-add NET_ADMIN"
            .to_owned(),
        Some(_) => "This is a container. Ask whoever runs the host for /dev/net/tun and the \
             NET_ADMIN capability."
            .to_owned(),
        None => "Load the TUN driver (sudo modprobe tun), or ask your provider to enable TUN/TAP."
            .to_owned(),
    }
}

/// The kind of container from what the system says about itself.
#[cfg(any(target_os = "linux", test))]
fn container_from(environ: &[u8], run_file: Option<&str>, dockerenv: bool) -> Option<String> {
    let from_env = environ
        .split(|b| *b == 0)
        .find_map(|v| v.strip_prefix(b"container="))
        .map(|v| String::from_utf8_lossy(v).into_owned());
    from_env
        .or_else(|| run_file.map(|s| s.trim().to_owned()))
        .filter(|s| !s.is_empty())
        .or_else(|| dockerenv.then(|| "docker".to_owned()))
}

#[cfg(target_os = "linux")]
fn container() -> Option<String> {
    container_from(
        &std::fs::read("/proc/1/environ").unwrap_or_default(),
        std::fs::read_to_string("/run/systemd/container")
            .ok()
            .as_deref(),
        std::path::Path::new("/.dockerenv").exists(),
    )
}

/// The device of one run.
pub struct Opened {
    pub device: Arc<dyn Device>,
    pub name: String,
    /// Why a veth pair was made although nobody asked for one.
    pub why: Option<String>,
    #[cfg(target_os = "linux")]
    veth: Option<(Arc<VethDevice>, Arc<VethLink>)>,
}

impl Opened {
    fn tun(t: TunDevice) -> Opened {
        let name = t.name();
        Opened {
            device: Arc::new(t),
            name,
            why: None,
            #[cfg(target_os = "linux")]
            veth: None,
        }
    }

    /// `"tun"` or `"veth"`.
    pub fn kind(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        if self.veth.is_some() {
            return "veth";
        }
        "tun"
    }

    /// What deletes the interfaces that do not go away by themselves. `None`
    /// for a TUN, which the kernel removes with the descriptor.
    pub fn remover(&self) -> Option<Box<dyn Fn() -> bool + Send + Sync>> {
        #[cfg(target_os = "linux")]
        if let Some((_, link)) = &self.veth {
            let link = link.clone();
            return Some(Box::new(move || link.remove()));
        }
        None
    }

    /// The `device:` lines of `meshd status`.
    pub fn status_lines(&self) -> Vec<String> {
        #[cfg(target_os = "linux")]
        if let Some((dev, _)) = &self.veth {
            use std::sync::atomic::Ordering::Relaxed;
            dev.collect_drops();
            let c = &dev.counters;
            let mut lines = vec![format!(
                "device: veth pair {} + {}{}",
                self.name,
                dev.peer(),
                if self.why.is_some() {
                    " (there is no TUN here)"
                } else {
                    ""
                }
            )];
            let n = [
                c.recv_full.load(Relaxed),
                c.send_full.load(Relaxed),
                c.oversize.load(Relaxed),
                c.bad_checksum.load(Relaxed),
                c.completed.load(Relaxed),
            ];
            if n.iter().any(|v| *v != 0) {
                lines.push(format!(
                    "device: dropped {} (receive queue full), {} (send queue full), {} \
                     (oversize), {} (bad checksum); {} checksums filled in",
                    n[0], n[1], n[2], n[3], n[4]
                ));
            }
            return lines;
        }
        vec![format!("device: tun {}", self.name)]
    }
}

#[cfg(target_os = "linux")]
fn open_veth(
    runner: Arc<dyn Runner>,
    owner: &str,
    name: &str,
    before: &dyn Fn() -> Result<()>,
) -> std::result::Result<(Arc<VethDevice>, Arc<VethLink>), Failure> {
    let fail = |e: veth::VethError| Failure {
        permanent: e.permanent,
        msg: e.msg,
    };
    before().map_err(|e| Failure {
        permanent: false,
        msg: e.to_string(),
    })?;
    let link = VethLink::create(runner, owner, name).map_err(fail)?;
    // dropping `link` on a failure deletes the pair again
    let dev = VethDevice::open(&link).map_err(fail)?;
    Ok((Arc::new(dev), Arc::new(link)))
}

/// Delete the veth pairs a dead run of the meshd with this `owner` left
/// under any of `names`. Best effort: a failure is logged.
pub fn remove_stale(runner: &dyn Runner, os: Os, owner: &str, names: &[&str]) {
    #[cfg(target_os = "linux")]
    if os == Os::Linux {
        for name in names {
            match veth::remove_ours(runner, owner, name) {
                Ok(true) => crate::errln!(
                    "meshd: removed the veth pair {name} that an earlier run left behind"
                ),
                Ok(false) => {}
                Err(e) => crate::errln!("meshd: cannot look for a leftover {name}: {}", e.msg),
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (runner, os, owner, names);
}

/// Create the device called `name` (macOS picks its own name).
/// `before_veth` runs before a veth pair is made, so that the caller can
/// record it: unlike a TUN it outlives the process.
pub fn open(
    mode: DeviceMode,
    os: Os,
    name: &str,
    owner: &str,
    runner: Arc<dyn Runner>,
    before_veth: &dyn Fn() -> Result<()>,
) -> Result<Opened> {
    if os == Os::MacOs && mode == DeviceMode::Veth {
        return Err(Error::state(
            "device = \"veth\" works on Linux only; set device = \"auto\" in config.toml",
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let choice = choose(
            mode,
            &advice(container().as_deref()),
            || TunDevice::open(name),
            is_unavailable,
            || open_veth(runner, owner, name, before_veth),
        )?;
        Ok(match choice {
            Choice::Tun(t) => Opened::tun(t),
            Choice::Veth(v, why) => Opened {
                device: v.0.clone(),
                name: name.to_owned(),
                why,
                veth: Some(v),
            },
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        // the macOS kernel always has utun
        let _ = (owner, runner, before_veth);
        Ok(Opened::tun(TunDevice::open(name)?))
    }
}

/// Could this machine make a mesh interface? Creates one under a throwaway
/// name, removes it again, and says which kind it was.
pub fn probe(mode: DeviceMode, os: Os, runner: Arc<dyn Runner>) -> Result<&'static str> {
    #[cfg(target_os = "linux")]
    if os == Os::Linux {
        veth::remove_dead_probes(&*runner);
    }
    let name = format!("mdpr{:04x}", rand::random::<u16>());
    #[cfg(target_os = "linux")]
    let _held = veth::probe_lock(&name);
    #[cfg(target_os = "linux")]
    let owner = veth::PROBE_OWNER;
    #[cfg(not(target_os = "linux"))]
    let owner = "";
    let kind = open(mode, os, &name, owner, runner.clone(), &|| Ok(())).map(|o| o.kind());
    // an `ip` that a Ctrl-C killed may have made the pair and still failed
    #[cfg(target_os = "linux")]
    if kind.is_err() && os == Os::Linux {
        let _ = veth::remove_ours(&*runner, owner, &name);
    }
    kind
}

#[cfg(test)]
mod tests {
    use super::*;

    type Picked = Result<Choice<&'static str, &'static str>>;

    fn pick(
        mode: DeviceMode,
        tun: io::Result<&'static str>,
        permanent_tun: bool,
        veth: std::result::Result<&'static str, bool>,
    ) -> Picked {
        choose(
            mode,
            "ADVICE",
            || tun,
            |_| permanent_tun,
            || {
                veth.map_err(|permanent| Failure {
                    permanent,
                    msg: "veth says no".to_owned(),
                })
            },
        )
    }

    fn no_tun() -> io::Result<&'static str> {
        Err(io::Error::other("no tun here"))
    }

    #[test]
    fn auto_prefers_the_tun_and_falls_back_only_when_it_never_can_be() {
        use DeviceMode::*;
        assert!(matches!(
            pick(Auto, Ok("t"), true, Ok("v")),
            Ok(Choice::Tun("t"))
        ));
        match pick(Auto, no_tun(), true, Ok("v")) {
            Ok(Choice::Veth("v", Some(why))) => assert!(why.contains("no tun here")),
            _ => panic!("expected veth"),
        }
        // a name in use, or a passing failure, is not a reason to fall back
        match pick(Auto, no_tun(), false, Ok("v")) {
            Err(Error::Io(e)) => assert!(e.to_string().contains("no tun here")),
            _ => panic!("expected the TUN's own error"),
        }
    }

    #[test]
    fn the_configured_backend_is_the_only_one_tried() {
        use DeviceMode::*;
        let r = choose(
            Veth,
            "",
            || -> io::Result<()> { panic!("the TUN must not be touched") },
            |_| true,
            || Ok::<_, Failure>("v"),
        );
        assert!(matches!(r, Ok(Choice::Veth("v", None))));
        match pick(Tun, no_tun(), true, Ok("v")) {
            Err(Error::NoDevice(m)) => assert!(m.contains("ADVICE") && m.contains("tun"), "{m}"),
            _ => panic!("expected NoDevice"),
        }
    }

    #[test]
    fn neither_is_the_permanent_error_only_when_both_are_for_good() {
        match pick(DeviceMode::Auto, no_tun(), true, Err(true)) {
            Err(Error::NoDevice(m)) => {
                for part in ["no tun here", "veth says no", "ADVICE"] {
                    assert!(m.contains(part), "{m}");
                }
            }
            _ => panic!("expected NoDevice"),
        }
        match pick(DeviceMode::Auto, no_tun(), true, Err(false)) {
            Err(Error::State(m)) => assert!(m.contains("veth says no") && !m.contains("ADVICE")),
            _ => panic!("expected an ordinary error (restart may help)"),
        }
    }

    #[test]
    fn advice_fits_the_container_and_never_says_modprobe_inside_one() {
        let lxc = advice(Some("lxc"));
        let at = |s: &str| lxc.find(s).unwrap_or(usize::MAX);
        assert!(
            at("pct set <CTID> --dev0 /dev/net/tun") < at("lxc.cgroup2"),
            "{lxc}"
        );
        for k in ["lxc", "lxc-libvirt", "docker", "podman", "systemd-nspawn"] {
            assert!(!advice(Some(k)).contains("modprobe"), "{k}");
        }
        assert!(advice(Some("docker")).contains("--cap-add NET_ADMIN"));
        assert!(advice(None).contains("modprobe tun"));
    }

    #[test]
    fn the_container_kind_is_read_from_what_the_system_says() {
        let f = container_from;
        assert_eq!(
            f(b"A=1\0container=lxc\0", None, false).as_deref(),
            Some("lxc")
        );
        assert_eq!(f(b"", Some("lxc\n"), false).as_deref(), Some("lxc"));
        assert_eq!(f(b"", None, true).as_deref(), Some("docker"));
        assert_eq!(f(b"HOME=/\0", None, false), None);
    }
}
