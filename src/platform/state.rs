//! What this run has changed outside its own process, on disk.
//!
//! Anything that can outlive a `kill -9`, an OOM kill or a power cut (the
//! forwarding sysctl, the firewall tables, `pf` references, policy rules,
//! macOS routes) is recorded here *before* it is changed and forgotten only
//! after a clean shutdown has undone it. The file lives in the runtime
//! directory (`/run/meshd`, which survives a crash and not a reboot, just
//! like the sysctls it protects). The next `meshd up` finds it, restores the
//! original values from it and removes the leftovers, instead of mistaking
//! the changed state for the original one.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::fsutil::{atomic_write, MODE_PUBLIC};

pub const STATE_FILE: &str = "state";
/// Where an unusable state file is kept (never silently overwritten).
pub const CORRUPT_FILE: &str = "state.corrupt";
pub const LOCK_FILE: &str = "lock";
pub const STATUS_FILE: &str = "status";

/// The changes of one run. Every field is "nothing" by default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Changes {
    /// Process that made them (informational).
    pub pid: u32,
    /// The mesh interface. It names the nft tables and the iptables tag of
    /// this run, so it is what a later start needs to find them.
    pub interface: String,
    /// macOS: the mesh address the interface was given. A `utunN` name is
    /// reused by other VPNs; only an interface that still carries this
    /// address is ours.
    pub interface_ip: Option<String>,
    /// The value of `/proc/sys/net/ipv4/ip_forward` or
    /// `net.inet.ip.forwarding` before meshd enabled it. `None`: meshd did
    /// not change it, so nobody must restore it.
    pub forwarding_orig: Option<String>,
    /// Linux: interfaces that forwarded IPv4 by a setting of their own while
    /// `ip_forward` was off: writing it back switches them off too.
    pub forwarding_devs: Vec<String>,
    /// Linux: `conf/all/accept_redirects` as it was: writing `ip_forward`
    /// sets it to the opposite, so writing 0 back would switch it on.
    pub accept_redirects_orig: Option<String>,
    /// The nft forwarding table `ip meshd-<interface>` was (about to be)
    /// installed.
    pub nft_table: bool,
    /// iptables forwarding rules tagged `meshd:<interface>` were (about to
    /// be) installed.
    pub iptables: bool,
    /// Linux, an exit node that carries IPv6: the value of
    /// `net.ipv6.conf.all.forwarding` before meshd enabled it.
    pub forwarding6_orig: Option<String>,
    /// Interfaces that forwarded IPv6 by a setting of their own while `all`
    /// did not: writing `all` back switches them off too.
    pub forwarding6_devs: Vec<String>,
    /// The interfaces whose `accept_ra` meshd changed, with the old value.
    pub accept_ra: Vec<(String, String)>,
    /// The nft table `ip6 meshd-<interface>`, or ip6tables rules with the
    /// tag, were (about to be) installed.
    pub nft_table6: bool,
    pub ip6tables: bool,
    /// Linux: the value of `net.ipv4.conf.all.src_valid_mark` before meshd
    /// set it to 1 for an exit route. `None`: meshd did not change it.
    pub src_valid_mark_orig: Option<String>,
    /// Linux: the nft connmark table `ip meshd-mark-<interface>` was (about
    /// to be) installed.
    pub nft_marks: bool,
    /// Linux: iptables `mangle` CONNMARK rules tagged `meshd:<interface>`
    /// were (about to be) installed.
    pub iptables_marks: bool,
    /// Linux: the nft table `inet meshd-in-<interface>`, or iptables chains
    /// of that name in `raw`, were (about to be) installed. (Older releases
    /// ignore the field.)
    pub guard: bool,
    /// macOS: rules were (about to be) loaded into the pf anchor.
    pub pf_anchor: bool,
    /// macOS: the `pfctl -E` token to release.
    pub pf_token: Option<String>,
    /// Linux: the policy routing table that holds our routes, and the mark
    /// of the rules that send traffic to it. The rules are found by this
    /// pair (and never by their priority alone).
    pub policy_table: Option<u32>,
    pub policy_fwmark: Option<u32>,
    /// macOS: routes (`net/prefix`) added through the mesh interface.
    pub mac_routes: Vec<String>,
    /// macOS: meshd (was about to) add an interface-scoped default route on
    /// this interface, via `mac_scoped_gw` (none: `-interface`). Only the
    /// route meshd added is recorded, never one that was already there.
    /// (Older releases ignore both fields.)
    pub mac_scoped_if: Option<String>,
    pub mac_scoped_gw: Option<String>,
    /// macOS: meshd (was about to) add the reject route that refuses global
    /// IPv6 while an exit node is in use. It is on `lo0`, so it outlives the
    /// interface.
    pub mac_block6: bool,
    /// macOS: meshd (was about to) load the pf rules that end the
    /// connections opened before the exit node, and the reference to pf it
    /// holds for them.
    pub mac_exit_pf: bool,
    pub mac_exit_pf_token: Option<String>,
    /// Linux: the policy rule that keeps the mesh network in `main`, by its
    /// network and priority.
    pub mesh_rule: Option<String>,
    pub mesh_rule_priority: Option<u32>,
    /// The same rule for the mesh's IPv6 /48, at the same priority.
    pub mesh_rule6: Option<String>,
    /// Linux: a veth pair was (about to be) made under this name. It outlives
    /// the process, and `interface` in config.toml may change before the next
    /// start. (Older releases ignore the field.)
    pub veth: Option<String>,
}

fn sysctl_ok(v: &Option<String>) -> bool {
    v.as_deref().is_none_or(|v| v == "0" || v == "1")
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        let blank = Changes {
            pid: self.pid,
            interface: self.interface.clone(),
            interface_ip: self.interface_ip.clone(),
            ..Changes::default()
        };
        *self == blank
    }

    /// Is every value one that meshd could have written? The file is root's
    /// and only meshd writes it, but it is acted on at the next start (it
    /// names tables to flush and values to put back), so it is checked
    /// first: a damaged or planted value must not turn into a command.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !self.interface.is_empty() {
            crate::config::validate_interface(&self.interface).map_err(|e| e.to_string())?;
        }
        if let Some(name) = &self.veth {
            crate::config::validate_interface(name).map_err(|e| e.to_string())?;
        }
        if let Some(ip) = &self.interface_ip {
            ip.parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("interface_ip {ip:?} is not an IPv4 address"))?;
        }
        if !sysctl_ok(&self.forwarding_orig) {
            return Err(format!(
                "forwarding_orig {:?} is not 0 or 1",
                self.forwarding_orig
            ));
        }
        if !sysctl_ok(&self.accept_redirects_orig) {
            return Err(format!(
                "accept_redirects_orig {:?} is not 0 or 1",
                self.accept_redirects_orig
            ));
        }
        if !sysctl_ok(&self.forwarding6_orig) {
            return Err(format!(
                "forwarding6_orig {:?} is not 0 or 1",
                self.forwarding6_orig
            ));
        }
        // (a VLAN's name has a dot; a path's part it must not be)
        let part =
            |dev: &str| !dev.is_empty() && !dev.contains(['/', '\\']) && !dev.starts_with('.');
        for (dev, value) in &self.accept_ra {
            if !part(dev) || value != "1" {
                return Err(format!("accept_ra {dev:?} = {value:?} is not as written"));
            }
        }
        if let Some(dev) = self.forwarding_devs.iter().find(|d| !part(d)) {
            return Err(format!("forwarding_devs holds {dev:?}"));
        }
        if let Some(dev) = self.forwarding6_devs.iter().find(|d| !part(d)) {
            return Err(format!("forwarding6_devs holds {dev:?}"));
        }
        if !sysctl_ok(&self.src_valid_mark_orig) {
            return Err(format!(
                "src_valid_mark_orig {:?} is not 0 or 1",
                self.src_valid_mark_orig
            ));
        }
        if let Some(t) = self.policy_table {
            crate::config::validate_route_table(t)?;
        }
        if self.policy_fwmark == Some(0) {
            return Err("policy_fwmark is 0".to_owned());
        }
        for (name, tok) in [
            ("pf_token", &self.pf_token),
            ("mac_exit_pf_token", &self.mac_exit_pf_token),
        ] {
            let number =
                |t: &str| !t.is_empty() && t.len() <= 40 && t.bytes().all(|b| b.is_ascii_digit());
            if tok.as_deref().is_some_and(|t| !number(t)) {
                return Err(format!("{name} {tok:?} is not a number"));
            }
        }
        if let Some(name) = &self.mac_scoped_if {
            crate::config::validate_interface(name).map_err(|e| e.to_string())?;
        }
        if let Some(gw) = &self.mac_scoped_gw {
            gw.parse::<std::net::Ipv4Addr>()
                .map_err(|_| format!("mac_scoped_gw {gw:?} is not an IPv4 address"))?;
        }
        if let Some(net) = &self.mesh_rule {
            crate::cert::parse_cidr(net)
                .map_err(|_| format!("mesh_rule {net:?} is not a network"))?;
        }
        if let Some(net) = &self.mesh_rule6 {
            net.strip_suffix("/48")
                .and_then(|a| a.parse::<std::net::Ipv6Addr>().ok())
                .ok_or_else(|| format!("mesh_rule6 {net:?} is not a /48"))?;
        }
        for r in &self.mac_routes {
            crate::cert::parse_cidr(r)
                .map_err(|_| format!("mac_routes entry {r:?} is not a network"))?;
        }
        Ok(())
    }
}

/// The state file of one run. Cheap to share: components call
/// [`StateFile::update`] before they change something.
pub struct StateFile {
    path: Option<PathBuf>,
    cur: Mutex<Changes>,
    /// Set by a component whose cleanup failed, so that the file stays for
    /// the next start to finish the job.
    dirty: AtomicBool,
}

impl StateFile {
    /// A state file at `path` (nothing is written until the first update).
    pub fn new(path: PathBuf, interface: &str) -> StateFile {
        StateFile {
            path: Some(path),
            cur: Mutex::new(Changes {
                pid: std::process::id(),
                interface: interface.to_owned(),
                ..Changes::default()
            }),
            dirty: AtomicBool::new(false),
        }
    }

    /// Go on with the record of a dead run, to add to it without losing what
    /// is still to be undone.
    pub fn resume(path: PathBuf, prev: Changes) -> StateFile {
        StateFile {
            path: Some(path),
            cur: Mutex::new(prev),
            dirty: AtomicBool::new(false),
        }
    }

    /// No file at all (unit tests of the components).
    pub fn memory() -> StateFile {
        StateFile {
            path: None,
            cur: Mutex::new(Changes::default()),
            dirty: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Changes> {
        self.cur.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Read the file a dead run left. `Ok(None)` if there is none. A file
    /// that cannot be parsed, or holds a value meshd could not have
    /// written, is an error (and is not deleted; see [`quarantine`]).
    pub fn read(path: &Path) -> Result<Option<Changes>> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };
        let c: Changes =
            toml::from_str(&text).map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
        c.validate()
            .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
        Ok(Some(c))
    }

    /// Change the record and write it to disk; the caller changes the system
    /// only if this succeeds.
    pub fn update(&self, f: impl FnOnce(&mut Changes)) -> Result<()> {
        let mut g = self.lock();
        let mut next = g.clone();
        f(&mut next);
        if next == *g {
            return Ok(());
        }
        if let Some(path) = &self.path {
            let text = toml::to_string(&next).map_err(|e| Error::state(e.to_string()))?;
            atomic_write(path, text.as_bytes(), MODE_PUBLIC).map_err(|e| {
                Error::state(format!(
                    "cannot record what meshd is about to change in {}: {e}",
                    path.display()
                ))
            })?;
        }
        *g = next;
        Ok(())
    }

    pub fn snapshot(&self) -> Changes {
        self.lock().clone()
    }

    /// Is the file to stay for the next start?
    #[cfg(test)]
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::SeqCst)
    }

    /// A cleanup step failed: keep the file.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    /// After a clean shutdown: forget everything, unless some step failed or
    /// a scoped default route of ours is still recorded (it outlives the
    /// interface, so somebody has to remember it).
    /// Returns whether the file was removed (or never existed).
    pub fn finish(&self) -> bool {
        if self.dirty.load(Ordering::SeqCst) {
            crate::errln!("meshd: leaving the state file for the next start to finish the cleanup");
            return false;
        }
        let left = {
            let c = self.lock();
            c.mac_scoped_if.is_some() || c.mac_block6
        };
        if left {
            crate::errln!(
                "meshd: the scoped default route or the IPv6 reject route could not be removed; \
                 leaving the state file for the next start"
            );
            return false;
        }
        if let Some(path) = &self.path {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    crate::errln!("meshd: cannot remove {}: {e}", path.display());
                    return false;
                }
            }
        }
        true
    }
}

/// Move an unusable state file out of the way, so that the new run's file
/// does not overwrite it. Returns where it went.
pub fn quarantine(path: &Path) -> std::io::Result<PathBuf> {
    let to = path.with_file_name(CORRUPT_FILE);
    std::fs::rename(path, &to)?;
    Ok(to)
}

/// Lines for `meshd status` contributed by the platform components, each
/// under its own heading so that a component replaces only its own.
#[derive(Default)]
pub struct StatusBoard {
    sections: Mutex<std::collections::BTreeMap<&'static str, Vec<String>>>,
}

impl StatusBoard {
    pub fn new() -> StatusBoard {
        StatusBoard::default()
    }

    pub fn set(&self, section: &'static str, lines: Vec<String>) {
        let mut g = self.sections.lock().unwrap_or_else(PoisonError::into_inner);
        if lines.is_empty() {
            g.remove(section);
        } else {
            g.insert(section, lines);
        }
    }

    pub fn lines(&self) -> Vec<String> {
        let g = self.sections.lock().unwrap_or_else(PoisonError::into_inner);
        g.values().flatten().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-state-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn update_writes_before_returning_and_finish_removes() {
        let d = tmp();
        let p = d.join(STATE_FILE);
        let s = StateFile::new(p.clone(), "mesh0");
        assert!(StateFile::read(&p).unwrap().is_none());
        s.update(|c| c.forwarding_orig = Some("0".into())).unwrap();
        let on_disk = StateFile::read(&p).unwrap().unwrap();
        assert_eq!(on_disk.forwarding_orig.as_deref(), Some("0"));
        assert_eq!(on_disk.interface, "mesh0");
        assert_eq!(on_disk.pid, std::process::id());
        s.update(|c| c.nft_table = true).unwrap();
        let on_disk = StateFile::read(&p).unwrap().unwrap();
        assert!(on_disk.nft_table && on_disk.forwarding_orig.is_some());
        assert!(s.finish());
        assert!(!p.exists());
        assert!(s.finish(), "twice is fine");
    }

    #[test]
    fn a_veth_pair_is_added_to_a_record_without_losing_it() {
        let d = tmp();
        let p = d.join(STATE_FILE);
        // as an earlier release wrote it: no `veth`
        std::fs::write(
            &p,
            "pid = 7\ninterface = \"mesh0\"\nforwarding_orig = \"0\"\n",
        )
        .unwrap();
        let old = StateFile::read(&p).unwrap().unwrap();
        assert_eq!(old.veth, None);
        StateFile::resume(p.clone(), old)
            .update(|c| c.veth = Some("mesh1".into()))
            .unwrap();
        let now = StateFile::read(&p).unwrap().unwrap();
        assert_eq!(now.veth.as_deref(), Some("mesh1"));
        assert_eq!(now.interface, "mesh0");
        assert_eq!(now.forwarding_orig.as_deref(), Some("0"));
        std::fs::write(&p, "veth = \"a b\"\n").unwrap();
        assert!(StateFile::read(&p).is_err());
    }

    #[test]
    fn a_failed_cleanup_keeps_the_file() {
        let d = tmp();
        let p = d.join(STATE_FILE);
        let s = StateFile::new(p.clone(), "mesh0");
        s.update(|c| c.nft_table = true).unwrap();
        s.mark_dirty();
        assert!(!s.finish());
        assert!(p.exists());
    }

    #[test]
    fn an_unwritable_state_file_is_an_error() {
        let s = StateFile::new(PathBuf::from("/nonexistent-dir/state"), "mesh0");
        assert!(s.update(|c| c.nft_table = true).is_err());
        assert!(!s.snapshot().nft_table, "not recorded, so not to be done");
    }

    #[test]
    fn unparsable_file_is_reported() {
        let d = tmp();
        let p = d.join(STATE_FILE);
        std::fs::write(&p, "this is [ not toml").unwrap();
        assert!(StateFile::read(&p).is_err());
        assert!(p.exists());
    }

    #[test]
    fn values_meshd_could_not_have_written_are_refused() {
        let ok = Changes {
            interface: "mesh0".into(),
            interface_ip: Some("10.77.0.2".into()),
            forwarding_orig: Some("0".into()),
            src_valid_mark_orig: Some("1".into()),
            policy_table: Some(51900),
            policy_fwmark: Some(51900),
            pf_token: Some("123456".into()),
            mac_routes: vec!["0.0.0.0/1".into()],
            ..Changes::default()
        };
        assert!(ok.validate().is_ok());
        let bad = |f: &dyn Fn(&mut Changes)| {
            let mut c = ok.clone();
            f(&mut c);
            c.validate().is_err()
        };
        for t in [0, 253, 254, 255] {
            assert!(bad(&|c| c.policy_table = Some(t)), "table {t}");
        }
        assert!(bad(&|c| c.policy_fwmark = Some(0)));
        assert!(bad(&|c| c.interface = "-h".into()));
        assert!(bad(&|c| c.interface = "a b".into()));
        assert!(bad(&|c| c.interface = "x;y".into()));
        assert!(bad(&|c| c.interface_ip = Some("nope".into())));
        assert!(bad(&|c| c.forwarding_orig = Some("2".into())));
        assert!(bad(&|c| c.forwarding_orig = Some("".into())));
        assert!(bad(&|c| c.src_valid_mark_orig = Some("yes".into())));
        assert!(bad(&|c| c.pf_token = Some("12 -X".into())));
        assert!(bad(&|c| c.mac_exit_pf_token = Some("-d".into())));
        assert!(bad(&|c| c.mac_routes = vec!["default".into()]));
        assert!(bad(&|c| c.mesh_rule = Some("main".into())));
        assert!(bad(&|c| c.mac_scoped_if = Some("en0;x".into())));
        assert!(bad(&|c| c.mac_scoped_gw = Some("link#4".into())));
        // and through the file: a bad value is an error, not a default
        let d = tmp();
        let p = d.join(STATE_FILE);
        std::fs::write(&p, "pid = 1\ninterface = \"mesh0\"\npolicy_table = 254\n").unwrap();
        let e = StateFile::read(&p).unwrap_err().to_string();
        assert!(e.contains("reserved"), "{e}");
        assert!(p.exists());
        let to = quarantine(&p).unwrap();
        assert!(!p.exists() && to.exists());
        assert!(StateFile::read(&p).unwrap().is_none());
    }

    #[test]
    fn the_board_keeps_one_section_per_component() {
        let b = StatusBoard::new();
        b.set("routes", vec!["exit: none".into()]);
        b.set("forwarding", vec!["warning: x".into(), "warning: y".into()]);
        assert_eq!(b.lines(), vec!["warning: x", "warning: y", "exit: none"]);
        b.set("routes", vec![]);
        assert_eq!(b.lines(), vec!["warning: x", "warning: y"]);
    }

    #[test]
    fn empty_means_nothing_to_undo() {
        let s = StateFile::new(PathBuf::from("/x/state"), "mesh0");
        assert!(s.snapshot().is_empty());
        let mut c = s.snapshot();
        c.policy_table = Some(5);
        assert!(!c.is_empty());
    }
}
