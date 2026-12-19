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
pub const LOCK_FILE: &str = "lock";
pub const STATUS_FILE: &str = "status";

/// The changes of one run. Every field is "nothing" by default.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Changes {
    /// Process that made them (informational).
    pub pid: u32,
    /// The mesh interface (informational; leftovers are found by tag).
    pub interface: String,
    /// The value of `/proc/sys/net/ipv4/ip_forward` or
    /// `net.inet.ip.forwarding` before meshd enabled it. `None`: meshd did
    /// not change it, so nobody must restore it.
    pub forwarding_orig: Option<String>,
    /// An nft table `ip meshd` was (about to be) installed.
    pub nft_table: bool,
    /// iptables rules tagged `meshd` were (about to be) installed.
    pub iptables: bool,
    /// macOS: rules were (about to be) loaded into the pf anchor.
    pub pf_anchor: bool,
    /// macOS: the `pfctl -E` token to release.
    pub pf_token: Option<String>,
    /// Linux: the policy routing table that holds our routes. The rules are
    /// found by their priorities.
    pub policy_table: Option<u32>,
    /// macOS: routes (`net/prefix`) added through the mesh interface.
    pub mac_routes: Vec<String>,
}

impl Changes {
    pub fn is_empty(&self) -> bool {
        let blank = Changes {
            pid: self.pid,
            interface: self.interface.clone(),
            ..Changes::default()
        };
        *self == blank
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

    /// Read the file a dead run left. `Ok(None)` if there is none; a file
    /// that cannot be parsed is an error (and is not deleted).
    pub fn read(path: &Path) -> Result<Option<Changes>> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Error::Io(e)),
        };
        toml::from_str(&text)
            .map(Some)
            .map_err(|e| Error::state(format!("{}: {e}", path.display())))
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

    /// A cleanup step failed: keep the file.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    /// After a clean shutdown: forget everything, unless some step failed.
    /// Returns whether the file was removed (or never existed).
    pub fn finish(&self) -> bool {
        if self.dirty.load(Ordering::SeqCst) {
            eprintln!("meshd: leaving the state file for the next start to finish the cleanup");
            return false;
        }
        if let Some(path) = &self.path {
            if let Err(e) = std::fs::remove_file(path) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    eprintln!("meshd: cannot remove {}: {e}", path.display());
                    return false;
                }
            }
        }
        true
    }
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
