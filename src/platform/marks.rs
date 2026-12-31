//! Linux: keep the replies to meshd's own packets out of meshd's table.
//!
//! meshd's UDP socket carries `SO_MARK`, so its packets never consult the
//! routing table that holds the exit route. The replies that come back are
//! *unmarked*, though, and the kernel's reverse-path check on them
//! (`fib_validate_source`) looks the sender up with mark 0: it reaches the
//! rule that sends unmarked traffic to meshd's table, finds `default dev
//! mesh0` (or a blackhole), and a strict `rp_filter=1` drops the packet. This
//! is the problem `wg-quick` solves, and it solves it the same way:
//!
//! * `net.ipv4.conf.all.src_valid_mark=1` makes the reverse-path lookup use
//!   the packet's mark;
//! * connection tracking carries the mark: meshd's outgoing UDP packets
//!   (marked) save it in the conntrack entry, and incoming UDP packets for
//!   the socket's port restore it from there, before the routing decision.
//!
//! The TCP connection to the lighthouse (the TCP fallback) is marked the same
//! way, and its replies need the same help; so do those of a UDP socket of
//! another port (the lookup of the lighthouse's name, see `crate::dns`). The
//! rules for them match the mark itself (`fwmark` belongs to meshd's sockets
//! alone), not a port, since theirs is an ephemeral one.
//!
//! The rules are in an nft table `ip meshd-mark-<interface>` (priority
//! `mangle`, like wg-quick's) or, without nft, in iptables' `mangle` table
//! (`CONNMARK --save-mark` / `--restore-mark`) tagged `meshd:<interface>`.
//! IPv6 has no reverse-path filter of the kernel's own, but firewalls have
//! one (firewalld's `IPv6_rpfilter`, on by default). With IPv6 refused beside
//! an exit node, their lookup for a reply to meshd's sockets meets the
//! refusal, unless the reply carries the mark when they look. Some look at
//! the `raw` priority, before connection tracking has run, so there is no
//! mark to restore from a conntrack entry: an earlier rule asks which socket
//! the packet is for and, if that one carries `fwmark`, gives the packet the
//! same mark (nft table `ip6 meshd-mark-<interface>` with `socket mark`, or
//! ip6tables' `raw` table with `-m socket --restore-skmark`). It needs no
//! port and serves the UDP socket, the TCP connection and the name lookup
//! alike. It is in while IPv6 is refused; if it cannot be installed, meshd
//! warns and goes on.
//!
//! They are installed before an exit route goes in, checked at every refresh
//! (and installed again, with a warning and a count in the status, if
//! something removed them), and removed with the route. The original value
//! of the sysctl and what was installed are in the state file, so a crashed
//! run is cleaned up by the next start.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::platform::cmd::{answer, is_gone, run_checked, Cmd, Runner};
use crate::platform::nat::{
    ipt_tag, iptables_cmd, remove_tagged_iptables, stale_iptables_deletes, IptRule,
};
use crate::platform::state::{Changes, StateFile};

pub const SRC_VALID_MARK: &str = "sys/net/ipv4/conf/all/src_valid_mark";

pub fn nft_mark_table(mesh_if: &str) -> String {
    format!("meshd-mark-{mesh_if}")
}

/// The nft script (replacing a table that is already there, atomically).
pub fn nft_mark_script(mesh_if: &str, port: u16, fwmark: u32) -> String {
    let t = nft_mark_table(mesh_if);
    format!(
        "add table ip {t}\n\
         delete table ip {t}\n\
         table ip {t} {{\n\
         \tchain premangle {{\n\
         \t\ttype filter hook prerouting priority mangle; policy accept;\n\
         \t\tudp dport {port} meta mark set ct mark\n\
         \t\tmeta l4proto tcp ct mark {fwmark:#x} meta mark set ct mark\n\
         \t\tmeta l4proto udp ct mark {fwmark:#x} meta mark set ct mark\n\
         \t}}\n\
         \tchain postmangle {{\n\
         \t\ttype filter hook postrouting priority mangle; policy accept;\n\
         \t\tudp sport {port} meta mark {fwmark:#x} ct mark set meta mark\n\
         \t\tmeta l4proto tcp meta mark {fwmark:#x} ct mark set meta mark\n\
         \t\tmeta l4proto udp meta mark {fwmark:#x} ct mark set meta mark\n\
         \t}}\n\
         }}\n"
    )
}

pub fn nft_mark_delete_cmd(mesh_if: &str) -> Cmd {
    Cmd::new("nft", &["delete", "table", "ip", &nft_mark_table(mesh_if)])
}

pub fn nft_mark_list_cmd(mesh_if: &str) -> Cmd {
    Cmd::new("nft", &["list", "table", "ip", &nft_mark_table(mesh_if)])
}

/// Does the listing of the table show both rules, for this port? (The mark
/// is printed in different notations by different nft versions, so it is not
/// compared.)
pub fn nft_mark_intact(listing: &str, port: u16) -> bool {
    let sets_ct = |l: &str| l.contains("ct mark set meta mark") || l.contains("ct mark set mark");
    listing.contains(&format!("udp dport {port} meta mark set ct mark"))
        && listing.lines().any(|l| {
            l.contains(&format!("udp sport {port} ")) && sets_ct(l)
        })
        // the rules by mark: the TCP connection's, and UDP's for a socket
        // of another port (the lookup of the lighthouse's name)
        && ["tcp", "udp"].iter().all(|p| {
            let by_mark = format!("l4proto {p} ");
            let has = |what: &dyn Fn(&str) -> bool| {
                listing.lines().any(|l| l.contains(&by_mark) && what(l))
            };
            has(&|l| l.contains("ct mark") && l.contains("meta mark set ct mark"))
                && has(&|l| l.contains("meta mark") && sets_ct(l))
        })
}

/// The IPv6 rule (see the module comment), as an nft script. The priority is
/// ahead of `raw`, where the earliest reverse-path checks sit.
pub fn nft_mark6_script(mesh_if: &str, fwmark: u32) -> String {
    let t = nft_mark_table(mesh_if);
    format!(
        "add table ip6 {t}\n\
         delete table ip6 {t}\n\
         table ip6 {t} {{\n\
         \tchain prerouting {{\n\
         \t\ttype filter hook prerouting priority -310; policy accept;\n\
         \t\tmeta l4proto {{ tcp, udp }} socket mark {fwmark:#x} meta mark set {fwmark:#x}\n\
         \t}}\n\
         }}\n"
    )
}

pub fn nft_mark6_delete_cmd(mesh_if: &str) -> Cmd {
    Cmd::new("nft", &["delete", "table", "ip6", &nft_mark_table(mesh_if)])
}

pub fn nft_mark6_list_cmd(mesh_if: &str) -> Cmd {
    Cmd::new("nft", &["list", "table", "ip6", &nft_mark_table(mesh_if)])
}

/// The ip6tables fallback: the `raw` table, both inserted at the top. It
/// gives a packet the mark of whatever socket it is for, meshd's or another.
pub fn ip6tables_mark_rules(mesh_if: &str) -> Vec<IptRule> {
    ["tcp", "udp"]
        .iter()
        .map(|proto| IptRule {
            table: Some("raw"),
            chain: "PREROUTING",
            pos: Some(1),
            spec: [
                "-p",
                proto,
                "-m",
                "socket",
                "--nowildcard",
                "--restore-skmark",
            ]
            .into_iter()
            .chain(["-m", "comment", "--comment"])
            .map(str::to_owned)
            .chain([ipt_tag(mesh_if)])
            .collect(),
        })
        .collect()
}

fn ip6tables_cmd(action: &str, rule: &IptRule) -> Cmd {
    let mut cmd = iptables_cmd(action, rule);
    cmd.prog = "ip6tables".to_owned();
    cmd
}

/// Delete the ip6tables rules tagged for `mesh_if`. Returns whether one
/// could not be deleted.
fn remove_tagged_ip6tables(runner: &dyn Runner, mesh_if: &str) -> bool {
    let list = Cmd::new("ip6tables", &["-w", "5", "-t", "raw", "-S", "PREROUTING"]);
    let save = match runner.run(&list) {
        Ok(o) if o.ok => o.stdout,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => return true,
        _ => return false,
    };
    let mut failed = false;
    for mut del in stale_iptables_deletes(&save, Some("raw"), &ipt_tag(mesh_if)) {
        del.prog = "ip6tables".to_owned();
        if !runner.run(&del).ok().is_some_and(|o| o.ok) {
            crate::errln!("meshd: could not remove an ip6tables rule: {del}");
            failed = true;
        }
    }
    failed
}

/// The iptables fallback (the `mangle` table), both inserted at the top.
pub fn iptables_mark_rules(mesh_if: &str, port: u16, fwmark: u32) -> Vec<IptRule> {
    let tag = ipt_tag(mesh_if);
    let s = |v: &[&str]| -> Vec<String> { v.iter().map(|x| (*x).to_owned()).collect() };
    let mut pre = s(&["-p", "udp", "--dport"]);
    pre.push(port.to_string());
    pre.extend(s(&["-m", "comment", "--comment"]));
    pre.push(tag.clone());
    pre.extend(s(&["-j", "CONNMARK", "--restore-mark"]));
    let mut post = s(&["-p", "udp", "--sport"]);
    post.push(port.to_string());
    post.extend(s(&["-m", "mark", "--mark"]));
    post.push(format!("{fwmark:#x}"));
    post.extend(s(&["-m", "comment", "--comment"]));
    post.push(tag);
    post.extend(s(&["-j", "CONNMARK", "--save-mark"]));
    // matched by the mark alone (see the module comment)
    let by_mark = |proto: &str, found: &str, chain, action: &str| IptRule {
        table: Some("mangle"),
        chain,
        pos: Some(1),
        spec: s(&["-p", proto, "-m", found, "--mark"])
            .into_iter()
            .chain([format!("{fwmark:#x}")])
            .chain(s(&["-m", "comment", "--comment"]))
            .chain([ipt_tag(mesh_if)])
            .chain(s(&["-j", "CONNMARK", action]))
            .collect(),
    };
    let mut rules = vec![
        IptRule {
            table: Some("mangle"),
            chain: "PREROUTING",
            pos: Some(1),
            spec: pre,
        },
        IptRule {
            table: Some("mangle"),
            chain: "POSTROUTING",
            pos: Some(1),
            spec: post,
        },
    ];
    for proto in ["tcp", "udp"] {
        rules.push(by_mark(proto, "connmark", "PREROUTING", "--restore-mark"));
        rules.push(by_mark(proto, "mark", "POSTROUTING", "--save-mark"));
    }
    rules
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Backend {
    Nft,
    Iptables,
}

struct Inner {
    backend: Option<Backend>,
    /// How the IPv6 rule is installed.
    backend6: Option<Backend>,
    port: Option<u16>,
}

/// The sysctl and the connmark rules of one meshd instance.
pub struct Marks {
    runner: Arc<dyn Runner>,
    mesh_if: String,
    fwmark: u32,
    state: Arc<StateFile>,
    /// `/proc`, replaceable in tests.
    pub proc_root: PathBuf,
    inner: Mutex<Inner>,
    repairs: AtomicU32,
}

fn read_sysctl(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|t| t.trim().to_owned())
}

impl Marks {
    pub fn new(
        runner: Arc<dyn Runner>,
        mesh_if: &str,
        fwmark: u32,
        state: Arc<StateFile>,
    ) -> Marks {
        Marks {
            runner,
            mesh_if: mesh_if.to_owned(),
            fwmark,
            state,
            proc_root: PathBuf::from("/proc"),
            inner: Mutex::new(Inner {
                backend: None,
                backend6: None,
                port: None,
            }),
            repairs: AtomicU32::new(0),
        }
    }

    /// The port of meshd's UDP socket (known once it is bound).
    pub fn set_port(&self, port: u16) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .port = Some(port);
    }

    /// How many times the rules had to be installed again.
    pub fn repairs(&self) -> u32 {
        self.repairs.load(Ordering::SeqCst)
    }

    pub fn installed(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .backend
            .is_some()
    }

    fn sysctl_path(&self) -> PathBuf {
        self.proc_root.join(SRC_VALID_MARK)
    }

    /// Whether `cmd` still shows what `holds` looks for. A tool that did not
    /// answer in time has not shown that it is gone.
    fn still_so(&self, cmd: &Cmd, holds: impl Fn(&crate::platform::cmd::Output) -> bool) -> bool {
        answer(&*self.runner, cmd).is_none_or(|o| o.is_some_and(|o| holds(&o)))
    }

    fn intact(&self, backend: Backend, port: u16) -> bool {
        match backend {
            Backend::Nft => self.still_so(&nft_mark_list_cmd(&self.mesh_if), |o| {
                nft_mark_intact(&o.stdout, port)
            }),
            Backend::Iptables => iptables_mark_rules(&self.mesh_if, port, self.fwmark)
                .iter()
                .all(|r| self.still_so(&iptables_cmd("-C", r), |_| true)),
        }
    }

    fn install_iptables(&self, port: u16) -> Result<(), String> {
        let rules = iptables_mark_rules(&self.mesh_if, port, self.fwmark);
        for (i, r) in rules.iter().enumerate() {
            if let Err(e) = run_checked(&*self.runner, &iptables_cmd("-I", r)) {
                for done in &rules[..i] {
                    let _ = self.runner.run(&iptables_cmd("-D", done));
                }
                return Err(e.to_string());
            }
        }
        Ok(())
    }

    /// Make the kernel treat replies to meshd's marked packets as marked:
    /// the sysctl and the rules. Installs what is missing (and says so if
    /// the rules had been installed before).
    pub fn ensure(&self) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(port) = g.port else {
            return Err("the UDP socket is not bound yet".to_owned());
        };
        // ---- net.ipv4.conf.all.src_valid_mark
        let path = self.sysctl_path();
        let cur = read_sysctl(&path).ok_or_else(|| format!("cannot read {}", path.display()))?;
        if cur != "1" {
            if !(cur == "0" || cur == "1") {
                return Err(format!("{} holds {cur:?}", path.display()));
            }
            // note the original value first (once: a later read may be our own 1)
            self.state
                .update(|c| {
                    if c.src_valid_mark_orig.is_none() {
                        c.src_valid_mark_orig = Some(cur.clone());
                    }
                })
                .map_err(|e| e.to_string())?;
            std::fs::write(&path, "1").map_err(|e| {
                format!(
                    "cannot set net.ipv4.conf.all.src_valid_mark=1 ({}): {e}",
                    path.display()
                )
            })?;
        }
        // ---- the rules
        if let Some(b) = g.backend {
            if self.intact(b, port) {
                return Ok(());
            }
            crate::errln!(
                "meshd: WARNING: meshd's connmark rules were gone or damaged (something reloaded \
                 or flushed the firewall); installing them again"
            );
            self.repairs.fetch_add(1, Ordering::SeqCst);
        }
        let script = nft_mark_script(&self.mesh_if, port, self.fwmark);
        self.state
            .update(|c| c.nft_marks = true)
            .map_err(|e| e.to_string())?;
        let nft = run_checked(&*self.runner, &Cmd::new("nft", &["-f", "-"]).stdin(script));
        match nft {
            Ok(_) => {
                g.backend = Some(Backend::Nft);
                return Ok(());
            }
            Err(e) => {
                crate::errln!(
                    "meshd: nft did not work for the connmark rules ({e}); trying iptables"
                )
            }
        }
        let _ = self.runner.run(&nft_mark_delete_cmd(&self.mesh_if));
        self.state
            .update(|c| {
                c.nft_marks = false;
                c.iptables_marks = true;
            })
            .map_err(|e| e.to_string())?;
        // by tag first: a half-damaged set must not be doubled
        remove_tagged_iptables(&*self.runner, "damaged", &ipt_tag(&self.mesh_if));
        match self.install_iptables(port) {
            Ok(()) => {
                g.backend = Some(Backend::Iptables);
                Ok(())
            }
            Err(e) => {
                let _ = self.state.update(|c| c.iptables_marks = false);
                g.backend = None;
                Err(format!(
                    "neither nft nor iptables could install the connmark rules: {e}"
                ))
            }
        }
    }

    fn intact6(&self, backend: Backend) -> bool {
        match backend {
            Backend::Nft => self.still_so(&nft_mark6_list_cmd(&self.mesh_if), |o| {
                o.stdout
                    .lines()
                    .any(|l| l.contains("socket mark") && l.contains("meta mark set"))
            }),
            Backend::Iptables => ip6tables_mark_rules(&self.mesh_if)
                .iter()
                .all(|r| self.still_so(&ip6tables_cmd("-C", r), |_| true)),
        }
    }

    /// Run `cmd`; `Err`: why it did not work. Quiet, because the caller says
    /// it once and this is tried again at every refresh.
    fn try_run(&self, cmd: &Cmd) -> Result<(), String> {
        match self.runner.run(cmd) {
            Ok(o) if o.ok => Ok(()),
            Ok(o) => Err(format!("`{cmd}` failed: {}", o.stderr.trim())),
            Err(e) => Err(format!("cannot run `{}`: {e}", cmd.prog)),
        }
    }

    /// Put in the IPv6 rule, or put it back.
    pub fn ensure6(&self) -> Result<(), String> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(b) = g.backend6 {
            if self.intact6(b) {
                return Ok(());
            }
            crate::errln!(
                "meshd: WARNING: meshd's IPv6 mark rule was gone or damaged; installing it again"
            );
            self.repairs.fetch_add(1, Ordering::SeqCst);
            g.backend6 = None;
        }
        let script = nft_mark6_script(&self.mesh_if, self.fwmark);
        let Err(nft) = self.try_run(&Cmd::new("nft", &["-f", "-"]).stdin(script)) else {
            g.backend6 = Some(Backend::Nft);
            return Ok(());
        };
        // by tag first: a half-damaged set must not be doubled
        remove_tagged_ip6tables(&*self.runner, &self.mesh_if);
        for r in ip6tables_mark_rules(&self.mesh_if) {
            if let Err(e) = self.try_run(&ip6tables_cmd("-I", &r)) {
                remove_tagged_ip6tables(&*self.runner, &self.mesh_if);
                return Err(format!("{nft}; {e}"));
            }
        }
        g.backend6 = Some(Backend::Iptables);
        Ok(())
    }

    /// Take the IPv6 rule out, if this run put it in. Returns whether it is
    /// gone.
    pub fn remove6(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let gone = match g.backend6 {
            None => true,
            Some(Backend::Nft) => {
                self.try_run(&nft_mark6_delete_cmd(&self.mesh_if)).is_ok()
                    || is_gone(&*self.runner, &nft_mark6_list_cmd(&self.mesh_if))
            }
            Some(Backend::Iptables) => !remove_tagged_ip6tables(&*self.runner, &self.mesh_if),
        };
        if gone {
            g.backend6 = None;
        }
        gone
    }

    /// Remove the rules and put the sysctl back. Returns whether everything
    /// is undone.
    pub fn remove(&self) -> bool {
        let mut clean = self.remove6();
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let snap = self.state.snapshot();
        if g.backend == Some(Backend::Nft) || snap.nft_marks {
            let gone = run_checked(&*self.runner, &nft_mark_delete_cmd(&self.mesh_if)).is_ok()
                || is_gone(&*self.runner, &nft_mark_list_cmd(&self.mesh_if));
            if gone {
                let _ = self.state.update(|c| c.nft_marks = false);
            } else {
                clean = false;
            }
        }
        if g.backend == Some(Backend::Iptables) || snap.iptables_marks {
            if remove_tagged_iptables(&*self.runner, "our", &ipt_tag(&self.mesh_if)) {
                clean = false;
            } else {
                let _ = self.state.update(|c| c.iptables_marks = false);
            }
        }
        g.backend = None;
        if let Some(orig) = snap.src_valid_mark_orig {
            let path = self.sysctl_path();
            let cur = read_sysctl(&path).unwrap_or_default();
            if cur == "1" && orig != "1" {
                if let Err(e) = std::fs::write(&path, &orig) {
                    crate::errln!("meshd: cannot restore src_valid_mark to {orig}: {e}");
                    clean = false;
                }
            } else if cur != "1" {
                crate::errln!(
                    "meshd: src_valid_mark is {cur} (meshd set it to 1); someone changed it, so \
                     it is left alone"
                );
            }
            if clean {
                let _ = self.state.update(|c| c.src_valid_mark_orig = None);
            }
        }
        clean
    }
}

/// At start: undo what a run that ended without cleaning up left (the
/// sysctl, the nft table, the tagged mangle rules). `mesh_if` is the
/// interface the run used (the one named in its state file).
pub fn recover(runner: &dyn Runner, proc_root: &Path, prev: &Changes, mesh_if: &str) {
    if let Some(orig) = &prev.src_valid_mark_orig {
        let path = proc_root.join(SRC_VALID_MARK);
        let cur = read_sysctl(&path).unwrap_or_default();
        if cur == "1" && orig != "1" {
            match std::fs::write(&path, orig) {
                Ok(()) => crate::errln!(
                    "meshd: restored src_valid_mark to {orig} (an earlier meshd that ended \
                     without cleaning up had set it)"
                ),
                Err(e) => crate::errln!("meshd: cannot restore src_valid_mark to {orig}: {e}"),
            }
        }
    }
    remove_stale_marks(runner, mesh_if);
}

/// Remove an earlier run's connmark objects for `mesh_if`, if any.
pub fn remove_stale_marks(runner: &dyn Runner, mesh_if: &str) {
    if runner
        .run(&nft_mark_delete_cmd(mesh_if))
        .ok()
        .is_some_and(|o| o.ok)
    {
        crate::errln!(
            "meshd: removed a stale nft table `ip {}` from an earlier run",
            nft_mark_table(mesh_if)
        );
    }
    // the mangle rules are removed together with the forwarding ones, by tag
    // (see `remove_stale_firewall`); the IPv6 rule is removed here
    if runner
        .run(&nft_mark6_delete_cmd(mesh_if))
        .ok()
        .is_some_and(|o| o.ok)
    {
        crate::errln!(
            "meshd: removed a stale nft table `ip6 {}` from an earlier run",
            nft_mark_table(mesh_if)
        );
    }
    remove_tagged_ip6tables(runner, mesh_if);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::{FakeRunner, Output};

    fn proc_with(v: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-marks-{:016x}", rand::random::<u64>()));
        let f = d.join(SRC_VALID_MARK);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, v).unwrap();
        d
    }

    #[test]
    fn nft_script_and_iptables_text() {
        assert_eq!(
            nft_mark_script("mesh0", 41000, 0xca6c),
            "add table ip meshd-mark-mesh0\n\
             delete table ip meshd-mark-mesh0\n\
             table ip meshd-mark-mesh0 {\n\
             \tchain premangle {\n\
             \t\ttype filter hook prerouting priority mangle; policy accept;\n\
             \t\tudp dport 41000 meta mark set ct mark\n\
             \t\tmeta l4proto tcp ct mark 0xca6c meta mark set ct mark\n\
             \t\tmeta l4proto udp ct mark 0xca6c meta mark set ct mark\n\
             \t}\n\
             \tchain postmangle {\n\
             \t\ttype filter hook postrouting priority mangle; policy accept;\n\
             \t\tudp sport 41000 meta mark 0xca6c ct mark set meta mark\n\
             \t\tmeta l4proto tcp meta mark 0xca6c ct mark set meta mark\n\
             \t\tmeta l4proto udp meta mark 0xca6c ct mark set meta mark\n\
             \t}\n\
             }\n"
        );
        let r = iptables_mark_rules("mesh0", 41000, 0xca6c);
        assert_eq!(
            iptables_cmd("-I", &r[0]).to_string(),
            "iptables -w 5 -t mangle -I PREROUTING 1 -p udp --dport 41000 -m comment --comment meshd:mesh0 -j CONNMARK --restore-mark"
        );
        assert_eq!(
            iptables_cmd("-I", &r[1]).to_string(),
            "iptables -w 5 -t mangle -I POSTROUTING 1 -p udp --sport 41000 -m mark --mark 0xca6c -m comment --comment meshd:mesh0 -j CONNMARK --save-mark"
        );
        assert_eq!(
            iptables_cmd("-I", &r[2]).to_string(),
            "iptables -w 5 -t mangle -I PREROUTING 1 -p tcp -m connmark --mark 0xca6c -m comment --comment meshd:mesh0 -j CONNMARK --restore-mark"
        );
        assert_eq!(
            iptables_cmd("-I", &r[3]).to_string(),
            "iptables -w 5 -t mangle -I POSTROUTING 1 -p tcp -m mark --mark 0xca6c -m comment --comment meshd:mesh0 -j CONNMARK --save-mark"
        );
        assert_eq!(
            iptables_cmd("-C", &r[0]).to_string(),
            "iptables -w 5 -t mangle -C PREROUTING -p udp --dport 41000 -m comment --comment meshd:mesh0 -j CONNMARK --restore-mark"
        );
        // two instances never share a name
        assert_ne!(nft_mark_table("mesh0"), nft_mark_table("mesh1"));
    }

    #[test]
    fn the_listing_check_wants_both_rules_for_this_port() {
        let ok = "table ip meshd-mark-mesh0 {\n chain premangle {\n  type filter hook prerouting priority mangle; policy accept;\n  udp dport 41000 meta mark set ct mark\n  meta l4proto tcp ct mark 0xca6c meta mark set ct mark\n  meta l4proto udp ct mark 0xca6c meta mark set ct mark\n }\n chain postmangle {\n  type filter hook postrouting priority mangle; policy accept;\n  udp sport 41000 meta mark 0xca6c ct mark set meta mark\n  meta l4proto tcp meta mark 0xca6c ct mark set meta mark\n  meta l4proto udp meta mark 0xca6c ct mark set meta mark\n }\n}\n";
        assert!(nft_mark_intact(ok, 41000));
        assert!(nft_mark_intact(&ok.replace("0xca6c", "0x0000ca6c"), 41000));
        assert!(!nft_mark_intact(ok, 41001));
        assert!(!nft_mark_intact("table ip meshd-mark-mesh0 {\n}\n", 41000));
        // a table of an older meshd (UDP rules only) is not intact: it is
        // installed again
        let old = ok.replace(
            "  meta l4proto tcp ct mark 0xca6c meta mark set ct mark\n",
            "",
        );
        assert!(!nft_mark_intact(&old, 41000));
        let old = ok.replace(
            "  meta l4proto tcp meta mark 0xca6c ct mark set meta mark\n",
            "",
        );
        assert!(!nft_mark_intact(&old, 41000));
    }

    #[test]
    fn ensure_sets_the_sysctl_and_installs_through_nft_and_remove_undoes_it() {
        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner.clone(), "mesh0", 0xca6c, state.clone());
        m.proc_root = proc_with("0\n");
        assert!(m.ensure().is_err(), "no port yet");
        m.set_port(41000);
        assert!(m.ensure().is_ok());
        assert_eq!(
            std::fs::read_to_string(m.sysctl_path()).unwrap().trim(),
            "1"
        );
        let snap = state.snapshot();
        assert_eq!(snap.src_valid_mark_orig.as_deref(), Some("0"));
        assert!(snap.nft_marks && !snap.iptables_marks);
        assert!(m.installed());
        let lines = runner.lines();
        assert_eq!(lines, vec!["nft -f - <stdin>"]);
        // a second ensure with an intact table does nothing and does not count
        runner.script(
            "nft list table ip meshd-mark-mesh0",
            Output::success(&nft_mark_script("mesh0", 41000, 0xca6c)),
        );
        runner.clear();
        assert!(m.ensure().is_ok());
        assert_eq!(runner.lines(), vec!["nft list table ip meshd-mark-mesh0"]);
        assert_eq!(m.repairs(), 0);
        runner.clear();
        assert!(m.remove());
        assert_eq!(
            std::fs::read_to_string(m.sysctl_path()).unwrap().trim(),
            "0"
        );
        assert!(!m.installed());
        let snap = state.snapshot();
        assert!(!snap.nft_marks && snap.src_valid_mark_orig.is_none());
        assert!(runner
            .lines()
            .contains(&"nft delete table ip meshd-mark-mesh0".to_owned()));
    }

    #[test]
    fn a_hung_nft_at_the_stop_keeps_the_record() {
        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner.clone(), "mesh0", 0xca6c, state.clone());
        m.proc_root = proc_with("0\n");
        m.set_port(41000);
        assert!(m.ensure().is_ok());
        runner.on(|c| (c.prog == "nft").then(|| Err(std::io::ErrorKind::TimedOut.into())));
        assert!(!m.remove());
        assert!(state.snapshot().nft_marks);
    }

    #[test]
    fn a_list_that_does_not_answer_in_time_is_not_a_table_that_is_gone() {
        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner.clone(), "mesh0", 0xca6c, state);
        m.proc_root = proc_with("1\n");
        m.set_port(41000);
        m.ensure().unwrap();
        m.ensure6().unwrap();
        runner.on(|c| (c.args[0] == "list").then(|| Err(std::io::ErrorKind::TimedOut.into())));
        runner.clear();
        m.ensure().unwrap();
        m.ensure6().unwrap();
        assert_eq!(m.repairs(), 0);
        assert!(runner.lines().iter().all(|l| l.starts_with("nft list ")));
    }

    #[test]
    fn a_table_that_went_missing_is_installed_again_and_counted() {
        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner.clone(), "mesh0", 0xca6c, state);
        m.proc_root = proc_with("1\n");
        m.set_port(41000);
        m.ensure().unwrap();
        assert_eq!(m.repairs(), 0);
        // `nft list table` fails: somebody deleted it
        runner.script(
            "nft list table ip meshd-mark-mesh0",
            Output::failure("Error: No such file or directory"),
        );
        runner.clear();
        m.ensure().unwrap();
        assert_eq!(m.repairs(), 1);
        assert_eq!(
            runner.lines(),
            vec!["nft list table ip meshd-mark-mesh0", "nft -f - <stdin>"]
        );
        // the sysctl was already 1: not ours to record or restore
        assert!(m.state.snapshot().src_valid_mark_orig.is_none());
    }

    #[test]
    fn without_nft_the_mangle_rules_are_used_and_removed_by_tag() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(|c| {
            (c.prog == "nft" && c.stdin.is_some()).then(|| Ok(Output::failure("nft: not found")))
        });
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner.clone(), "mesh0", 0xca6c, state.clone());
        m.proc_root = proc_with("0");
        m.set_port(41000);
        m.ensure().unwrap();
        let snap = state.snapshot();
        assert!(snap.iptables_marks && !snap.nft_marks);
        let lines = runner.lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("-t mangle -I PREROUTING 1")));
        assert!(lines
            .iter()
            .any(|l| l.contains("-t mangle -I POSTROUTING 1") && l.contains("--save-mark")));
        runner.clear();
        runner.script(
            "iptables -w 5 -t mangle -S PREROUTING",
            Output::success(
                "-P PREROUTING ACCEPT\n-A PREROUTING -p udp -m udp --dport 41000 -m comment --comment meshd:mesh0 -j CONNMARK --restore-mark\n-A PREROUTING -p udp -m comment --comment meshd:mesh1 -j CONNMARK --restore-mark\n",
            ),
        );
        assert!(m.remove());
        let lines = runner.lines();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("-t mangle -D PREROUTING") && l.contains("meshd:mesh0")),
            "{lines:?}"
        );
        assert!(
            !lines
                .iter()
                .any(|l| l.contains("-D") && l.contains("meshd:mesh1")),
            "another instance's rule is not touched: {lines:?}"
        );
    }

    #[test]
    fn when_nothing_works_it_is_an_error_and_nothing_stays_recorded() {
        let runner = Arc::new(FakeRunner::new());
        runner.on(|c| {
            (c.prog == "nft" || c.prog == "iptables").then(|| Ok(Output::failure("not available")))
        });
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner, "mesh0", 0xca6c, state.clone());
        m.proc_root = proc_with("1");
        m.set_port(41000);
        let e = m.ensure().unwrap_err();
        assert!(e.contains("neither nft nor iptables"), "{e}");
        let s = state.snapshot();
        assert!(!s.nft_marks && !s.iptables_marks);
        assert!(!m.installed());
    }

    #[test]
    fn the_ipv6_rule_goes_in_is_put_back_and_taken_out() {
        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let mut m = Marks::new(runner.clone(), "mesh0", 0xca6c, state);
        m.proc_root = proc_with("0\n");
        // nothing to take out: no command at all
        assert!(m.remove6() && runner.lines().is_empty());
        m.ensure6().unwrap();
        assert_eq!(runner.lines(), vec!["nft -f - <stdin>"]);
        let script = nft_mark6_script("mesh0", 0xca6c);
        assert!(script.contains("priority -310;"), "{script}");
        assert!(script.contains("socket mark 0xca6c meta mark set 0xca6c"));
        runner.script(
            "nft list table ip6 meshd-mark-mesh0",
            Output::success(&script),
        );
        m.ensure6().unwrap();
        assert_eq!(m.repairs(), 0);
        runner.script(
            "nft list table ip6 meshd-mark-mesh0",
            Output::failure("Error: No such file or directory"),
        );
        m.ensure6().unwrap();
        assert_eq!(m.repairs(), 1);
        runner.clear();
        assert!(m.remove());
        assert!(runner
            .lines()
            .contains(&"nft delete table ip6 meshd-mark-mesh0".to_owned()));
    }

    #[test]
    fn without_nft_the_ipv6_rule_is_ip6tables_and_without_both_an_error() {
        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let m = Marks::new(runner.clone(), "mesh0", 0xca6c, state);
        runner.on(|c| (c.prog == "nft").then(|| Ok(Output::failure("no nft"))));
        m.ensure6().unwrap();
        for proto in ["tcp", "udp"] {
            let want = format!(
                "ip6tables -w 5 -t raw -I PREROUTING 1 -p {proto} -m socket --nowildcard \
                 --restore-skmark -m comment --comment meshd:mesh0"
            );
            assert!(runner.lines().contains(&want), "{:?}", runner.lines());
        }
        assert!(m.remove6());

        let runner = Arc::new(FakeRunner::new());
        let state = Arc::new(StateFile::memory());
        let m = Marks::new(runner.clone(), "mesh0", 0xca6c, state);
        runner.on(|c| (c.prog != "ip").then(|| Ok(Output::failure("not here"))));
        let e = m.ensure6().unwrap_err();
        assert!(e.contains("not here"), "{e}");
        runner.clear();
        assert!(m.remove6() && runner.lines().is_empty());
    }

    #[test]
    fn a_stale_ipv6_rule_is_removed_at_the_next_start() {
        let runner = FakeRunner::new();
        runner.script(
            "ip6tables -w 5 -t raw -S PREROUTING",
            Output::success(
                "-P PREROUTING ACCEPT\n\
                 -A PREROUTING -p udp -m socket --nowildcard --restore-skmark -m comment \
                 --comment \"meshd:mesh0\"\n\
                 -A PREROUTING -p udp -m comment --comment \"meshd:mesh1\"\n",
            ),
        );
        remove_stale_marks(&runner, "mesh0");
        let lines = runner.lines();
        assert!(lines.contains(&"nft delete table ip6 meshd-mark-mesh0".to_owned()));
        let gone: Vec<&String> = lines.iter().filter(|l| l.contains(" -D ")).collect();
        assert_eq!(gone.len(), 1, "{lines:?}");
        assert!(gone[0].starts_with("ip6tables -w 5 -t raw -D PREROUTING -p udp"));
    }

    #[test]
    fn recovery_restores_only_what_it_set() {
        let runner = FakeRunner::new();
        let proc = proc_with("1");
        let prev = Changes {
            src_valid_mark_orig: Some("0".into()),
            nft_marks: true,
            ..Changes::default()
        };
        recover(&runner, &proc, &prev, "mesh0");
        assert_eq!(
            std::fs::read_to_string(proc.join(SRC_VALID_MARK)).unwrap(),
            "0"
        );
        assert!(runner
            .lines()
            .contains(&"nft delete table ip meshd-mark-mesh0".to_owned()));
        // someone else set it to 0 meanwhile and then to 1: still ours to
        // undo only if the file says we changed it
        let proc = proc_with("1");
        recover(&runner, &proc, &Changes::default(), "mesh0");
        assert_eq!(
            std::fs::read_to_string(proc.join(SRC_VALID_MARK)).unwrap(),
            "1",
            "never recorded, so never restored"
        );
    }
}
