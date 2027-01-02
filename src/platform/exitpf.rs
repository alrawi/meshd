//! macOS: end the connections that were open before the exit route went in.
//!
//! The exit route takes new connections; one that is already open keeps its
//! source address and goes on by the network card (the system looks for the
//! way by that address, through the scoped default). `pf` rules in an anchor
//! of their own end those: on every card a TCP packet that belongs to no
//! connection `pf` saw begin is answered with a reset, so that the program
//! connects again, now through the tunnel. QUIC cannot be told old from new
//! that way: UDP to port 443 beyond the local networks is blocked for
//! [`UDP_BLOCK`], longer than a QUIC session lives without an answer.
//!
//! A connection from outside gets its state when this computer answers it,
//! so the rules let nothing in that would not get in without them.
//!
//! The rules are in while the exit route is. They have no `quick`, so rules
//! of anyone else that come after them still decide; where a `block` without
//! `quick` comes before them, which they would overrule, they stay out.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::platform::cmd::{failure_text, Cmd, Output, Runner};
use crate::platform::nat::{flush_if_there, parse_pf_token, PF_ANCHOR};
use crate::platform::state::StateFile;

/// The anchor of these rules (the one for forwarding is another).
pub const ANCHOR: &str = "com.apple/meshd-exit";

/// How long UDP to port 443 is blocked after the exit route went in.
pub const UDP_BLOCK: Duration = Duration::from_secs(90);

/// How often [`ExitPf::tick`] looks at the cards' addresses.
const LOOK: Duration = Duration::from_secs(1);

/// So many addresses of the lighthouse are let through at most.
const LIGHTHOUSES: usize = 16;

/// A card's netmask makes a network local down to this length only: a wider
/// one (a DHCP server's to say) would leave half the internet alone.
const SHORTEST4: u8 = 8;
const SHORTEST6: u8 = 32;

/// How deep anchors are followed into anchors.
const DEPTH: u8 = 4;

/// The local networks, whatever the cards say.
const LOCAL: [&str; 6] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
];

/// An address of an up interface that is not a loopback one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardAddr {
    pub name: String,
    pub ip: IpAddr,
    pub prefix: u8,
}

/// What lists the addresses of all interfaces.
pub type Cards = Box<dyn Fn() -> Vec<CardAddr> + Send + Sync>;

/// What the rules are made of.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// Each network card with its addresses and prefix lengths.
    pub cards: BTreeMap<String, Vec<(IpAddr, u8)>>,
    /// The mesh interface.
    pub tunnel: String,
    /// Where meshd's TCP connection to the lighthouse may go.
    pub lighthouse: BTreeSet<SocketAddr>,
    /// The ports of meshd's UDP sockets.
    pub udp_ports: BTreeSet<u16>,
    /// The mesh's networks.
    pub mesh: BTreeSet<(IpAddr, u8)>,
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// The network cards among `all`: not a loopback or tunnel interface, and
/// with an address that leads further than its link. `way`, the interface of
/// the default route, is one whatever its name (a PPP modem's). The mesh's
/// own address is no card's (a network may hand it out too).
pub fn cards_of(all: &[CardAddr], mesh_if: &str, way: &str) -> BTreeMap<String, Vec<(IpAddr, u8)>> {
    const NO_CARD: [&str; 8] = ["lo", "utun", "tun", "tap", "ppp", "ipsec", "gif", "stf"];
    let mesh: BTreeSet<IpAddr> = all
        .iter()
        .filter(|a| a.name == mesh_if)
        .map(|a| a.ip)
        .collect();
    let mut cards: BTreeMap<String, Vec<(IpAddr, u8)>> = BTreeMap::new();
    for a in all {
        let tunnel =
            a.name == mesh_if || a.name != way && NO_CARD.iter().any(|p| a.name.starts_with(p));
        let usable = !a.ip.is_loopback() && !a.ip.is_unspecified() && !link_local(a.ip);
        if !tunnel && usable && !mesh.contains(&a.ip) {
            cards
                .entry(a.name.clone())
                .or_default()
                .push((a.ip, a.prefix));
        }
    }
    for addrs in cards.values_mut() {
        addrs.sort();
        addrs.dedup();
    }
    cards
}

/// The network `ip/prefix` lies in, as text.
fn network(ip: IpAddr, prefix: u8) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let p = prefix.min(32);
            let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
            format!("{}/{p}", Ipv4Addr::from(u32::from(v4) & mask))
        }
        IpAddr::V6(v6) => {
            let p = prefix.min(128);
            let mask = u128::MAX.checked_shl(128 - u32::from(p)).unwrap_or(0);
            format!("{}/{p}", Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// What follows `to any` to mean every port but these.
fn but(ports: &BTreeSet<u16>) -> Vec<String> {
    let ports: Vec<u16> = ports.iter().copied().collect();
    match (ports.first(), ports.last()) {
        (Some(low), Some(high)) if low == high => vec![format!(" port != {low}")],
        (Some(low), Some(high)) => {
            let mut out = vec![format!(" port < {low}"), format!(" port > {high}")];
            out.extend(
                ports
                    .windows(2)
                    .map(|w| format!(" port {} >< {}", w[0], w[1])),
            );
            out
        }
        _ => vec![String::new()],
    }
}

/// Would a pass rule of meshd's, coming after it, overrule this line of
/// `pfctl -s rules`: a rule without `quick` that can match TCP or UDP going
/// out by a card, and that blocks or says which way the packet goes?
fn overruled(line: &str, cards: &BTreeMap<String, Vec<(IpAddr, u8)>>) -> bool {
    // (a label may say anything)
    let line = line.split(" label \"").next().unwrap_or_default();
    let words: Vec<&str> = line.split_whitespace().collect();
    let routed = ["route-to", "reply-to", "dup-to", "rtable"];
    let counts = match words.first() {
        Some(&"block") => true,
        Some(&"pass") => words.iter().any(|w| routed.contains(w)),
        _ => false,
    };
    if !counts || words.contains(&"quick") || words.contains(&"in") {
        return false;
    }
    let after = |word: &str| {
        let at = words.iter().position(|w| *w == word)?;
        words.get(at + 1).copied()
    };
    // one interface that is not a card (a group's name has no number)
    let elsewhere = after("on").is_some_and(|on| {
        on != "!" && on.ends_with(|c: char| c.is_ascii_digit()) && !cards.contains_key(on)
    });
    let other = after("proto").is_some_and(|p| !["tcp", "udp", "{"].contains(&p));
    !elsewhere && !other
}

/// The anchor's text. With `block_udp`, UDP to port 443 is blocked too.
///
/// The last rule that matches decides, so each block comes first and what is
/// let through after it.
pub fn rules(plan: &Plan, block_udp: bool) -> String {
    let mut local: Vec<String> = LOCAL.iter().map(|n| (*n).to_owned()).collect();
    for &(ip, prefix) in plan.cards.values().flatten() {
        let shortest = if ip.is_ipv4() { SHORTEST4 } else { SHORTEST6 };
        if prefix >= shortest {
            let net = network(ip, prefix);
            if !local.contains(&net) {
                local.push(net);
            }
        }
    }
    for &(ip, prefix) in &plan.mesh {
        let net = network(ip, prefix);
        if !local.contains(&net) {
            local.push(net);
        }
    }
    let mut out = format!("table <meshd_local> const {{ {} }}\n", local.join(", "));
    for card in plan.cards.keys() {
        let _ = writeln!(
            out,
            "block return-rst out on {card} proto tcp from any to any"
        );
        // what begins here, and the answer to what begins outside: the other
        // firewall's rules alone say what comes in
        for flags in ["S/SA", "SA/SA"] {
            let _ = writeln!(
                out,
                "pass out on {card} proto tcp from any to any flags {flags} keep state"
            );
        }
        // without a state for what is on its way, and with one for what
        // begins: its answer gets back in under a firewall that wants one
        let mut ends = vec!["<meshd_local>".to_owned()];
        for a in &plan.lighthouse {
            ends.push(format!("{} port = {}", a.ip(), a.port()));
        }
        for to in ends {
            for last in ["no state", "flags S/SA keep state"] {
                let _ = writeln!(out, "pass out on {card} proto tcp from any to {to} {last}");
            }
        }
        if block_udp {
            let _ = writeln!(
                out,
                "block return out on {card} proto udp from any to any port = 443"
            );
            let _ = writeln!(
                out,
                "pass out on {card} proto udp from any to <meshd_local> port = 443 keep state"
            );
            for port in &plan.udp_ports {
                let _ = writeln!(
                    out,
                    "pass out on {card} proto udp from any port = {port} to any keep state"
                );
            }
            // a server that goes on sending would make a state of somebody
            // else's `pass in`, and the QUIC session would live on
            for to in but(&plan.udp_ports) {
                let _ = writeln!(
                    out,
                    "block drop in on {card} proto udp from ! <meshd_local> port = 443 to any{to}"
                );
            }
        }
    }
    // what began on a card and is now led into the tunnel (forwarding on)
    // still has the card's address. So have this machine's answers to computers
    // of the mesh, and of networks behind them, that reach it by that address:
    // only what is on its way past all of those is ended
    for &(ip, _) in plan.cards.values().flatten() {
        let tunnel = &plan.tunnel;
        let _ = writeln!(
            out,
            "block return-rst out on {tunnel} proto tcp from {ip} to ! <meshd_local>"
        );
        if block_udp {
            let _ = writeln!(
                out,
                "block return out on {tunnel} proto udp from {ip} to ! <meshd_local> port = 443"
            );
        }
    }
    out
}

/// Whether the rules could do their work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Ended {
    /// There are no rules to speak of.
    #[default]
    Not,
    /// The connections opened before the exit are ended.
    Yes,
    /// They are, but for those of programs on macOS's own network code:
    /// before macOS 26 the rules do not end them.
    ButApples,
    /// The rules could not be put in, and why.
    Failed(String),
}

/// What was ended, as [`Ended::Yes`] and [`Ended::ButApples`] say it.
pub const ENDED_ALL: &str = "TCP and QUIC connections opened before it came up were ended";
pub const ENDED_BUT_APPLES: &str = "TCP and QUIC connections opened before it came up were \
                                    ended, but not those of programs on macOS's own network \
                                    code (Safari, Mail): restart these";

/// The Darwin of macOS 26.
const DARWIN_ENDS_APPLES: u32 = 25;

#[derive(Default)]
struct Inner {
    /// Since when the exit route has been in.
    since: Option<Instant>,
    /// The interface of the default route.
    way: String,
    /// The rules that are loaded, and whether they block UDP.
    loaded: Option<(String, bool)>,
    /// The states of the cards' addresses have been ended since the rules
    /// came in.
    killed: bool,
    /// The reference to `pf`.
    token: Option<String>,
    /// Why the last look failed: nothing more is tried by the clock then.
    why: Option<String>,
    /// The cards as last seen, and when.
    seen: BTreeMap<String, Vec<(IpAddr, u8)>>,
    looked: Option<Instant>,
    /// The lighthouse or a port changed: the rules have to be made again.
    stale: bool,
    lighthouse: BTreeSet<SocketAddr>,
    udp_ports: BTreeSet<u16>,
    mesh: BTreeSet<(IpAddr, u8)>,
}

pub struct ExitPf {
    runner: Arc<dyn Runner>,
    state: Arc<StateFile>,
    mesh_if: String,
    pub cards: Cards,
    /// [`UDP_BLOCK`], replaceable in tests.
    pub udp_block: Duration,
    inner: Mutex<Inner>,
}

fn lock(m: &Mutex<Inner>) -> MutexGuard<'_, Inner> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ExitPf {
    pub fn new(
        runner: Arc<dyn Runner>,
        state: Arc<StateFile>,
        mesh_if: &str,
        cards: Cards,
    ) -> ExitPf {
        ExitPf {
            runner,
            state,
            mesh_if: mesh_if.to_owned(),
            cards,
            udp_block: UDP_BLOCK,
            inner: Mutex::new(Inner::default()),
        }
    }

    /// Where meshd's TCP connection to the lighthouse may go.
    pub fn set_lighthouse(&self, at: &[SocketAddr]) {
        let mut g = lock(&self.inner);
        let at: BTreeSet<SocketAddr> = at.iter().copied().take(LIGHTHOUSES).collect();
        g.stale |= g.lighthouse != at;
        g.lighthouse = at;
    }

    /// A network of the mesh.
    pub fn add_mesh(&self, net: IpAddr, prefix: u8) {
        let mut g = lock(&self.inner);
        g.stale |= g.mesh.insert((net, prefix));
    }

    /// A port meshd's UDP is sent from.
    pub fn add_udp_port(&self, port: u16) {
        let mut g = lock(&self.inner);
        g.stale |= g.udp_ports.insert(port);
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<Output, String> {
        let mut cmd = Cmd::new("pfctl", args);
        if let Some(text) = stdin {
            cmd = cmd.stdin(text);
        }
        match self.runner.run(&cmd) {
            Ok(o) if o.ok => Ok(o),
            Ok(o) => Err(format!("`{cmd}` failed: {}", failure_text(&o))),
            Err(e) => Err(format!("cannot run pfctl: {e}")),
        }
    }

    /// What the rules end, by the system's version. One that cannot be told
    /// is taken for an old one.
    fn ended(&self) -> Ended {
        let cmd = Cmd::new("sysctl", &["-n", "kern.osrelease"]);
        let darwin = self.runner.run(&cmd).ok().filter(|o| o.ok).and_then(|o| {
            let major = o.stdout.trim().split('.').next()?;
            major.parse::<u32>().ok()
        });
        if darwin.is_some_and(|v| v >= DARWIN_ENDS_APPLES) {
            Ended::Yes
        } else {
            Ended::ButApples
        }
    }

    fn pfctl(&self, args: &[&str]) -> Result<(), String> {
        self.run(args, None).map(|_| ())
    }

    /// What `pfctl` lists (its remarks go to stderr).
    fn list(&self, args: &[&str]) -> Result<String, String> {
        self.run(args, None).map(|o| o.stdout)
    }

    fn enabled(&self) -> Result<bool, String> {
        Ok(self
            .run(&["-s", "info"], None)?
            .combined()
            .contains("Status: Enabled"))
    }

    fn anchor_full(&self) -> bool {
        self.list(&["-a", ANCHOR, "-s", "rules"])
            .is_ok_and(|r| r.contains("block "))
    }

    /// The anchors that the line `anchor "name"` reads within `within`.
    fn read_by(&self, within: &str, name: &str) -> Result<Vec<String>, String> {
        let path = match name.strip_prefix('/') {
            Some(whole) => whole.to_owned(),
            None if within.is_empty() => name.to_owned(),
            None => format!("{within}/{name}"),
        };
        let Some(above) = path.strip_suffix("/*") else {
            return Ok(vec![path]);
        };
        let mut all: Vec<String> = self
            .list(&["-a", above, "-s", "Anchors"])?
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        all.sort();
        Ok(all)
    }

    /// The rules of the anchor `at` (empty: the main ruleset), and of those
    /// it reads: is one of them overruled by meshd's?
    fn look(
        &self,
        at: &str,
        rules: &str,
        cards: &BTreeMap<String, Vec<(IpAddr, u8)>>,
        depth: u8,
    ) -> Result<(), String> {
        for line in rules.lines().map(str::trim) {
            if overruled(line, cards) {
                let place = if at.is_empty() {
                    "the main ruleset".to_owned()
                } else {
                    format!("the anchor {at}")
                };
                return Err(format!(
                    "a rule of another firewall, `{line}` in {place}, would be overruled by \
                     meshd's"
                ));
            }
            let Some(name) = line.strip_prefix("anchor \"") else {
                continue;
            };
            let Some((name, rest)) = name.split_once('"') else {
                continue;
            };
            if depth == 0 || rest.split_whitespace().any(|w| w == "in") {
                continue;
            }
            for path in self.read_by(at, name)? {
                let rules = self.list(&["-a", &path, "-s", "rules"])?;
                self.look(&path, &rules, cards, depth - 1)?;
            }
        }
        Ok(())
    }

    /// May the rules be in? The main ruleset must read their anchor, and
    /// nothing read before them may be undone by them.
    fn may_load(&self, cards: &BTreeMap<String, Vec<(IpAddr, u8)>>) -> Result<(), String> {
        let main = self.list(&["-s", "rules"])?;
        // (the filter rules' line, not `scrub-anchor` and its like)
        let ours = |l: &str| l.trim_start().starts_with("anchor \"com.apple/*\"");
        if !main.lines().any(ours) {
            return Err("the main pf ruleset has no anchor \"com.apple/*\"".to_owned());
        }
        let before: Vec<&str> = main.lines().take_while(|l| !ours(l)).collect();
        self.look("", &before.join("\n"), cards, DEPTH)?;
        // (`com.apple/*` reads them in the order of their names)
        for path in self.read_by("", "com.apple/*")? {
            if path.as_str() < ANCHOR && path != PF_ANCHOR {
                let rules = self.list(&["-a", &path, "-s", "rules"])?;
                self.look(&path, &rules, cards, DEPTH)?;
            }
        }
        Ok(())
    }

    /// The exit route is in and the default route is on `way`: see that the
    /// rules are, as they should be now.
    pub fn up(&self, way: &str) -> Ended {
        let mut g = lock(&self.inner);
        g.since.get_or_insert_with(Instant::now);
        way.clone_into(&mut g.way);
        self.apply(&mut g)
    }

    fn apply(&self, g: &mut Inner) -> Ended {
        let Some(since) = g.since else {
            return Ended::Not;
        };
        let cards = cards_of(&(self.cards)(), &self.mesh_if, &g.way);
        g.seen.clone_from(&cards);
        g.looked = Some(Instant::now());
        g.stale = false;
        if cards.is_empty() {
            self.unload(g);
            return Ended::Not;
        }
        if let Err(why) = self.may_load(&cards) {
            self.unload(g);
            return self.failed(g, why);
        }
        let plan = Plan {
            cards,
            tunnel: self.mesh_if.clone(),
            lighthouse: g.lighthouse.clone(),
            udp_ports: g.udp_ports.clone(),
            mesh: g.mesh.clone(),
        };
        let block_udp = since.elapsed() < self.udp_block;
        let text = rules(&plan, block_udp);
        // (rules may be flushed, and pf switched off, behind our back)
        let stands = g.loaded.as_ref().is_some_and(|(t, _)| *t == text)
            && self.enabled() == Ok(true)
            && self.anchor_full();
        if !stands {
            match self.load(g, &text) {
                Ok(()) => g.loaded = Some((text, block_udp)),
                // (a load replaces all or nothing: what is in may still work)
                Err(why)
                    if g.loaded.is_some() && self.enabled() == Ok(true) && self.anchor_full() =>
                {
                    self.failed(g, why);
                    return self.ended();
                }
                Err(why) => {
                    self.remove(g);
                    return self.failed(g, why);
                }
            }
        }
        // after the rules: a state of any program's would carry an old
        // connection past them, also one made while meshd was not running
        if !g.killed {
            for &(ip, _) in plan.cards.values().flatten() {
                if let Err(why) = self.pfctl(&["-k", &ip.to_string()]) {
                    return self.failed(g, why);
                }
            }
            g.killed = true;
        }
        let ended = self.ended();
        if g.why.take().is_some() {
            let what = if ended == Ended::Yes {
                ENDED_ALL
            } else {
                ENDED_BUT_APPLES
            };
            crate::errln!("meshd: exit: {what}");
        }
        ended
    }

    /// Note why, and say it once.
    fn failed(&self, g: &mut Inner, why: String) -> Ended {
        if g.why.as_ref() != Some(&why) {
            crate::errln!(
                "meshd: exit: cannot end the connections opened before it came up ({why}); \
                 trying again at the next refresh"
            );
            g.why = Some(why.clone());
        }
        Ended::Failed(why)
    }

    fn load(&self, g: &mut Inner, text: &str) -> Result<(), String> {
        // recorded first: a crash from here on must leave a note
        self.state
            .update(|c| c.mac_exit_pf = true)
            .map_err(|e| format!("cannot record it: {e}"))?;
        self.run(&["-a", ANCHOR, "-f", "-"], Some(text))?;
        // (`pfctl -d` switches pf off whoever holds a reference to it)
        if g.token.is_some() && !self.enabled()? {
            self.release(g);
        }
        if g.token.is_none() {
            let said = self.run(&["-E"], None)?.combined();
            let token = parse_pf_token(&said).ok_or("pfctl -E gave no token")?;
            g.token = Some(token.clone());
            self.state
                .update(|c| c.mac_exit_pf_token = Some(token))
                .map_err(|e| format!("cannot record it: {e}"))?;
        }
        Ok(())
    }

    /// Every little while: take the block on UDP out when its time is up,
    /// and follow the cards, the lighthouse and meshd's ports. After a
    /// failure the next try is the next refresh's.
    pub fn tick(&self) {
        let mut g = lock(&self.inner);
        let Some(since) = g.since else {
            return;
        };
        if g.why.is_some() || g.loaded.is_none() {
            return;
        }
        let now = Instant::now();
        let expired =
            since.elapsed() >= self.udp_block && g.loaded.as_ref().is_some_and(|(_, udp)| *udp);
        let mut moved = g.stale;
        if g.looked.is_none_or(|t| now - t >= LOOK) {
            g.looked = Some(now);
            moved |= cards_of(&(self.cards)(), &self.mesh_if, &g.way) != g.seen;
        }
        if expired || moved {
            self.apply(&mut g);
        }
    }

    /// Give the reference back. One that `pf` does not take stays, to be
    /// tried again, unless `pf` is off and so holds none.
    fn release(&self, g: &mut Inner) {
        let Some(token) = g.token.clone() else {
            return;
        };
        match self.pfctl(&["-X", &token]) {
            Ok(()) => g.token = None,
            Err(why) => {
                // (nor one that `pf` no longer knows: it never will)
                let unknown = self
                    .list(&["-s", "References"])
                    .is_ok_and(|all| !all.split_whitespace().any(|w| w == token));
                if unknown || self.enabled() == Ok(false) {
                    g.token = None;
                } else {
                    crate::errln!("meshd: {why}");
                }
            }
        }
    }

    /// The anchor empty and the reference given back. Whether both are; what
    /// is not stays on record for the next start.
    fn remove(&self, g: &mut Inner) -> bool {
        g.loaded = None;
        g.killed = false;
        let flushed = self.pfctl(&["-a", ANCHOR, "-F", "all"]);
        if let Err(why) = &flushed {
            crate::errln!("meshd: {why}");
        }
        self.release(g);
        let token = g.token.clone();
        let clean = flushed.is_ok() && token.is_none();
        let _ = self.state.update(|c| {
            c.mac_exit_pf = flushed.is_err();
            c.mac_exit_pf_token = token;
        });
        if !clean {
            self.state.mark_dirty();
        }
        clean
    }

    fn unload(&self, g: &mut Inner) -> bool {
        let noted = self.state.snapshot().mac_exit_pf;
        if g.loaded.is_none() && g.token.is_none() && !noted {
            return true;
        }
        self.remove(g)
    }

    /// The exit route is about to go: the rules go first.
    pub fn down(&self) -> bool {
        let mut g = lock(&self.inner);
        g.since = None;
        g.why = None;
        self.unload(&mut g)
    }

    /// [`down`](ExitPf::down) for the emergency exit, which must not wait for
    /// a lock that a hung thread holds.
    pub fn down_forced(&self) {
        match self.inner.try_lock() {
            Ok(mut g) => {
                g.since = None;
                self.unload(&mut g);
            }
            Err(_) => {
                let changes = self.state.snapshot();
                if changes.mac_exit_pf {
                    let _ = self.pfctl(&["-a", ANCHOR, "-F", "all"]);
                }
                if let Some(token) = changes.mac_exit_pf_token {
                    let _ = self.pfctl(&["-X", &token]);
                }
            }
        }
    }

    /// At every start: empty the anchor, if there is one by its name, whatever the record
    /// says, and give back the reference of a run that did not.
    pub fn remove_stale(&self, token: Option<&str>) -> bool {
        let mut g = lock(&self.inner);
        flush_if_there(&*self.runner, ANCHOR);
        let Some(token) = token else {
            return false;
        };
        g.token = Some(token.to_owned());
        self.release(&mut g);
        // (one that stays is this run's to give back, and in its record)
        let kept = g.token.clone();
        let released = kept.is_none();
        let _ = self.state.update(|c| c.mac_exit_pf_token = kept);
        if released {
            crate::errln!("meshd: removed the pf rules for the exit node of an earlier run");
        }
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::FakeRunner;

    fn card(name: &str, ip: &str, prefix: u8) -> CardAddr {
        CardAddr {
            name: name.to_owned(),
            ip: ip.parse().unwrap(),
            prefix,
        }
    }

    fn some_cards() -> Vec<CardAddr> {
        vec![
            card("en0", "203.0.113.7", 24),
            card("en0", "2001:db8:5::7", 64),
            card("en0", "fe80::1", 64),
            card("en5", "192.168.7.2", 24),
            card("en6", "169.254.3.3", 16),
            card("lo0", "127.0.0.1", 8),
            card("utun3", "100.64.0.9", 32),
            card("utun4", "10.77.0.2", 24),
            // the mesh handed out an address a card has too
            card("en7", "10.77.0.2", 24),
        ]
    }

    #[test]
    fn the_cards_are_the_interfaces_that_lead_somewhere() {
        let cards = cards_of(&some_cards(), "utun4", "en0");
        assert_eq!(cards.keys().collect::<Vec<_>>(), ["en0", "en5"]);
        assert_eq!(cards["en0"].len(), 2);
    }

    fn plan() -> Plan {
        Plan {
            cards: cards_of(&some_cards(), "utun4", "en0"),
            tunnel: "utun4".to_owned(),
            lighthouse: ["198.51.100.4:443".parse().unwrap()].into(),
            udp_ports: [51820].into(),
            mesh: BTreeSet::new(),
        }
    }

    #[test]
    fn the_rules_end_what_is_old_and_let_through_what_is_meshds_or_local() {
        let text = rules(&plan(), true);
        assert!(text.starts_with(
            "table <meshd_local> const { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, \
             169.254.0.0/16, fe80::/10, fc00::/7, 203.0.113.0/24, 2001:db8:5::/64, \
             192.168.7.0/24 }\n"
        ));
        // no rule ends the reading: what anyone else says after it counts
        assert!(!text.contains("quick"), "{text}");
        let at = |line: &str| {
            text.lines()
                .position(|l| l == line)
                .unwrap_or_else(|| panic!("no {line:?} in\n{text}"))
        };
        for card in ["en0", "en5"] {
            // the last match decides: the block first
            let tcp = at(&format!(
                "block return-rst out on {card} proto tcp from any to any"
            ));
            for pass in [
                format!("pass out on {card} proto tcp from any to any flags S/SA keep state"),
                format!("pass out on {card} proto tcp from any to <meshd_local> no state"),
                format!(
                    "pass out on {card} proto tcp from any to 198.51.100.4 port = 443 no state"
                ),
            ] {
                assert!(at(&pass) > tcp, "{pass}");
            }
            let udp = at(&format!(
                "block return out on {card} proto udp from any to any port = 443"
            ));
            for pass in [
                format!(
                    "pass out on {card} proto udp from any to <meshd_local> port = 443 keep state"
                ),
                format!("pass out on {card} proto udp from any port = 51820 to any keep state"),
            ] {
                assert!(at(&pass) > udp, "{pass}");
            }
        }
        for from in ["203.0.113.7", "2001:db8:5::7", "192.168.7.2"] {
            at(&format!(
                "block return-rst out on utun4 proto tcp from {from} to ! <meshd_local>"
            ));
            at(&format!(
                "block return out on utun4 proto udp from {from} to ! <meshd_local> port = 443"
            ));
        }
        // what goes into the tunnel from the tunnel's address is not touched
        assert!(!text.contains("from 10.77.0.2"), "{text}");
        // later: the same without anything about UDP
        let later = rules(&plan(), false);
        assert!(!later.contains("proto udp"), "{later}");
        let tcp: Vec<&str> = text.lines().filter(|l| !l.contains("proto udp")).collect();
        assert_eq!(later.lines().collect::<Vec<_>>(), tcp);
    }

    /// As much of `pfctl` as is asked of it here.
    #[derive(Default)]
    struct Pf {
        on: bool,
        /// Somebody else holds a reference.
        theirs: bool,
        anchor: String,
        held: bool,
        load_fails: bool,
        enable_fails: bool,
        kill_fails: bool,
        release_fails: bool,
        flush_fails: bool,
        no_anchor: bool,
        /// What `sysctl -n kern.osrelease` says (none: it fails).
        release: Option<&'static str>,
        /// Filter rules of the main ruleset before `com.apple/*`, and after.
        before: String,
        after: String,
        /// Anchors under `com.apple`, and any other, with their rules.
        anchors: BTreeMap<String, String>,
    }

    const TOKEN: &str = "13024231289734657601";

    struct Fake {
        pf: Arc<Mutex<Pf>>,
        runner: Arc<FakeRunner>,
        state: Arc<StateFile>,
        cards: Arc<Mutex<Vec<CardAddr>>>,
        exit: ExitPf,
    }

    impl Fake {
        fn new() -> Fake {
            let pf = Arc::new(Mutex::new(Pf {
                release: Some("25.6.0\n"),
                ..Pf::default()
            }));
            let runner = Arc::new(FakeRunner::new());
            let p = pf.clone();
            runner.on(move |c| {
                let mut pf = p.lock().unwrap();
                let args: Vec<&str> = c.args.iter().map(String::as_str).collect();
                if c.prog == "sysctl" {
                    return Some(Ok(match pf.release {
                        Some(r) => Output::success(r),
                        None => Output::failure("unknown oid"),
                    }));
                }
                let out = match args[..] {
                    ["-s", "info"] => {
                        let now = if pf.on { "Enabled" } else { "Disabled" };
                        format!("Status: {now} for 0 days\n")
                    }
                    ["-s", "rules"] => {
                        let ours = if pf.no_anchor {
                            ""
                        } else {
                            "anchor \"com.apple/*\" all\n"
                        };
                        // (as macOS's own ruleset has it: this line first)
                        let scrub = "scrub-anchor \"com.apple/*\" all fragment reassemble\n";
                        format!("{scrub}{}{ours}{}", pf.before, pf.after)
                    }
                    ["-a", "com.apple", "-s", "Anchors"] => pf
                        .anchors
                        .keys()
                        .map(String::as_str)
                        .chain((!pf.anchor.is_empty()).then_some(ANCHOR))
                        .filter(|k| k.starts_with("com.apple/"))
                        .map(|k| format!("  {k}\n"))
                        .collect(),
                    ["-a", name, "-s", "rules"] if name != ANCHOR => {
                        pf.anchors.get(name).cloned().unwrap_or_default()
                    }
                    ["-a", ANCHOR, "-s", "rules"] => pf.anchor.clone(),
                    ["-a", ANCHOR, "-f", "-"] if pf.load_fails => {
                        return Some(Ok(Output::failure("syntax error")));
                    }
                    ["-a", ANCHOR, "-f", "-"] => {
                        pf.anchor = c.stdin.clone().unwrap_or_default();
                        String::new()
                    }
                    ["-a", ANCHOR, "-F", "all"] if pf.flush_fails => {
                        return Some(Ok(Output::failure("busy")));
                    }
                    ["-a", ANCHOR, "-F", "all"] => {
                        pf.anchor.clear();
                        String::new()
                    }
                    ["-E"] if pf.enable_fails => {
                        return Some(Ok(Output::failure("no -E")));
                    }
                    ["-E"] => {
                        (pf.on, pf.held) = (true, true);
                        format!("pf enabled\nToken : {TOKEN}\n")
                    }
                    ["-s", "References"] if pf.held => {
                        format!(
                            "TOKENS:\nPID  Process Name  TOKEN  TIMESTAMP\n1  pfctl  {TOKEN}  0\n"
                        )
                    }
                    ["-s", "References"] => "No pf starter references held\n".to_owned(),
                    ["-X", _] if pf.release_fails => {
                        return Some(Ok(Output::failure("no -X")));
                    }
                    ["-X", _] => {
                        pf.held = false;
                        pf.on = pf.theirs;
                        String::new()
                    }
                    ["-k", _] if pf.kill_fails => {
                        return Some(Ok(Output::failure("no -k")));
                    }
                    ["-k", _] => String::new(),
                    _ => panic!("pfctl {args:?}"),
                };
                Some(Ok(Output::success(&out)))
            });
            let state = Arc::new(StateFile::memory());
            let cards = Arc::new(Mutex::new(vec![
                card("en0", "203.0.113.7", 24),
                card("en0", "2001:db8:5::7", 64),
            ]));
            let c = cards.clone();
            let exit = ExitPf::new(
                runner.clone(),
                state.clone(),
                "utun4",
                Box::new(move || c.lock().unwrap().clone()),
            );
            Fake {
                pf,
                runner,
                state,
                cards,
                exit,
            }
        }

        /// The commands since the last time that change something.
        fn changes(&self) -> Vec<String> {
            let mut log = self.runner.log.lock().unwrap();
            let all: Vec<String> = log.drain(..).map(|c| c.to_string()).collect();
            all.into_iter()
                .filter(|l| !l.contains(" -s ") && !l.starts_with("sysctl "))
                .collect()
        }

        fn anchor(&self) -> String {
            self.pf.lock().unwrap().anchor.clone()
        }
    }

    const LOAD: &str = "pfctl -a com.apple/meshd-exit -f - <stdin>";
    const FLUSH: &str = "pfctl -a com.apple/meshd-exit -F all";

    #[test]
    fn rules_then_reference_and_out_again() {
        let f = Fake::new();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(f.changes(), [LOAD, "pfctl -E", KILL[0], KILL[1]]);
        let s = f.state.snapshot();
        assert!(s.mac_exit_pf);
        assert_eq!(s.mac_exit_pf_token.as_deref(), Some(TOKEN));
        // it stands: nothing to do
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        f.exit.tick();
        assert_eq!(f.changes(), Vec::<String>::new());
        assert!(f.exit.down());
        assert_eq!(f.changes(), [FLUSH.to_owned(), format!("pfctl -X {TOKEN}")]);
        assert!(f.state.snapshot().is_empty());
        assert!(f.exit.down());
        assert_eq!(f.changes(), Vec::<String>::new());
    }

    const KILL: [&str; 2] = ["pfctl -k 203.0.113.7", "pfctl -k 2001:db8:5::7"];

    #[test]
    fn states_are_killed_each_time_the_exit_comes_in_whoever_had_pf_on() {
        let f = Fake::new();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        // pf was off: the states are killed all the same
        assert_eq!(f.changes(), [LOAD, "pfctl -E", KILL[0], KILL[1]]);
        // a new address: new rules, nobody's connections killed
        f.cards.lock().unwrap().push(card("en5", "192.168.7.2", 24));
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(f.changes(), [LOAD]);
        assert!(f.anchor().contains("block return-rst out on en5 "));
        // out and in again: killed again
        f.exit.down();
        f.changes();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert!(f.changes().contains(&"pfctl -k 192.168.7.2".to_owned()));
    }

    /// A start after a kill: what was opened in the gap has a state, which
    /// outlives pf being off.
    #[test]
    fn the_start_after_a_kill_kills_the_states() {
        let f = Fake::new();
        f.exit.remove_stale(Some("123"));
        f.exit.up("en0");
        let did = f.changes();
        assert!(did.contains(&KILL[0].to_owned()), "{did:?}");
    }

    #[test]
    fn a_state_kill_that_fails_is_said_and_tried_again() {
        let f = Fake::new();
        f.pf.lock().unwrap().kill_fails = true;
        assert!(matches!(f.exit.up("en0"), Ended::Failed(why) if why.contains("no -k")));
        // the rules stay
        assert!(!f.anchor().is_empty());
        f.changes();
        f.exit.tick();
        assert_eq!(f.changes(), Vec::<String>::new());
        f.pf.lock().unwrap().kill_fails = false;
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(f.changes(), [KILL[0], KILL[1]]);
    }

    /// A firewall that takes in only what it has a state for: what begins here
    /// for the local network or for meshd's own ends gets one.
    #[test]
    fn what_ours_let_out_without_state_gets_one_where_it_begins() {
        let text = rules(&plan(), true);
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.contains(" proto udp ") {
                assert!(!line.ends_with(" no state"), "{line}");
            } else if let Some(rule) = line.strip_suffix(" no state") {
                assert_eq!(lines[i + 1], format!("{rule} flags S/SA keep state"));
            }
        }
    }

    /// This machine's answers to computers of the mesh that reach it by a
    /// card's address go out through the tunnel from that address: only what
    /// is on its way past the local networks and the mesh is ended there.
    #[test]
    fn the_rules_on_the_tunnel_leave_the_mesh_out() {
        let f = Fake::new();
        f.exit.add_mesh("100.64.0.0".parse().unwrap(), 10);
        f.exit.add_mesh("fd12:3456:789a::".parse().unwrap(), 48);
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        let text = f.anchor();
        let table = text.lines().next().unwrap();
        assert!(table.contains(" 100.64.0.0/10,"), "{table}");
        assert!(table.contains("fd12:3456:789a::/48"), "{table}");
        let on_tunnel: Vec<&str> = text.lines().filter(|l| l.contains(" on utun4 ")).collect();
        assert!(!on_tunnel.is_empty());
        for line in on_tunnel {
            assert!(line.contains(" to ! <meshd_local>"), "{line}");
        }
    }

    #[test]
    fn no_rule_lets_anything_in() {
        let text = rules(&plan(), true);
        assert!(!text.contains("pass in"), "{text}");
        for card in ["en0", "en5"] {
            let block = text
                .find(&format!("block return-rst out on {card} proto tcp"))
                .unwrap();
            let answer = text
                .find(&format!(
                    "pass out on {card} proto tcp from any to any flags SA/SA keep state"
                ))
                .expect("the state of a connection from outside is made by the answer");
            assert!(answer > block);
        }
    }

    #[test]
    fn a_block_of_somebody_elses_that_ours_would_overrule_keeps_ours_out() {
        let refused = |set: &dyn Fn(&mut Pf)| {
            let f = Fake::new();
            set(&mut f.pf.lock().unwrap());
            let ended = f.exit.up("en0");
            assert_eq!(
                matches!(ended, Ended::Failed(_)),
                f.anchor().is_empty(),
                "{ended:?}"
            );
            matches!(ended, Ended::Failed(_))
        };
        let anchor = |name: &str, rule: &str| {
            let (name, rule) = (name.to_owned(), format!("{rule}\n"));
            move |pf: &mut Pf| {
                pf.anchors.insert(name.clone(), rule.clone());
            }
        };
        for rule in [
            "block drop all",
            "block drop out all",
            "block return out on en0 proto tcp from any to any",
            "block drop out on ! lo0 proto udp from any to any",
        ] {
            assert!(refused(&|pf| pf.before = format!("{rule}\n")), "{rule}");
        }
        for rule in [
            "block drop quick all",
            "block drop in all",
            "block drop in on en0 proto tcp from any to any",
            "block drop out proto icmp all",
            "block drop out on utun7 all",
            "pass all flags S/SA keep state",
        ] {
            assert!(!refused(&|pf| pf.before = format!("{rule}\n")), "{rule}");
        }
        // after the anchor it decides over ours
        assert!(!refused(&|pf| pf.after = "block drop all\n".into()));
        // in an anchor: one that is read before ours, or not
        assert!(refused(&anchor("com.apple/100.x", "block drop all")));
        assert!(refused(&anchor("com.apple/999.x", "block drop all")));
        assert!(refused(&anchor("com.apple/Zed", "block drop all")));
        assert!(!refused(&anchor("com.apple/zzz", "block drop all")));
        assert!(refused(&|pf| {
            pf.before = "anchor \"mine\" all\n".into();
            pf.anchors.insert("mine".into(), "block drop all\n".into());
        }));
        // one in an anchor that an anchor reads
        assert!(refused(&|pf| {
            pf.anchors
                .insert("com.apple/200.x".into(), "anchor \"in\" all\n".into());
            pf.anchors
                .insert("com.apple/200.x/in".into(), "block drop all\n".into());
        }));
    }

    #[test]
    fn a_block_that_appears_later_takes_the_rules_out() {
        let f = Fake::new();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        f.changes();
        f.pf.lock().unwrap().before = "block drop all\n".into();
        assert!(matches!(f.exit.up("en0"), Ended::Failed(why) if why.contains("block drop all")));
        assert_eq!(f.changes(), [FLUSH.to_owned(), format!("pfctl -X {TOKEN}")]);
        // and they come back, with the states killed again
        f.pf.lock().unwrap().before.clear();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(f.changes(), [LOAD, "pfctl -E", KILL[0], KILL[1]]);
    }

    #[test]
    fn a_main_ruleset_replaced_later_is_noticed() {
        let f = Fake::new();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        f.pf.lock().unwrap().no_anchor = true;
        assert!(matches!(f.exit.up("en0"), Ended::Failed(why) if why.contains("com.apple/*")));
        assert!(f.anchor().is_empty());
    }

    #[test]
    fn pf_switched_off_for_good_is_not_ended() {
        let f = Fake::new();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        {
            let mut pf = f.pf.lock().unwrap();
            (pf.on, pf.held, pf.enable_fails) = (false, false, true);
        }
        assert!(matches!(f.exit.up("en0"), Ended::Failed(why) if why.contains("no -E")));
    }

    #[test]
    fn the_way_out_is_a_card_whatever_its_name() {
        let f = Fake::new();
        f.cards
            .lock()
            .unwrap()
            .push(card("ppp0", "198.51.100.77", 32));
        assert_eq!(f.exit.up("ppp0"), Ended::Yes);
        assert!(f.anchor().contains("block return-rst out on ppp0 "));
    }

    #[test]
    fn udp_from_port_443_is_kept_out_while_the_block_lasts() {
        let mut p = plan();
        let text = rules(&p, true);
        assert!(
            text.contains(
                "block drop in on en0 proto udp from ! <meshd_local> port = 443 to any port != 51820\n"
            ),
            "{text}"
        );
        p.udp_ports.insert(60000);
        let text = rules(&p, true);
        for to in ["port < 51820", "port 51820 >< 60000", "port > 60000"] {
            assert!(
                text.contains(&format!(
                    "block drop in on en0 proto udp from ! <meshd_local> port = 443 to any {to}\n"
                )),
                "{text}"
            );
        }
        assert!(!rules(&p, false).contains("udp"));
    }

    #[test]
    fn the_rules_stay_small_whatever_the_lighthouse_name_and_the_masks_say() {
        let f = Fake::new();
        f.cards.lock().unwrap()[0].prefix = 1;
        f.cards.lock().unwrap()[1].prefix = 3;
        let many: Vec<SocketAddr> = (0..4000u32)
            .map(|i| SocketAddr::new(Ipv4Addr::from(0x0b00_0000 + i).into(), 443))
            .collect();
        f.exit.set_lighthouse(&many);
        f.exit.up("en0");
        let text = f.anchor();
        assert!(text.lines().count() < 100, "{} lines", text.lines().count());
        let table = text.lines().next().unwrap();
        assert!(table.ends_with("fc00::/7 }"), "{table}");
    }

    #[test]
    fn a_reference_that_cannot_be_given_back_is_kept_for_the_next_try() {
        let f = Fake::new();
        f.exit.up("en0");
        // (somebody else holds pf on)
        (
            f.pf.lock().unwrap().theirs,
            f.pf.lock().unwrap().release_fails,
        ) = (true, true);
        f.exit.down();
        assert_eq!(f.state.snapshot().mac_exit_pf_token.as_deref(), Some(TOKEN));
        f.pf.lock().unwrap().release_fails = false;
        f.changes();
        f.exit.down();
        assert!(f.changes().contains(&format!("pfctl -X {TOKEN}")));
        assert!(f.state.snapshot().is_empty());
    }

    /// Somebody switched `pf` off and another program on again: it no longer
    /// knows the reference, and never will.
    #[test]
    fn a_reference_that_pf_no_longer_lists_is_dropped() {
        let f = Fake::new();
        f.exit.up("en0");
        {
            let mut pf = f.pf.lock().unwrap();
            (pf.held, pf.theirs, pf.release_fails) = (false, true, true);
        }
        f.exit.down();
        assert!(f.state.snapshot().is_empty());
        f.changes();
        f.exit.down();
        assert_eq!(f.changes(), Vec::<String>::new());
    }

    /// A later `pass` without a route of its own takes the route away; and a
    /// label's words are not the rule's.
    #[test]
    fn a_route_of_somebody_elses_keeps_ours_out_and_labels_are_not_read() {
        let refused = |rule: &str| {
            let f = Fake::new();
            f.pf.lock().unwrap().before = format!("{rule}\n");
            let ended = f.exit.up("en0");
            matches!(ended, Ended::Failed(_)) && f.anchor().is_empty()
        };
        for rule in [
            "pass out on en0 route-to (utun9 10.1.1.1) all flags S/SA keep state",
            "pass out reply-to (en0 10.1.1.1) proto tcp all",
            "pass out on en0 dup-to (utun9 10.1.1.1) all",
            "pass all flags S/SA keep state rtable 1",
            "block drop out all label \"nothing in or out\"",
            "block drop out all label \"quick\"",
        ] {
            assert!(refused(rule), "{rule}");
        }
        for rule in [
            "pass out quick on en0 route-to (utun9 10.1.1.1) all",
            "pass out on en0 all label \"route-to nowhere\"",
            "pass out on lo0 route-to (utun9 10.1.1.1) all",
        ] {
            assert!(!refused(rule), "{rule}");
        }
    }

    #[test]
    fn a_flush_that_fails_stays_on_record() {
        let f = Fake::new();
        f.exit.up("en0");
        f.pf.lock().unwrap().flush_fails = true;
        assert!(!f.exit.down());
        assert!(f.state.snapshot().mac_exit_pf);
        assert!(f.state.is_dirty());
    }

    #[test]
    fn a_reload_that_fails_is_not_tried_by_the_clock() {
        let mut f = Fake::new();
        f.exit.udp_block = Duration::from_millis(100);
        f.exit.up("en0");
        f.pf.lock().unwrap().load_fails = true;
        std::thread::sleep(Duration::from_millis(150));
        f.exit.tick();
        f.changes();
        std::thread::sleep(Duration::from_millis(5100));
        f.exit.tick();
        assert_eq!(f.changes(), Vec::<String>::new());
    }

    #[test]
    fn the_block_on_udp_ends_by_the_clock() {
        let mut f = Fake::new();
        f.exit.udp_block = Duration::from_millis(200);
        f.exit.add_udp_port(51820);
        f.exit.up("en0");
        assert!(f.anchor().contains("port = 443"));
        f.changes();
        f.exit.tick();
        assert_eq!(f.changes(), Vec::<String>::new());
        std::thread::sleep(Duration::from_millis(250));
        f.exit.tick();
        assert_eq!(f.changes(), [LOAD]);
        assert!(!f.anchor().contains("proto udp"), "{}", f.anchor());
        assert!(f.anchor().contains("block return-rst out on en0 "));
        // it stays out, until the exit comes in anew
        f.exit.up("en0");
        assert!(!f.anchor().contains("proto udp"));
        f.exit.down();
        f.exit.up("en0");
        assert!(f.anchor().contains("port = 443"));
    }

    #[test]
    fn the_rules_follow_the_lighthouse_and_the_cards() {
        let f = Fake::new();
        f.exit.up("en0");
        f.exit
            .set_lighthouse(&["198.51.100.4:443".parse().unwrap()]);
        f.changes();
        f.exit.tick();
        assert_eq!(f.changes(), [LOAD]);
        assert!(f.anchor().contains("to 198.51.100.4 port = 443 no state"));
        f.cards.lock().unwrap()[0].ip = "203.0.113.8".parse().unwrap();
        std::thread::sleep(LOOK);
        f.exit.tick();
        assert_eq!(f.changes(), [LOAD]);
        assert!(f.anchor().contains("from 203.0.113.8 to ! <meshd_local>"));
        // no card left: nothing to hold pf on for
        f.cards.lock().unwrap().clear();
        std::thread::sleep(LOOK);
        f.exit.tick();
        assert_eq!(f.changes(), [FLUSH.to_owned(), format!("pfctl -X {TOKEN}")]);
    }

    #[test]
    fn rules_flushed_or_pf_switched_off_behind_our_back_are_put_back() {
        let f = Fake::new();
        f.exit.up("en0");
        f.changes();
        f.pf.lock().unwrap().anchor.clear();
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(f.changes(), [LOAD]);
        (f.pf.lock().unwrap().on, f.pf.lock().unwrap().held) = (false, false);
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(
            f.changes(),
            [
                LOAD.to_owned(),
                format!("pfctl -X {TOKEN}"),
                "pfctl -E".into()
            ]
        );
        assert!(f.pf.lock().unwrap().on);
    }

    #[test]
    fn a_load_that_fails_is_said_and_tried_again() {
        let f = Fake::new();
        f.pf.lock().unwrap().load_fails = true;
        let Ended::Failed(why) = f.exit.up("en0") else {
            panic!("it cannot have worked");
        };
        assert!(why.contains("syntax error"), "{why}");
        assert_eq!(f.changes(), [LOAD, FLUSH]);
        assert!(f.state.snapshot().is_empty());
        f.pf.lock().unwrap().load_fails = false;
        assert_eq!(f.exit.up("en0"), Ended::Yes);
        assert_eq!(f.changes(), [LOAD, "pfctl -E", KILL[0], KILL[1]]);
        // a main ruleset that would never look into the anchor
        f.exit.down();
        f.changes();
        f.pf.lock().unwrap().no_anchor = true;
        assert!(matches!(f.exit.up("en0"), Ended::Failed(why) if why.contains("com.apple/*")));
        assert!(!f.changes().contains(&LOAD.to_owned()));
    }

    #[test]
    fn before_macos_26_those_of_apples_own_code_are_not_said_to_be_ended() {
        for (release, ended) in [
            (Some("25.6.0\n"), Ended::Yes),
            (Some("26.0.0\n"), Ended::Yes),
            (Some("24.6.0\n"), Ended::ButApples),
            (Some("?\n"), Ended::ButApples),
            (None, Ended::ButApples),
        ] {
            let f = Fake::new();
            f.pf.lock().unwrap().release = release;
            assert_eq!(f.exit.up("en0"), ended, "{release:?}");
        }
    }

    #[test]
    fn a_start_empties_the_anchor_and_gives_back_the_old_reference() {
        let f = Fake::new();
        // no anchor, and none made: that alone would end connections
        assert!(!f.exit.remove_stale(None));
        assert_eq!(f.changes(), Vec::<String>::new());
        // nor by the exit going off where nothing was loaded
        assert!(f.exit.down());
        assert_eq!(f.changes(), Vec::<String>::new());
        f.pf.lock().unwrap().anchor = "block".to_owned();
        assert!(!f.exit.remove_stale(None));
        assert_eq!(f.changes(), [FLUSH]);
        // an empty one is there too
        let empty = (ANCHOR.to_owned(), String::new());
        f.pf.lock().unwrap().anchors.extend([empty]);
        assert!(f.exit.remove_stale(Some("123")));
        assert_eq!(f.changes(), [FLUSH, "pfctl -X 123"]);
    }
}
