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
//! The rules are in while the exit route is. They end nothing else: they have
//! no `quick`, so rules of anyone else that come after them still decide.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::platform::cmd::{failure_text, Cmd, Runner};
use crate::platform::nat::parse_pf_token;
use crate::platform::state::StateFile;

/// The anchor of these rules (the one for forwarding is another).
pub const ANCHOR: &str = "com.apple/meshd-exit";

/// How long UDP to port 443 is blocked after the exit route went in.
pub const UDP_BLOCK: Duration = Duration::from_secs(90);

/// After a reload that failed, the next try of [`ExitPf::tick`].
const RETRY: Duration = Duration::from_secs(5);

/// How often [`ExitPf::tick`] looks at the cards' addresses.
const LOOK: Duration = Duration::from_secs(1);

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
}

fn link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// The network cards among `all`: not a loopback or tunnel interface, and
/// with an address that leads further than its link. The mesh's own address
/// is no card's (a network may hand it out too).
pub fn cards_of(all: &[CardAddr], mesh_if: &str) -> BTreeMap<String, Vec<(IpAddr, u8)>> {
    const NO_CARD: [&str; 8] = ["lo", "utun", "tun", "tap", "ppp", "ipsec", "gif", "stf"];
    let mesh: BTreeSet<IpAddr> = all
        .iter()
        .filter(|a| a.name == mesh_if)
        .map(|a| a.ip)
        .collect();
    let mut cards: BTreeMap<String, Vec<(IpAddr, u8)>> = BTreeMap::new();
    for a in all {
        let tunnel = a.name == mesh_if || NO_CARD.iter().any(|p| a.name.starts_with(p));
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

/// The anchor's text. With `block_udp`, UDP to port 443 is blocked too.
///
/// The last rule that matches decides, so each block comes first and what is
/// let through after it.
pub fn rules(plan: &Plan, block_udp: bool) -> String {
    let mut local: Vec<String> = LOCAL.iter().map(|n| (*n).to_owned()).collect();
    for &(ip, prefix) in plan.cards.values().flatten() {
        // (a single address is no network; 0 would be everything)
        if prefix > 0 {
            let net = network(ip, prefix);
            if !local.contains(&net) {
                local.push(net);
            }
        }
    }
    let mut out = format!("table <meshd_local> const {{ {} }}\n", local.join(", "));
    for card in plan.cards.keys() {
        let _ = writeln!(
            out,
            "block return-rst out on {card} proto tcp from any to any"
        );
        let _ = writeln!(
            out,
            "pass in on {card} proto tcp from any to any flags S/SA keep state"
        );
        let _ = writeln!(
            out,
            "pass out on {card} proto tcp from any to any flags S/SA keep state"
        );
        let _ = writeln!(
            out,
            "pass out on {card} proto tcp from any to <meshd_local> no state"
        );
        for a in &plan.lighthouse {
            let _ = writeln!(
                out,
                "pass out on {card} proto tcp from any to {} port = {} no state",
                a.ip(),
                a.port()
            );
        }
        if block_udp {
            let _ = writeln!(
                out,
                "block return out on {card} proto udp from any to any port = 443"
            );
            let _ = writeln!(
                out,
                "pass out on {card} proto udp from any to <meshd_local> port = 443 no state"
            );
            for port in &plan.udp_ports {
                let _ = writeln!(
                    out,
                    "pass out on {card} proto udp from any port = {port} to any no state"
                );
            }
        }
    }
    // what began on a card and is now led into the tunnel (forwarding on)
    // still has the card's address
    for &(ip, _) in plan.cards.values().flatten() {
        let tunnel = &plan.tunnel;
        let _ = writeln!(
            out,
            "block return-rst out on {tunnel} proto tcp from {ip} to any"
        );
        if block_udp {
            let _ = writeln!(
                out,
                "block return out on {tunnel} proto udp from {ip} to any port = 443"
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
    /// The rules could not be put in, and why.
    Failed(String),
}

#[derive(Default)]
struct Inner {
    /// Since when the exit route has been in.
    since: Option<Instant>,
    /// The rules that are loaded, and whether they block UDP.
    loaded: Option<(String, bool)>,
    /// `pf` was on before meshd asked for it: others may have states that
    /// would carry old connections past the rules.
    others: bool,
    /// Their states have been ended, once for this time the exit is in.
    killed: bool,
    token: Option<String>,
    why: Option<String>,
    retry_at: Option<Instant>,
    /// The cards as last seen, and when.
    seen: BTreeMap<String, Vec<(IpAddr, u8)>>,
    looked: Option<Instant>,
    /// The lighthouse or a port changed: the rules have to be made again.
    stale: bool,
    lighthouse: BTreeSet<SocketAddr>,
    udp_ports: BTreeSet<u16>,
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
        let at: BTreeSet<SocketAddr> = at.iter().copied().collect();
        g.stale |= g.lighthouse != at;
        g.lighthouse = at;
    }

    /// A port meshd's UDP is sent from.
    pub fn add_udp_port(&self, port: u16) {
        let mut g = lock(&self.inner);
        g.stale |= g.udp_ports.insert(port);
    }

    fn pfctl(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut cmd = Cmd::new("pfctl", args);
        if let Some(text) = stdin {
            cmd = cmd.stdin(text);
        }
        match self.runner.run(&cmd) {
            Ok(o) if o.ok => Ok(o.combined()),
            Ok(o) => Err(format!("`{cmd}` failed: {}", failure_text(&o))),
            Err(e) => Err(format!("cannot run pfctl: {e}")),
        }
    }

    fn enabled(&self) -> Result<bool, String> {
        Ok(self
            .pfctl(&["-s", "info"], None)?
            .contains("Status: Enabled"))
    }

    /// Was `pf` on before meshd asked for it? Its forwarding rules may have
    /// asked first: they noted what they found, and a reference that is not
    /// theirs is someone else's.
    fn on_before(&self) -> Result<bool, String> {
        if !self.enabled()? {
            return Ok(false);
        }
        let changes = self.state.snapshot();
        let Some(ours) = changes.pf_token else {
            return Ok(true);
        };
        let references = self.pfctl(&["-s", "References"], None).unwrap_or_default();
        let foreign = references
            .split_whitespace()
            .any(|w| w.len() >= 8 && w != ours && w.bytes().all(|b| b.is_ascii_digit()));
        Ok(changes.pf_was_on || foreign)
    }

    /// The exit route is in: see that the rules are, as they should be now.
    pub fn up(&self) -> Ended {
        let mut g = lock(&self.inner);
        g.since.get_or_insert_with(Instant::now);
        self.apply(&mut g)
    }

    fn apply(&self, g: &mut Inner) -> Ended {
        let Some(since) = g.since else {
            return Ended::Not;
        };
        let cards = cards_of(&(self.cards)(), &self.mesh_if);
        g.seen.clone_from(&cards);
        g.looked = Some(Instant::now());
        g.stale = false;
        if cards.is_empty() {
            self.unload(g);
            return Ended::Not;
        }
        let plan = Plan {
            cards,
            tunnel: self.mesh_if.clone(),
            lighthouse: g.lighthouse.clone(),
            udp_ports: g.udp_ports.clone(),
        };
        let block_udp = since.elapsed() < self.udp_block;
        let text = rules(&plan, block_udp);
        // (rules may be flushed, and pf switched off, behind our back)
        let stands = g.loaded.as_ref().is_some_and(|(t, _)| *t == text)
            && self.enabled() == Ok(true)
            && self
                .pfctl(&["-a", ANCHOR, "-s", "rules"], None)
                .is_ok_and(|r| r.contains("block "));
        if stands {
            return Ended::Yes;
        }
        let first = g.loaded.is_none();
        match self.load(g, &plan, &text, first) {
            Ok(()) => {
                if g.why.take().is_some() {
                    crate::errln!(
                        "meshd: exit: TCP and QUIC connections opened before it came up were ended"
                    );
                }
                g.loaded = Some((text, block_udp));
                g.retry_at = None;
                Ended::Yes
            }
            Err(why) => {
                if g.why.as_ref() != Some(&why) {
                    crate::errln!(
                        "meshd: exit: cannot end the connections opened before it came up \
                         ({why}); trying again"
                    );
                    g.why = Some(why.clone());
                }
                g.retry_at = Some(Instant::now() + RETRY);
                // (what is in stays in: a load replaces all or nothing)
                if first {
                    self.remove(g);
                    Ended::Failed(why)
                } else {
                    Ended::Yes
                }
            }
        }
    }

    fn load(&self, g: &mut Inner, plan: &Plan, text: &str, first: bool) -> Result<(), String> {
        if first {
            let main = self.pfctl(&["-s", "rules"], None)?;
            if !main.contains("anchor \"com.apple/*\"") {
                return Err("the main pf ruleset has no anchor \"com.apple/*\"".to_owned());
            }
            if g.token.is_none() {
                g.others = self.on_before()?;
            }
        }
        // recorded first: a crash from here on must leave a note
        self.state
            .update(|c| c.mac_exit_pf = true)
            .map_err(|e| format!("cannot record it: {e}"))?;
        self.pfctl(&["-a", ANCHOR, "-f", "-"], Some(text))?;
        // (`pfctl -d` switches pf off whoever holds a reference to it)
        if g.token.is_some() && !self.enabled()? {
            self.release(g);
        }
        if g.token.is_none() {
            let said = self.pfctl(&["-E"], None)?;
            let token = parse_pf_token(&said).ok_or("pfctl -E gave no token")?;
            g.token = Some(token.clone());
            self.state
                .update(|c| c.mac_exit_pf_token = Some(token))
                .map_err(|e| format!("cannot record it: {e}"))?;
        }
        // once, when the exit comes in: another's states would carry old
        // connections past the rules
        if !g.killed && g.others {
            for &(ip, _) in plan.cards.values().flatten() {
                if let Err(why) = self.pfctl(&["-k", &ip.to_string()], None) {
                    crate::errln!("meshd: exit: {why}");
                }
            }
        }
        g.killed = true;
        Ok(())
    }

    /// Every little while: take the block on UDP out when its time is up,
    /// and follow the cards, the lighthouse and meshd's ports.
    pub fn tick(&self) {
        let mut g = lock(&self.inner);
        let Some(since) = g.since else {
            return;
        };
        let now = Instant::now();
        if g.retry_at.is_some_and(|at| now < at) {
            return;
        }
        let expired =
            since.elapsed() >= self.udp_block && g.loaded.as_ref().is_some_and(|(_, udp)| *udp);
        let mut moved = g.stale && g.loaded.is_some();
        if g.looked.is_none_or(|t| now - t >= LOOK) {
            g.looked = Some(now);
            moved |= cards_of(&(self.cards)(), &self.mesh_if) != g.seen;
        }
        if expired || moved || g.retry_at.is_some() {
            self.apply(&mut g);
        }
    }

    fn release(&self, g: &mut Inner) {
        if let Some(token) = g.token.take() {
            if let Err(why) = self.pfctl(&["-X", &token], None) {
                crate::errln!("meshd: {why}");
            }
        }
    }

    /// The anchor empty and the reference given back.
    fn remove(&self, g: &mut Inner) -> bool {
        let flushed = self.pfctl(&["-a", ANCHOR, "-F", "all"], None);
        if let Err(why) = &flushed {
            crate::errln!("meshd: {why}");
        }
        self.release(g);
        let _ = self.state.update(|c| {
            c.mac_exit_pf = flushed.is_err();
            c.mac_exit_pf_token = None;
        });
        flushed.is_ok()
    }

    fn unload(&self, g: &mut Inner) -> bool {
        if g.loaded.is_none() && g.token.is_none() {
            return true;
        }
        g.loaded = None;
        self.remove(g)
    }

    /// The exit route is about to go: the rules go first.
    pub fn down(&self) -> bool {
        let mut g = lock(&self.inner);
        g.since = None;
        g.killed = false;
        g.why = None;
        g.retry_at = None;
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
                    let _ = self.pfctl(&["-a", ANCHOR, "-F", "all"], None);
                }
                if let Some(token) = changes.mac_exit_pf_token {
                    let _ = self.pfctl(&["-X", &token], None);
                }
            }
        }
    }

    /// At every start: empty the anchor by its name, whatever the record
    /// says, and give back the reference of a run that did not.
    pub fn remove_stale(&self, token: Option<&str>) -> bool {
        let _ = self.pfctl(&["-a", ANCHOR, "-F", "all"], None);
        let Some(token) = token else {
            return false;
        };
        let released = self.pfctl(&["-X", token], None).is_ok();
        if released {
            crate::errln!("meshd: removed the pf rules for the exit node of an earlier run");
        }
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::{FakeRunner, Output};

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
        let cards = cards_of(&some_cards(), "utun4");
        assert_eq!(cards.keys().collect::<Vec<_>>(), ["en0", "en5"]);
        assert_eq!(cards["en0"].len(), 2);
    }

    fn plan() -> Plan {
        Plan {
            cards: cards_of(&some_cards(), "utun4"),
            tunnel: "utun4".to_owned(),
            lighthouse: ["198.51.100.4:443".parse().unwrap()].into(),
            udp_ports: [51820].into(),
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
            at(&format!(
                "pass in on {card} proto tcp from any to any flags S/SA keep state"
            ));
            let udp = at(&format!(
                "block return out on {card} proto udp from any to any port = 443"
            ));
            for pass in [
                format!(
                    "pass out on {card} proto udp from any to <meshd_local> port = 443 no state"
                ),
                format!("pass out on {card} proto udp from any port = 51820 to any no state"),
            ] {
                assert!(at(&pass) > udp, "{pass}");
            }
        }
        for from in ["203.0.113.7", "2001:db8:5::7", "192.168.7.2"] {
            at(&format!(
                "block return-rst out on utun4 proto tcp from {from} to any"
            ));
            at(&format!(
                "block return out on utun4 proto udp from {from} to any port = 443"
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
        no_anchor: bool,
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
            let pf = Arc::new(Mutex::new(Pf::default()));
            let runner = Arc::new(FakeRunner::new());
            let p = pf.clone();
            runner.on(move |c| {
                let mut pf = p.lock().unwrap();
                let args: Vec<&str> = c.args.iter().map(String::as_str).collect();
                let out = match args[..] {
                    ["-s", "info"] => {
                        let now = if pf.on { "Enabled" } else { "Disabled" };
                        format!("Status: {now} for 0 days\n")
                    }
                    ["-s", "References"] => {
                        let mut out = "PID  Process Name  TOKEN  TIMESTAMP\n".to_owned();
                        if pf.theirs {
                            out.push_str("77  other  99887766554433  0 days 00:00:01\n");
                        }
                        if pf.held {
                            let _ = writeln!(out, "88  pfctl  {TOKEN}  0 days 00:00:01");
                        }
                        out
                    }
                    ["-s", "rules"] if pf.no_anchor => "pass all\n".to_owned(),
                    ["-s", "rules"] => "anchor \"com.apple/*\" all\n".to_owned(),
                    ["-a", ANCHOR, "-s", "rules"] => pf.anchor.clone(),
                    ["-a", ANCHOR, "-f", "-"] if pf.load_fails => {
                        return Some(Ok(Output::failure("syntax error")));
                    }
                    ["-a", ANCHOR, "-f", "-"] => {
                        pf.anchor = c.stdin.clone().unwrap_or_default();
                        String::new()
                    }
                    ["-a", ANCHOR, "-F", "all"] => {
                        pf.anchor.clear();
                        String::new()
                    }
                    ["-E"] => {
                        (pf.on, pf.held) = (true, true);
                        format!("pf enabled\nToken : {TOKEN}\n")
                    }
                    ["-X", _] => {
                        pf.held = false;
                        pf.on = pf.theirs;
                        String::new()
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
                .filter(|l| !l.starts_with("pfctl -s ") && !l.contains(" -s rules"))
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
        assert_eq!(f.exit.up(), Ended::Yes);
        // pf was off: no state to kill
        assert_eq!(f.changes(), [LOAD, "pfctl -E"]);
        let s = f.state.snapshot();
        assert!(s.mac_exit_pf);
        assert_eq!(s.mac_exit_pf_token.as_deref(), Some(TOKEN));
        // it stands: nothing to do
        assert_eq!(f.exit.up(), Ended::Yes);
        f.exit.tick();
        assert_eq!(f.changes(), Vec::<String>::new());
        assert!(f.exit.down());
        assert_eq!(f.changes(), [FLUSH.to_owned(), format!("pfctl -X {TOKEN}")]);
        assert!(f.state.snapshot().is_empty());
        assert!(f.exit.down());
        assert_eq!(f.changes(), Vec::<String>::new());
    }

    #[test]
    fn states_are_killed_only_where_pf_was_on_and_only_when_the_exit_comes_in() {
        let f = Fake::new();
        (f.pf.lock().unwrap().on, f.pf.lock().unwrap().theirs) = (true, true);
        assert_eq!(f.exit.up(), Ended::Yes);
        assert_eq!(
            f.changes(),
            [
                LOAD,
                "pfctl -E",
                "pfctl -k 203.0.113.7",
                "pfctl -k 2001:db8:5::7"
            ]
        );
        // a new address: new rules, nobody's connections killed
        f.cards.lock().unwrap().push(card("en5", "192.168.7.2", 24));
        assert_eq!(f.exit.up(), Ended::Yes);
        assert_eq!(f.changes(), [LOAD]);
        assert!(f.anchor().contains("block return-rst out on en5 "));
        // out and in again: killed again
        f.exit.down();
        f.changes();
        assert_eq!(f.exit.up(), Ended::Yes);
        assert!(f.changes().contains(&"pfctl -k 192.168.7.2".to_owned()));
    }

    #[test]
    fn meshds_own_forwarding_having_pf_on_is_not_somebody_else() {
        let f = Fake::new();
        f.pf.lock().unwrap().on = true;
        f.state
            .update(|c| c.pf_token = Some("11111111111111".into()))
            .unwrap();
        f.exit.up();
        assert!(!f.changes().iter().any(|l| l.starts_with("pfctl -k")));
        f.exit.down();
        // but it is if pf was on before the forwarding asked
        f.pf.lock().unwrap().on = true;
        f.state.update(|c| c.pf_was_on = true).unwrap();
        f.changes();
        f.exit.up();
        assert!(f.changes().iter().any(|l| l.starts_with("pfctl -k")));
    }

    #[test]
    fn the_block_on_udp_ends_by_the_clock() {
        let mut f = Fake::new();
        f.exit.udp_block = Duration::from_millis(200);
        f.exit.add_udp_port(51820);
        f.exit.up();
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
        f.exit.up();
        assert!(!f.anchor().contains("proto udp"));
        f.exit.down();
        f.exit.up();
        assert!(f.anchor().contains("port = 443"));
    }

    #[test]
    fn the_rules_follow_the_lighthouse_and_the_cards() {
        let f = Fake::new();
        f.exit.up();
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
        assert!(f.anchor().contains("from 203.0.113.8 to any"));
        // no card left: nothing to hold pf on for
        f.cards.lock().unwrap().clear();
        std::thread::sleep(LOOK);
        f.exit.tick();
        assert_eq!(f.changes(), [FLUSH.to_owned(), format!("pfctl -X {TOKEN}")]);
    }

    #[test]
    fn rules_flushed_or_pf_switched_off_behind_our_back_are_put_back() {
        let f = Fake::new();
        f.exit.up();
        f.changes();
        f.pf.lock().unwrap().anchor.clear();
        assert_eq!(f.exit.up(), Ended::Yes);
        assert_eq!(f.changes(), [LOAD]);
        (f.pf.lock().unwrap().on, f.pf.lock().unwrap().held) = (false, false);
        assert_eq!(f.exit.up(), Ended::Yes);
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
        let Ended::Failed(why) = f.exit.up() else {
            panic!("it cannot have worked");
        };
        assert!(why.contains("syntax error"), "{why}");
        assert_eq!(f.changes(), [LOAD, FLUSH]);
        assert!(f.state.snapshot().is_empty());
        f.pf.lock().unwrap().load_fails = false;
        assert_eq!(f.exit.up(), Ended::Yes);
        assert_eq!(f.changes(), [LOAD, "pfctl -E"]);
        // a main ruleset that would never look into the anchor
        f.exit.down();
        f.changes();
        f.pf.lock().unwrap().no_anchor = true;
        assert!(matches!(f.exit.up(), Ended::Failed(why) if why.contains("com.apple/*")));
        assert!(!f.changes().contains(&LOAD.to_owned()));
    }

    #[test]
    fn a_start_empties_the_anchor_and_gives_back_the_old_reference() {
        let f = Fake::new();
        assert!(!f.exit.remove_stale(None));
        assert_eq!(f.changes(), [FLUSH]);
        assert!(f.exit.remove_stale(Some("123")));
        assert_eq!(f.changes(), [FLUSH, "pfctl -X 123"]);
    }
}
