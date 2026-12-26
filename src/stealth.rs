//! `stealth`: an idle node goes silent, and the lighthouse rings it on one TCP
//! connection (see DESIGN.md, "Stealth"). This module decides; it has no
//! sockets and no clocks of its own: the caller passes `now` and the random
//! numbers, so the rules are tested with a fake clock.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::wire::MAX_RING_IN;

/// The silences the profile tries, in seconds: 5 to 60 minutes, evenly spaced
/// ratios, so that rounding the router's limit down to a step loses at most
/// about 27 %.
/// Each step sits just under a round limit that routers use (5, 10, 15, 20,
/// 30 and 60 minutes): 4.5, 6.5, 9.5, 14, 19, 24, 29, 42 and 59 minutes.
pub const DEFAULT_LADDER_SECS: [u64; 9] = [270, 390, 570, 840, 1140, 1440, 1740, 2520, 3540];
/// The most steps `stealth_ladder` may have.
pub const MAX_LADDER: usize = 12;

/// The gap ceiling is this part of the longest silence known to be kept.
const CAP: f64 = 0.8;
/// A check-in that works widens a shrunken range by this much.
const GROW: f64 = 1.05;
/// A gap that fails leaves this lower part of the range.
const SHRINK: f64 = 0.4;
/// Failures with the range at its minimum before giving up.
const GIVE_UP: u32 = 3;
/// Connections lost before the ring was due, in a row, that count as a failed
/// gap after all.
const EARLY_LOSSES: u32 = 3;
/// A step lost this often after about the same silence has failed: something
/// on the way closes idle connections.
const CUT_LOSSES: u32 = 3;
/// Nodes that measure at a time: each holds up to a dozen connections to
/// the lighthouse for up to an hour.
pub const PROFILE_SLOTS: usize = 2;
/// Saved profiles kept (one per network).
const MAX_PROFILES: usize = 8;

/// What `config.toml` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub ladder: Vec<Duration>,
    /// The shortest silence between check-ins.
    pub min_gap: Duration,
    /// No user traffic for this long: rest.
    pub quiet_after: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            ladder: DEFAULT_LADDER_SECS
                .iter()
                .map(|s| Duration::from_secs(*s))
                .collect(),
            min_gap: Duration::from_secs(60),
            quiet_after: Duration::from_secs(60),
        }
    }
}

/// The fixed timeouts; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// A ring this much overdue: the path is dead.
    pub ring_margin: Duration,
    /// How long `RestAck` may take.
    pub ack_timeout: Duration,
    /// How long the doorbell may take to come up (TCP and the handshake).
    pub open_timeout: Duration,
    /// A probe waits this long past its `ring_in`.
    pub probe_margin: Duration,
    /// The first probe (does the lighthouse know probes?) waits this long.
    pub check_margin: Duration,
    /// Each probe asks for up to this part less than its step, so that
    /// connections do not end at exactly the same round times everywhere.
    pub probe_fuzz: f64,
    /// A probe that was lost, or never connected, is made again after this.
    pub probe_retry: Duration,
    /// After a wake that no packet on the doorbell caused: with nothing
    /// heard from the lighthouse this long, it is pinged over the doorbell,
    pub wake_ping: Duration,
    /// and this long, another connection is made beside it.
    pub wake_replace: Duration,
    /// Time between the starts of two probes, drawn from this range.
    pub stagger: (Duration, Duration),
    /// Unavailable (old lighthouse, no TCP, a router that forgets too fast):
    /// try again after this long.
    pub retry: Duration,
    /// After the doorbell kept failing.
    pub retry_gave_up: Duration,
    /// After it failed to come up although it has worked before.
    pub retry_open: Duration,
    /// A saved profile is used this long.
    pub profile_ttl: Duration,
    /// And this long if it ends where connections were closed, which may be
    /// a passing trouble.
    pub cut_ttl: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            ring_margin: Duration::from_secs(10),
            ack_timeout: Duration::from_secs(10),
            open_timeout: Duration::from_secs(20),
            probe_margin: Duration::from_secs(45),
            probe_fuzz: 0.05,
            probe_retry: Duration::from_secs(180),
            check_margin: Duration::from_secs(14),
            wake_ping: Duration::from_secs(1),
            wake_replace: Duration::from_secs(2),
            stagger: (Duration::from_secs(3), Duration::from_secs(12)),
            retry: Duration::from_secs(6 * 3600),
            retry_gave_up: Duration::from_secs(3600),
            retry_open: Duration::from_secs(300),
            profile_ttl: Duration::from_secs(7 * 24 * 3600),
            cut_ttl: Duration::from_secs(24 * 3600),
        }
    }
}

/// The random numbers of one decision.
#[derive(Clone, Copy, Debug)]
pub struct Draw {
    pub nonce: u64,
    /// Uniform in `[0, 1)`.
    pub unit: f64,
}

// ---------------------------------------------------------------------------
// the gap between check-ins
// ---------------------------------------------------------------------------

/// Which silence comes next: uniform between `min_gap` and a ceiling that
/// shrinks when a gap fails and grows back towards 0.8 of the limit.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    min_gap: Duration,
    cap: Duration,
    ceil: Duration,
    failures_at_floor: u32,
}

impl Policy {
    pub fn new(limit: Duration, min_gap: Duration) -> Policy {
        let cap = limit.mul_f64(CAP);
        Policy {
            min_gap,
            cap,
            ceil: cap,
            failures_at_floor: 0,
        }
    }

    /// The profile knows more. A range that never shrank follows.
    pub fn set_limit(&mut self, limit: Duration) {
        let cap = limit.mul_f64(CAP);
        if self.ceil >= self.cap {
            self.ceil = cap;
        }
        self.cap = cap;
        self.ceil = self.ceil.min(cap);
    }

    fn low(&self) -> Duration {
        self.min_gap.min(self.cap)
    }

    /// The smallest ceiling.
    fn floor(&self) -> Duration {
        (self.min_gap * 2).min(self.cap)
    }

    pub fn range(&self) -> (Duration, Duration) {
        (self.low(), self.ceil.max(self.low()))
    }

    /// A gap, uniform over the range, in whole seconds (at least 1).
    pub fn gap(&self, unit: f64) -> Duration {
        let (lo, hi) = self.range();
        let (lo, hi) = (lo.as_secs().max(1), hi.as_secs().max(1));
        // every whole second from lo to hi with the same weight
        let n = (hi - lo.min(hi) + 1) as f64;
        let s = lo.min(hi) + (unit.clamp(0.0, 1.0) * n) as u64;
        Duration::from_secs(s.min(hi).min(u64::from(MAX_RING_IN)))
    }

    /// A check-in arrived.
    pub fn ok(&mut self) {
        self.failures_at_floor = 0;
        self.ceil = self.ceil.mul_f64(GROW).min(self.cap);
    }

    /// A gap was too long. `true`: give up.
    pub fn failed(&mut self) -> bool {
        if self.ceil <= self.floor() {
            self.failures_at_floor += 1;
        }
        let low = self.low();
        let span = self.ceil.saturating_sub(low);
        self.ceil = (low + span.mul_f64(SHRINK)).max(self.floor());
        self.failures_at_floor >= GIVE_UP
    }
}

// ---------------------------------------------------------------------------
// the profile
// ---------------------------------------------------------------------------

/// What one probe connection found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeResult {
    /// The ring came.
    Rang,
    /// It came, but something on the way sent TCP keepalives about this
    /// often: what kept the connection may not have been the router.
    KeptAlive(Duration),
    /// It was due and did not come: the connection was forgotten.
    Silent,
    /// The connection ended before the ring was due.
    Lost,
    /// No connection, or no handshake: says nothing about the router.
    NoWay(String),
    /// Other nodes are measuring: the lighthouse says to ask again in
    /// `ask_in`, and that the turn is about `about` away.
    Wait { ask_in: Duration, about: Duration },
}

/// What to do with probe connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeCmd {
    Start {
        id: u32,
        ring_in: Duration,
        /// How long past `ring_in` to wait.
        margin: Duration,
    },
    Stop {
        id: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Pending,
    Running,
    Ok,
    Failed,
}

/// The ladder of one profile run. Step 0 is not a step of the ladder: it asks
/// for a ring after one second, which says whether there is a TCP way to the
/// lighthouse and whether it knows probes.
#[derive(Debug)]
struct Profiler {
    run: u32,
    ladder: Vec<Duration>,
    /// What each step's latest probe really asked for.
    tested: Vec<Duration>,
    steps: Vec<Step>,
    /// A step that has to be made again is not before this.
    not_before: Vec<Instant>,
    /// When each step's latest probe was made.
    started: Vec<Instant>,
    /// Losses of each step after about the same silence, and that silence.
    lost: Vec<(u32, Duration)>,
    next_start: Instant,
    /// Waiting for a turn, which is expected then.
    waiting: Option<Instant>,
    /// While waiting, the latest ask failed.
    ask_failed: bool,
    /// Some step was kept alive by others: the result is not the router's.
    kept: bool,
}

/// Where a profile run stands.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Running,
    Done(Duration),
    Unavailable(String),
}

impl Profiler {
    fn new(run: u32, ladder: &[Duration], now: Instant) -> Profiler {
        Profiler {
            run,
            ladder: ladder.to_vec(),
            tested: ladder.to_vec(),
            steps: vec![Step::Pending; ladder.len() + 1],
            not_before: vec![now; ladder.len() + 1],
            started: vec![now; ladder.len() + 1],
            lost: vec![(0, Duration::ZERO); ladder.len() + 1],
            next_start: now,
            waiting: None,
            ask_failed: false,
            kept: false,
        }
    }

    fn id(&self, i: usize) -> u32 {
        (self.run << 8) | i as u32
    }

    /// The index of the first ladder step (1-based) that failed.
    fn first_failed(&self) -> usize {
        self.steps
            .iter()
            .position(|s| *s == Step::Failed)
            .unwrap_or(self.steps.len())
    }

    /// The longest silence such that it and every shorter step succeeded.
    fn limit(&self) -> Option<Duration> {
        let ok = self.steps[1..]
            .iter()
            .take_while(|s| **s == Step::Ok)
            .count();
        ok.checked_sub(1).map(|i| self.tested[i])
    }

    /// The steps known to be fine, in order.
    fn fine(&self) -> &[Duration] {
        let ok = self.steps[1..]
            .iter()
            .take_while(|s| **s == Step::Ok)
            .count();
        &self.ladder[..ok]
    }

    /// The silence after which connections were closed, if that is how the
    /// step that ends the ladder failed.
    fn cut(&self) -> Option<Duration> {
        let (n, after) = *self.lost.get(self.first_failed())?;
        (n >= CUT_LOSSES).then_some(after)
    }

    /// Step `i` was lost. `true`: as often after the same silence as it
    /// takes to call it failed.
    fn lose(&mut self, i: usize, now: Instant) -> bool {
        let silence = now.saturating_duration_since(self.started[i]);
        // (a connection that ends at once was not idle)
        if silence < Duration::from_secs(1) {
            return false;
        }
        let (n, first) = &mut self.lost[i];
        if *n > 0 && silence.abs_diff(*first) <= first.mul_f64(0.2) {
            *n += 1;
        } else {
            (*n, *first) = (1, silence);
        }
        *n >= CUT_LOSSES
    }

    fn start(&mut self, i: usize, unit: f64, timing: &Timing) -> ProbeCmd {
        self.steps[i] = Step::Running;
        let (ring_in, margin) = match i {
            0 => (Duration::from_secs(1), timing.check_margin),
            _ => {
                // (a number of its own from the one draw)
                let less = timing.probe_fuzz * (unit * 9973.0).fract();
                let secs = self.ladder[i - 1].as_secs_f64() * (1.0 - less);
                self.tested[i - 1] = Duration::from_secs(secs.ceil() as u64);
                (self.tested[i - 1], timing.probe_margin)
            }
        };
        ProbeCmd::Start {
            id: self.id(i),
            ring_in,
            margin,
        }
    }

    /// Start the next probe if it is time: one at a time, spread out.
    fn tick(&mut self, now: Instant, unit: f64, timing: &Timing) -> Option<ProbeCmd> {
        if now < self.next_start {
            return None;
        }
        let due = |p: &Profiler, i: usize| p.steps[i] == Step::Pending && now >= p.not_before[i];
        if self.steps[0] != Step::Ok {
            return due(self, 0).then(|| self.start(0, unit, timing));
        }
        let i = (1..self.first_failed()).find(|i| due(self, *i))?;
        let (lo, hi) = timing.stagger;
        self.next_start = now + lo + hi.saturating_sub(lo).mul_f64(unit.clamp(0.0, 1.0));
        self.started[i] = now;
        Some(self.start(i, unit, timing))
    }

    /// Record what probe `id` found; `false` if it is not one of this run's
    /// running ones.
    fn result(
        &mut self,
        id: u32,
        r: &ProbeResult,
        now: Instant,
        timing: &Timing,
        stop: &mut Vec<ProbeCmd>,
    ) -> bool {
        let i = (id & 0xff) as usize;
        if id >> 8 != self.run || self.steps.get(i) != Some(&Step::Running) {
            return false;
        }
        stop.push(ProbeCmd::Stop { id });
        self.steps[i] = match r {
            ProbeResult::Rang | ProbeResult::KeptAlive(_) => {
                self.kept |= *r != ProbeResult::Rang;
                self.waiting = None;
                self.ask_failed = false;
                Step::Ok
            }
            // one ask that fails does not give up the place in the queue: asked
            // again, soon enough for the lighthouse still to hold it
            ProbeResult::Silent | ProbeResult::Lost | ProbeResult::NoWay(_)
                if i == 0
                    && self.waiting.is_some()
                    && !std::mem::replace(&mut self.ask_failed, true) =>
            {
                self.not_before[i] = now + timing.probe_retry / 3;
                Step::Pending
            }
            ProbeResult::Silent => Step::Failed,
            ProbeResult::Wait { ask_in, about } => {
                self.ask_failed = false;
                self.not_before[i] = now + *ask_in;
                self.next_start = self.next_start.max(now + *ask_in);
                self.waiting = Some(now + *about);
                Step::Pending
            }
            _ if i == 0 => Step::Failed,
            ProbeResult::Lost if self.lose(i, now) => Step::Failed,
            // says nothing about the router: not a result
            ProbeResult::Lost | ProbeResult::NoWay(_) => {
                self.not_before[i] = now + timing.probe_retry;
                Step::Pending
            }
        };
        if i == 0 && self.steps[0] == Step::Ok {
            self.next_start = now;
        }
        // a failed step ends the ladder: what is longer is not waited for
        for j in self.first_failed() + 1..self.steps.len() {
            if std::mem::replace(&mut self.steps[j], Step::Pending) == Step::Running {
                stop.push(ProbeCmd::Stop { id: self.id(j) });
            }
        }
        true
    }

    fn verdict(&self, last: &ProbeResult) -> Verdict {
        if self.steps[0] == Step::Failed {
            return Verdict::Unavailable(match last {
                ProbeResult::NoWay(why) => format!("no TCP way to the lighthouse ({why})"),
                ProbeResult::Lost => "the check of the lighthouse was cut off".to_owned(),
                _ => "the lighthouse is older than 0.8".to_owned(),
            });
        }
        let end = self.first_failed();
        if self.steps[0] != Step::Ok || self.steps[1..end].iter().any(|s| *s != Step::Ok) {
            return Verdict::Running;
        }
        match self.limit() {
            Some(l) => Verdict::Done(l),
            None => Verdict::Unavailable(match self.cut() {
                Some(after) => format!(
                    "something on the way closes idle connections after about {} s",
                    after.as_secs_f64().round()
                ),
                None => format!(
                    "an idle connection does not last {} here",
                    span(self.ladder[0])
                ),
            }),
        }
    }
}

/// `5 min`, `4.5 min`, or `100 s` for what is not whole half minutes.
fn span(d: Duration) -> String {
    match minutes(d) {
        Some(m) => format!("{m} min"),
        None => format!("{} s", d.as_secs()),
    }
}

fn minutes(d: Duration) -> Option<f64> {
    let s = d.as_secs();
    (s >= 60 && s.is_multiple_of(30)).then_some(s as f64 / 60.0)
}

/// `4.5, 6.5, 9.5 min`.
fn spans(list: &[Duration]) -> String {
    if let Some(m) = list.iter().map(|d| minutes(*d)).collect::<Option<Vec<_>>>() {
        let m: Vec<String> = m.iter().map(f64::to_string).collect();
        format!("{} min", m.join(", "))
    } else {
        let s: Vec<String> = list.iter().map(|d| d.as_secs().to_string()).collect();
        format!("{} s", s.join(", "))
    }
}

// ---------------------------------------------------------------------------
// whose turn it is to measure (the lighthouse's side)
// ---------------------------------------------------------------------------

/// The times of [`Turns`]; tests shorten them.
#[derive(Clone, Copy, Debug)]
pub struct TurnTiming {
    /// A turn ends after this long at the latest.
    pub slot: Duration,
    /// A node that waits asks again at least this often.
    pub ask: Duration,
    /// And loses its place this long after it should have.
    pub grace: Duration,
    /// A turn ends after this long without a probe connection: the node's
    /// word that it is done was lost.
    pub idle: Duration,
}

/// At most [`PROFILE_SLOTS`] nodes measure at a time, the others first come,
/// first served. Nothing is held open for a place, and none of it outlasts
/// the lighthouse process.
#[derive(Debug, Default)]
pub struct Turns {
    /// Who measures, until when at most, and when it was last seen to.
    held: Vec<(Ipv4Addr, Instant, Instant)>,
    /// Who waits, in order, and when each was told to ask again.
    queue: Vec<(Ipv4Addr, Instant)>,
}

impl Turns {
    /// Node `ip` wants to probe. `None`: it may. Otherwise, when to ask
    /// again and roughly how long the wait is.
    pub fn ask(
        &mut self,
        ip: Ipv4Addr,
        now: Instant,
        t: &TurnTiming,
    ) -> Option<(Duration, Duration)> {
        self.held
            .retain(|(_, until, seen)| now < *until && now < *seen + t.idle);
        self.queue.retain(|(_, due)| now < *due + t.grace);
        if self.held.iter().any(|(n, ..)| *n == ip) {
            self.seen(ip, now);
            return None;
        }
        let at = match self.queue.iter().position(|(n, _)| *n == ip) {
            Some(at) => at,
            None => {
                self.queue.push((ip, now));
                self.queue.len() - 1
            }
        };
        let free = PROFILE_SLOTS.saturating_sub(self.held.len());
        if at < free {
            self.queue.remove(at);
            self.held.push((ip, now + t.slot, now));
            return None;
        }
        // when each turn is over at the latest, with those ahead taking theirs
        let mut turns: Vec<Instant> = self.held.iter().map(|(_, until, _)| *until).collect();
        turns.resize(PROFILE_SLOTS, now);
        for _ in 0..at {
            if let Some(first) = turns.iter_mut().min() {
                *first += t.slot;
            }
        }
        let about = turns.into_iter().min().map_or(t.slot, |x| x - now);
        let ask_in = about.min(t.ask).max(t.ask / 10);
        self.queue[at].1 = now + ask_in;
        Some((ask_in, about))
    }

    /// Node `ip` has a probe connection now.
    pub fn seen(&mut self, ip: Ipv4Addr, now: Instant) {
        for (_, _, seen) in self.held.iter_mut().filter(|(n, ..)| *n == ip) {
            *seen = now;
        }
    }

    /// Node `ip` is done, or gone.
    pub fn done(&mut self, ip: Ipv4Addr) {
        self.held.retain(|(n, ..)| *n != ip);
        self.queue.retain(|(n, _)| *n != ip);
    }

    /// Who measures now, and how many wait.
    pub fn report(&self, now: Instant, t: &TurnTiming) -> (Vec<Ipv4Addr>, usize) {
        let held = self
            .held
            .iter()
            .filter(|(_, until, seen)| now < *until && now < *seen + t.idle);
        let waiting = self.queue.iter().filter(|(_, due)| now < *due + t.grace);
        (held.map(|(n, ..)| *n).collect(), waiting.count())
    }
}

// ---------------------------------------------------------------------------
// saved profiles
// ---------------------------------------------------------------------------

/// What was measured on one network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    /// See [`network_key`].
    pub network: String,
    pub limit_secs: u64,
    /// Unix time of the measurement.
    pub measured: u64,
    /// Kept this long only, if less than the usual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_secs: Option<u64>,
}

/// The file `stealth.toml` of a node directory.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profiles {
    #[serde(default, rename = "network")]
    list: Vec<Saved>,
}

impl Profiles {
    /// A file that cannot be read is as good as none: measure again.
    pub fn parse(text: &str) -> Profiles {
        toml::from_str(text).unwrap_or_default()
    }

    pub fn encode(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }

    /// The limit measured on `network`, if not older than `ttl`.
    pub fn get(&self, network: &str, unix: u64, ttl: Duration) -> Option<Duration> {
        self.list
            .iter()
            .find(|s| {
                let ttl = ttl.as_secs().min(s.keep_secs.unwrap_or(u64::MAX));
                s.network == network && unix.saturating_sub(s.measured) < ttl
            })
            .filter(|s| (1..=u64::from(MAX_RING_IN)).contains(&s.limit_secs))
            .map(|s| Duration::from_secs(s.limit_secs))
    }

    pub fn put(&mut self, network: &str, limit: Duration, unix: u64) {
        self.forget(network);
        self.list.push(Saved {
            network: network.to_owned(),
            limit_secs: limit.as_secs(),
            measured: unix,
            keep_secs: None,
        });
        if self.list.len() > MAX_PROFILES {
            self.list.remove(0);
        }
    }

    /// The entry of `network` is good for `keep` only.
    pub fn keep_only(&mut self, network: &str, keep: Duration) {
        for s in self.list.iter_mut().filter(|s| s.network == network) {
            s.keep_secs = Some(keep.as_secs());
        }
    }

    pub fn forget(&mut self, network: &str) {
        self.list.retain(|s| s.network != network);
    }
}

/// What tells one network from another: a hash of the local subnets (no
/// address is kept in the clear).
pub fn network_key(subnets: &[(Ipv4Addr, u8)]) -> String {
    let mut nets: Vec<(u32, u8)> = subnets
        .iter()
        .map(|&(a, p)| {
            let mask = u32::MAX.checked_shl(32 - u32::from(p.min(32))).unwrap_or(0);
            (u32::from(a) & mask, p)
        })
        .collect();
    nets.sort_unstable();
    nets.dedup();
    let mut h = Sha256::new();
    h.update(b"meshd stealth network");
    for (a, p) in nets {
        h.update(a.to_be_bytes());
        h.update([p]);
    }
    h.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// ---------------------------------------------------------------------------
// sleep and noise
// ---------------------------------------------------------------------------

/// How far the wall clock may run ahead of the monotonic one, between two
/// looks, before the machine is taken to have slept.
const SLEPT: Duration = Duration::from_secs(30);

/// Notices that the machine slept: the monotonic clock stops then, the wall
/// clock does not.
#[derive(Debug, Default)]
pub struct SleepWatch {
    last: Option<(Instant, Duration)>,
}

impl SleepWatch {
    /// `wall`: time since the Unix epoch.
    pub fn slept(&mut self, now: Instant, wall: Duration) -> bool {
        let slept = self.last.is_some_and(|(n, w)| {
            wall.saturating_sub(w) > now.saturating_duration_since(n) + SLEPT
        });
        self.last = Some((now, wall));
        slept
    }
}

/// `segments` TCP segments came in during a silence of `gap`. A check-in
/// brings two or three; many more mean that something on the way sends TCP
/// keepalives. Returns about how often.
pub fn keepalive_period(segments: u32, gap: Duration) -> Option<Duration> {
    let extra = segments.checked_sub(3).filter(|e| *e >= 3)?;
    Some(gap / extra).filter(|p| *p <= Duration::from_secs(90))
}

// ---------------------------------------------------------------------------
// the node's side
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Active,
    /// The doorbell is coming up.
    Opening {
        since: Instant,
    },
    /// `Rest` sent, `RestAck` not here yet.
    Asked {
        nonce: u64,
        since: Instant,
        gap: Duration,
    },
    Resting {
        nonce: u64,
        since: Instant,
        /// When the ring should come.
        due: Instant,
    },
}

/// What the engine is to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Go quiet towards peers and bring the doorbell up; once it is,
    /// everything goes over it.
    Open,
    /// Send `Rest` on the doorbell.
    Rest {
        nonce: u64,
        answers: u64,
        ring_in: u32,
    },
    /// The lighthouse confirmed: resting.
    Rested,
    /// Back to ACTIVE. `reconnect`: the doorbell is dead, drop it.
    Wake { reconnect: bool },
}

/// What the engine knows at a tick.
#[derive(Clone, Copy, Debug)]
pub struct Inputs {
    /// A lighthouse session is up.
    pub lighthouse: bool,
    /// An exit node is in use, or packets wait for a handshake.
    pub busy: bool,
    /// The doorbell is up and the session was made on it.
    pub bell_ready: bool,
}

/// The stealth state of one node.
#[derive(Debug)]
pub struct Stealth {
    settings: Settings,
    timing: Timing,
    phase: Phase,
    last_traffic: Instant,
    profiles: Profiles,
    network: String,
    policy: Option<Policy>,
    profiler: Option<Profiler>,
    run: u32,
    unavailable: Option<(Instant, String)>,
    /// The lighthouse has confirmed a rest at least once.
    acked: bool,
    early_losses: u32,
    /// A profile run ended: the lighthouse is to be told.
    done: bool,
    /// What is in use was measured through keepalives: not saved, and
    /// measured again when they stop.
    borrowed: bool,
    /// Probes to stop, left by what has no way to return them.
    stops: Vec<ProbeCmd>,
}

impl Stealth {
    pub fn timing(&self) -> Timing {
        self.timing
    }

    pub fn new(
        settings: Settings,
        timing: Timing,
        profiles: Profiles,
        network: String,
        unix: u64,
        now: Instant,
    ) -> Stealth {
        let mut s = Stealth {
            settings,
            timing,
            phase: Phase::Active,
            last_traffic: now,
            profiles,
            network,
            policy: None,
            profiler: None,
            run: 0,
            unavailable: None,
            acked: false,
            early_losses: 0,
            done: false,
            borrowed: false,
            stops: Vec::new(),
        };
        s.use_saved(unix);
        s
    }

    /// The [`network_key`] in use.
    pub fn network(&self) -> &str {
        &self.network
    }

    pub fn profiles(&self) -> &Profiles {
        &self.profiles
    }

    /// Is the node going quiet or resting? No PING or PONG to peers, no
    /// REGISTER, no rekey.
    pub fn quiet(&self) -> bool {
        self.phase != Phase::Active
    }

    pub fn resting(&self) -> bool {
        matches!(self.phase, Phase::Resting { .. })
    }

    /// The range the gaps come from.
    pub fn range(&self) -> Option<(Duration, Duration)> {
        self.policy.as_ref().map(Policy::range)
    }

    fn use_saved(&mut self, unix: u64) {
        self.borrowed = false;
        self.policy = self
            .profiles
            .get(&self.network, unix, self.timing.profile_ttl)
            .map(|l| Policy::new(l, self.settings.min_gap));
    }

    fn learned(&mut self, limit: Duration) {
        match self.policy.as_mut() {
            Some(p) => p.set_limit(limit),
            None => self.policy = Some(Policy::new(limit, self.settings.min_gap)),
        }
    }

    fn blocked(&self, now: Instant) -> bool {
        self.unavailable.as_ref().is_some_and(|(t, _)| now < *t)
    }

    /// User traffic (an IP packet either way, or a peer wanting a session).
    /// Ends any quiet at once.
    pub fn traffic(&mut self, now: Instant) -> Option<Action> {
        self.last_traffic = now;
        self.wake(false)
    }

    fn wake(&mut self, reconnect: bool) -> Option<Action> {
        if self.phase == Phase::Active {
            return None;
        }
        self.phase = Phase::Active;
        Some(Action::Wake { reconnect })
    }

    /// Stealth cannot work for now. `true`: this had not been said yet.
    fn give_up(&mut self, now: Instant, retry: Duration, why: String) -> bool {
        let news = self.unavailable.as_ref().is_none_or(|(_, w)| *w != why);
        self.unavailable = Some((now + retry, why));
        news
    }

    /// Why stealth is unavailable, when it has just become so or the reason
    /// changed.
    fn said(&self, news: bool) -> Option<String> {
        self.unavailable
            .as_ref()
            .filter(|_| news)
            .map(|(_, w)| w.clone())
    }

    pub fn tick(
        &mut self,
        now: Instant,
        i: Inputs,
        draw: Draw,
    ) -> (Option<Action>, Option<String>) {
        let quiet = now.saturating_duration_since(self.last_traffic) >= self.settings.quiet_after;
        match self.phase {
            Phase::Active => {
                if quiet && i.lighthouse && !i.busy && !self.blocked(now) && self.policy.is_some() {
                    self.phase = Phase::Opening { since: now };
                    return (Some(Action::Open), None);
                }
            }
            _ if i.busy => return (self.wake(false), None),
            Phase::Opening { since } => {
                if i.bell_ready {
                    let Some(p) = self.policy else {
                        return (self.wake(false), None);
                    };
                    let gap = p.gap(draw.unit);
                    self.phase = Phase::Asked {
                        nonce: draw.nonce,
                        since: now,
                        gap,
                    };
                    let rest = Action::Rest {
                        nonce: draw.nonce,
                        answers: 0,
                        ring_in: gap.as_secs() as u32,
                    };
                    return (Some(rest), None);
                }
                if now.saturating_duration_since(since) >= self.timing.open_timeout {
                    let retry = if self.acked {
                        self.timing.retry_open
                    } else {
                        self.timing.retry
                    };
                    let news = self.give_up(now, retry, "no TCP way to the lighthouse".into());
                    return (self.wake(false), self.said(news));
                }
            }
            Phase::Asked { since, .. } => {
                if now.saturating_duration_since(since) >= self.timing.ack_timeout {
                    let (retry, why) = if self.acked {
                        (
                            self.timing.retry_open,
                            "the lighthouse did not confirm the rest",
                        )
                    } else {
                        (self.timing.retry, "the lighthouse is older than 0.8")
                    };
                    let news = self.give_up(now, retry, why.into());
                    return (self.wake(true), self.said(news));
                }
            }
            Phase::Resting { due, .. } => {
                if now >= due + self.timing.ring_margin {
                    let said = self.gap_failed(now);
                    return (self.wake(true), said);
                }
            }
        }
        (None, None)
    }

    /// The gap was too long for the path: a smaller range, and after too
    /// many, nothing for a while (and the measurement is thrown away).
    fn gap_failed(&mut self, now: Instant) -> Option<String> {
        self.early_losses = 0;
        if !self.policy.as_mut().is_some_and(Policy::failed) {
            return None;
        }
        self.policy = None;
        self.borrowed = false;
        self.stops = self.stop_profile();
        self.profiles.forget(&self.network);
        let why = "the doorbell connection kept failing".to_owned();
        let news = self.give_up(now, self.timing.retry_gave_up, why);
        self.said(news)
    }

    /// `RestAck(nonce)` arrived.
    pub fn ack(&mut self, now: Instant, nonce: u64) -> Option<Action> {
        let Phase::Asked {
            nonce: n,
            since,
            gap,
        } = self.phase
        else {
            return None;
        };
        if n != nonce {
            return None;
        }
        self.acked = true;
        self.unavailable = None;
        self.phase = Phase::Resting {
            nonce,
            since: now,
            // the lighthouse counts from when the `Rest` reached it
            due: since + gap,
        };
        Some(Action::Rested)
    }

    /// `Ring(nonce)` arrived. `renew`: the session is due for renewal, so
    /// wake, reconnect and rest again. The second value is the silence that
    /// ended.
    pub fn ring(
        &mut self,
        now: Instant,
        nonce: u64,
        renew: bool,
        draw: Draw,
    ) -> (Option<Action>, Option<Duration>) {
        let Phase::Resting {
            nonce: n, since, ..
        } = self.phase
        else {
            return (None, None);
        };
        if n != nonce {
            return (None, None);
        }
        let silence = Some(now.saturating_duration_since(since));
        self.early_losses = 0;
        let Some(p) = self.policy.as_mut() else {
            return (self.wake(false), silence);
        };
        p.ok();
        let gap = p.gap(draw.unit);
        if renew {
            return (self.wake(true), silence);
        }
        self.phase = Phase::Resting {
            nonce: draw.nonce,
            since: now,
            due: now + gap,
        };
        let rest = Action::Rest {
            nonce: draw.nonce,
            answers: nonce,
            ring_in: gap.as_secs() as u32,
        };
        (Some(rest), silence)
    }

    /// The doorbell connection ended by itself. Before the ring was due that
    /// is not a statement about the router (a restart, a rotation), unless it
    /// keeps happening.
    pub fn lost(&mut self, now: Instant) -> (Option<Action>, Option<String>) {
        let said = match self.phase {
            // the client connects again; `open_timeout` covers the rest
            Phase::Active | Phase::Opening { .. } => return (None, None),
            Phase::Asked { .. } => None,
            Phase::Resting { due, .. } => {
                self.early_losses += 1;
                if now >= due || self.early_losses >= EARLY_LOSSES {
                    self.gap_failed(now)
                } else {
                    None
                }
            }
        };
        (self.wake(false), said)
    }

    /// The machine slept: the doorbell is dead, through no fault of the
    /// range.
    pub fn slept(&mut self) -> (Option<Action>, Vec<ProbeCmd>) {
        (self.wake(true), self.stop_profile())
    }

    /// Another network: ACTIVE at once, and what was measured there, if
    /// anything.
    pub fn network_changed(
        &mut self,
        now: Instant,
        unix: u64,
        network: String,
    ) -> (Option<Action>, Vec<ProbeCmd>) {
        self.last_traffic = now;
        self.network = network;
        self.unavailable = None;
        self.early_losses = 0;
        let stop = self.stop_profile();
        self.use_saved(unix);
        (self.wake(true), stop)
    }

    fn stop_profile(&mut self) -> Vec<ProbeCmd> {
        let Some(p) = self.profiler.take() else {
            return Vec::new();
        };
        self.done = true;
        (0..p.steps.len())
            .filter(|i| p.steps[*i] == Step::Running)
            .map(|i| ProbeCmd::Stop { id: p.id(i) })
            .collect()
    }

    /// Run the profile: with a lighthouse session and no usable measurement
    /// for this network.
    pub fn profile_tick(
        &mut self,
        now: Instant,
        unix: u64,
        lighthouse: bool,
        unit: f64,
    ) -> Option<ProbeCmd> {
        if self.profiler.is_none() {
            let fresh = self
                .profiles
                .get(&self.network, unix, self.timing.profile_ttl);
            if !lighthouse || fresh.is_some() || self.borrowed || self.blocked(now) {
                return None;
            }
            self.run = self.run.wrapping_add(1) & 0x00ff_ffff;
            self.done = false;
            self.profiler = Some(Profiler::new(self.run, &self.settings.ladder, now));
        }
        self.profiler.as_mut()?.tick(now, unit, &self.timing)
    }

    /// A probe ended. Returns what to do with the probes, whether the saved
    /// profiles changed, and the reason if stealth became unavailable.
    pub fn probe_result(
        &mut self,
        now: Instant,
        unix: u64,
        id: u32,
        result: &ProbeResult,
    ) -> (Vec<ProbeCmd>, bool, Option<String>, Option<Action>) {
        let mut cmds = Vec::new();
        let Some(p) = self.profiler.as_mut() else {
            return (cmds, false, None, None);
        };
        if !p.result(id, result, now, &self.timing, &mut cmds) {
            return (cmds, false, None, None);
        }
        // what is fine so far may be used at once
        let so_far = p.limit();
        let kept = p.kept;
        let cut = p.cut().is_some();
        match p.verdict(result) {
            Verdict::Running => {
                if let Some(l) =
                    so_far.filter(|l| self.range().is_none_or(|r| r.1 < l.mul_f64(CAP)))
                {
                    self.learned(l);
                }
                (cmds, false, None, None)
            }
            Verdict::Done(limit) => {
                cmds.extend(self.stop_profile());
                self.borrowed = kept;
                if !kept {
                    self.profiles.put(&self.network, limit, unix);
                    if cut {
                        self.profiles.keep_only(&self.network, self.timing.cut_ttl);
                    }
                }
                self.policy = Some(Policy::new(limit, self.settings.min_gap));
                (cmds, !kept, None, None)
            }
            Verdict::Unavailable(why) => {
                cmds.extend(self.stop_profile());
                self.profiles.forget(&self.network);
                self.policy = None;
                let retry = match result {
                    ProbeResult::Lost | ProbeResult::NoWay(_) if !cut => self.timing.probe_retry,
                    _ => self.timing.retry,
                };
                let news = self.give_up(now, retry, why);
                let said = self.said(news);
                (cmds, true, said, self.wake(false))
            }
        }
    }

    /// The keepalives that a profile was made through have stopped: what it
    /// found does not stand, measure again.
    pub fn keepalives_stopped(&mut self) -> Option<Action> {
        if !std::mem::take(&mut self.borrowed) {
            return None;
        }
        self.policy = None;
        self.wake(false)
    }

    /// Probes that giving up left running.
    pub fn take_stops(&mut self) -> Vec<ProbeCmd> {
        std::mem::take(&mut self.stops)
    }

    /// Is the lighthouse to be told that the last profile run is over?
    pub fn owes_done(&self) -> bool {
        self.done
    }

    /// It has been told.
    pub fn done_told(&mut self) {
        self.done = false;
    }

    /// The one line of `meshd status`.
    pub fn describe(&self, now: Instant, busy: bool) -> String {
        // what the range in use stands on: less than the profile found, after
        // lost check-ins
        let keeps = |p: &Policy| {
            let mut s = p.ceil.div_f64(CAP).as_secs_f64().round() as u64;
            if s >= 120 {
                s -= s % 30; // no `1193 s` for a range that shrank
            }
            format!(
                "router keeps idle connections for at least {}",
                span(Duration::from_secs(s))
            )
        };
        if let Phase::Resting { due, .. } = self.phase {
            let left = due.saturating_duration_since(now).as_secs_f64().ceil() as u64;
            let within = if left >= 60 {
                format!("{} min", left.div_ceil(60))
            } else {
                format!("{left} s")
            };
            return match &self.policy {
                Some(p) => format!("resting; next check-in within {within}; {}", keeps(p)),
                None => format!("resting; next check-in within {within}"),
            };
        }
        if let Some((_, why)) = self.unavailable.as_ref().filter(|(t, _)| now < *t) {
            return format!("unavailable: {why}");
        }
        if self.policy.is_none() {
            let turn = self.profiler.as_ref().and_then(|p| p.waiting);
            if let Some(turn) = turn {
                let left = turn.saturating_duration_since(now).as_secs();
                return format!(
                    "waiting for its turn to measure the router (about {} min)",
                    left.div_ceil(60).max(1)
                );
            }
            return match &self.profiler {
                Some(p) if !p.fine().is_empty() => {
                    format!("learning ({} fine so far)", spans(p.fine()))
                }
                Some(p) if p.steps[0] == Step::Ok => "learning (nothing measured yet)".into(),
                Some(_) => "learning (checking the lighthouse)".into(),
                None => "active (no lighthouse session yet)".into(),
            };
        }
        if busy {
            "active (exit node in use, or waiting for a peer)".into()
        } else if self.quiet() {
            "active (going to rest)".into()
        } else if now.saturating_duration_since(self.last_traffic) < self.settings.quiet_after {
            "active (traffic)".into()
        } else {
            "active".into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    const fn secs(s: u64) -> Duration {
        Duration::from_secs(s)
    }

    const fn mins(m: u64) -> Duration {
        Duration::from_secs(m * 60)
    }

    fn draw(nonce: u64) -> Draw {
        Draw { nonce, unit: 0.5 }
    }

    fn idle() -> Inputs {
        Inputs {
            lighthouse: true,
            busy: false,
            bell_ready: false,
        }
    }

    fn ready() -> Inputs {
        Inputs {
            bell_ready: true,
            ..idle()
        }
    }

    const UNIX: u64 = 1_800_000_000;

    fn known(limit: Duration, t0: Instant) -> Stealth {
        let mut p = Profiles::default();
        p.put("net", limit, UNIX);
        Stealth::new(
            Settings::default(),
            Timing::default(),
            p,
            "net".into(),
            UNIX,
            t0,
        )
    }

    fn unknown(t0: Instant) -> Stealth {
        Stealth::new(
            Settings::default(),
            // (the steps as written)
            Timing {
                probe_fuzz: 0.0,
                ..Timing::default()
            },
            Profiles::default(),
            "net".into(),
            UNIX,
            t0,
        )
    }

    /// Into RESTING at `t0 + 60 s` (and a moment).
    fn rest(s: &mut Stealth, t: Instant) -> Duration {
        assert_eq!(s.tick(t, idle(), draw(1)).0, Some(Action::Open));
        let Some(Action::Rest {
            nonce,
            answers: 0,
            ring_in,
        }) = s.tick(t, ready(), draw(2)).0
        else {
            panic!("no Rest");
        };
        assert_eq!(s.ack(t, nonce), Some(Action::Rested));
        secs(u64::from(ring_in))
    }

    #[test]
    fn a_node_rests_only_after_a_quiet_minute_with_a_known_limit() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        assert_eq!(s.tick(t0 + secs(59), idle(), draw(1)).0, None);
        for blocked in [
            Inputs {
                lighthouse: false,
                ..idle()
            },
            Inputs {
                busy: true,
                ..idle()
            },
        ] {
            assert_eq!(s.tick(t0 + secs(61), blocked, draw(1)).0, None);
        }
        assert_eq!(s.tick(t0 + secs(60), idle(), draw(1)).0, Some(Action::Open));
        assert!(s.quiet() && !s.resting());
        let mut s = unknown(t0);
        assert_eq!(s.tick(t0 + secs(600), idle(), draw(1)).0, None);
    }

    #[test]
    fn traffic_wakes_at_once_and_starts_the_quiet_time_over() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        rest(&mut s, t0 + secs(60));
        let woke = s.traffic(t0 + secs(100));
        assert_eq!(woke, Some(Action::Wake { reconnect: false }));
        assert!(!s.quiet());
        assert_eq!(s.traffic(t0 + secs(101)), None);
        assert_eq!(s.tick(t0 + secs(160), idle(), draw(1)).0, None);
        assert_eq!(
            s.tick(t0 + secs(161), idle(), draw(1)).0,
            Some(Action::Open)
        );
    }

    #[test]
    fn each_ring_is_answered_with_a_new_gap() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        let gap = rest(&mut s, t0 + secs(60));
        assert!(gap >= secs(60) && gap <= mins(32), "{gap:?}");
        let at = t0 + secs(60) + gap;
        assert_eq!(s.ring(at, 999, false, draw(7)).0, None, "not this nonce");
        let (a, silence) = s.ring(at, 2, false, draw(7));
        assert_eq!(silence, Some(gap));
        assert!(
            matches!(a, Some(Action::Rest { nonce: 7, answers: 2, ring_in }) if ring_in >= 60),
            "{a:?}"
        );
        assert!(s.resting());
        // a session due for renewal is renewed at a check-in
        let (a, _) = s.ring(at + gap, 7, true, draw(8));
        assert_eq!(a, Some(Action::Wake { reconnect: true }));
    }

    #[test]
    fn an_overdue_ring_shrinks_the_range_and_three_at_the_bottom_give_up() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        let mut t = t0 + secs(60);
        let mut ceils = vec![];
        let mut failures = 0;
        loop {
            let gap = rest(&mut s, t);
            t += gap;
            assert_eq!(s.tick(t + secs(9), ready(), draw(1)).0, None);
            t += secs(10);
            let (a, said) = s.tick(t, ready(), draw(1));
            assert_eq!(a, Some(Action::Wake { reconnect: true }));
            failures += 1;
            match s.range() {
                Some((lo, hi)) => {
                    assert_eq!(lo, secs(60));
                    ceils.push(hi.as_secs());
                }
                None => {
                    assert_eq!(
                        said.as_deref(),
                        Some("the doorbell connection kept failing")
                    );
                    break;
                }
            }
        }
        // 32 min -> the lower 40 % of the range, down to 2 min, and three
        // more there
        assert_eq!(ceils[..3], [804, 357, 179]);
        assert_eq!(ceils.last(), Some(&120));
        assert_eq!(failures, ceils.iter().position(|c| *c == 120).unwrap() + 4);
        assert!(s.describe(t, false).starts_with("unavailable: "));
        assert_eq!(s.tick(t + secs(3599), idle(), draw(1)).0, None);
        // the measurement was thrown away: it is measured again after an hour
        assert!(s.profile_tick(t + secs(3599), UNIX, true, 0.0).is_none());
        assert!(s.profile_tick(t + secs(3600), UNIX, true, 0.0).is_some());
    }

    #[test]
    fn a_working_check_in_widens_the_range_again_up_to_the_cap() {
        let mut p = Policy::new(mins(40), secs(60));
        assert_eq!(p.range(), (secs(60), mins(32)));
        assert!(!p.failed());
        let shrunk = p.range().1;
        p.ok();
        assert_eq!(p.range().1, shrunk.mul_f64(1.05));
        for _ in 0..100 {
            p.ok();
        }
        assert_eq!(p.range().1, mins(32));
        // a longer limit: a range that never shrank follows at once
        p.set_limit(mins(50));
        assert_eq!(p.range().1, mins(40));
        p.failed();
        let shrunk = p.range().1;
        p.set_limit(mins(60));
        assert_eq!(p.range().1, shrunk);
    }

    #[test]
    fn the_gaps_are_uniform_over_the_range() {
        let p = Policy::new(mins(40), secs(60));
        let mut rng = StdRng::seed_from_u64(1);
        let (lo, hi) = (60.0, 1920.0);
        let mut quarters = [0u32; 4];
        for _ in 0..100_000 {
            let g = p.gap(rng.gen()).as_secs_f64();
            assert!(g >= lo && g <= hi);
            quarters[(((g - lo) / (hi - lo + 1.0)) * 4.0) as usize] += 1;
        }
        for q in quarters {
            assert!((24_500..25_500).contains(&q), "{quarters:?}");
        }
        assert_eq!(p.gap(0.0), secs(60));
        assert_eq!(p.gap(0.999_999), mins(32));
        // a limit below the minimum gap: one value, under the limit
        let p = Policy::new(secs(50), secs(60));
        assert_eq!(p.gap(0.9), secs(40));
    }

    /// Days of an idle node: its router keeps a silent connection 40 min,
    /// 20 min for six hours of each day. Returns packets per day, the share
    /// of time it could not be reached, and the failed gaps.
    fn simulate(low: Duration, seed: u64) -> (f64, f64, u32) {
        const DAYS: u64 = 400;
        const DAY: u64 = 86_400;
        let mut rng = StdRng::seed_from_u64(seed);
        let mut p = Policy::new(mins(40), secs(60));
        let (mut t, mut packets, mut dark, mut failures) = (0u64, 0u64, 0u64, 0u32);
        while t < DAYS * DAY {
            let gap = p.gap(rng.gen()).as_secs();
            let limit = if (t + gap) % DAY < 6 * 3600 {
                low
            } else {
                mins(40)
            }
            .as_secs();
            if gap <= limit {
                t += gap;
                packets += 3;
                p.ok();
            } else {
                // forgotten at `limit`, noticed 10 s after the ring was
                // due; then UDP wakes, a new connection and a handshake
                let noticed = gap + 10;
                dark += noticed - limit;
                t += noticed;
                packets += 3 + 20;
                failures += 1;
                assert!(!p.failed(), "gave up");
            }
        }
        (
            packets as f64 / DAYS as f64,
            dark as f64 / t as f64,
            failures,
        )
    }

    #[test]
    fn the_simulated_day_costs_a_few_hundred_packets_and_is_rarely_dark() {
        let (per_day, dark, failures) = simulate(mins(20), 7);
        assert!((250.0..450.0).contains(&per_day), "{per_day}");
        assert!(dark < 0.015, "{dark}");
        assert!(failures > 0);
        // a limit that stays where it was measured: nothing ever fails
        let (per_day, dark, failures) = simulate(mins(40), 7);
        assert_eq!((failures, dark), (0, 0.0));
        assert!(per_day < 300.0, "{per_day}");
    }

    /// Run a profile against a router that keeps a silent connection for
    /// `keeps`. Returns the probes started and stopped.
    fn profile(s: &mut Stealth, t0: Instant, keeps: Duration) -> (Vec<Duration>, u32, Instant) {
        let mut running: Vec<(u32, Instant, ProbeResult)> = Vec::new();
        let mut started = Vec::new();
        let mut stopped = 0;
        for tick in 0..20_000u64 {
            let now = t0 + secs(tick);
            let mut cmds = Vec::new();
            cmds.extend(s.profile_tick(now, UNIX, true, 0.5));
            let due: Vec<_> = running.iter().filter(|r| r.1 <= now).cloned().collect();
            running.retain(|r| r.1 > now);
            for (id, _, result) in due {
                cmds.extend(s.probe_result(now, UNIX, id, &result).0);
            }
            for c in cmds {
                match c {
                    ProbeCmd::Start {
                        id,
                        ring_in,
                        margin,
                    } => {
                        started.push(ring_in);
                        running.push(if ring_in <= keeps {
                            (id, now + ring_in, ProbeResult::Rang)
                        } else {
                            (id, now + ring_in + margin, ProbeResult::Silent)
                        });
                    }
                    ProbeCmd::Stop { id } => {
                        let n = running.len();
                        running.retain(|r| r.0 != id);
                        stopped += u32::from(running.len() < n);
                    }
                }
            }
            if running.is_empty() && s.profiler.is_none() && !started.is_empty() {
                return (started, stopped, now);
            }
        }
        panic!("the profile does not end");
    }

    #[test]
    fn the_limit_is_the_longest_step_with_all_shorter_ones() {
        for (keeps, want) in [
            (secs(300), 270),
            (mins(16), 840),
            // the router that was measured: 30.0 min kept, 31 not
            (mins(30), 1740),
            (mins(40), 1740),
            (mins(75), 3540),
        ] {
            let t0 = Instant::now();
            let mut s = unknown(t0);
            let (started, stopped, _) = profile(&mut s, t0, keeps);
            assert_eq!(started[0], secs(1), "the lighthouse is checked first");
            assert_eq!(
                s.profiles().get("net", UNIX, secs(10)),
                Some(secs(want)),
                "{keeps:?}"
            );
            assert_eq!(s.range().unwrap().1, secs(want).mul_f64(0.8));
            // the longer ones are not waited for once a shorter one failed
            let longer = started.iter().filter(|d| d.as_secs() > want).count();
            assert!(longer < 2 || stopped >= 1, "{keeps:?}: {started:?}");
        }
    }

    #[test]
    fn a_node_may_rest_on_the_first_steps_while_longer_ones_run() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let Some(ProbeCmd::Start { id, .. }) = s.profile_tick(t0, UNIX, true, 0.0) else {
            panic!("no check");
        };
        assert_eq!(s.describe(t0, false), "learning (checking the lighthouse)");
        s.probe_result(t0, UNIX, id, &ProbeResult::Rang);
        let mut ids = Vec::new();
        for k in 0..9 {
            let c = s.profile_tick(t0 + secs(3 * k), UNIX, true, 0.0);
            let Some(ProbeCmd::Start { id, ring_in, .. }) = c else {
                panic!("step {k}: {c:?}");
            };
            assert_eq!(ring_in.as_secs(), DEFAULT_LADDER_SECS[k as usize]);
            // not in one burst
            assert_eq!(s.profile_tick(t0 + secs(3 * k + 2), UNIX, true, 0.0), None);
            ids.push(id);
        }
        let now = t0 + mins(9);
        s.probe_result(now, UNIX, ids[1], &ProbeResult::Rang);
        assert_eq!(s.range(), None, "the shorter one is not in yet");
        s.probe_result(now, UNIX, ids[0], &ProbeResult::Rang);
        assert_eq!(s.range().unwrap().1, secs(390).mul_f64(0.8));
        s.probe_result(now, UNIX, ids[2], &ProbeResult::Rang);
        assert_eq!(s.describe(now, false), "active");
        assert_eq!(s.tick(now, idle(), draw(1)).0, Some(Action::Open));
    }

    #[test]
    fn what_says_nothing_about_the_router_is_tried_again_and_never_a_result() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let start = |s: &mut Stealth, t| match s.profile_tick(t, UNIX, true, 0.0) {
            Some(ProbeCmd::Start { id, ring_in, .. }) => (id, ring_in),
            c => panic!("{c:?}"),
        };
        let (id, _) = start(&mut s, t0);
        s.probe_result(t0, UNIX, id, &ProbeResult::Rang);
        let (first, ring_in) = start(&mut s, t0);
        assert_eq!(ring_in, secs(270));
        s.probe_result(t0, UNIX, first, &ProbeResult::Lost);
        // the longer ones go on; the lost one is not made again at once
        let (_, ring_in) = start(&mut s, t0 + secs(10));
        assert_eq!(ring_in, secs(390));
        for k in 0..20u64 {
            let t = t0 + secs(180 * (k + 1));
            let (again, ring_in) = start(&mut s, t);
            assert_eq!(ring_in, secs(270), "round {k}");
            let lost = if k % 2 == 1 {
                ProbeResult::NoWay("x".into())
            } else {
                ProbeResult::Lost
            };
            let (_, changed, said, _) = s.probe_result(t, UNIX, again, &lost);
            assert!(!changed && said.is_none(), "{said:?}");
        }
        assert_eq!(s.profiles().get("net", UNIX, secs(10)), None);
    }

    #[test]
    fn probes_ask_for_a_little_less_than_their_step_and_that_is_what_is_saved() {
        let t0 = Instant::now();
        let timing = Timing {
            probe_fuzz: 0.05,
            ..Timing::default()
        };
        let mut rng = StdRng::seed_from_u64(1);
        let mut p = Profiler::new(1, &[secs(270), secs(390)], t0);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let ProbeCmd::Start { ring_in, .. } = p.start(1, rng.gen(), &timing) else {
                panic!("no probe");
            };
            assert!(secs(256) < ring_in && ring_in <= secs(270), "{ring_in:?}");
            seen.insert(ring_in);
            p.steps[1] = Step::Ok;
            assert_eq!(p.limit(), Some(ring_in));
        }
        assert!(seen.len() > 5);
    }

    /// Run a profile where something on the way closes a connection after
    /// `after(n)` seconds of silence, `n` counting the losses. Returns when
    /// the profile ended.
    fn profile_cut(s: &mut Stealth, t0: Instant, after: impl Fn(u64) -> u64) -> Option<Instant> {
        let mut running: Vec<(u32, Instant, ProbeResult)> = Vec::new();
        let mut losses = 0;
        for tick in 0..20_000u64 {
            let now = t0 + secs(tick);
            let mut cmds = Vec::new();
            cmds.extend(s.profile_tick(now, UNIX, true, 0.5));
            let due: Vec<_> = running.iter().filter(|r| r.1 <= now).cloned().collect();
            running.retain(|r| r.1 > now);
            for (id, _, result) in due {
                cmds.extend(s.probe_result(now, UNIX, id, &result).0);
            }
            for c in cmds {
                match c {
                    ProbeCmd::Start { id, ring_in, .. } => {
                        let cut = secs(after(losses));
                        running.push(if ring_in < cut {
                            (id, now + ring_in, ProbeResult::Rang)
                        } else {
                            losses += 1;
                            (id, now + cut, ProbeResult::Lost)
                        });
                    }
                    ProbeCmd::Stop { id } => running.retain(|r| r.0 != id),
                }
            }
            if s.profiler.is_none() && tick > 0 {
                return Some(now);
            }
        }
        None
    }

    #[test]
    fn what_closes_idle_connections_ends_the_ladder_for_a_day() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let end = profile_cut(&mut s, t0, |_| 600).expect("the profile does not end");
        assert!(end - t0 < mins(45), "{:?}", end - t0);
        let day = 24 * 3600;
        let week = secs(7 * 24 * 3600);
        assert_eq!(
            s.profiles().get("net", UNIX + day - 1, week),
            Some(secs(570))
        );
        assert_eq!(s.profiles().get("net", UNIX + day, week), None);
        // (and so it stays in the file)
        let again = Profiles::parse(&s.profiles().encode());
        assert_eq!(&again, s.profiles());
    }

    #[test]
    fn what_closes_idle_connections_at_once_makes_stealth_unavailable() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let end = profile_cut(&mut s, t0, |_| 100).expect("the profile does not end");
        assert_eq!(
            s.describe(end, false),
            "unavailable: something on the way closes idle connections after about 100 s"
        );
        // not asked again in minutes
        assert_eq!(s.profile_tick(end + mins(60), UNIX, true, 0.0), None);
    }

    #[test]
    fn losses_after_unlike_silences_are_no_result() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        // each time half as long again, or back to the start
        assert_eq!(
            profile_cut(&mut s, t0, |n| [40, 70, 110, 180][n as usize % 4]),
            None
        );
    }

    #[test]
    fn giving_up_stops_the_probes_still_running() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let mut now = t0;
        let mut long = Vec::new();
        for _ in 0..40 {
            now += secs(3);
            if let Some(ProbeCmd::Start { id, ring_in, .. }) = s.profile_tick(now, UNIX, true, 0.0)
            {
                if ring_in.as_secs() <= 390 {
                    s.probe_result(now, UNIX, id, &ProbeResult::Rang);
                } else {
                    long.push(ProbeCmd::Stop { id });
                }
            }
        }
        // resting on what is known, while the longer steps run
        while s.range().is_some() {
            s.gap_failed(now);
        }
        assert_eq!(s.take_stops(), long);
        assert!(s.owes_done());
    }

    #[test]
    fn a_ladder_kept_alive_by_others_is_used_but_not_saved() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let mut now = t0;
        while !s.owes_done() {
            now += secs(3);
            if let Some(ProbeCmd::Start { id, ring_in, .. }) = s.profile_tick(now, UNIX, true, 0.0)
            {
                let result = match ring_in.as_secs() {
                    1 => ProbeResult::Rang,
                    _ => ProbeResult::KeptAlive(secs(15)),
                };
                assert!(!s.probe_result(now, UNIX, id, &result).1, "nothing to save");
            }
        }
        assert_eq!(s.profiles().get("net", UNIX, secs(10)), None);
        assert_eq!(s.range().unwrap().1, secs(3540).mul_f64(0.8));
        // no new measurement while they last
        assert_eq!(s.profile_tick(now + secs(3600), UNIX, true, 0.0), None);
        s.keepalives_stopped();
        assert_eq!(s.range(), None);
        assert!(s.profile_tick(now + secs(3601), UNIX, true, 0.0).is_some());
    }

    #[test]
    fn a_node_waits_for_its_turn_and_says_when_it_is_done() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let start = |s: &mut Stealth, t| s.profile_tick(t, UNIX, true, 0.0);
        let Some(ProbeCmd::Start { id, .. }) = start(&mut s, t0) else {
            panic!("no check");
        };
        let wait = ProbeResult::Wait {
            ask_in: secs(300),
            about: mins(40),
        };
        s.probe_result(t0, UNIX, id, &wait);
        assert_eq!(
            s.describe(t0, false),
            "waiting for its turn to measure the router (about 40 min)"
        );
        assert_eq!(start(&mut s, t0 + secs(299)), None);
        // it stays an ordinary node meanwhile
        assert_eq!(s.tick(t0 + secs(299), idle(), draw(1)).0, None);
        assert!(!s.owes_done());
        let t = t0 + secs(300);
        let Some(ProbeCmd::Start { id, ring_in, .. }) = start(&mut s, t) else {
            panic!("did not ask again");
        };
        assert_eq!(ring_in, secs(1));
        s.probe_result(t, UNIX, id, &ProbeResult::Rang);
        assert_eq!(s.describe(t, false), "learning (nothing measured yet)");
        let (.., end) = profile(&mut s, t, mins(30));
        assert!(s.owes_done(), "{end:?}");
        s.done_told();
        assert!(!s.owes_done());
    }

    #[test]
    fn a_turn_without_a_probe_connection_ends_and_the_gone_do_not_wait() {
        let t = TurnTiming {
            slot: mins(65),
            ask: mins(5),
            grace: mins(3),
            idle: mins(5),
        };
        let ip = |n| Ipv4Addr::new(10, 0, 0, n);
        let t0 = Instant::now();
        let at = |m| t0 + mins(m);
        let mut turns = Turns::default();
        assert_eq!(turns.ask(ip(1), at(0), &t), None);
        assert_eq!(turns.ask(ip(2), at(0), &t), None);
        assert!(turns.ask(ip(3), at(0), &t).is_some());
        turns.seen(ip(1), at(4));
        assert_eq!(turns.report(at(4), &t), (vec![ip(1), ip(2)], 1));
        // nothing from 2: its word that it was done must have been lost
        assert_eq!(turns.report(at(5), &t), (vec![ip(1)], 1));
        assert_eq!(turns.ask(ip(3), at(5), &t), None);
        // who has not asked when it should have is not counted as waiting
        assert!(turns.ask(ip(4), at(5), &t).is_some());
        assert_eq!(turns.report(at(12), &t).1, 1);
        assert_eq!(turns.report(at(13), &t).1, 0);
    }

    #[test]
    fn one_failed_ask_keeps_the_place_in_the_queue() {
        let t0 = Instant::now();
        let mut s = unknown(t0);
        let start = |s: &mut Stealth, t| s.profile_tick(t, UNIX, true, 0.0);
        let Some(ProbeCmd::Start { id, .. }) = start(&mut s, t0) else {
            panic!("no check");
        };
        let wait = ProbeResult::Wait {
            ask_in: secs(300),
            about: mins(40),
        };
        s.probe_result(t0, UNIX, id, &wait);
        let t = t0 + secs(300);
        let Some(ProbeCmd::Start { id, .. }) = start(&mut s, t) else {
            panic!("did not ask again");
        };
        let (_, _, said, _) = s.probe_result(t, UNIX, id, &ProbeResult::Lost);
        assert!(said.is_none() && !s.owes_done(), "{said:?}");
        assert!(s.describe(t, false).starts_with("waiting for its turn"));
        let t = t + secs(60);
        let Some(ProbeCmd::Start { id, .. }) = start(&mut s, t) else {
            panic!("did not ask a second time");
        };
        // twice in a row is what it is for any node
        let (_, _, said, _) = s.probe_result(t, UNIX, id, &ProbeResult::Lost);
        assert!(said.is_some() && s.owes_done(), "{said:?}");
    }

    #[test]
    fn two_nodes_measure_and_the_others_take_their_turns_in_order() {
        let t = TurnTiming {
            slot: mins(65),
            ask: mins(5),
            grace: mins(3),
            // (this one is about the turns themselves)
            idle: mins(600),
        };
        let ip = |n| Ipv4Addr::new(10, 0, 0, n);
        let t0 = Instant::now();
        let at = |m| t0 + mins(m);
        let mut turns = Turns::default();
        assert_eq!(turns.ask(ip(1), at(0), &t), None);
        assert_eq!(turns.ask(ip(2), at(1), &t), None);
        let wait = |about| Some((mins(5), mins(about)));
        assert_eq!(turns.ask(ip(3), at(25), &t), wait(40));
        assert_eq!(turns.ask(ip(4), at(25), &t), wait(41));
        // behind both of them: a turn after the first is free again
        assert_eq!(turns.ask(ip(5), at(25), &t), wait(105));
        // who measures asks as often as it likes, without getting longer
        assert_eq!(turns.ask(ip(1), at(26), &t), None);
        assert_eq!(turns.report(at(26), &t), (vec![ip(1), ip(2)], 3));
        // one is done: the first in line is next, not who asks first
        turns.done(ip(2));
        assert!(turns.ask(ip(4), at(27), &t).is_some());
        assert_eq!(turns.ask(ip(3), at(28), &t), None);
        // the longest a turn lasts, then to the back of the queue
        assert!(turns.ask(ip(4), at(32), &t).is_some());
        assert_eq!(turns.ask(ip(4), at(65), &t), None);
        assert!(turns.ask(ip(1), at(66), &t).is_some());
        // who does not come back loses the place (node 5 is long gone)
        assert_eq!(turns.report(at(66), &t).1, 1);
    }

    #[test]
    fn an_old_lighthouse_and_a_blocked_tcp_port_are_named() {
        for (result, why) in [
            (ProbeResult::Silent, "the lighthouse is older than 0.8"),
            (ProbeResult::Lost, "the check of the lighthouse was cut off"),
            (
                ProbeResult::NoWay("refused".into()),
                "no TCP way to the lighthouse (refused)",
            ),
        ] {
            let t0 = Instant::now();
            let mut s = unknown(t0);
            let Some(ProbeCmd::Start { id, .. }) = s.profile_tick(t0, UNIX, true, 0.0) else {
                panic!("no check");
            };
            let (_, changed, said, _) = s.probe_result(t0, UNIX, id, &result);
            assert!(changed);
            assert_eq!(said.as_deref(), Some(why));
            assert_eq!(s.describe(t0, false), format!("unavailable: {why}"));
            // said once; tried again after six hours (after minutes when
            // nothing was learned), or on another network
            let after = match result {
                ProbeResult::Silent => 6 * 3600,
                _ => 180,
            };
            assert_eq!(s.profile_tick(t0 + secs(after - 1), UNIX, true, 0.0), None);
            let Some(ProbeCmd::Start { id, .. }) =
                s.profile_tick(t0 + secs(after), UNIX, true, 0.0)
            else {
                panic!("not tried again");
            };
            let said = s.probe_result(t0 + secs(after), UNIX, id, &result).2;
            assert_eq!(said, None, "not again");
            s.network_changed(t0 + secs(6 * 3600), UNIX, "other".into());
            assert!(s
                .profile_tick(t0 + secs(6 * 3600), UNIX, true, 0.0)
                .is_some());
        }
    }

    #[test]
    fn a_missing_rest_ack_and_a_doorbell_that_stays_down_go_back_to_active() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        let t = t0 + secs(60);
        assert_eq!(s.tick(t, idle(), draw(1)).0, Some(Action::Open));
        assert_eq!(s.tick(t + secs(19), idle(), draw(1)).0, None);
        let (a, said) = s.tick(t + secs(20), idle(), draw(1));
        assert_eq!(a, Some(Action::Wake { reconnect: false }));
        assert_eq!(said.as_deref(), Some("no TCP way to the lighthouse"));

        let mut s = known(mins(40), t0);
        assert_eq!(s.tick(t, idle(), draw(1)).0, Some(Action::Open));
        assert!(s.tick(t, ready(), draw(2)).0.is_some());
        assert_eq!(s.tick(t + secs(9), ready(), draw(1)).0, None);
        let (a, said) = s.tick(t + secs(10), ready(), draw(1));
        assert_eq!(a, Some(Action::Wake { reconnect: true }));
        assert_eq!(said.as_deref(), Some("the lighthouse is older than 0.8"));
        assert_eq!(s.ack(t + secs(11), 2), None, "too late");
    }

    #[test]
    fn a_connection_closed_before_the_ring_was_due_does_not_shrink_the_range() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        let full = s.range().unwrap();
        let t = t0 + secs(60);
        for _ in 0..2 {
            rest(&mut s, t);
            assert_eq!(s.lost(t).0, Some(Action::Wake { reconnect: false }));
        }
        assert_eq!(s.range(), Some(full));
        // but one that keeps going is no accident
        rest(&mut s, t);
        s.lost(t);
        assert!(s.range().unwrap().1 < full.1);
        // and one that dies when the ring is due counts at once
        let mut s = known(mins(40), t0);
        let gap = rest(&mut s, t);
        s.lost(t + gap);
        assert!(s.range().unwrap().1 < full.1);
    }

    #[test]
    fn a_working_ring_clears_the_count_of_early_losses() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        let full = s.range();
        let t = t0 + secs(60);
        for _ in 0..5 {
            rest(&mut s, t);
            s.lost(t);
            rest(&mut s, t);
            s.ring(t, 2, false, draw(3));
            s.traffic(t0);
        }
        assert_eq!(s.range(), full);
    }

    #[test]
    fn sleep_and_a_new_network_wake_without_shrinking() {
        let t0 = Instant::now();
        let mut s = known(mins(40), t0);
        let full = s.range();
        rest(&mut s, t0 + secs(60));
        assert_eq!(s.slept().0, Some(Action::Wake { reconnect: true }));
        assert_eq!(s.range(), full);
        rest(&mut s, t0 + secs(60));
        let (a, _) = s.network_changed(t0 + secs(61), UNIX, "other".into());
        assert_eq!(a, Some(Action::Wake { reconnect: true }));
        assert_eq!(s.range(), None, "nothing measured there");
        s.network_changed(t0 + secs(62), UNIX, "net".into());
        assert_eq!(s.range(), full, "and what was measured here");
    }

    #[test]
    fn the_wall_clock_running_ahead_means_the_machine_slept() {
        let t0 = Instant::now();
        let mut w = SleepWatch::default();
        assert!(!w.slept(t0, secs(1000)));
        assert!(!w.slept(t0 + secs(1), secs(1001)));
        assert!(!w.slept(t0 + secs(2), secs(1031)), "29 s ahead");
        assert!(w.slept(t0 + secs(3), secs(1100)));
        assert!(!w.slept(t0 + secs(4), secs(1101)));
        assert!(!w.slept(t0 + secs(5), secs(500)), "set back");
    }

    #[test]
    fn keepalives_on_the_way_are_told_from_a_check_in() {
        assert_eq!(keepalive_period(2, mins(10)), None);
        assert_eq!(keepalive_period(5, mins(1)), None);
        assert_eq!(keepalive_period(7, mins(1)), Some(secs(15)));
        assert_eq!(keepalive_period(43, mins(10)), Some(secs(15)));
        // a few resent segments over a long silence are not that
        assert_eq!(keepalive_period(8, mins(30)), None);
    }

    #[test]
    fn profiles_are_kept_per_network_and_expire() {
        let week = secs(7 * 86_400);
        let mut p = Profiles::default();
        p.put("a", mins(9), UNIX);
        p.put("b", mins(24), UNIX);
        p.put("a", mins(13), UNIX);
        let p = Profiles::parse(&p.encode());
        assert_eq!(p.get("a", UNIX, week), Some(mins(13)));
        assert_eq!(p.get("b", UNIX + 86_400 * 7 - 1, week), Some(mins(24)));
        assert_eq!(p.get("b", UNIX + 86_400 * 7, week), None);
        assert_eq!(p.get("c", UNIX, week), None);
        assert_eq!(Profiles::parse("nonsense ="), Profiles::default());
        let mut p = Profiles::default();
        for i in 0..20 {
            p.put(&i.to_string(), mins(5), UNIX);
        }
        assert_eq!(p.list.len(), MAX_PROFILES);
    }

    #[test]
    fn a_network_is_known_by_its_subnets_not_by_the_address_in_them() {
        let net = |a: [u8; 4], p| (Ipv4Addr::from(a), p);
        let one = network_key(&[net([192, 168, 1, 7], 24), net([10, 0, 0, 3], 8)]);
        assert_eq!(
            one,
            network_key(&[net([10, 9, 9, 9], 8), net([192, 168, 1, 200], 24)])
        );
        assert_ne!(one, network_key(&[net([192, 168, 2, 7], 24)]));
        assert_eq!(one.len(), 32);
        assert!(!one.contains("192"));
    }
}
