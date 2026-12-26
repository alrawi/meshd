//! Which transport a node uses to reach the lighthouse: UDP, or the TCP
//! fallback (see DESIGN.md, "TCP fallback"). Pure state machines, no
//! sockets and no clocks of their own: the caller passes `now`, so the rules
//! are tested with a fake clock.

use std::str::FromStr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// The `transport` setting of `config.toml` (and `--transport` of `join` and
/// `rekey`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    /// UDP first; TCP when the lighthouse does not answer over UDP.
    #[default]
    Auto,
    /// Never use TCP.
    Udp,
    /// Always TCP to the lighthouse.
    Tcp,
}

impl FromStr for TransportMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "auto" => Ok(TransportMode::Auto),
            "udp" => Ok(TransportMode::Udp),
            "tcp" => Ok(TransportMode::Tcp),
            other => Err(format!(
                "transport {other:?}: use auto, udp or tcp (auto tries UDP and falls back to TCP)"
            )),
        }
    }
}

impl std::fmt::Display for TransportMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            TransportMode::Auto => "auto",
            TransportMode::Udp => "udp",
            TransportMode::Tcp => "tcp",
        })
    }
}

/// The path a lighthouse packet came on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        })
    }
}

/// Where packets for the lighthouse go right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub udp: bool,
    pub tcp: bool,
}

/// Timings of the automatic choice.
#[derive(Clone, Copy, Debug)]
pub struct AutoTiming {
    /// No session with the lighthouse for this long on UDP: bring TCP up too.
    /// (Counted from the start, or from the moment a session was lost, which
    /// itself takes `lighthouse_dead_after` of silence: about 45 s in all
    /// after UDP stops working under a node that had it.)
    pub fallback_after: Duration,
    /// While on TCP, try UDP again this often (the caller jitters it). The
    /// interval doubles after each return to UDP that failed, up to
    /// `reprobe_cap`, and starts over on a network change.
    pub reprobe_every: Duration,
    pub reprobe_cap: Duration,
    /// UDP has proved itself, and the node goes back to it, only after
    /// `confirm_replies` authenticated replies spread over at least
    /// `confirm_window`; TCP stays the active path until then.
    pub confirm_replies: u32,
    pub confirm_window: Duration,
    /// While confirming, one more probe goes out this often ...
    pub confirm_gap: Duration,
    /// ... and a round fails when this long passes without a reply (counted
    /// from the last one, or from the start of the round).
    pub confirm_silence: Duration,
}

impl Default for AutoTiming {
    fn default() -> Self {
        AutoTiming {
            fallback_after: Duration::from_secs(10),
            reprobe_every: Duration::from_secs(300),
            reprobe_cap: Duration::from_secs(3600),
            confirm_replies: 3,
            confirm_window: Duration::from_secs(10),
            confirm_gap: Duration::from_secs(2),
            confirm_silence: Duration::from_secs(6),
        }
    }
}

/// How long after a network change UDP is probed again.
const PROBE_AFTER_CHANGE: Duration = Duration::from_secs(3);
/// After a rest, an answer over TCP does not make TCP the active transport
/// this long: UDP, where it works, answers first or a moment later.
const UDP_FIRST: Duration = Duration::from_secs(5);
/// Once UDP has taken over after a rest, how long the TCP connection is kept,
/// for receiving only: what the lighthouse sent on it before it knew is still
/// on its way.
const LINGER: Duration = Duration::from_secs(2);

/// A round of UDP probing while on TCP.
#[derive(Debug)]
struct Proof {
    /// When the round began; the silence is counted from here until the
    /// first reply.
    started: Instant,
    last_ping: Instant,
    first_reply: Option<Instant>,
    last_reply: Option<Instant>,
    replies: u32,
}

/// The transport rules of one node.
///
/// * `udp`: UDP only, never TCP.
/// * `tcp`: TCP wanted from the start; the lighthouse is not sent anything
///   over UDP.
/// * `auto`: starts on UDP. With no session with the lighthouse for
///   `fallback_after` (counted from the start, and again from the moment a
///   session was lost) TCP is brought up *in parallel* (UDP stays in play
///   until one of them answers: make before break), and the handshake goes
///   out on both. The path of the first authenticated lighthouse packet
///   becomes the active one and the only one used from then on.
///
///   Back to UDP, **with hysteresis**: while on TCP, UDP is probed every
///   `reprobe_every`. A reply over UDP changes nothing by itself: the node
///   keeps probing (one ping per `confirm_gap`) and moves only when
///   `confirm_replies` replies have come over at least `confirm_window`,
///   the last of them recent. TCP is the active path, and stays up, until
///   then; only when UDP is confirmed does the TCP connection go. A round
///   that goes silent for `confirm_silence` fails: nothing changed for the
///   node, and the next round is twice as far off (up to `reprobe_cap`;
///   a network change starts over). So a path that lets a few unknown UDP
///   packets through and then throttles them costs a failed round, never an
///   outage.
#[derive(Debug)]
pub struct TransportCtl {
    mode: TransportMode,
    timing: AutoTiming,
    active: Option<Transport>,
    /// Since when there has been no session with the lighthouse.
    no_session_since: Instant,
    tcp_wanted: bool,
    tcp_up: bool,
    /// TCP was needed (UDP did not work) and UDP has not proved itself
    /// since.
    fell_back: bool,
    next_probe: Option<Instant>,
    proof: Option<Proof>,
    /// The current re-probe interval (before jitter).
    reprobe_cur: Duration,
    /// The jitter factor last given, for the intervals set from `tick`.
    jf: f64,
    /// A round that failed and has not been reported yet.
    failed: Option<FailedRound>,
    /// `stealth`: the node rests behind one TCP connection.
    resting: bool,
    /// Just woken: see [`UDP_FIRST`].
    udp_first: Option<Instant>,
    /// Until when the TCP connection is kept for receiving: see [`LINGER`].
    linger: Option<Instant>,
}

/// A round of UDP probing that did not confirm UDP (for the log).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FailedRound {
    pub replies: u32,
    /// The re-probe interval now (before jitter).
    pub next_in: Duration,
}

impl TransportCtl {
    pub fn new(mode: TransportMode, timing: AutoTiming, now: Instant) -> TransportCtl {
        TransportCtl {
            mode,
            reprobe_cur: timing.reprobe_every,
            timing,
            active: (mode == TransportMode::Udp).then_some(Transport::Udp),
            no_session_since: now,
            tcp_wanted: mode == TransportMode::Tcp,
            tcp_up: false,
            fell_back: false,
            next_probe: None,
            proof: None,
            jf: 1.0,
            failed: None,
            resting: false,
            udp_first: None,
            linger: None,
        }
    }

    pub fn mode(&self) -> TransportMode {
        self.mode
    }

    /// The transport of the last authenticated lighthouse packet, once there
    /// has been one (and not since lost).
    pub fn active(&self) -> Option<Transport> {
        self.active
    }

    /// Should a TCP connection to the lighthouse exist?
    pub fn tcp_wanted(&self) -> bool {
        self.tcp_wanted || self.resting || self.linger.is_some()
    }

    /// The TCP connection is only kept to receive what is still on its way:
    /// whatever is sent on it would take the lighthouse back to it.
    pub fn lingering(&self) -> bool {
        self.linger.is_some()
    }

    /// `stealth`: bring TCP up and, once it is, send nothing over UDP. What
    /// is heard meanwhile changes no choice of transport.
    pub fn rest(&mut self) {
        self.resting = true;
        self.linger = None;
        self.proof = None;
        self.udp_first = None;
    }

    /// The rest is over. In auto mode, a node that was on UDP sends on both
    /// until the lighthouse answers, so that nothing is lost where UDP
    /// turns out to be blocked.
    pub fn wake(&mut self, now: Instant) {
        if !std::mem::take(&mut self.resting) {
            return;
        }
        self.no_session_since = now;
        if self.mode == TransportMode::Auto && self.active != Some(Transport::Tcp) {
            self.active = None;
            self.tcp_wanted = true;
            self.udp_first = Some(now + UDP_FIRST);
        }
    }

    pub fn tcp_is_up(&self) -> bool {
        self.tcp_up
    }

    /// The re-probe interval now (before jitter): the configured one, or
    /// longer after failed returns to UDP.
    pub fn reprobe_interval(&self) -> Duration {
        self.reprobe_cur
    }

    /// Where lighthouse-bound packets go: the active transport, or, while
    /// none is established, every transport that is in play.
    pub fn route(&self) -> Route {
        if self.resting && self.tcp_up {
            return Route {
                udp: false,
                tcp: true,
            };
        }
        match (self.mode, self.active) {
            (TransportMode::Udp, _) => Route {
                udp: true,
                tcp: false,
            },
            (TransportMode::Tcp, _) => Route {
                udp: false,
                tcp: true,
            },
            (TransportMode::Auto, Some(Transport::Udp)) => Route {
                udp: true,
                tcp: false,
            },
            (TransportMode::Auto, Some(Transport::Tcp)) => Route {
                udp: false,
                tcp: true,
            },
            (TransportMode::Auto, None) => Route {
                udp: true,
                tcp: self.tcp_wanted,
            },
        }
    }

    /// Called on every timer tick; `session` is whether a session with the
    /// lighthouse exists.
    pub fn tick(&mut self, now: Instant, session: bool) {
        self.check_round(now);
        if self.udp_first.is_some_and(|t| now >= t) {
            self.udp_first = None;
        }
        if self.linger.is_some_and(|t| now >= t) {
            self.linger = None;
        }
        if session || self.resting {
            self.no_session_since = now;
            return;
        }
        if self.mode == TransportMode::Auto
            && !self.tcp_wanted
            && now.saturating_duration_since(self.no_session_since) >= self.timing.fallback_after
        {
            self.tcp_wanted = true;
        }
    }

    /// The session with the lighthouse was lost: nothing is established any
    /// more, and the clock for the fallback starts now.
    pub fn session_lost(&mut self, now: Instant) {
        if self.mode == TransportMode::Auto {
            self.active = None;
            self.next_probe = None;
            self.proof = None;
        }
        self.no_session_since = now;
    }

    /// The network changed (new addresses, another interface): what was
    /// learned about UDP on the old one is void. The re-probe interval
    /// starts over and UDP is tried again soon.
    pub fn network_changed(&mut self, now: Instant) {
        self.reprobe_cur = self.timing.reprobe_every;
        self.proof = None;
        if self.mode == TransportMode::Auto && self.active == Some(Transport::Tcp) {
            self.next_probe = Some(now + PROBE_AFTER_CHANGE);
        }
    }

    /// An authenticated packet of the lighthouse arrived on `t`. `jf` is a
    /// random factor around 1 for the interval until the next UDP probe.
    /// True: UDP has just taken over after a rest, and the lighthouse is to
    /// hear from us over it alone.
    pub fn heard(&mut self, t: Transport, now: Instant, jf: f64) -> bool {
        self.jf = jf;
        if self.resting || (t == Transport::Tcp && self.udp_first.is_some_and(|u| now < u)) {
            return false;
        }
        let woken = self.udp_first.is_some();
        match (self.mode, t) {
            (TransportMode::Auto, Transport::Udp) => {
                if self.tcp_up && self.active == Some(Transport::Tcp) {
                    // UDP answers, but a TCP connection that works is what
                    // would be given up: it counts as a proof, not as a move
                    self.udp_reply(now);
                } else {
                    self.use_udp();
                }
            }
            (TransportMode::Auto, Transport::Tcp) => {
                if self.active != Some(Transport::Udp) {
                    if self.active != Some(Transport::Tcp) {
                        self.fell_back = true;
                        self.proof = None;
                        self.next_probe = Some(now + self.interval());
                    }
                    self.active = Some(Transport::Tcp);
                }
            }
            (TransportMode::Tcp, Transport::Tcp) => self.active = Some(Transport::Tcp),
            _ => {}
        }
        let took_over = woken && self.active == Some(Transport::Udp);
        if took_over && self.tcp_up {
            self.linger = Some(now + LINGER);
        }
        took_over
    }

    fn interval(&self) -> Duration {
        self.reprobe_cur.mul_f64(self.jf)
    }

    fn use_udp(&mut self) {
        self.active = Some(Transport::Udp);
        self.tcp_wanted = false;
        self.udp_first = None;
        self.next_probe = None;
        self.proof = None;
        self.fell_back = false;
        self.reprobe_cur = self.timing.reprobe_every;
    }

    fn udp_reply(&mut self, now: Instant) {
        let Some(p) = self.proof.as_mut() else {
            // nobody asked (a straggler of an earlier round, a reply to
            // something else): not evidence of anything
            return;
        };
        p.first_reply.get_or_insert(now);
        p.last_reply = Some(now);
        p.replies += 1;
        if p.replies >= self.timing.confirm_replies
            && p.first_reply
                .is_some_and(|f| now.saturating_duration_since(f) >= self.timing.confirm_window)
        {
            self.use_udp();
        }
    }

    /// A round that has gone silent fails: the next one is further off.
    fn check_round(&mut self, now: Instant) {
        let Some(p) = &self.proof else {
            return;
        };
        let since = p.last_reply.unwrap_or(p.started);
        if now.saturating_duration_since(since) < self.timing.confirm_silence {
            return;
        }
        let replies = p.replies;
        self.proof = None;
        self.reprobe_cur = (self.reprobe_cur * 2).min(self.timing.reprobe_cap);
        self.failed = Some(FailedRound {
            replies,
            next_in: self.reprobe_cur,
        });
        if self.active == Some(Transport::Tcp) {
            self.next_probe = Some(now + self.interval());
        }
    }

    /// The TCP connection came up (the caller starts a fresh handshake: a
    /// connection's first frame must be an HS1).
    pub fn tcp_connected(&mut self) {
        self.tcp_up = true;
    }

    /// The TCP connection is gone.
    pub fn tcp_lost(&mut self) {
        self.tcp_up = false;
        self.linger = None;
        if self.active == Some(Transport::Tcp) && self.mode == TransportMode::Auto {
            self.active = None;
            self.next_probe = None;
            self.proof = None;
        }
    }

    /// While on TCP in auto mode: how many UDP probes (PINGs in the
    /// lighthouse session) should go out now? Three to start a round (every
    /// `reprobe_interval`), then one per `confirm_gap` while the round lasts.
    pub fn probe_udp_due(&mut self, now: Instant, jf: f64) -> u32 {
        self.jf = jf;
        if self.resting || self.mode != TransportMode::Auto || self.active != Some(Transport::Tcp) {
            return 0;
        }
        self.check_round(now);
        if let Some(p) = self.proof.as_mut() {
            if now.saturating_duration_since(p.last_ping) >= self.timing.confirm_gap {
                p.last_ping = now;
                return 1;
            }
            return 0;
        }
        match self.next_probe {
            Some(t) if now >= t => {
                self.next_probe = None;
                self.proof = Some(Proof {
                    started: now,
                    last_ping: now,
                    first_reply: None,
                    last_reply: None,
                    replies: 0,
                });
                3
            }
            _ => 0,
        }
    }

    /// The round that failed since the last call, if any.
    pub fn take_failed_round(&mut self) -> Option<FailedRound> {
        self.failed.take()
    }

    pub fn reprobe_every(&self) -> Duration {
        self.timing.reprobe_every
    }
}

/// Reconnect delays: doubling from `min` to `max`, reset after a connection
/// that lived at least `healthy`. The caller adds jitter.
#[derive(Clone, Copy, Debug)]
pub struct Backoff {
    min: Duration,
    max: Duration,
    healthy: Duration,
    next: Duration,
}

impl Backoff {
    pub fn new(min: Duration, max: Duration, healthy: Duration) -> Backoff {
        Backoff {
            min,
            max,
            healthy,
            next: min,
        }
    }

    /// The delay before the next attempt, after a connection (or attempt)
    /// that lasted `lived`.
    pub fn after(&mut self, lived: Duration) -> Duration {
        if lived >= self.healthy {
            self.next = self.min;
        }
        let d = self.next;
        self.next = (self.next * 2).min(self.max);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    fn at(t0: Instant, secs: u64) -> Instant {
        t0 + Duration::from_secs(secs)
    }

    fn auto(t0: Instant) -> TransportCtl {
        TransportCtl::new(TransportMode::Auto, AutoTiming::default(), t0)
    }

    /// A control that fell back to TCP at t0+11 (first TCP packet) after 10
    /// silent seconds; the first re-probe is due at t0+11+300.
    fn on_tcp(t0: Instant) -> TransportCtl {
        let mut c = auto(t0);
        c.tick(at(t0, 10), false);
        c.tcp_connected();
        c.heard(Transport::Tcp, at(t0, 11), 1.0);
        assert_eq!(c.active(), Some(Transport::Tcp));
        c
    }

    const FIRST_PROBE: u64 = 11 + 300;

    #[test]
    fn resting_again_ends_the_lingering_and_keeps_the_connection() {
        let t0 = Instant::now();
        let mut c = TransportCtl::new(TransportMode::Auto, AutoTiming::default(), t0);
        c.heard(Transport::Udp, t0, 1.0);
        c.rest();
        c.tcp_connected();
        c.wake(t0);
        assert!(c.heard(Transport::Udp, t0, 1.0));
        assert!(c.lingering() && c.tcp_wanted());
        c.rest();
        assert!(!c.lingering() && c.tcp_wanted());
        c.tick(t0 + LINGER * 2, true);
        assert!(c.tcp_wanted());
    }

    #[test]
    fn auto_starts_on_udp_and_stays_there_while_the_lighthouse_answers() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        assert_eq!(
            c.route(),
            Route {
                udp: true,
                tcp: false
            }
        );
        c.tick(at(t0, 1), false);
        c.heard(Transport::Udp, at(t0, 1), 1.0);
        for s in 2..120 {
            c.tick(at(t0, s), true);
        }
        assert!(!c.tcp_wanted());
        assert_eq!(c.active(), Some(Transport::Udp));
    }

    #[test]
    fn auto_brings_tcp_up_after_ten_silent_seconds_and_uses_both_until_one_answers() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        c.tick(at(t0, 9), false);
        assert!(!c.tcp_wanted(), "not yet at 9 s");
        c.tick(at(t0, 10), false);
        assert!(c.tcp_wanted());
        assert_eq!(
            c.route(),
            Route {
                udp: true,
                tcp: true
            },
            "both while nothing is established: make before break"
        );
        c.tcp_connected();
        c.heard(Transport::Tcp, at(t0, 11), 1.0);
        assert_eq!(c.active(), Some(Transport::Tcp));
        assert_eq!(
            c.route(),
            Route {
                udp: false,
                tcp: true
            },
            "only the path that authenticated"
        );
    }

    #[test]
    fn a_lost_session_restarts_the_clock_and_the_choice() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        c.heard(Transport::Udp, at(t0, 1), 1.0);
        c.tick(at(t0, 100), true);
        // the lighthouse goes silent; the engine drops the session at 135
        // (`lighthouse_dead_after`), and TCP comes 10 s after that: 45 s of
        // silence in all, not 10
        c.session_lost(at(t0, 135));
        assert_eq!(c.active(), None);
        c.tick(at(t0, 144), false);
        assert!(!c.tcp_wanted());
        c.tick(at(t0, 145), false);
        assert!(c.tcp_wanted());
    }

    #[test]
    fn udp_that_answers_before_tcp_ever_did_wins_at_once() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        c.tick(at(t0, 10), false);
        c.tcp_connected();
        // TCP is in play, but nothing was given up for it yet
        c.heard(Transport::Udp, at(t0, 11), 1.0);
        assert_eq!(c.active(), Some(Transport::Udp));
        assert!(!c.tcp_wanted());
        // a straggler on TCP does not move it back
        c.heard(Transport::Tcp, at(t0, 12), 1.0);
        assert_eq!(c.active(), Some(Transport::Udp));
    }

    #[test]
    fn on_tcp_udp_is_probed_every_interval_and_not_before() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE - 1), 1.0), 0);
        assert_eq!(
            c.probe_udp_due(at(t0, FIRST_PROBE), 1.0),
            3,
            "a round starts with 3"
        );
        // the round goes on with one probe per 2 s
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE + 1), 1.0), 0);
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE + 2), 1.0), 1);
    }

    #[test]
    fn one_udp_reply_does_not_move_a_node_off_tcp() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE), 1.0), 3);
        c.heard(Transport::Udp, at(t0, FIRST_PROBE), 1.0);
        assert_eq!(c.active(), Some(Transport::Tcp));
        assert!(c.tcp_wanted(), "the TCP connection is not torn down");
        assert_eq!(
            c.route(),
            Route {
                udp: false,
                tcp: true
            }
        );
        // not three replies, not ten seconds: still on TCP
        c.heard(Transport::Udp, at(t0, FIRST_PROBE + 1), 1.0);
        c.heard(Transport::Udp, at(t0, FIRST_PROBE + 2), 1.0);
        assert_eq!(c.active(), Some(Transport::Tcp), "3 replies in 2 s");
        c.heard(Transport::Udp, at(t0, FIRST_PROBE + 9), 1.0);
        assert_eq!(c.active(), Some(Transport::Tcp), "9 s is not 10");
    }

    #[test]
    fn udp_that_keeps_answering_for_ten_seconds_takes_over_and_tcp_goes() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE), 1.0), 3);
        // replies every 2 s, the way the node pings while confirming
        for k in 0..=5u64 {
            let t = at(t0, FIRST_PROBE + 2 * k);
            c.tick(t, true);
            c.probe_udp_due(t, 1.0);
            c.heard(Transport::Udp, t, 1.0);
            if k < 5 {
                assert_eq!(c.active(), Some(Transport::Tcp), "k={k}");
                assert!(c.tcp_wanted());
            }
        }
        // the sixth reply is 10 s after the first
        assert_eq!(c.active(), Some(Transport::Udp));
        assert!(!c.tcp_wanted(), "only now does the TCP connection go");
        assert_eq!(c.reprobe_interval(), Duration::from_secs(300));
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE + 5000), 1.0), 0);
    }

    #[test]
    fn a_path_that_passes_a_few_packets_and_drops_never_moves_the_node_and_backs_off() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        let mut start = FIRST_PROBE;
        let mut want = 300;
        let mut seen = Vec::new();
        for _ in 0..6 {
            assert_eq!(c.reprobe_interval(), Duration::from_secs(want));
            assert_eq!(c.probe_udp_due(at(t0, start), 1.0), 3, "round at {start}");
            // three replies in two seconds, then nothing
            for k in 0..3 {
                c.heard(Transport::Udp, at(t0, start + k), 1.0);
            }
            assert_eq!(c.active(), Some(Transport::Tcp));
            // the node keeps pinging; nothing answers; the round fails 6 s
            // after the last reply (at start + 8)
            for s in 3..=9 {
                c.tick(at(t0, start + s), true);
                c.probe_udp_due(at(t0, start + s), 1.0);
                assert_eq!(c.active(), Some(Transport::Tcp));
                assert!(c.tcp_wanted(), "TCP stays up through the whole round");
            }
            want = (want * 2).min(3600);
            assert_eq!(c.reprobe_interval(), Duration::from_secs(want));
            // the next round is `want` after the failure
            assert_eq!(c.probe_udp_due(at(t0, start + 8 + want - 1), 1.0), 0);
            seen.push(want);
            start += 8 + want;
        }
        assert_eq!(
            seen,
            [600, 1200, 2400, 3600, 3600, 3600],
            "capped at an hour"
        );
        assert_eq!(c.active(), Some(Transport::Tcp));
    }

    /// UDP is blocked for a long time (every probe round fails and the
    /// interval reaches its cap), then unblocked at an arbitrary moment: the
    /// node is back on UDP within a bounded time. The bound is the longest
    /// (jittered) capped interval, one silent round that was under way, and
    /// the confirmation.
    #[test]
    fn udp_blocked_for_hours_and_then_unblocked_is_back_within_a_bounded_time() {
        // the defaults, and what tests/e2e/netns.sh runs E with
        for (every, cap, max_return) in [
            (300, 3600, 3600 * 12 / 10 + 6 + 10 + 2),
            (20, 30, 30 * 12 / 10 + 6 + 10 + 2),
        ] {
            let timing = AutoTiming {
                reprobe_every: Duration::from_secs(every),
                reprobe_cap: Duration::from_secs(cap),
                ..AutoTiming::default()
            };
            for offset in (0..cap * 2 + 40).step_by(7) {
                let t0 = Instant::now();
                let mut c = TransportCtl::new(TransportMode::Auto, timing, t0);
                c.tick(at(t0, 10), false);
                c.tcp_connected();
                c.heard(Transport::Tcp, at(t0, 11), 1.2);
                let unblocked = 6 * 3600 + offset;
                let mut back = None;
                for s in 12..unblocked + 2 * max_return {
                    let now = at(t0, s);
                    c.tick(now, true);
                    let pings = c.probe_udp_due(now, 1.2);
                    if s >= unblocked {
                        for _ in 0..pings {
                            c.heard(Transport::Udp, now, 1.2);
                        }
                    }
                    if c.active() == Some(Transport::Udp) {
                        back = Some(s);
                        break;
                    }
                }
                let back = back.expect("never returned to UDP");
                assert!(back >= unblocked, "returned while UDP was blocked");
                assert!(
                    back - unblocked <= max_return,
                    "every {every} cap {cap} offset {offset}: {} s > {max_return} s",
                    back - unblocked
                );
            }
        }
    }

    /// The hysteresis protects a TCP path that works. With the session lost
    /// there is none, even while the old connection has not been torn down
    /// yet: the first UDP reply wins.
    #[test]
    fn after_a_lost_session_udp_wins_at_once_though_the_tcp_connection_is_still_up() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        c.session_lost(at(t0, 50));
        c.heard(Transport::Udp, at(t0, 50), 1.0);
        assert_eq!(c.active(), Some(Transport::Udp));
        assert!(!c.tcp_wanted());
    }

    #[test]
    fn a_network_change_starts_the_backoff_over_and_probes_soon() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        // two failed rounds: 300 -> 600 -> 1200
        let mut t = FIRST_PROBE;
        for _ in 0..2 {
            assert_eq!(c.probe_udp_due(at(t0, t), 1.0), 3);
            c.tick(at(t0, t + 6), true);
            t += 6 + c.reprobe_interval().as_secs();
        }
        assert_eq!(c.reprobe_interval(), Duration::from_secs(1200));
        c.network_changed(at(t0, FIRST_PROBE + 100));
        assert_eq!(c.reprobe_interval(), Duration::from_secs(300));
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE + 102), 1.0), 0);
        assert_eq!(c.probe_udp_due(at(t0, FIRST_PROBE + 103), 1.0), 3);
    }

    #[test]
    fn an_unsolicited_udp_packet_is_no_proof() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        for s in 0..60 {
            c.heard(Transport::Udp, at(t0, 20 + s), 1.0);
            c.tick(at(t0, 20 + s), true);
        }
        assert_eq!(c.active(), Some(Transport::Tcp), "no round was started");
    }

    #[test]
    fn a_lost_tcp_connection_puts_both_paths_back_in_play_and_udp_then_wins_at_once() {
        let t0 = Instant::now();
        let mut c = on_tcp(t0);
        c.tcp_lost();
        assert_eq!(c.active(), None);
        assert!(c.tcp_wanted(), "still wanted: it reconnects");
        assert_eq!(
            c.route(),
            Route {
                udp: true,
                tcp: true
            }
        );
        // there is nothing to give up any more
        c.heard(Transport::Udp, at(t0, 40), 1.0);
        assert_eq!(c.active(), Some(Transport::Udp));
        assert!(!c.tcp_wanted());
    }

    #[test]
    fn udp_mode_never_wants_tcp_and_tcp_mode_never_uses_udp() {
        let t0 = Instant::now();
        let mut u = TransportCtl::new(TransportMode::Udp, AutoTiming::default(), t0);
        u.tick(at(t0, 1000), false);
        assert!(!u.tcp_wanted());
        assert_eq!(
            u.route(),
            Route {
                udp: true,
                tcp: false
            }
        );
        u.heard(Transport::Tcp, at(t0, 1), 1.0);
        assert_eq!(u.active(), Some(Transport::Udp));
        let mut t = TransportCtl::new(TransportMode::Tcp, AutoTiming::default(), t0);
        assert!(t.tcp_wanted());
        assert_eq!(
            t.route(),
            Route {
                udp: false,
                tcp: true
            }
        );
        t.heard(Transport::Udp, at(t0, 1), 1.0);
        assert_eq!(t.active(), None, "UDP is ignored in tcp mode");
        t.heard(Transport::Tcp, at(t0, 2), 1.0);
        assert_eq!(t.active(), Some(Transport::Tcp));
        assert_eq!(t.probe_udp_due(at(t0, 100_000), 1.0), 0);
    }

    #[test]
    fn backoff_doubles_to_a_ceiling_and_resets_after_a_healthy_connection() {
        let mut b = Backoff::new(S, Duration::from_secs(60), Duration::from_secs(30));
        let seq: Vec<u64> = (0..9).map(|_| b.after(Duration::ZERO).as_secs()).collect();
        assert_eq!(seq, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(
            b.after(Duration::from_secs(31)).as_secs(),
            1,
            "a long-lived connection resets"
        );
        assert_eq!(
            b.after(Duration::from_secs(2)).as_secs(),
            2,
            "a short one does not"
        );
    }

    #[test]
    fn modes_parse_and_print() {
        for (s, m) in [
            ("auto", TransportMode::Auto),
            ("udp", TransportMode::Udp),
            ("tcp", TransportMode::Tcp),
        ] {
            assert_eq!(s.parse::<TransportMode>().unwrap(), m);
            assert_eq!(m.to_string(), s);
        }
        assert!("TCP".parse::<TransportMode>().is_err());
        assert!("both".parse::<TransportMode>().is_err());
    }

    #[test]
    fn a_rest_keeps_udp_quiet_and_waking_tries_both_and_prefers_udp() {
        let t0 = Instant::now();
        let s = |n| t0 + Duration::from_secs(n);
        let mut c = TransportCtl::new(TransportMode::Auto, AutoTiming::default(), t0);
        c.heard(Transport::Udp, s(1), 1.0);
        c.rest();
        assert!(c.tcp_wanted());
        c.tcp_connected();
        assert_eq!(
            c.route(),
            Route {
                udp: false,
                tcp: true
            }
        );
        c.heard(Transport::Tcp, s(2), 1.0);
        c.tick(s(100), false);
        assert_eq!(c.active(), Some(Transport::Udp));
        assert_eq!(c.probe_udp_due(s(1000), 1.0), 0);
        c.wake(s(1000));
        assert_eq!(
            c.route(),
            Route {
                udp: true,
                tcp: true
            }
        );
        c.heard(Transport::Tcp, s(1001), 1.0);
        assert_eq!(c.active(), None, "too soon for TCP to win");
        c.heard(Transport::Udp, s(1001), 1.0);
        // nothing is sent on the connection from here on; it is kept for 2 s
        let udp_alone = Route {
            udp: true,
            tcp: false,
        };
        assert_eq!(c.route(), udp_alone);
        let ms = Duration::from_millis(1);
        c.tick(s(1003) - ms, true);
        assert_eq!(c.route(), udp_alone);
        assert!(c.tcp_wanted() && c.lingering());
        c.tick(s(1003) + ms, true);
        assert_eq!(c.route(), udp_alone);
        assert!(!c.tcp_wanted() && !c.lingering());
        // UDP blocked meanwhile: TCP takes over after a moment
        c.rest();
        c.tcp_connected();
        c.wake(s(2000));
        c.tick(s(2006), false);
        c.heard(Transport::Tcp, s(2006), 1.0);
        assert_eq!(
            c.route(),
            Route {
                udp: false,
                tcp: true
            }
        );
        assert_eq!(c.active(), Some(Transport::Tcp));
    }

    #[test]
    fn a_node_on_tcp_stays_on_it_through_a_rest() {
        let t0 = Instant::now();
        let mut c = TransportCtl::new(TransportMode::Tcp, AutoTiming::default(), t0);
        c.tcp_connected();
        c.heard(Transport::Tcp, t0, 1.0);
        c.rest();
        c.wake(t0);
        assert_eq!(
            c.route(),
            Route {
                udp: false,
                tcp: true
            }
        );
        assert_eq!(c.active(), Some(Transport::Tcp));
    }
}
