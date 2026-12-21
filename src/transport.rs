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
    pub fallback_after: Duration,
    /// While on TCP, try UDP again this often (the caller jitters it).
    pub reprobe_every: Duration,
}

impl Default for AutoTiming {
    fn default() -> Self {
        AutoTiming {
            fallback_after: Duration::from_secs(10),
            reprobe_every: Duration::from_secs(300),
        }
    }
}

/// The transport rules of one node.
///
/// * `udp`: UDP only, never TCP.
/// * `tcp`: TCP wanted from the start; the lighthouse is not sent anything
///   over UDP.
/// * `auto`: starts on UDP. With no session with the lighthouse for
///   `fallback_after` (counted from the start, and again from the moment a
///   session was lost) TCP is brought up *in parallel*, and the handshake
///   goes out on both. The path of the first authenticated lighthouse packet
///   becomes the active one and the only one used from then on. A packet
///   that authenticates over UDP always wins (UDP is the primary transport)
///   and the TCP connection is let go. While on TCP, UDP is tried again every
///   `reprobe_every`: the answer to a probe arriving over UDP is a UDP
///   authentication like any other.
#[derive(Debug)]
pub struct TransportCtl {
    mode: TransportMode,
    timing: AutoTiming,
    active: Option<Transport>,
    /// Since when there has been no session with the lighthouse.
    no_session_since: Instant,
    tcp_wanted: bool,
    tcp_up: bool,
    next_probe: Option<Instant>,
}

impl TransportCtl {
    pub fn new(mode: TransportMode, timing: AutoTiming, now: Instant) -> TransportCtl {
        TransportCtl {
            mode,
            timing,
            active: (mode == TransportMode::Udp).then_some(Transport::Udp),
            no_session_since: now,
            tcp_wanted: mode == TransportMode::Tcp,
            tcp_up: false,
            next_probe: None,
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
        self.tcp_wanted
    }

    pub fn tcp_is_up(&self) -> bool {
        self.tcp_up
    }

    /// Where lighthouse-bound packets go: the active transport, or, while
    /// none is established, every transport that is in play.
    pub fn route(&self) -> Route {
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
        if session {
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
        }
        self.no_session_since = now;
    }

    /// An authenticated packet of the lighthouse arrived on `t`. `reprobe`
    /// is the (jittered) interval until the next UDP probe.
    pub fn heard(&mut self, t: Transport, now: Instant, reprobe: Duration) {
        match (self.mode, t) {
            (TransportMode::Auto, Transport::Udp) => {
                self.active = Some(Transport::Udp);
                self.tcp_wanted = false;
                self.next_probe = None;
            }
            (TransportMode::Auto, Transport::Tcp) => {
                if self.active != Some(Transport::Udp) {
                    if self.active != Some(Transport::Tcp) {
                        self.next_probe = Some(now + reprobe);
                    }
                    self.active = Some(Transport::Tcp);
                }
            }
            (TransportMode::Tcp, Transport::Tcp) => self.active = Some(Transport::Tcp),
            _ => {}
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
        if self.active == Some(Transport::Tcp) && self.mode == TransportMode::Auto {
            self.active = None;
            self.next_probe = None;
        }
    }

    /// While on TCP in auto mode: is it time to try UDP again? If so, the
    /// next probe is set `next` from now.
    pub fn probe_udp_due(&mut self, now: Instant, next: Duration) -> bool {
        if self.mode != TransportMode::Auto || self.active != Some(Transport::Tcp) {
            return false;
        }
        match self.next_probe {
            Some(t) if now >= t => {
                self.next_probe = Some(now + next);
                true
            }
            _ => false,
        }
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
    const RE: Duration = Duration::from_secs(300);

    fn at(t0: Instant, secs: u64) -> Instant {
        t0 + Duration::from_secs(secs)
    }

    fn auto(t0: Instant) -> TransportCtl {
        TransportCtl::new(TransportMode::Auto, AutoTiming::default(), t0)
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
        c.heard(Transport::Udp, at(t0, 1), RE);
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
            "both while nothing is established"
        );
        c.tcp_connected();
        c.heard(Transport::Tcp, at(t0, 11), RE);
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
        c.heard(Transport::Udp, at(t0, 1), RE);
        c.tick(at(t0, 100), true);
        // the lighthouse goes silent; the engine drops the session at 135
        c.session_lost(at(t0, 135));
        assert_eq!(c.active(), None);
        c.tick(at(t0, 144), false);
        assert!(!c.tcp_wanted());
        c.tick(at(t0, 145), false);
        assert!(c.tcp_wanted());
    }

    #[test]
    fn udp_that_authenticates_wins_and_lets_tcp_go() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        c.tick(at(t0, 10), false);
        c.tcp_connected();
        c.heard(Transport::Tcp, at(t0, 11), RE);
        assert!(c.tcp_wanted());
        c.heard(Transport::Udp, at(t0, 20), RE);
        assert_eq!(c.active(), Some(Transport::Udp));
        assert!(!c.tcp_wanted(), "the TCP connection is not needed any more");
        // a straggler on TCP does not move it back
        c.heard(Transport::Tcp, at(t0, 21), RE);
        assert_eq!(c.active(), Some(Transport::Udp));
    }

    #[test]
    fn on_tcp_udp_is_probed_every_interval_and_not_before() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        c.tick(at(t0, 10), false);
        c.tcp_connected();
        c.heard(Transport::Tcp, at(t0, 12), RE);
        assert!(!c.probe_udp_due(at(t0, 12 + 299), RE));
        assert!(c.probe_udp_due(at(t0, 12 + 300), RE));
        assert!(!c.probe_udp_due(at(t0, 12 + 301), RE), "once per interval");
        assert!(c.probe_udp_due(at(t0, 12 + 600), RE));
        // a probe whose answer comes over UDP moves the node back
        c.heard(Transport::Udp, at(t0, 12 + 601), RE);
        assert_eq!(c.active(), Some(Transport::Udp));
        assert!(!c.probe_udp_due(at(t0, 12 + 5000), RE), "no probes on UDP");
    }

    #[test]
    fn a_lost_tcp_connection_puts_both_paths_back_in_play() {
        let t0 = Instant::now();
        let mut c = auto(t0);
        c.tick(at(t0, 10), false);
        c.tcp_connected();
        c.heard(Transport::Tcp, at(t0, 11), RE);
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
        u.heard(Transport::Tcp, at(t0, 1), RE);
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
        t.heard(Transport::Udp, at(t0, 1), RE);
        assert_eq!(t.active(), None, "UDP is ignored in tcp mode");
        t.heard(Transport::Tcp, at(t0, 2), RE);
        assert_eq!(t.active(), Some(Transport::Tcp));
        assert!(!t.probe_udp_due(at(t0, 100_000), RE));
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
}
