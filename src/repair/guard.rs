//! The guard: may losses be hidden from the senders inside the tunnel?
//!
//! TCP takes a loss for a sign of a full queue and slows down. A loss that a
//! full queue caused must reach it; one that the radio caused should not. The
//! guard is open (packets go as `FlowIp` and are repaired) or closed (`Ip`,
//! no repairs), and it learns how much the link loses on its own (`base`)
//! from what is still lost just after TCP has seen a loss and slowed down.
//!
//! It works on counters and counts, from the receiver's reports.
//!
//! A queue is told by a round trip longer than the shortest one of late. A
//! path can get longer without changing its address (a handover), and that
//! looks the same, except that slowing down does not shorten it. So when the
//! round trip has twice in a row not fallen after TCP saw a loss, it is taken
//! for the path's own.

use std::time::{Duration, Instant};

/// The radio loss assumed before anything is measured, and the number of
/// packets that assumption weighs.
const PRIOR: f64 = 0.02;
const PRIOR_WEIGHT: f64 = 100.0;
/// The most packets the mean of `base` weighs, so that it follows the link.
const MAX_WEIGHT: f64 = 600.0;
/// Below this a link does not lose by itself: closed until measured higher.
const MIN_BASE: f64 = 0.003;
/// Fewest packets the "more is lost than the link does" rule looks at.
const WINDOW: u64 = 300;
/// Fewest packets a calibration is worth.
const MIN_CALIBRATION: u64 = 20;
/// The most loss one calibration counts. The guard may reopen before TCP has
/// slowed down, and what a queue still drops then is not the radio's.
const MAX_CALIBRATION: f64 = 0.1;
/// A calibration measures the link's own losses only if the sender was slower
/// than the link while it ran: at most this share of the most that arrived in
/// a round trip of late. Otherwise more than [`STILL_FULL`] lost says that a
/// queue is still dropping.
const SLOWED: f64 = 0.85;
const STILL_FULL: f64 = 0.03;
/// "Of late": this long, to twice as long.
const RATE_WINDOW: Duration = Duration::from_secs(5);
/// A queue of our own shrinks by about what TCP cuts off its window (30 % or
/// half) after a loss. A round trip that stays above this share of what it was
/// has not.
const DID_NOT_FALL: f64 = 0.9;

/// What one report says, for the guard.
pub(super) struct Sample {
    /// The smoothed round-trip time.
    pub rtt: Duration,
    /// The queue on the way is longer than the threshold `T`.
    pub queue: bool,
    /// The queue flag: set by that, cleared at a lower threshold.
    pub congested: bool,
    /// The fast round-trip time, which the queue is told by, and the latest
    /// sample.
    pub fast_rtt: Duration,
    pub latest_rtt: Duration,
    /// Mean length of a run of losses.
    pub burst: f64,
    /// Highest counter the report has, and how many more that is than the
    /// last report had.
    pub highest: u64,
    pub sent: u64,
    /// Newly lost, dropouts excluded; negative when late packets arrived.
    pub lost: i64,
    /// All that arrived or fell into a dropout, over the session.
    pub accounted: u64,
    /// The counter the next datagram will have.
    pub next: u64,
}

/// Measuring `base` over the packets sent from 2 to 7 RTT after a loss TCP
/// saw: by then it has slowed down.
#[derive(Clone, Copy, Debug)]
enum Calibration {
    Idle,
    /// Waiting for the time the measurement starts.
    Start {
        from: Instant,
        to: Instant,
    },
    /// Waiting for the report of the first packet sent from then on.
    First {
        counter: u64,
        to: Instant,
    },
    /// Measuring: what the report that began it said.
    Running {
        at: Instant,
        highest: u64,
        accounted: u64,
        to: Instant,
    },
    /// Waiting for the report of the first packet sent after the end.
    Last {
        at: Instant,
        highest: u64,
        accounted: u64,
        counter: u64,
    },
}

/// Has slowing down shortened the round trip? Kept while the queue flag is
/// set without a break.
#[derive(Clone, Copy, Debug)]
struct Doubt {
    /// The fast round trip at the last loss TCP saw, until that loss has been
    /// judged.
    at_loss: Option<Duration>,
    /// The loss before did not help.
    once: bool,
    /// The shortest round trip since the first of these losses.
    lowest: Duration,
}

#[derive(Debug)]
pub(super) struct Guard {
    open: bool,
    base: f64,
    weight: f64,
    /// When TCP last saw a loss.
    saw_loss: Option<Instant>,
    /// When it last closed, and the first counter sent closed.
    closed_at: Option<Instant>,
    closed_from: u64,
    /// Something sent since then was lost (also while a calibration runs,
    /// which does not count as TCP seeing it).
    lost_closed: bool,
    calibration: Calibration,
    doubt: Option<Doubt>,
    /// Sent and lost in the window of the "more than the link does" rule.
    window_sent: u64,
    window_lost: u64,
    window_since: Option<Instant>,
    /// Since when and from how much arrived the current round trip counts,
    /// and the highest rates, per second, of this [`RATE_WINDOW`] and the one
    /// before.
    round: Option<(Instant, u64)>,
    fastest: [f64; 2],
    fastest_since: Option<Instant>,
}

impl Guard {
    pub fn new() -> Guard {
        Guard {
            open: true,
            base: PRIOR,
            weight: PRIOR_WEIGHT,
            saw_loss: None,
            closed_at: None,
            closed_from: 0,
            lost_closed: false,
            calibration: Calibration::Idle,
            doubt: None,
            window_sent: 0,
            window_lost: 0,
            window_since: None,
            round: None,
            fastest: [0.0; 2],
            fastest_since: None,
        }
    }

    pub fn open(&self) -> bool {
        self.open
    }

    /// Since when it has been closed.
    pub fn closed_since(&self) -> Option<Instant> {
        self.closed_at.filter(|_| !self.open)
    }

    /// A new session: its counters start again. What was learned stays.
    pub fn new_counters(&mut self) {
        self.closed_from = 0;
        self.calibration = Calibration::Idle;
        self.window_sent = 0;
        self.window_lost = 0;
        self.window_since = None;
        self.round = None;
    }

    /// Take a report. `Some` says that what looked like a queue is the path:
    /// that is its shortest round trip now, and the queue flag is to be
    /// cleared.
    pub fn report(&mut self, now: Instant, s: &Sample) -> Option<Duration> {
        if !s.congested {
            self.doubt = None;
        } else if let Some(d) = &mut self.doubt {
            d.lowest = d.lowest.min(s.latest_rtt);
        }
        self.measure_rate(now, s);
        let too_much = self.more_than_the_link(now, s);
        self.calibrate(now, s);
        if self.open && self.base < MIN_BASE {
            self.close(now, s.next);
        }
        if self.open {
            let recent = self.since_loss(now).is_some_and(|t| t <= s.rtt * 3);
            if !recent && (s.queue || too_much) {
                // (more lost than the link loses closes it whatever the
                // round trip says)
                let path = s.queue.then(|| self.path_got_longer(s)).flatten();
                if path.is_none() || too_much {
                    self.close(now, s.next);
                }
                return path;
            }
        } else {
            self.while_closed(now, s);
        }
        None
    }

    /// It would close for a queue: did slowing down after the last loss
    /// shorten the round trip?
    fn path_got_longer(&mut self, s: &Sample) -> Option<Duration> {
        let d = self.doubt.as_mut()?;
        let before = d.at_loss.take()?;
        if s.fast_rtt <= before.mul_f64(DID_NOT_FALL) {
            self.doubt = None;
            return None;
        }
        if !d.once {
            d.once = true;
            return None;
        }
        let lowest = d.lowest;
        self.doubt = None;
        Some(lowest)
    }

    fn since_loss(&self, now: Instant) -> Option<Duration> {
        self.saw_loss.map(|t| now.saturating_duration_since(t))
    }

    fn close(&mut self, now: Instant, next: u64) {
        self.open = false;
        self.closed_from = next;
        self.lost_closed = false;
        self.closed_at = Some(now);
    }

    /// Over at least [`WINDOW`] packets and one RTT, is more lost than the
    /// link loses by itself, with room for chance and for bursts?
    fn more_than_the_link(&mut self, now: Instant, s: &Sample) -> bool {
        self.window_sent += s.sent;
        // a negative loss is a late packet taken back
        let corrected = self.window_lost.checked_add_signed(s.lost);
        self.window_lost = corrected.unwrap_or(self.window_lost);
        let since = *self.window_since.get_or_insert(now);
        if self.window_sent < WINDOW || now.saturating_duration_since(since) < s.rtt {
            return false;
        }
        let sent = self.window_sent as f64;
        let mean = self.base.max(0.01) * sent;
        let spread = 4.0 * (mean * (2.0 * s.burst - 1.0)).sqrt();
        let too_much = self.window_lost as f64 > mean + spread + 0.02 * sent;
        self.window_sent = 0;
        self.window_lost = 0;
        self.window_since = Some(now);
        too_much
    }

    fn measure_rate(&mut self, now: Instant, s: &Sample) {
        let (since, from) = *self.round.get_or_insert((now, s.accounted));
        let span = now.saturating_duration_since(since);
        if span < s.rtt || span.is_zero() {
            return;
        }
        self.round = Some((now, s.accounted));
        if self
            .fastest_since
            .is_none_or(|t| now.saturating_duration_since(t) >= RATE_WINDOW)
        {
            self.fastest = [0.0, self.fastest[0]];
            self.fastest_since = Some(now);
        }
        let rate = s.accounted.saturating_sub(from) as f64 / span.as_secs_f64();
        self.fastest[0] = self.fastest[0].max(rate);
    }

    /// Take `lost` of `n` packets into the mean.
    fn measured(&mut self, lost: f64, n: u64) {
        let n = n as f64;
        self.base = (self.base * self.weight + lost * n) / (self.weight + n);
        self.weight = (self.weight + n).min(MAX_WEIGHT);
    }

    fn calibrate(&mut self, now: Instant, s: &Sample) {
        use Calibration::*;
        if let Start { from, to } = self.calibration {
            if now >= from {
                self.calibration = First {
                    counter: s.next,
                    to,
                };
            }
        }
        if let First { counter, to } = self.calibration {
            if s.highest >= counter {
                self.calibration = Running {
                    at: now,
                    highest: s.highest,
                    accounted: s.accounted,
                    to,
                };
            }
        }
        if let Running {
            at,
            highest,
            accounted,
            to,
        } = self.calibration
        {
            if now >= to {
                self.calibration = Last {
                    at,
                    highest,
                    accounted,
                    counter: s.next,
                };
            }
        }
        if let Last {
            at,
            highest,
            accounted,
            counter,
        } = self.calibration
        {
            if s.highest >= counter {
                let n = s.highest.saturating_sub(highest);
                if n >= MIN_CALIBRATION {
                    let arrived = s.accounted.saturating_sub(accounted) as f64;
                    let lost = (1.0 - arrived / n as f64).clamp(0.0, MAX_CALIBRATION);
                    let rate = arrived / now.saturating_duration_since(at).as_secs_f64();
                    let slowed = rate <= SLOWED * self.fastest[0].max(self.fastest[1]);
                    // it may always fall
                    if slowed || lost < self.base {
                        self.measured(lost, n);
                    }
                    if !slowed && lost > STILL_FULL && self.open {
                        self.close(now, s.next);
                    }
                }
                self.calibration = Idle;
            }
        }
    }

    fn while_closed(&mut self, now: Instant, s: &Sample) {
        // A loss of a packet sent closed is one that TCP sees.
        let long_ago = self.since_loss(now).is_none_or(|t| t > s.rtt * 2);
        self.lost_closed |= s.lost > 0 && s.highest >= self.closed_from;
        if s.lost > 0
            && s.highest >= self.closed_from
            && matches!(self.calibration, Calibration::Idle)
            && long_ago
        {
            self.saw_loss = Some(now);
            if s.congested {
                let d = self.doubt.get_or_insert(Doubt {
                    at_loss: None,
                    once: false,
                    lowest: s.latest_rtt,
                });
                d.at_loss = Some(s.fast_rtt);
            }
            self.calibration = Calibration::Start {
                from: now + s.rtt * 2,
                to: now + s.rtt * 7,
            };
        }
        if self.base < MIN_BASE {
            return;
        }
        let Some(closed_at) = self.closed_at else {
            return;
        };
        match self.saw_loss.filter(|t| *t > closed_at) {
            Some(t) => self.open = now >= t + s.rtt / 2,
            None if now.saturating_duration_since(closed_at) > s.rtt * 3 && !s.queue => {
                // if nothing was lost all that while: measured as such
                let n = s.highest.saturating_sub(self.closed_from);
                if n > 0 && !self.lost_closed {
                    self.weight = self.weight.max(PRIOR_WEIGHT);
                    self.measured(0.0, n);
                }
                self.open = true;
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(100);

    /// A link seen through reports every 10 ms, 20 packets each.
    struct Feed {
        guard: Guard,
        t0: Instant,
        ms: u64,
        highest: u64,
        accounted: u64,
        rtt_now: Duration,
        /// Packets per report.
        each: u64,
        /// What the guard last took for the path's own round trip.
        path: Option<Duration>,
    }

    impl Feed {
        fn new() -> Feed {
            Feed {
                guard: Guard::new(),
                t0: Instant::now(),
                ms: 0,
                highest: 0,
                accounted: 0,
                rtt_now: RTT,
                each: 20,
                path: None,
            }
        }

        fn report(&mut self, lost: i64, queue: bool) {
            self.ms += 10;
            self.highest += self.each;
            let arrived = self.each as i64 - lost;
            self.accounted = self.accounted.wrapping_add_signed(arrived);
            let s = Sample {
                rtt: RTT,
                queue,
                congested: queue,
                fast_rtt: self.rtt_now,
                latest_rtt: self.rtt_now,
                burst: 2.0,
                highest: self.highest,
                sent: self.each,
                lost,
                accounted: self.accounted,
                next: self.highest + 1,
            };
            let now = self.t0 + Duration::from_millis(self.ms);
            self.path = self.guard.report(now, &s).or(self.path);
        }

        fn run(&mut self, ms: u64, lost: i64, queue: bool) {
            for _ in 0..ms / 10 {
                self.report(lost, queue);
            }
        }

        /// Reports until the guard is as said; the milliseconds that took.
        fn until(&mut self, open: bool, lost: i64, queue: bool, limit: u64) -> u64 {
            let start = self.ms;
            while self.guard.open() != open {
                self.report(lost, queue);
                assert!(self.ms - start <= limit, "not {open} within {limit} ms");
            }
            self.ms - start
        }
    }

    #[test]
    fn starts_open_and_stays_open_on_a_link_that_loses_as_assumed() {
        let mut f = Feed::new();
        assert!(f.guard.open());
        for i in 0..1000 {
            // 2 %: one in every 50
            f.report(i64::from(i % 5 == 0) * 2, false);
            assert!(f.guard.open(), "report {i}");
        }
    }

    #[test]
    fn a_queue_closes_it() {
        let mut f = Feed::new();
        f.run(100, 0, false);
        f.report(0, true);
        assert!(!f.guard.open());
    }

    #[test]
    fn more_loss_than_the_link_does_closes_it() {
        let mut f = Feed::new();
        // 15 %, without a queue: closed after the first full window
        let took = f.until(false, 3, false, 200);
        assert!(took >= 150, "needs {WINDOW} packets, {took} ms");
    }

    #[test]
    fn late_packets_take_their_loss_back() {
        let mut f = Feed::new();
        for _ in 0..200 {
            f.report(3, false);
            f.report(-3, false);
        }
        assert!(f.guard.open());
    }

    /// Closed by a queue, then the first loss is one TCP sees: open again
    /// half an RTT later, and not closed again within 3 RTT of it.
    #[test]
    fn reopens_half_an_rtt_after_tcp_saw_a_loss() {
        let mut f = Feed::new();
        f.run(100, 0, false);
        f.report(0, true);
        f.report(1, true);
        assert!(!f.guard.open());
        let took = f.until(true, 0, true, 100);
        assert!((50..=60).contains(&took), "{took}");
        // still a queue, but TCP has only just heard
        f.run(240, 0, true);
        assert!(f.guard.open());
        f.run(20, 0, true);
        assert!(!f.guard.open());
    }

    #[test]
    fn reopens_without_a_loss_once_the_queue_is_empty() {
        let mut f = Feed::new();
        f.report(0, true);
        f.run(400, 0, true);
        assert!(!f.guard.open(), "the queue is still there");
        let before = f.guard.base;
        f.report(0, false);
        assert!(f.guard.open());
        assert!(f.guard.base < before, "what was sent counts as lossless");
    }

    /// Closed again while the calibration of the closing before still runs: a
    /// loss then is no sign to TCP's account, but it was lost all the same.
    #[test]
    fn losses_during_a_calibration_are_not_nothing_lost() {
        let mut f = Feed::new();
        f.run(100, 0, false);
        f.report(0, true);
        f.report(1, true);
        f.until(true, 0, true, 100);
        f.until(false, 0, true, 300);
        f.run(20, 1, true);
        let before = f.guard.base;
        f.until(true, 0, false, 320);
        assert_eq!(f.guard.base, before);
    }

    #[test]
    fn base_is_measured_after_a_loss_tcp_saw() {
        let mut f = Feed::new();
        f.run(300, 0, false);
        f.report(0, true);
        f.report(1, false);
        // TCP has slowed down
        f.each = 14;
        // 2 to 7 RTT after that, 10 % is lost
        f.run(1000, 2, false);
        assert!(f.guard.base > 0.05, "{}", f.guard.base);
        assert!(f.guard.weight <= MAX_WEIGHT);
    }

    #[test]
    fn a_calibration_counts_at_most_a_tenth_as_lost() {
        let mut f = Feed::new();
        f.run(300, 0, false);
        f.report(0, true);
        f.report(1, false);
        // half is lost
        f.run(1000, 10, false);
        assert!(f.guard.base > PRIOR && f.guard.base <= MAX_CALIBRATION);
    }

    /// Losses while the sender goes on as fast as before are a queue's.
    #[test]
    fn a_sender_that_has_not_slowed_down_measures_nothing() {
        let mut f = Feed::new();
        f.run(300, 0, false);
        f.report(0, true);
        f.report(1, false);
        // open again half an RTT later, and 5 % lost all the while
        f.until(true, 0, false, 100);
        let took = f.until(false, 1, false, 800);
        assert!(took > 500, "by the calibration, not before: {took}");
        assert_eq!(f.guard.base, PRIOR);
    }

    /// Losses that stop when TCP slows down were the queue's: after a few such
    /// episodes the guard stays closed, and opens again when the link is
    /// measured to lose.
    #[test]
    fn a_link_that_does_not_lose_keeps_it_closed() {
        let mut f = Feed::new();
        f.report(0, true);
        for _ in 0..30 {
            f.report(1, false);
            f.run(1000, 0, false);
            if f.guard.base < MIN_BASE {
                break;
            }
        }
        assert!(f.guard.base < MIN_BASE, "{}", f.guard.base);
        f.run(100, 0, false);
        assert!(!f.guard.open());
        f.run(5000, 0, false);
        assert!(!f.guard.open(), "no queue and no loss change nothing");
        // losses are still measured while closed
        f.report(1, false);
        f.each = 14;
        f.run(1000, 1, false);
        assert!(f.guard.base >= MIN_BASE);
        assert!(f.guard.open());
    }

    /// One loss TCP sees while closed by a queue, then long enough for the
    /// guard to judge it, with the round trip at `after` ms.
    fn slow_down(f: &mut Feed, after: u64) {
        f.rtt_now = RTT * 2;
        f.run(20, 0, true);
        f.report(1, true);
        f.rtt_now = Duration::from_millis(after);
        // 7 RTT of calibrating (on a link that loses, or the guard stays
        // closed for good), and closed again 3 RTT after the loss
        f.run(700, 1, true);
        f.run(300, 0, true);
    }

    #[test]
    fn a_round_trip_that_slowing_down_does_not_shorten_is_the_paths() {
        let mut f = Feed::new();
        f.run(100, 0, false);
        slow_down(&mut f, 195);
        assert!(!f.guard.open() && f.path.is_none(), "once is chance");
        f.rtt_now = RTT * 2;
        f.report(1, true);
        f.rtt_now = Duration::from_millis(190);
        for _ in 0..40 {
            f.report(0, true);
            if f.path.is_some() {
                break;
            }
        }
        // the lowest sample since the first of the two
        assert_eq!(f.path, Some(Duration::from_millis(190)));
        assert!(f.guard.open());
    }

    #[test]
    fn a_queue_that_slowing_down_shortens_keeps_it_closed() {
        let mut f = Feed::new();
        for _ in 0..5 {
            slow_down(&mut f, 140);
            assert!(!f.guard.open());
        }
        // once helped, once not, and so on: never two in a row
        for after in [195, 140, 195, 140, 195] {
            slow_down(&mut f, after);
        }
        assert_eq!(f.path, None);
    }

    #[test]
    fn an_emptied_queue_starts_the_count_anew() {
        let mut f = Feed::new();
        slow_down(&mut f, 195);
        f.report(0, false);
        slow_down(&mut f, 195);
        assert_eq!(f.path, None);
        assert!(!f.guard.open());
    }

    #[test]
    fn more_lost_than_the_link_does_still_closes_it() {
        let mut f = Feed::new();
        slow_down(&mut f, 195);
        f.rtt_now = RTT * 2;
        f.report(1, true);
        f.rtt_now = Duration::from_millis(195);
        // open again, and then far more is lost than the link does
        f.until(true, 0, true, 100);
        f.run(1000, 5, true);
        assert!(!f.guard.open());
    }

    #[test]
    fn a_new_session_keeps_what_was_learned() {
        let mut f = Feed::new();
        f.report(0, true);
        f.guard.new_counters();
        assert!(!f.guard.open());
        assert_eq!(f.guard.base, PRIOR);
    }
}
