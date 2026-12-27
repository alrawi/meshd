//! What the engine does with `repair` (see [`crate::repair`], which holds the
//! rules): one [`Tx`] and [`Rx`] per peer, fed with what goes to and comes from
//! it, and a timer of their own for the few milliseconds they count in.
//!
//! Nothing here runs for a peer reached through the lighthouse over TCP, with
//! `repair = "off"` or with `pad_data = "mtu"`: those get `Ip` and nothing
//! else, as before. With `repair = "auto"` nothing new is said either until the
//! peer has said something new (it has it `"on"`), so that two such nodes
//! exchange what 0.7 would. A resting node sends none of it, and neither a `Report`
//! nor a `Repair` is traffic to `stealth` or to the liveness of a peer.

use super::*;

/// The status line is about the last one to two of these, and stays so long
/// after the last packet.
const FIGURES: Duration = Duration::from_secs(60);
/// Bytes received from which the status says that they all came unrepaired.
const PLAIN_DOWNLOAD: u64 = 100_000;
/// All peers together keep about this much for repairing; with that much in
/// use, others get plain `Ip` until some is freed. (A busy peer takes up to
/// some 16 MB.)
const MEMORY: usize = 64 << 20;
/// The timer never runs more often, so that a deadline already past cannot
/// spin it.
const TIMER_STEP: Duration = Duration::from_millis(1);

/// Repairing with one peer.
struct Link {
    tx: Tx,
    rx: Rx,
    /// The path the packets to the peer took last.
    path: Option<NetPath>,
    /// The last packet either way.
    used: Instant,
    /// Counts at the start of the figures' window and in its middle.
    marks: [(TxStats, RxStats); 2],
    marked: Instant,
}

impl Link {
    fn new(now: Instant) -> Link {
        Link {
            tx: Tx::new(),
            rx: Rx::new(),
            path: None,
            used: now,
            marks: Default::default(),
            marked: now,
        }
    }

    /// The packets go along `path` now: what was measured on another path
    /// says nothing about this one.
    fn take_path(&mut self, path: NetPath) {
        if self.path.replace(path).is_some_and(|old| old != path) {
            self.tx.path_changed();
        }
    }

    fn deadline(&self) -> Option<Instant> {
        let rx = self.rx.deadline(self.tx.rtt());
        self.tx.deadline().into_iter().chain(rx).min()
    }

    /// The status line: what the direction that carries the most says.
    fn describe(&self, now: Instant) -> Option<String> {
        if now.saturating_duration_since(self.used) >= FIGURES {
            return None;
        }
        let ((tx0, rx0), tx, rx) = (self.marks[0], self.tx.stats(), self.rx.stats());
        let sent = tx.all_bytes - tx0.all_bytes;
        let got = rx.all_bytes - rx0.all_bytes;
        let repairs = (
            tx.repair_bytes - tx0.repair_bytes,
            rx.repair_bytes - rx0.repair_bytes,
        );
        if self.rx.unanswered(now) {
            return Some("the peer does not repair".to_owned());
        }
        if self.tx.blocked() {
            return Some("held off: longer packets do not get through here".to_owned());
        }
        // a download of which nothing came as the repairable message
        let coded = rx.packet_bytes - rx0.packet_bytes;
        if self.rx.speaks() && got >= sent.max(PLAIN_DOWNLOAD) && coded == 0 {
            return Some(
                "held off by the peer: a queue, or longer packets do not get through".to_owned(),
            );
        }
        if repairs == (0, 0) {
            return Some("not needed".to_owned());
        }
        let percent = |part: u64, of: u64| 100.0 * part as f64 / of.max(1) as f64;
        Some(if got >= sent {
            let lost = rx.lost.saturating_sub(rx0.lost);
            let restored = (rx.restored - rx0.restored).min(lost);
            format!(
                "{:.1}% of packets lost on the way, {:.0}% of them restored, {:.0}% extra data",
                percent(lost, lost + rx.arrived - rx0.arrived),
                if lost == 0 {
                    100.0
                } else {
                    percent(restored, lost)
                },
                percent(repairs.1, got),
            )
        } else {
            // (what was restored only the receiving end knows)
            format!(
                "{:.1}% of packets lost on the way, {:.0}% extra data",
                100.0 * self.tx.loss(),
                percent(repairs.0, sent),
            )
        })
    }
}

pub(super) struct Coding {
    mode: RepairMode,
    /// [`MEMORY`] is in use.
    full: bool,
    links: HashMap<Ipv4Addr, Box<Link>>,
    /// The earliest deadline there may be.
    next: Option<Instant>,
    /// What the timer thread sleeps until (`None`: until woken).
    sleeping: Option<Instant>,
}

impl Coding {
    pub(super) fn mode(&self) -> RepairMode {
        self.mode
    }

    pub(super) fn new(mode: RepairMode) -> Coding {
        Coding {
            mode,
            full: false,
            links: HashMap::new(),
            next: None,
            sleeping: None,
        }
    }

    fn link(&mut self, ip: Ipv4Addr, now: Instant) -> &mut Link {
        let waits = self.mode != RepairMode::On;
        let full = self.full;
        self.links.entry(ip).or_insert_with(|| {
            let mut link = Box::new(Link::new(now));
            link.tx.full = full;
            link.rx.full = full;
            if waits {
                link.rx.wait_to_be_asked();
            }
            link
        })
    }

    fn due(&mut self, at: Option<Instant>) {
        self.next = self.next.into_iter().chain(at).min();
    }

    fn touched(&mut self, ip: Ipv4Addr) {
        let at = self.links.get(&ip).and_then(|l| l.deadline());
        self.due(at);
    }

    /// Must the timer thread be woken to sleep for less? Then it is taken to
    /// have been.
    pub(super) fn wake_timer(&mut self) -> bool {
        let earlier = self
            .next
            .is_some_and(|n| self.sleeping.is_none_or(|s| n < s));
        if earlier {
            self.sleeping = self.next;
        }
        earlier
    }

    /// For the timer thread: `None` if a deadline has come, else how long to
    /// sleep, if not until woken.
    pub(super) fn sleep(&mut self, now: Instant) -> Option<Option<Duration>> {
        if self.next.is_some_and(|t| t <= now) {
            return None;
        }
        self.sleeping = self.next;
        Some(self.next.map(|t| (t - now).max(TIMER_STEP)))
    }

    pub(super) fn forget(&mut self, ip: Ipv4Addr) {
        self.links.remove(&ip);
    }

    pub(super) fn stats(&self, ip: Ipv4Addr) -> Option<(TxStats, RxStats)> {
        self.links.get(&ip).map(|l| (l.tx.stats(), l.rx.stats()))
    }

    pub(super) fn describe(&self, ip: Ipv4Addr, now: Instant) -> Option<String> {
        let link = self.links.get(&ip)?;
        let by = if self.mode == RepairMode::On {
            "this computer"
        } else if link.rx.asked() {
            "the peer"
        } else {
            return None;
        };
        let figures = link.describe(now)?;
        Some(format!("{figures} (asked for by {by})"))
    }
}

impl Engine {
    /// Is what goes to or comes from a peer along `path` coded?
    fn codes(&self, path: NetPath) -> bool {
        self.coding.mode != RepairMode::Off
            && self.pad.effective().0 != PadData::Mtu
            && match path {
                NetPath::Direct(_) => true,
                NetPath::Relay(_) => self.ctl.active() == Some(Transport::Udp),
                NetPath::LhTcp => false,
            }
    }

    /// The path an IP packet for `ip` would take now.
    fn data_path(&self, ip: Ipv4Addr, now: Instant) -> Option<NetPath> {
        match self.direct_endpoint(ip, now) {
            Some(a) => Some(NetPath::Direct(a)),
            None if self.doubt.is_none() && self.lh_usable() => Some(NetPath::Relay(ip)),
            None => None,
        }
    }

    /// May a repair or a report go to `ip` on session `idx` along `path`?
    fn may_code(&self, ip: Ipv4Addr, idx: u32, path: NetPath) -> bool {
        !self.quiet()
            && self.codes(path)
            && self
                .sessions
                .get(&idx)
                .is_some_and(|s| s.target == Target::Peer(ip) && s.usable())
    }

    /// Send the IP packet `pkt` to `ip`, as `Ip` or as what repairing makes
    /// of it, and the repairs that are due with it.
    pub(super) fn send_packet(
        &mut self,
        ip: Ipv4Addr,
        idx: u32,
        path: NetPath,
        pkt: Vec<u8>,
        now: Instant,
        out: &mut Out,
    ) {
        let next = self.sessions.get(&idx).map(|s| s.s.next_counter());
        let Some(counter) = next.filter(|_| self.may_code(ip, idx, path)) else {
            if let Some(link) = self.coding.links.get_mut(&ip) {
                link.tx.stop();
            }
            self.send_msg(idx, path, &Message::Ip(pkt), out);
            return;
        };
        let full = self.coding.full;
        let link = self.coding.link(ip, now);
        link.rx.sends_on(Some(idx));
        if !link.rx.takes_part() || (full && !link.tx.has_buffers()) {
            link.tx.stop();
            self.send_msg(idx, path, &Message::Ip(pkt), out);
            return;
        }
        link.take_path(path);
        link.used = now;
        let msg = link.tx.wrap(now, idx, counter, pkt);
        self.send_msg(idx, path, &msg, out);
        self.send_repairs(ip, idx, path, now, out);
        self.coding.touched(ip);
    }

    /// The repairs due, a burst at most; a deadline follows for the rest.
    fn send_repairs(&mut self, ip: Ipv4Addr, idx: u32, path: NetPath, now: Instant, out: &mut Out) {
        for _ in 0..REPAIR_BURST {
            let Some(counter) = self.sessions.get(&idx).map(|s| s.s.next_counter()) else {
                return;
            };
            let Some(link) = self.coding.links.get_mut(&ip) else {
                return;
            };
            link.take_path(path);
            let Some(msg) = link.tx.take_repair(now, idx, counter) else {
                return;
            };
            self.send_msg(idx, path, &msg, out);
        }
        if let Some(link) = self.coding.links.get_mut(&ip) {
            link.tx.pace(now);
        }
    }

    /// A message was sealed in the datagram with `counter` of session `idx`.
    /// Every one counts, or the peer would report it as lost. (`Ip`, `FlowIp`
    /// and `Repair` are noted where they are made.)
    pub(super) fn note_sealed(&mut self, idx: u32, counter: u64, msg: &Message) {
        if matches!(
            msg,
            Message::Ip(_) | Message::FlowIp { .. } | Message::Repair { .. }
        ) {
            return;
        }
        let Some(Target::Peer(ip)) = self.sessions.get(&idx).map(|s| s.target) else {
            return;
        };
        if let Some(link) = self.coding.links.get_mut(&ip) {
            link.tx.sent(Instant::now(), idx, counter);
        }
    }

    /// A message of peer `ip` arrived. What repairing takes (packets, repairs,
    /// reports) is dealt with here; everything else is given back, and all of
    /// it when this path is not coded.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn coded_rx(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        idx: u32,
        counter: u64,
        path: NetPath,
        msg: Message,
        out: &mut Out,
    ) -> Option<Message> {
        let data = matches!(
            msg,
            Message::Ip(_) | Message::FlowIp { .. } | Message::Repair { .. }
        );
        let mut packets = Vec::new();
        if !self.codes(path) {
            if let Some(link) = self.coding.links.get_mut(&ip).filter(|_| data) {
                link.rx.stop(&mut packets);
                link.tx.stop();
            }
            for p in packets {
                self.deliver(ip, &p, out);
            }
            return Some(msg);
        }
        if !data && !self.coding.links.contains_key(&ip) {
            return Some(msg);
        }
        // (a repair wakes nobody)
        if matches!(msg, Message::Ip(_) | Message::FlowIp { .. }) {
            self.stealth_traffic(now, out);
        }
        let sends_on = self.best_session(ip);
        let link = self.coding.link(ip, now);
        if data {
            link.used = now;
        }
        link.rx.sends_on(sends_on);
        let rest = link.rx.receive(now, idx, counter, msg, &mut packets);
        for p in packets {
            self.deliver(ip, &p, out);
        }
        let rest = match rest {
            Some(Message::Report(r)) => {
                let path = self.data_path(ip, now);
                if let Some(path) = path.filter(|p| self.may_code(ip, idx, *p)) {
                    let link = self.coding.link(ip, now);
                    link.take_path(path);
                    link.tx.on_report(now, idx, &r);
                    self.send_repairs(ip, idx, path, now, out);
                }
                None
            }
            other => other,
        };
        self.coding.touched(ip);
        rest
    }

    /// A deadline has come: tail repairs, reports, and holds that end.
    pub(super) fn coding_poll(&mut self, now: Instant, out: &mut Out) {
        self.coding.next = None;
        let ips: Vec<Ipv4Addr> = self.coding.links.keys().copied().collect();
        for ip in ips {
            let path = self.data_path(ip, now);
            let sends_on = self.best_session(ip);
            let Some(link) = self.coding.links.get_mut(&ip) else {
                continue;
            };
            link.rx.sends_on(sends_on);
            link.tx.poll(now);
            let session = link.tx.session();
            let mut packets = Vec::new();
            let report = link.rx.poll(now, link.tx.rtt(), &mut packets);
            match session.zip(path) {
                Some((idx, path)) if self.may_code(ip, idx, path) => {
                    self.send_repairs(ip, idx, path, now, out);
                }
                _ => {
                    if let Some(link) = self.coding.links.get_mut(&ip) {
                        link.tx.stop();
                    }
                }
            }
            for p in packets {
                self.deliver(ip, &p, out);
            }
            if let Some(((idx, report), path)) = report.zip(path) {
                if self.may_code(ip, idx, path) {
                    self.send_msg(idx, path, &Message::Report(report), out);
                }
            }
            self.coding.touched(ip);
        }
        self.coding.next = self.coding.next.map(|t| t.max(now + TIMER_STEP));
    }

    /// Free what idle peers no longer need, and move the figures on.
    pub(super) fn coding_tick(&mut self, now: Instant) {
        let mut memory = 0;
        for link in self.coding.links.values_mut() {
            link.tx.expire(now);
            link.rx.expire(now);
            memory += link.tx.memory() + link.rx.memory();
            if now.saturating_duration_since(link.marked) >= FIGURES {
                link.marked = now;
                link.marks = [link.marks[1], (link.tx.stats(), link.rx.stats())];
            }
        }
        self.coding.full = memory >= MEMORY;
        for link in self.coding.links.values_mut() {
            link.tx.full = self.coding.full;
            link.rx.full = self.coding.full;
        }
    }

    /// The machine is on another network: every path is another one.
    pub(super) fn coding_moved(&mut self) {
        for link in self.coding.links.values_mut() {
            link.tx.path_changed();
            link.path = None;
        }
    }
}
