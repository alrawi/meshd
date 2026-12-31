//! Adaptive repair: bulk traffic keeps its speed on a link that loses
//! packets, and nothing changes on a link that does not.
//!
//! Between two nodes, inside their session. The sender adds combinations of
//! recent packets ([`Message::Repair`], random linear coding over GF(256)) at
//! the rate the measured loss asks for, and more for what the receiver's
//! reports ([`Message::Report`]) still show missing. The receiver solves for
//! the lost packets and hands each TCP flow over in order. A [guard](guard)
//! keeps all this from hiding the losses of a full queue, which TCP has to
//! see to slow down.
//!
//! [`Tx`] and [`Rx`] are one direction each of one peer. They are pure state
//! machines: no I/O, no locks, no threads, and the time is an argument.
//!
//! # What the engine does with them
//!
//! One `Tx` and one `Rx` per peer, made with the peer. Neither is used for a
//! peer reached through the lighthouse over TCP, with `repair = "off"` or
//! with `pad_data = "mtu"`, except that a `FlowIp` that still arrives is
//! delivered like an `Ip`.
//!
//! A *session* is named by its local index, and a counter is what
//! `Session::seal` uses ([`next_counter`]) or what the DATA packet carried.
//!
//! * An IP packet to send on session `s`: `tx.wrap(now, s, next_counter,
//!   packet)` gives the message to seal; then, while `tx.take_repair(now, s,
//!   next_counter)` gives one, seal and send that too, on the same session.
//! * Any other message sealed for the peer (PING, PONG, REPORT): `tx.sent(now,
//!   s, counter)`. The Tx follows the session of `wrap` and ignores others.
//! * A message of the peer's session, decrypted: `rx.receive(now, s, counter,
//!   msg, &mut packets)`. It takes `Ip`, `FlowIp` and `Repair` and gives back
//!   everything else. All of `packets`, in order, goes through `deliver`, with
//!   its checks: restored packets are no more trusted than received ones.
//!   A `Report` that comes back goes to `tx.on_report(now, s, &report)`,
//!   followed by `take_repair` as above.
//! * One timer at the earlier of `tx.deadline()` and `rx.deadline()`. Then
//!   `tx.poll(now)` (and `take_repair`), and `rx.poll(now, tx.rtt(), &mut
//!   packets)`; a report it returns is sealed **on the session it names**.
//!   Without traffic both deadlines end.
//! * Now and then (the engine's tick): `tx.expire(now)`, `rx.expire(now)`,
//!   which free the buffers after 30 s without data.
//! * `tx.path_changed()` when the peer's path changes; `tx.stop()` and
//!   `rx.stop(&mut packets)` when nothing may be sent or held for a while.
//!
//! The engine (`node/coding.rs`) decides what repair traffic means for stealth
//! and liveness: a `Report` or a `Repair` is no "traffic".
//!
//! [`next_counter`]: crate::session::Session::next_counter

mod guard;
#[cfg(test)]
mod sim;
mod solver;

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::gf256;
use crate::platform::tun::MTU;
use crate::wire::{
    Message, Report, Set, FLOW_IP_HEADER_LEN, MAX_FLOW_PACKET, MAX_REPAIRED_PACKET,
    MAX_REPORT_BITMAP, MAX_SPAN, SYMBOL_HEADER_LEN,
};
use guard::{Guard, Sample};
use solver::{Solved, Solver};

/// Counters either side remembers.
const RING: usize = 4096;
/// The sender asks and the receiver reports about this many counters.
const REPORTED: u64 = 8 * MAX_REPORT_BITMAP as u64;
/// Buffers are freed after this long without data.
const IDLE: Duration = Duration::from_secs(30);

/// The round trip assumed until one is measured.
const FIRST_RTT: f64 = 0.1;
/// The minimum round trip is that of the last one to two of these.
const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
/// The queue is judged over one to two round trips, and no shorter than this.
const MIN_TURN: Duration = Duration::from_millis(50);
/// Less loss than this is no loss: nothing extra is sent.
const MIN_LOSS: f64 = 0.0005;
/// Most repairs of one group of lost packets.
const GROUP: usize = 32;
/// The newest counters that are not asked for before one RTT: they may only
/// be late.
const NEWEST: u64 = 3;
/// Repairs are longer than the packets they repair. They are judged against
/// them over at least this many of each, or this many while none has ever
/// arrived.
const JUDGED: u32 = 20;
const JUDGED_ALL_LOST: u32 = 8;
/// Packets as `FlowIp` that are longer on the wire than any the mesh sends
/// without repair (an `Ip` of a full MTU) are held to a time: when this many
/// of them were sent and none is known to have arrived for so long, the path
/// does not take them. By time, as TCP all but stops then. Longer for a path
/// that has delivered some: there it may be a dropout.
const LONG_LOST: u32 = 8;
const LONG_LOST_AFTER: (Duration, Duration) = (Duration::from_millis(500), Duration::from_secs(10));
/// What was counted so long ago says nothing any more.
const LONG_STALE: Duration = Duration::from_secs(60);
/// A path that loses them is left alone this long, then twice as long, up to
/// the second.
const BLOCK_FOR: (Duration, Duration) = (Duration::from_secs(30), Duration::from_secs(600));
/// The most repairs sent at once, and when the rest follow. In one go, a
/// long report answered holds up everything else, its burst overflows short
/// queues, and data sealed meanwhile overtakes the last ones by more than the
/// peer's replay window.
pub const REPAIR_BURST: usize = 16;
const BURST_GAP: Duration = Duration::from_millis(1);
/// What is missing is not asked for again before this (nor before 1.1 round
/// trips), and this many repairs may be asked for every [`SPARE_EVERY`] even if
/// less was sent.
const ASK_AGAIN: Duration = Duration::from_millis(10);
const SPARE: usize = 16;
const SPARE_EVERY: Duration = Duration::from_millis(8);
/// This many packets of the session before, with none of the newer one between,
/// say that the peer sends on it again.
const NOT_STRAGGLERS: u8 = 16;
/// How often, and how soon at the earliest, a report is repeated.
const REPEATS: u8 = 4;
const REPEAT_AFTER: Duration = Duration::from_millis(10);
/// What is lost this long after the last data was no packet (a PING of an
/// idle pair): nothing to say it again for.
const NO_PACKET_AFTER: Duration = Duration::from_secs(2);
/// A QUIC flow this fast, mostly of packets this long, is bulk (a download),
/// and is delivered in order.
const BULK_PACKETS_PER_S: u32 = 100;
const BULK_LEN: usize = 1000;
const BULK_WINDOW: Duration = Duration::from_millis(250);

/// How long a hold lasts: what a repair asked for needs to arrive, at most
/// [`MAX_HOLD`]. Until a repair says so the receiver goes by its own round
/// trip, and by no less than [`FIRST_HOLD`].
const FIRST_HOLD: Duration = Duration::from_millis(300);
const MAX_HOLD: Duration = Duration::from_millis(2500);
/// A hold ends this long after its time by the wall clock, however little
/// arrives: a trickle would otherwise stretch it without end.
const HOLD_GRACE: Duration = Duration::from_secs(3);
/// The most a silence counts towards a hold.
const HOLD_GAP: Duration = Duration::from_millis(60);
/// A longer silence than this is a dropout, if it swallowed more than a few.
const DROPOUT: Duration = Duration::from_millis(80);
const DROPOUT_COUNTERS: u64 = 8;
/// Most packets held for one flow, and bytes for one peer (with what a held
/// packet costs besides its bytes, so that tiny ones are bounded too).
const HELD_PER_FLOW: usize = 1024;
const HELD_BYTES: usize = 4_000_000;
const HELD_COST: usize = 80;
/// Reports to a peer that has shown no sign of knowing them: at least this
/// many, over at least this long.
const UNANSWERED: u32 = 3;
const UNANSWERED_FOR: Duration = Duration::from_secs(3);

/// The coefficient of the packet with `counter` in the repair with `seed`:
/// never 0, and both ends must make the same.
fn coefficient(seed: u16, counter: u64) -> u8 {
    let mut x =
        u32::from(seed).wrapping_mul(2_654_435_761) ^ (counter as u32).wrapping_mul(2_246_822_519);
    x ^= x >> 15;
    x = x.wrapping_mul(2_654_435_761);
    x ^= x >> 13;
    (x % 255) as u8 + 1
}

/// How long to hold for packets that are a round trip of `rtt` away.
fn hold_for(rtt: Duration) -> Duration {
    (rtt.mul_f64(2.5) + Duration::from_millis(40)).min(MAX_HOLD)
}

/// May a ring slot take a symbol over `len` bytes of packet? Not one that has
/// to grow for it while the buffers of all peers are as large as they may be.
fn may_take(full: bool, symbol: &Vec<u8>, len: usize) -> bool {
    !full || symbol.capacity() >= SYMBOL_HEADER_LEN + len
}

/// What a repair combines: length, flow, sequence in the flow, packet.
fn put_symbol(symbol: &mut Vec<u8>, flow: u8, fseq: u16, packet: &[u8]) {
    symbol.clear();
    symbol.reserve_exact(SYMBOL_HEADER_LEN + packet.len());
    symbol.extend_from_slice(&(packet.len() as u16).to_be_bytes());
    symbol.push(flow);
    symbol.extend_from_slice(&fseq.to_be_bytes());
    symbol.extend_from_slice(packet);
}

/// What an IP packet is to the sender.
#[derive(Debug, PartialEq, Eq)]
enum Class {
    /// A TCP acknowledgement and nothing else: not worth repairing, as the
    /// next one says the same.
    PureAck,
    /// Repaired, and held in order if `flow` is not 0.
    Protected { flow: u8, udp: bool },
}

fn classify(p: &[u8]) -> Class {
    let other = Class::Protected {
        flow: 0,
        udp: false,
    };
    // header length, whether it is a fragment, protocol, the two addresses.
    // IPv6 extension headers are not looked behind.
    let (header, fragment, protocol, addresses) = match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => (
            usize::from(p[0] & 15) * 4,
            u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0,
            p[9],
            &p[12..20],
        ),
        Some(6) if p.len() >= 40 => (40, false, p[6], &p[8..40]),
        _ => return other,
    };
    let (tcp, udp) = (protocol == 6, protocol == 17);
    if !tcp && !udp {
        return other;
    }
    if tcp && !fragment && p.len() >= header + 20 {
        let tcp_header = usize::from(p[header + 12] >> 4) * 4;
        // no data, and none of FIN, SYN, RST
        if p.len() == header + tcp_header && p[header + 13] & 7 == 0 {
            return Class::PureAck;
        }
    }
    // FNV-1a over addresses, protocol and ports (a fragment has none)
    let ports = p.get(header..header + 4).filter(|_| !fragment);
    let mut h = 0x811c_9dc5_u32;
    for &b in addresses
        .iter()
        .chain([&protocol])
        .chain(ports.unwrap_or_default())
    {
        h = (h ^ u32::from(b)).wrapping_mul(0x0100_0193);
    }
    // Of UDP only what looks like QUIC may be held in order: port 443 and
    // the bit that every QUIC packet has set. Anything else that runs over
    // UDP copes with reordering or would rather have a packet late than all
    // of them.
    let quic = ports.is_some_and(|p| p[..2] == [1, 187] || p[2..] == [1, 187])
        && p.get(header + 8).is_some_and(|b| b & 0x40 != 0);
    Class::Protected {
        flow: if udp && !quic {
            0
        } else {
            ((h >> 24) as u8).max(1)
        },
        udp,
    }
}

// ----- sender -----

/// A datagram of the session: when it went, and if it can be repaired, what
/// it was.
struct Sent {
    counter: u64,
    at: Instant,
    asked: Option<Instant>,
    /// Empty when the datagram carried no protected packet.
    symbol: Vec<u8>,
    repair: bool,
    /// A `FlowIp` longer than any datagram without repair.
    long: bool,
}

/// Do repairs get through as packets do? Of the counters judged so far: the
/// repairs sent and lost, the packets sent and lost.
#[derive(Clone, Copy, Default)]
struct Fate {
    from: u64,
    repairs: [u32; 2],
    packets: [u32; 2],
}

/// The packets of a UDP flow in the last [`BULK_WINDOW`].
#[derive(Clone, Copy, Default)]
struct Flow {
    since: Option<Instant>,
    packets: u32,
    long: u32,
    bulk: bool,
}

/// The counts of a report, to take the next one against.
#[derive(Clone, Copy)]
struct Counts {
    highest: u64,
    received: u64,
    silent: u64,
}

impl Counts {
    /// Counters sent and lost since `before`, dropouts excluded; the loss is
    /// negative when late packets arrived.
    fn since(&self, before: Counts) -> (u64, i64) {
        let sent = self.highest.saturating_sub(before.highest);
        let arrived = self.received as i128 - before.received as i128 + self.silent as i128
            - before.silent as i128;
        let lost = (sent as i128 - arrived).clamp(i128::from(i64::MIN), i128::from(i64::MAX));
        (sent, lost as i64)
    }
}

/// What the link to the peer is like, forgotten when the path changes.
struct Path {
    /// Round trips in seconds: smoothed, fast, and the minima of this window
    /// and the one before.
    rtt: f64,
    fast_rtt: f64,
    /// The shortest of this round trip and of the one before: a queue that
    /// stands raises even that, jitter and our own short bursts do not.
    standing: [f64; 2],
    standing_since: Option<Instant>,
    min_rtt: [f64; 2],
    min_since: Option<Instant>,
    /// The queue is longer than it should be (with some hysteresis).
    congested: bool,
    loss: f64,
    burst: f64,
    guard: Guard,
    fate: Fate,
    /// A repair has got through on this path.
    repairs_arrive: bool,
    /// A long `FlowIp` has got through on this path, and since when and how
    /// many were sent without one known to have.
    long_arrives: bool,
    long_unknown: Option<(Instant, u32)>,
    /// The last judgement was against them.
    repairs_doubted: bool,
    /// Repairs do not get through: none before this, and how long the next
    /// time is.
    blocked: Option<Instant>,
    block_for: Duration,
    /// The latest round-trip sample.
    latest_rtt: f64,
    /// How often a queue was taken for the path.
    #[cfg(test)]
    longer: u32,
}

impl Path {
    fn new() -> Path {
        Path {
            rtt: FIRST_RTT,
            fast_rtt: 0.0,
            standing: [f64::INFINITY; 2],
            standing_since: None,
            min_rtt: [f64::INFINITY; 2],
            min_since: None,
            congested: false,
            loss: 0.0,
            burst: 2.0,
            guard: Guard::new(),
            fate: Fate::default(),
            repairs_arrive: false,
            long_arrives: false,
            long_unknown: None,
            repairs_doubted: false,
            blocked: None,
            block_for: BLOCK_FOR.0,
            latest_rtt: FIRST_RTT,
            #[cfg(test)]
            longer: 0,
        }
    }

    fn sample_rtt(&mut self, now: Instant, rtt: f64) {
        self.latest_rtt = rtt;
        // the first sample is all there is to go by
        let weight = if self.min_since.is_none() { 1.0 } else { 0.125 };
        self.rtt += (rtt - self.rtt) * weight;
        self.fast_rtt = match self.min_since {
            None => rtt,
            Some(_) => self.fast_rtt + (rtt - self.fast_rtt) * 0.3,
        };
        let turn = Duration::from_secs_f64(self.rtt).max(MIN_TURN);
        if self
            .standing_since
            .is_none_or(|t| now.saturating_duration_since(t) > turn)
        {
            self.standing = [rtt, self.standing[0]];
            self.standing_since = Some(now);
        }
        self.standing[0] = self.standing[0].min(rtt);
        if self
            .min_since
            .is_none_or(|t| now.saturating_duration_since(t) > MIN_RTT_WINDOW)
        {
            self.min_rtt = [rtt, self.min_rtt[0]];
            self.min_since = Some(now);
        }
        self.min_rtt[0] = self.min_rtt[0].min(rtt);
    }

    /// The path is this long: not a queue, but its own.
    fn got_longer(&mut self, rtt: Duration) {
        self.min_rtt = [rtt.as_secs_f64(); 2];
        self.congested = false;
        #[cfg(test)]
        {
            self.longer += 1;
        }
    }

    /// Does a queue above its threshold `T` stand? Also keeps `congested`.
    fn queue(&mut self) -> bool {
        if self.min_since.is_none() {
            return false;
        }
        let min = self.min_rtt[0].min(self.min_rtt[1]);
        let delay = self.standing[0].min(self.standing[1]) - min;
        let threshold = (min / 2.0).clamp(0.015, 0.15);
        if delay > threshold {
            self.congested = true;
        } else if delay < threshold * 0.7 {
            self.congested = false;
        }
        delay > threshold
    }
}

/// Counts for the status.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TxStats {
    /// Protected packets and their bytes, repairs and theirs.
    pub packets: u64,
    pub packet_bytes: u64,
    pub repairs: u64,
    pub repair_bytes: u64,
    /// Bytes of all packets, protected or not, `Ip` too.
    pub all_bytes: u64,
    /// Packets that went unrepaired because repair was held off then: a
    /// queue, repairs that do not get through, or no report yet.
    pub held_off: u64,
    /// Sessions that packets have gone on. What is under way when one takes
    /// over from another cannot be repaired.
    pub sessions: u64,
}

/// What goes to one peer.
pub struct Tx {
    /// The buffers of all peers are full: see [`may_take`].
    pub full: bool,
    session: Option<u32>,
    /// The peer has sent a report on this session: it knows the messages.
    reported: bool,
    ring: Option<Box<[Option<Sent>]>>,
    /// The counter after the last one sent.
    next: u64,
    /// The last time a packet went, for [`Tx::expire`].
    used: Option<Instant>,
    fseq: [u16; 256],
    flows: Option<Box<[Flow; 256]>>,
    path: Path,
    /// The last report, and the last one the loss was taken from.
    last: Option<Counts>,
    loss_from: Option<Counts>,
    /// The counter after the newest packet that went as `Ip`.
    plain_to: u64,
    /// Losses counted that turned out to be packets on their way, to be taken
    /// off what comes next.
    owed: i64,
    /// Protected packets a second.
    rate: f64,
    rate_since: Option<Instant>,
    rate_count: u32,
    /// Repairs owed; protected packets since the last repair sent unasked.
    credit: f64,
    uncovered: usize,
    tail_at: Option<Instant>,
    /// Allowance of repairs after bursts, and when it was last filled.
    tail_credit: f64,
    tail_filled: Option<Instant>,
    since_report: usize,
    /// What is left of the repairs that may be asked for beyond that, and
    /// since when.
    spare: usize,
    spare_since: Option<Instant>,
    /// Repairs owed to the wire, each as the counters it combines. They are
    /// made when taken, so that no call costs more than one of them.
    pending: VecDeque<Vec<u64>>,
    /// When to go on with them.
    resume_at: Option<Instant>,
    seed: u16,
    stats: TxStats,
}

impl Default for Tx {
    fn default() -> Tx {
        Tx::new()
    }
}

impl Tx {
    pub fn new() -> Tx {
        Tx {
            full: false,
            session: None,
            reported: false,
            ring: None,
            next: 0,
            used: None,
            fseq: [0; 256],
            flows: None,
            path: Path::new(),
            last: None,
            loss_from: None,
            plain_to: 0,
            owed: 0,
            rate: 100.0,
            rate_since: None,
            rate_count: 0,
            credit: 0.0,
            uncovered: 0,
            tail_at: None,
            tail_credit: 6.0,
            tail_filled: None,
            since_report: 0,
            spare: 0,
            spare_since: None,
            pending: VecDeque::new(),
            resume_at: None,
            seed: 0,
            stats: TxStats::default(),
        }
    }

    /// Packets go as `FlowIp` and are repaired.
    pub fn repairing(&self) -> bool {
        self.reported && self.open()
    }

    fn open(&self) -> bool {
        self.path.guard.open() && !self.blocked()
    }

    /// Repairs do not get through on this path, for now.
    pub fn blocked(&self) -> bool {
        self.path.blocked.is_some()
    }

    /// The smoothed round-trip time.
    pub fn rtt(&self) -> Duration {
        Duration::from_secs_f64(self.path.rtt)
    }

    /// The share of datagrams lost on the way, dropouts excluded.
    pub fn loss(&self) -> f64 {
        self.path.loss
    }

    pub fn stats(&self) -> TxStats {
        self.stats
    }

    /// The session the packets go on.
    pub fn session(&self) -> Option<u32> {
        self.session
    }

    /// The path to the peer is another one: what was measured is void.
    pub fn path_changed(&mut self) {
        self.path = Path::new();
        self.stop();
    }

    /// Nothing more to send of what is waiting, or unasked.
    pub fn stop(&mut self) {
        self.pending.clear();
        self.resume_at = None;
        self.tail_at = None;
        self.credit = 0.0;
        self.uncovered = 0;
    }

    fn use_session(&mut self, session: u32) {
        if self.session == Some(session) {
            return;
        }
        self.session = Some(session);
        self.stats.sessions += 1;
        self.reported = false;
        self.ring = None;
        self.next = 0;
        self.plain_to = 0;
        self.last = None;
        self.loss_from = None;
        self.owed = 0;
        self.path.guard.new_counters();
        self.path.fate = Fate::default();
        self.stop();
    }

    /// Note that the datagram with `counter` goes now; its place in the ring.
    fn record(&mut self, now: Instant, counter: u64) -> Option<&mut Sent> {
        self.next = self.next.max(counter.saturating_add(1));
        let ring = self.ring.as_mut()?;
        let slot = &mut ring[(counter % RING as u64) as usize];
        let mut symbol = slot.take().map(|s| s.symbol).unwrap_or_default();
        symbol.clear();
        Some(slot.insert(Sent {
            counter,
            at: now,
            asked: None,
            symbol,
            repair: false,
            long: false,
        }))
    }

    fn sent_at(&self, counter: u64) -> Option<&Sent> {
        self.ring.as_ref()?[(counter % RING as u64) as usize]
            .as_ref()
            .filter(|s| s.counter == counter)
    }

    /// A datagram that carries no IP packet goes on `session`.
    pub fn sent(&mut self, now: Instant, session: u32, counter: u64) {
        if self.session == Some(session) {
            self.record(now, counter);
        }
    }

    /// The message that carries `packet` in the datagram with `counter`.
    pub fn wrap(&mut self, now: Instant, session: u32, counter: u64, packet: Vec<u8>) -> Message {
        self.use_session(session);
        self.used = Some(now);
        if self.ring.is_none() {
            self.ring = Some(std::iter::repeat_with(|| None).take(RING).collect());
        }
        self.record(now, counter);
        self.stats.all_bytes += packet.len() as u64;
        let long = FLOW_IP_HEADER_LEN + packet.len() > 1 + MTU as usize;
        if long && self.repairing() && self.long_vanish(now) {
            self.block(now);
        }
        if !self.repairing() {
            self.stats.held_off += 1;
            self.plain_to = counter + 1;
            return Message::Ip(packet);
        }
        // too long for the relayed path as a FlowIp: only with an MTU that
        // was raised by hand
        if packet.len() > MAX_FLOW_PACKET {
            self.plain_to = counter + 1;
            return Message::Ip(packet);
        }
        if long {
            let unknown = self.path.long_unknown.get_or_insert((now, 0));
            if now.saturating_duration_since(unknown.0) >= LONG_STALE {
                *unknown = (now, 0);
            }
            unknown.1 += 1;
            if let Some(s) = self.slot_mut(counter) {
                s.long = true;
            }
        }
        let (mut flow, udp) = match classify(&packet) {
            Class::Protected { flow, udp } if packet.len() <= MAX_REPAIRED_PACKET => (flow, udp),
            _ => {
                return Message::FlowIp {
                    flow: 0,
                    fseq: 0,
                    packet,
                }
            }
        };
        if udp && flow != 0 && !self.bulk(now, flow, packet.len()) {
            flow = 0;
        }
        let full = self.full;
        if self
            .slot_mut(counter)
            .is_some_and(|s| !may_take(full, &s.symbol, packet.len()))
        {
            return Message::FlowIp {
                flow: 0,
                fseq: 0,
                packet,
            };
        }
        let mut fseq = 0;
        if flow != 0 {
            fseq = self.fseq[usize::from(flow)];
            self.fseq[usize::from(flow)] = fseq.wrapping_add(1);
        }
        self.stats.packets += 1;
        self.stats.packet_bytes += packet.len() as u64;
        if let Some(s) = self.slot_mut(counter) {
            put_symbol(&mut s.symbol, flow, fseq, &packet);
        }
        self.after_protected(now);
        Message::FlowIp { flow, fseq, packet }
    }

    /// The place of the datagram recorded last with `counter`.
    fn slot_mut(&mut self, counter: u64) -> Option<&mut Sent> {
        self.ring.as_mut()?[(counter % RING as u64) as usize].as_mut()
    }

    /// Have long packets been vanishing for so long that the path does not
    /// take them?
    fn long_vanish(&self, now: Instant) -> bool {
        let Some((since, n)) = self.path.long_unknown else {
            return false;
        };
        let age = now.saturating_duration_since(since);
        let after = if self.path.long_arrives {
            LONG_LOST_AFTER.1
        } else {
            LONG_LOST_AFTER.0.max(self.rtt() * 4)
        };
        n >= LONG_LOST && age >= after && age < LONG_STALE
    }

    /// Note which long packets the report is the first to tell of.
    fn long_arrived(&mut self, r: &Report) {
        let from = self.last.map_or(0, |l| l.highest + 1);
        let arrived = (from.max(r.highest.saturating_sub(RING as u64 - 1))..=r.highest).any(|c| {
            // Below `missing`, one that was lost counts as done for a receiver
            // whose first datagram came after it (which the first report
            // covers), or that an `Ip` told to give up on it.
            let passed = self.last.is_some() && c >= self.plain_to;
            self.sent_at(c).is_some_and(|s| s.long)
                && (c == r.highest || has(r, c) && (c >= r.missing || passed))
        });
        if arrived {
            self.path.long_arrives = true;
            self.path.long_unknown = None;
        }
    }

    /// Longer datagrams do not get through: none for a while, and longer each
    /// time.
    fn block(&mut self, now: Instant) {
        self.path.blocked = Some(now + self.path.block_for);
        self.path.block_for = (self.path.block_for * 2).min(BLOCK_FOR.1);
        self.path.long_unknown = None;
        self.path.repairs_doubted = false;
        self.stop();
    }

    /// Count a packet of the UDP flow; is the flow bulk?
    fn bulk(&mut self, now: Instant, flow: u8, len: usize) -> bool {
        let flows = self
            .flows
            .get_or_insert_with(|| Box::new([Flow::default(); 256]));
        let f = &mut flows[usize::from(flow)];
        let since = *f.since.get_or_insert(now);
        let age = now.saturating_duration_since(since);
        if age >= BULK_WINDOW {
            let enough = f64::from(f.packets) >= f64::from(BULK_PACKETS_PER_S) * age.as_secs_f64();
            f.bulk = enough && 2 * f.long > f.packets;
            (f.since, f.packets, f.long) = (Some(now), 0, 0);
        }
        f.packets += 1;
        f.long += u32::from(len > BULK_LEN);
        f.bulk
    }

    /// Repairs per protected packet that the loss asks for.
    fn repair_rate(&self) -> f64 {
        let p = self.path.loss;
        if p < MIN_LOSS || !self.repairing() {
            return 0.0;
        }
        // a burst has to be repaired within a quarter of the round trip
        let burst = self.path.burst / (self.rate.max(20.0) * self.path.rtt / 4.0);
        (p * 1.1 + burst).min(2.0 * p + 0.01)
    }

    fn after_protected(&mut self, now: Instant) {
        self.rate_count += 1;
        let since = *self.rate_since.get_or_insert(now);
        let dt = now.saturating_duration_since(since);
        if dt >= Duration::from_millis(40) {
            let mut r = f64::from(self.rate_count) / dt.as_secs_f64();
            if dt > Duration::from_millis(400) {
                r = r.max(self.rate * 0.5);
            }
            self.rate += (r - self.rate) * 0.4;
            self.rate_since = Some(now);
            self.rate_count = 0;
        }
        self.since_report += 1;
        self.uncovered += 1;
        let r = self.repair_rate();
        self.credit += r;
        if self.credit >= 1.0 {
            self.credit -= 1.0;
            let n = (3.0 * self.path.burst / r.max(0.005)) as usize;
            self.repair_last(n.clamp(24, MAX_SPAN));
            self.uncovered = 0;
        }
        // the end of a burst has nothing after it to repair it
        self.tail_at = (self.path.loss >= MIN_LOSS).then(|| {
            let wait = (self.path.rtt / 20.0).clamp(0.004, 0.012);
            now + Duration::from_secs_f64(wait)
        });
    }

    /// When [`Tx::poll`] wants to run.
    pub fn deadline(&self) -> Option<Instant> {
        self.tail_at.into_iter().chain(self.resume_at).min()
    }

    /// A burst has been sent: what is left waits a moment.
    pub fn pace(&mut self, now: Instant) {
        self.resume_at = (!self.pending.is_empty()).then(|| now + BURST_GAP);
    }

    pub fn poll(&mut self, now: Instant) {
        if self.resume_at.is_some_and(|t| t <= now) {
            self.resume_at = None;
        }
        if self.tail_at.is_none_or(|t| t > now) {
            return;
        }
        self.tail_at = None;
        if self.uncovered == 0 {
            return;
        }
        // at most 12 a second, plus 2 % of what was sent
        let filled = self.tail_filled.replace(now).unwrap_or(now);
        let idle = now.saturating_duration_since(filled).as_secs_f64();
        self.tail_credit = (self.tail_credit + idle * 12.0 + self.uncovered as f64 * 0.02).min(6.0);
        let p = self.path.loss;
        if p >= MIN_LOSS && self.tail_credit >= 1.0 && self.repairing() {
            let n = if p > 0.01 && self.tail_credit >= 2.0 {
                2
            } else {
                1
            };
            self.tail_credit -= f64::from(n);
            for _ in 0..n {
                self.repair_last((self.uncovered + 8).min(MAX_SPAN));
            }
            self.credit = 0.0;
        }
        self.uncovered = 0;
    }

    /// A repair over the last `n` protected packets, as far back as a span
    /// reaches.
    fn repair_last(&mut self, n: usize) {
        let newest = self.next.saturating_sub(1);
        let mut members: Vec<u64> = (0..=newest.min(MAX_SPAN as u64 - 1))
            .map(|back| newest - back)
            .filter(|c| self.sent_at(*c).is_some_and(|s| !s.symbol.is_empty()))
            .take(n)
            .collect();
        members.reverse();
        if !members.is_empty() {
            self.pending.push_back(members);
        }
    }

    /// The repair over the packets with these counters, ascending and no
    /// further apart than a span.
    fn encode(&mut self, members: &[u64]) -> Option<Message> {
        let (&first, &last) = (members.first()?, members.last()?);
        let mut set = Set::new((last - first) as usize + 1)?;
        self.seed = self.seed.wrapping_add(1);
        let mut sum = gf256::Sum::default();
        for &c in members {
            let Some(s) = self.sent_at(c) else {
                continue;
            };
            set.insert((c - first) as usize);
            sum.add(&s.symbol, coefficient(self.seed, c));
        }
        let mut symbol = Vec::new();
        sum.add_to(&mut symbol);
        if symbol.is_empty() {
            return None;
        }
        let hold = hold_for(self.rtt());
        Some(Message::Repair {
            base: first as u32,
            set,
            seed: self.seed,
            hold_ms: hold.as_millis() as u16,
            symbol,
        })
    }

    /// The next repair to send on `session`, in the datagram with `counter`.
    pub fn take_repair(&mut self, now: Instant, session: u32, counter: u64) -> Option<Message> {
        if self.session != Some(session) {
            return None;
        }
        let repair = loop {
            let members = self.pending.pop_front()?;
            if let Some(repair) = self.encode(&members) {
                break repair;
            }
        };
        if let Some(s) = self.record(now, counter) {
            s.repair = true;
        }
        self.stats.repairs += 1;
        if let Message::Repair { symbol, .. } = &repair {
            self.stats.repair_bytes += symbol.len() as u64;
        }
        Some(repair)
    }

    /// A report of what arrived of `session`.
    pub fn on_report(&mut self, now: Instant, session: u32, r: &Report) {
        // The first report to an end that kept nothing for the peer yet (one
        // that waits to be asked): the peer repairs, on this session, from the
        // next packet on. Waiting for another report would leave the start of
        // a download unrepaired for a good while longer.
        if self.session.is_none() {
            self.use_session(session);
            self.next = r.highest.saturating_add(1);
        }
        // of a session we are not sending on, or of counters we never sent
        if self.session != Some(session) || r.highest >= self.next {
            return;
        }
        self.reported = true;
        if self.last.is_some_and(|l| r.highest < l.highest) {
            return;
        }
        if let Some(s) = self.sent_at(r.highest) {
            let age = Duration::from_millis(u64::from(r.age_ms));
            let rtt = now.saturating_duration_since(s.at).saturating_sub(age);
            if !rtt.is_zero() && rtt < Duration::from_secs(20) {
                self.path.sample_rtt(now, rtt.as_secs_f64());
            }
        }
        self.long_arrived(r);
        let queue = self.path.queue();
        let counts = Counts {
            highest: r.highest,
            received: r.received,
            silent: r.silent,
        };
        let (sent, lost) = counts.since(self.last.unwrap_or(counts));
        self.last = Some(counts);
        self.measure_loss(counts);
        self.judge(now, r);
        let open = self.open();
        if open {
            self.measure_bursts(r);
        }
        let sample = Sample {
            rtt: self.rtt(),
            queue,
            congested: self.path.congested,
            fast_rtt: Duration::from_secs_f64(self.path.fast_rtt),
            latest_rtt: Duration::from_secs_f64(self.path.latest_rtt),
            burst: self.path.burst,
            highest: r.highest,
            sent,
            lost,
            accounted: r.received.saturating_add(r.silent),
            next: self.next,
        };
        if let Some(rtt) = self.path.guard.report(now, &sample) {
            self.path.got_longer(rtt);
        }
        if !self.open() {
            self.stop();
        } else if open {
            // (what went while it was closed cannot be repaired)
            self.ask(now, r);
        }
        self.since_report = 0;
    }

    /// Repairs that are lost far more often than packets are too long for
    /// the path (or come in bursts that a queue drops): then they only do
    /// harm, and sending more for the losses they make does more.
    fn judge(&mut self, now: Instant, r: &Report) {
        if self.path.blocked.is_some_and(|t| now >= t) {
            self.path.blocked = None;
        }
        let mut fate = self.path.fate;
        // the newest may still be on their way
        let to = r
            .highest
            .saturating_sub(NEWEST)
            .min(r.missing.saturating_add(REPORTED));
        for c in fate.from.max(to.saturating_sub(RING as u64))..to {
            let Some(s) = self.sent_at(c) else { continue };
            let of = if s.repair {
                &mut fate.repairs
            } else if !s.symbol.is_empty() {
                &mut fate.packets
            } else {
                continue;
            };
            of[0] += 1;
            of[1] += u32::from(!has(r, c));
        }
        fate.from = fate.from.max(to);
        let ([repairs, lost_repairs], [packets, lost_packets]) = (fate.repairs, fate.packets);
        // (a few in a row can all be lost to an outage, so this says something
        // only on a path that has delivered none yet)
        self.path.repairs_arrive |= lost_repairs < repairs;
        let none_arrived = !self.path.repairs_arrive && repairs >= JUDGED_ALL_LOST;
        if (repairs >= JUDGED || none_arrived) && packets >= JUDGED {
            let shares = (
                f64::from(lost_repairs) / f64::from(repairs),
                f64::from(lost_packets) / f64::from(packets),
            );
            let bad = shares.0 > 0.4 && shares.0 > 2.0 * shares.1;
            // an outage can make one judgement look like that; a path that is
            // too narrow makes every one
            if bad && (none_arrived || self.path.repairs_doubted) {
                self.block(now);
                // those losses were not the link's
                self.path.loss = self.path.loss.min(shares.1);
            } else {
                self.path.repairs_doubted = bad;
            }
            fate = Fate {
                from: fate.from,
                ..Fate::default()
            };
        }
        self.path.fate = fate;
    }

    fn measure_loss(&mut self, counts: Counts) {
        let Some(from) = self.loss_from else {
            self.loss_from = Some(counts);
            return;
        };
        let (sent, lost) = counts.since(from);
        if sent < 32 {
            return;
        }
        self.loss_from = Some(counts);
        // losses of a full queue are not the link's
        if !self.path.guard.open() && self.path.congested {
            return;
        }
        // fewer than none: late ones of the window before, which counted them
        // as lost
        let lost = lost.saturating_add(self.owed);
        self.owed = lost.min(0);
        let sample = (lost as f64 / sent as f64).clamp(0.0, 0.3);
        let weight = (sent as f64 / 600.0).min(0.25);
        self.path.loss += (sample - self.path.loss) * weight;
    }

    fn measure_bursts(&mut self, r: &Report) {
        let (mut runs, mut missing, mut before) = (0u32, 0u32, false);
        for c in r.missing..=r.highest.min(r.missing.saturating_add(REPORTED)) {
            let lost = !has(r, c);
            missing += u32::from(lost);
            runs += u32::from(lost && !before);
            before = lost;
        }
        if runs > 0 {
            let mean = f64::from(missing) / f64::from(runs);
            self.path.burst = (self.path.burst + (mean - self.path.burst) * 0.05).clamp(1.0, 12.0);
        }
    }

    /// Repairs for what the report shows missing, in groups, but no more
    /// than the flow itself sent since the last report: a long dropout is not
    /// answered with a flood.
    fn ask(&mut self, now: Instant, r: &Report) {
        let rtt = self.rtt();
        // (on a short path the repair may not have arrived by then)
        let again = rtt.mul_f64(1.1).max(ASK_AGAIN);
        let lost: Vec<u64> = (r.missing..=r.highest.min(r.missing.saturating_add(REPORTED)))
            .filter(|&c| !has(r, c))
            .filter(|&c| {
                self.sent_at(c).is_some_and(|s| {
                    !s.symbol.is_empty()
                        && (r.highest - c >= NEWEST || now.saturating_duration_since(s.at) >= rtt)
                        && s.asked
                            .is_none_or(|t| now.saturating_duration_since(t) >= again)
                })
            })
            .collect();
        let p = self.path.loss;
        // of n lost ones, the repairs to send, some of which are lost too
        let needed = |n: usize| {
            let need = n + (2.0 * p * n as f64).ceil() as usize;
            if p > 0.005 {
                need.max(2)
            } else {
                need
            }
        };
        // a few however little was sent, but not with every report
        if self
            .spare_since
            .is_none_or(|t| now.saturating_duration_since(t) >= SPARE_EVERY)
        {
            self.spare = SPARE;
            self.spare_since = Some(now);
        }
        let mut budget = self.since_report.max(self.spare);
        let mut rest = &lost[..];
        while !rest.is_empty() {
            let mut n = rest
                .iter()
                .take(GROUP)
                .take_while(|c| *c - rest[0] < MAX_SPAN as u64)
                .count();
            while n > 0 && needed(n) > budget {
                n -= 1;
            }
            if n == 0 {
                break;
            }
            let (group, others) = rest.split_at(n);
            self.pending
                .extend(std::iter::repeat_with(|| group.to_vec()).take(needed(n)));
            for &c in group {
                if let Some(Some(s)) = self
                    .ring
                    .as_mut()
                    .map(|r| &mut r[(c % RING as u64) as usize])
                {
                    s.asked = Some(now);
                }
            }
            budget -= needed(n);
            self.spare = self.spare.saturating_sub(needed(n));
            rest = others;
        }
    }

    /// Is what was sent being kept?
    pub fn has_buffers(&self) -> bool {
        self.ring.is_some()
    }

    /// Bytes of the buffers.
    pub fn memory(&self) -> usize {
        self.ring.as_ref().map_or(0, |r| {
            let symbols = r.iter().flatten().map(|s| s.symbol.capacity());
            r.len() * std::mem::size_of::<Option<Sent>>() + symbols.sum::<usize>()
        })
    }

    /// Free the buffers if no packet went for a while, and what the packets
    /// took if nothing has been repaired for one.
    pub fn expire(&mut self, now: Instant) {
        let closed = self.path.guard.closed_since();
        if closed.is_some_and(|t| now.saturating_duration_since(t) >= IDLE) {
            for s in self.ring.iter_mut().flatten().flatten() {
                s.symbol = Vec::new();
            }
        }
        if self
            .used
            .is_some_and(|t| now.saturating_duration_since(t) >= IDLE)
        {
            self.used = None;
            self.ring = None;
            self.flows = None;
            self.stop();
        }
    }
}

/// Does the report say `counter` (from `missing` on) arrived?
fn has(r: &Report, counter: u64) -> bool {
    if counter > r.highest {
        return false;
    }
    match counter.checked_sub(r.missing) {
        None => true,
        Some(0) => false,
        Some(after) => {
            let i = (after - 1) as usize;
            r.bitmap.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0)
        }
    }
}

// ----- receiver -----

/// A message that is not taken up: its packet, if it has one, is handed over.
fn as_it_comes(msg: Message, out: &mut Vec<Vec<u8>>) -> Option<Message> {
    match msg {
        Message::Ip(p) | Message::FlowIp { packet: p, .. } => {
            out.push(p);
            None
        }
        Message::Repair { .. } => None,
        other => Some(other),
    }
}

/// A counter of the session.
#[derive(Clone, Default)]
struct Slot {
    counter: u64,
    used: bool,
    arrived: bool,
    /// When it was found missing, on the hold's clock.
    since: Duration,
    /// Of a `FlowIp` that arrived or was restored; else empty.
    symbol: Vec<u8>,
}

/// The order of one flow.
#[derive(Default)]
struct Order {
    /// The next sequence number, with the wraps counted; `None` until one is
    /// seen.
    next: Option<u64>,
    held: BTreeMap<u64, Vec<u8>>,
    /// Sequence numbers of the held in the order they came, with the time
    /// on the hold's clock and on the wall's.
    since: VecDeque<(u64, Duration, Instant)>,
}

impl Order {
    /// Hand over what follows without a gap.
    fn drain(&mut self, bytes: &mut usize, out: &mut Vec<Vec<u8>>) {
        while let Some(e) = self.held.first_entry() {
            if Some(*e.key()) != self.next {
                break;
            }
            let packet = e.remove();
            *bytes -= packet.len() + HELD_COST;
            self.next = self.next.map(|n| n + 1);
            out.push(packet);
        }
    }

    /// Give up on the first gap.
    fn skip(&mut self, bytes: &mut usize, out: &mut Vec<Vec<u8>>) {
        if let Some(first) = self.held.keys().next() {
            self.next = Some(*first);
            self.drain(bytes, out);
        }
    }

    /// When the longest held packet came.
    fn oldest(&mut self) -> Option<(Duration, Instant)> {
        while let Some(&(seq, clock, at)) = self.since.front() {
            if self.held.contains_key(&seq) {
                return Some((clock, at));
            }
            self.since.pop_front();
        }
        None
    }
}

/// A moment on both of the receiver's clocks: the hold's, which stands still
/// while nothing arrives, and the wall's.
#[derive(Clone, Copy)]
struct Moment {
    clock: Duration,
    wall: Instant,
}

/// What the receiver keeps while data arrives.
struct Buffers {
    ring: Vec<Slot>,
    /// No counter below this is waited for.
    floor: u64,
    flows: BTreeMap<u8, Order>,
    held_bytes: usize,
    solver: Solver,
}

impl Buffers {
    fn new(floor: u64) -> Buffers {
        Buffers {
            ring: vec![Slot::default(); RING],
            floor,
            flows: BTreeMap::new(),
            held_bytes: 0,
            solver: Solver::default(),
        }
    }

    fn slot(&mut self, counter: u64) -> &mut Slot {
        &mut self.ring[(counter % RING as u64) as usize]
    }

    /// Start the slot of `counter` anew.
    fn open(&mut self, counter: u64, since: Duration) {
        let s = self.slot(counter);
        s.counter = counter;
        s.used = true;
        s.arrived = false;
        s.since = since;
        s.symbol.clear();
    }

    /// Hand `packet` over, or hold it until those before it are here.
    fn give(&mut self, flow: u8, fseq: u16, packet: Vec<u8>, now: Moment, out: &mut Vec<Vec<u8>>) {
        if flow == 0 {
            out.push(packet);
            return;
        }
        let cost = packet.len() + HELD_COST;
        while self.held_bytes + cost > HELD_BYTES {
            let Some(o) = self.flows.values_mut().max_by_key(|o| o.held.len()) else {
                break;
            };
            o.skip(&mut self.held_bytes, out);
        }
        let o = self.flows.entry(flow).or_default();
        // far from 0, so that an earlier one still has a number
        let next = *o.next.get_or_insert((1 << 32) + u64::from(fseq));
        let ahead = i64::from(fseq.wrapping_sub(next as u16) as i16);
        let seq = next.saturating_add_signed(ahead);
        if ahead == 0 {
            o.next = Some(next + 1);
            out.push(packet);
            o.drain(&mut self.held_bytes, out);
            return;
        }
        // late, or a number that is held already: nothing to wait for
        if ahead < 0 || o.held.contains_key(&seq) {
            out.push(packet);
            return;
        }
        if o.held.len() >= HELD_PER_FLOW {
            o.skip(&mut self.held_bytes, out);
            return self.give(flow, fseq, packet, now, out);
        }
        self.held_bytes += cost;
        o.held.insert(seq, packet);
        o.since.push_back((seq, now.clock, now.wall));
    }

    /// Take the restored symbols: returns how many were good.
    fn restored(&mut self, solved: Vec<Solved>, now: Moment, out: &mut Vec<Vec<u8>>) -> u64 {
        let mut n = 0;
        for (counter, mut symbol) in solved {
            let s = self.slot(counter);
            if !s.used || s.counter != counter || s.arrived || symbol.len() < SYMBOL_HEADER_LEN {
                continue;
            }
            let len = usize::from(u16::from_be_bytes([symbol[0], symbol[1]]));
            if len == 0 || SYMBOL_HEADER_LEN + len > symbol.len() {
                continue;
            }
            let (flow, fseq) = (symbol[2], u16::from_be_bytes([symbol[3], symbol[4]]));
            symbol.truncate(SYMBOL_HEADER_LEN + len);
            s.arrived = true;
            let packet = symbol[SYMBOL_HEADER_LEN..].to_vec();
            s.symbol = symbol;
            n += 1;
            self.give(flow, fseq, packet, now, out);
        }
        n
    }

    /// Skip the gaps that have been waited on for `hold`.
    fn expire(&mut self, now: Moment, hold: Duration, highest: u64, out: &mut Vec<Vec<u8>>) {
        for o in self.flows.values_mut() {
            while o.oldest().is_some_and(|(clock, wall)| {
                now.clock.saturating_sub(clock) > hold
                    || now.wall.saturating_duration_since(wall) >= hold + HOLD_GRACE
            }) {
                o.skip(&mut self.held_bytes, out);
            }
        }
        let mut floor = self.floor.max(highest.saturating_sub(RING as u64 / 2 - 1));
        while floor <= highest {
            let s = self.slot(floor);
            if s.used
                && s.counter == floor
                && !s.arrived
                && now.clock.saturating_sub(s.since) <= hold
            {
                break;
            }
            floor += 1;
        }
        if floor != self.floor {
            self.floor = floor;
            self.solver.forget(floor);
        }
    }

    /// Nothing more will be repaired: hand over all that is held, in order,
    /// and forget what is missing.
    fn flush(&mut self, floor: u64, out: &mut Vec<Vec<u8>>) {
        for o in self.flows.values_mut() {
            while !o.held.is_empty() {
                o.skip(&mut self.held_bytes, out);
            }
        }
        self.flows.clear();
        self.floor = self.floor.max(floor);
        self.solver.forget(self.floor);
    }

    fn holding(&self) -> bool {
        self.held_bytes > 0
    }
}

/// Counts for the status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxStats {
    /// Datagrams of the session that arrived, and that were lost on the way.
    pub arrived: u64,
    pub lost: u64,
    /// Packets restored.
    pub restored: u64,
    /// How often the order of the flows was forgotten as an `Ip` said the
    /// sender had stopped repairing: what arrives first of a flow after that
    /// is taken for its start, and one sent before it may still come.
    pub restarts: u64,
    /// Bytes of packets and of repairs that arrived as `FlowIp` and `Repair`.
    pub packet_bytes: u64,
    pub repair_bytes: u64,
    /// Bytes of all packets, `Ip` too.
    pub all_bytes: u64,
}

/// What comes from one peer.
pub struct Rx {
    /// No room for buffers: what has none is handed over as it comes.
    pub full: bool,
    session: Option<u32>,
    /// The last coded data.
    coded_at: Option<Instant>,
    /// The session before: its stragglers are only handed over. So many in a
    /// row are none.
    previous: Option<u32>,
    stragglers: u8,
    /// Counts of the session, for the reports; kept when the buffers go.
    highest: Option<u64>,
    highest_at: Option<Instant>,
    received: u64,
    silent: u64,
    last_arrival: Option<Instant>,
    /// The hold's clock: it stands still while nothing arrives.
    clock: Duration,
    hold: Duration,
    /// A repair has said how long `hold` is.
    told: bool,
    /// The newest counter of a `FlowIp` or `Repair`, and of the `Ip` that
    /// ended repairing.
    coded: Option<u64>,
    flushed: Option<u64>,
    buffers: Option<Box<Buffers>>,
    data_at: Option<Instant>,
    /// Data since the last report, and since when.
    unreported: u32,
    unreported_since: Option<Instant>,
    gap_at: Option<Instant>,
    /// The last data was coded: reports come often.
    fast: bool,
    reported_at: Option<Instant>,
    /// The peer has used the new messages at some time.
    speaks: bool,
    /// Nothing is reported until the peer has used them on a session in use,
    /// and the two it last did, the newer first.
    waits: bool,
    asked_on: [Option<u32>; 2],
    /// The session we send on, which need not be the one we receive on (two
    /// made at once).
    sends_on: Option<u32>,
    reports: u32,
    /// Reports made since the last data, because something was still missing.
    repeats: u8,
    first_report: Option<Instant>,
    /// Reports over all sessions, and when the first of them went.
    reports_ever: (u32, Option<Instant>),
    stats: RxStats,
}

impl Default for Rx {
    fn default() -> Rx {
        Rx::new()
    }
}

impl Rx {
    pub fn new() -> Rx {
        Rx {
            full: false,
            coded_at: None,
            session: None,
            previous: None,
            stragglers: 0,
            highest: None,
            highest_at: None,
            received: 0,
            silent: 0,
            last_arrival: None,
            clock: Duration::ZERO,
            hold: FIRST_HOLD,
            told: false,
            coded: None,
            flushed: None,
            buffers: None,
            data_at: None,
            unreported: 0,
            unreported_since: None,
            gap_at: None,
            fast: false,
            reported_at: None,
            speaks: false,
            waits: false,
            asked_on: [None; 2],
            sends_on: None,
            reports: 0,
            repeats: 0,
            first_report: None,
            reports_ever: (0, None),
            stats: RxStats::default(),
        }
    }

    pub fn stats(&self) -> RxStats {
        self.stats
    }

    /// Say nothing unasked: report on a session only once a `Report`, `FlowIp`
    /// or `Repair` of the peer has come on it. (`repair = "auto"`.)
    pub fn wait_to_be_asked(&mut self) {
        self.waits = true;
    }

    /// What we send goes on `session` now.
    pub fn sends_on(&mut self, session: Option<u32>) {
        self.sends_on = session;
    }

    /// Reports have gone to the peer for a while and it has never used a new
    /// message: it is too old to repair, or has it off.
    pub fn unanswered(&self, now: Instant) -> bool {
        let (reports, first) = self.reports_ever;
        !self.speaks
            && reports >= UNANSWERED
            && first.is_some_and(|t| now.saturating_duration_since(t) >= UNANSWERED_FOR)
    }

    /// Does the peer use the new messages at all?
    pub fn speaks(&self) -> bool {
        self.speaks
    }

    /// Is this end repairing with the peer at all: it is `on`, or the peer has
    /// asked at some time. Until then nothing is kept for it.
    pub fn takes_part(&self) -> bool {
        !self.waits || self.asked_on[0].is_some()
    }

    /// The peer has used the new messages on the session being received, or
    /// on the one we send on: that is where its reports about us arrive.
    pub fn asked(&self) -> bool {
        [self.session, self.sends_on]
            .iter()
            .any(|s| s.is_some() && self.asked_on.contains(s))
    }

    fn new_session(&mut self, session: u32, out: &mut Vec<Vec<u8>>) {
        if let Some(b) = &mut self.buffers {
            b.flush(0, out);
        }
        *self = Rx {
            session: Some(session),
            previous: self.session,
            speaks: self.speaks,
            waits: self.waits,
            full: self.full,
            asked_on: self.asked_on,
            sends_on: self.sends_on,
            stats: self.stats,
            reports_ever: self.reports_ever,
            ..Rx::new()
        };
    }

    /// A message of the peer arrived in the datagram with `counter`. `Ip`,
    /// `FlowIp` and `Repair` are taken: the packets to deliver, if any, are
    /// added to `out`. Anything else is given back.
    pub fn receive(
        &mut self,
        now: Instant,
        session: u32,
        counter: u64,
        msg: Message,
        out: &mut Vec<Vec<u8>>,
    ) -> Option<Message> {
        if matches!(msg, Message::Report(_)) {
            self.speaks = true;
        }
        if matches!(
            msg,
            Message::Report(_) | Message::FlowIp { .. } | Message::Repair { .. }
        ) && !self.asked_on.contains(&Some(session))
        {
            self.asked_on = [Some(session), self.asked_on[0]];
        }
        let data = matches!(
            msg,
            Message::Ip(_) | Message::FlowIp { .. } | Message::Repair { .. }
        );
        // no counter is u64::MAX
        let counter = counter.min(u64::MAX - 1);
        if self.session != Some(session) {
            // only data moves us to another session
            // (the peer may go back to the session before, when two were made
            // at once: then nothing comes of the newer one any more)
            let straggler = data && self.previous == Some(session) && {
                self.stragglers += 1;
                self.stragglers < NOT_STRAGGLERS
            };
            if !data || straggler {
                return as_it_comes(msg, out);
            }
            self.new_session(session, out);
        } else if data {
            self.stragglers = 0;
        }
        // none before the peer asks; the message that asks may carry no data
        let needs = self.takes_part() && (data || self.data_at.is_some());
        if needs && self.buffers.is_none() {
            if !self.full {
                self.buffers = Some(Box::new(Buffers::new(counter)));
            } else if data {
                return as_it_comes(msg, out);
            }
        }
        let restored_before = self.account(now, counter);
        if let Message::Ip(p) | Message::FlowIp { packet: p, .. } = &msg {
            self.stats.all_bytes += p.len() as u64;
        }
        if data {
            self.data_at = Some(now);
            self.unreported = self.unreported.saturating_add(1);
            self.unreported_since.get_or_insert(now);
            self.repeats = 0;
        }
        let idle = self
            .data_at
            .is_none_or(|t| now.saturating_duration_since(t) >= NO_PACKET_AFTER);
        let other = self.take(now, counter, restored_before, msg, out);
        if let Some(b) = self.buffers.as_mut().filter(|b| idle && !b.holding()) {
            b.floor = b.floor.max(counter.saturating_add(1));
            b.solver.forget(b.floor);
        }
        if let (Some(b), Some(highest)) = (&mut self.buffers, self.highest) {
            let moment = Moment {
                clock: self.clock,
                wall: now,
            };
            b.expire(moment, self.hold, highest, out);
        }
        other
    }

    /// Bytes of the buffers.
    pub fn memory(&self) -> usize {
        self.buffers.as_ref().map_or(0, |b| {
            let symbols = b.ring.iter().map(|s| s.symbol.capacity());
            b.ring.len() * std::mem::size_of::<Slot>() + symbols.sum::<usize>() + b.held_bytes
        })
    }

    /// Count the datagram; true if its packet was restored already.
    fn account(&mut self, now: Instant, counter: u64) -> bool {
        let silence = self
            .last_arrival
            .replace(now)
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or_default();
        self.clock += silence.min(HOLD_GAP);
        self.received += 1;
        self.stats.arrived += 1;
        if let Some(h) = self.highest {
            if silence > DROPOUT && counter > h.saturating_add(DROPOUT_COUNTERS) {
                self.silent += counter - h - 1;
            }
        }
        if self.highest.is_none_or(|h| counter > h) {
            let first = self.highest.map_or(counter, |h| h + 1);
            if first < counter {
                self.gap_at.get_or_insert(now);
                self.stats.lost += counter - first;
            }
            if let Some(b) = &mut self.buffers {
                let from = first
                    .max(b.floor)
                    .max(counter.saturating_sub(RING as u64 - 1));
                for c in from..=counter {
                    b.open(c, self.clock);
                }
            }
            self.highest = Some(counter);
            self.highest_at = Some(now);
        } else {
            // late, so not lost after all
            self.stats.lost = self.stats.lost.saturating_sub(1);
        }
        let highest = self.highest.unwrap_or(counter);
        let Some(b) = &mut self.buffers else {
            return false;
        };
        if highest - counter >= RING as u64 {
            return false;
        }
        let s = b.slot(counter);
        if !s.used || s.counter != counter {
            b.open(counter, self.clock);
        }
        let s = b.slot(counter);
        let restored = s.arrived && !s.symbol.is_empty();
        s.arrived = true;
        restored
    }

    fn take(
        &mut self,
        wall: Instant,
        counter: u64,
        restored_before: bool,
        msg: Message,
        out: &mut Vec<Vec<u8>>,
    ) -> Option<Message> {
        let moment = Moment {
            clock: self.clock,
            wall,
        };
        let Some(b) = &mut self.buffers else {
            return Some(msg);
        };
        match msg {
            Message::Ip(packet) => {
                // one older than what is coded was only late
                if self.coded.is_none_or(|c| counter > c) {
                    self.stats.restarts += u64::from(!b.flows.is_empty());
                    b.flush(counter + 1, out);
                    self.flushed = self.flushed.max(Some(counter));
                    self.fast = false;
                }
                out.push(packet);
            }
            Message::FlowIp { flow, fseq, packet } => {
                self.speaks = true;
                self.coded = self.coded.max(Some(counter));
                self.coded_at = Some(wall);
                self.fast = true;
                self.stats.packet_bytes += packet.len() as u64;
                if restored_before {
                    return None;
                }
                // sent before repairing ended: its flow is forgotten
                if self.flushed.is_some_and(|f| counter < f) {
                    out.push(packet);
                    return None;
                }
                let mut solved = Vec::new();
                if packet.len() <= MAX_REPAIRED_PACKET {
                    let s = &mut b.ring[(counter % RING as u64) as usize];
                    if s.used
                        && s.counter == counter
                        && may_take(self.full, &s.symbol, packet.len())
                    {
                        put_symbol(&mut s.symbol, flow, fseq, &packet);
                        solved = b.solver.known(counter, &s.symbol);
                    }
                }
                b.give(flow, fseq, packet, moment, out);
                self.stats.restored += b.restored(solved, moment, out);
            }
            Message::Repair {
                base,
                set,
                seed,
                hold_ms,
                symbol,
            } => {
                self.speaks = true;
                self.coded = self.coded.max(Some(counter));
                self.fast = true;
                self.stats.repair_bytes += symbol.len() as u64;
                self.told = true;
                self.hold = Duration::from_millis(u64::from(hold_ms)).min(MAX_HOLD);
                // the counter nearest below the repair's own with those bits
                let back = (counter as u32).wrapping_sub(base);
                if (back as usize) < set.span() || back as usize >= RING {
                    return None;
                }
                let first = counter.checked_sub(u64::from(back))?;
                let mut lost = Vec::new();
                let mut known = Vec::new();
                for i in set.iter() {
                    let c = first + i as u64;
                    let s = &b.ring[(c % RING as u64) as usize];
                    if !s.used || s.counter != c {
                        return None;
                    }
                    let k = coefficient(seed, c);
                    if !s.arrived && c >= b.floor {
                        lost.push((c, k));
                    } else if !s.symbol.is_empty() && s.symbol.len() <= symbol.len() {
                        known.push((&s.symbol[..], k));
                    } else {
                        // given up on, or not what the repair was made of
                        return None;
                    }
                }
                if lost.is_empty() {
                    return None;
                }
                let solved = b.solver.equation(&lost, &known, symbol);
                self.stats.restored += b.restored(solved, moment, out);
            }
            other => return Some(other),
        }
        None
    }

    fn report_due(&self, rtt: Duration) -> Option<Instant> {
        if self.waits && !self.asked() || self.buffers.is_none() {
            return None;
        }
        let Some(since) = self.unreported_since else {
            return self.repeat_due(rtt);
        };
        // The first data of a session is reported at once: the peer then
        // knows that we can repair, and the round trip, before a download
        // starts.
        if self.reports == 0 {
            return Some(since);
        }
        let after = |d: Duration| self.reported_at.map_or(since, |t| (t + d).max(since));
        let gap = |d: Duration| self.gap_at.map(|t| t + d);
        let due = if self.fast {
            let interval = (rtt / 8).clamp(Duration::from_millis(8), Duration::from_millis(25));
            let regular = after(interval);
            gap(Duration::from_millis(4)).map_or(regular, |g| g.min(regular))
        } else {
            let regular = (self.unreported >= 32).then(|| after(Duration::from_millis(250)));
            let gap = gap(Duration::from_millis(25));
            regular.into_iter().chain(gap).min()?
        };
        // a peer that has never answered is an old one
        let given_up = !self.speaks
            && self.reports >= UNANSWERED
            && self
                .first_report
                .is_some_and(|t| due.saturating_duration_since(t) >= UNANSWERED_FOR);
        (!given_up).then_some(due)
    }

    /// While something is missing and nothing more comes, say so again a few
    /// times: the report, or the repair it asks for, may have been lost, and
    /// nothing else would bring the next one.
    fn repeat_due(&self, rtt: Duration) -> Option<Instant> {
        let b = self.buffers.as_ref()?;
        let missing = b.holding() || self.highest.is_some_and(|h| b.floor <= h);
        if !missing || !self.speaks || self.repeats >= REPEATS {
            return None;
        }
        Some(self.reported_at? + (rtt / 2).max(REPEAT_AFTER))
    }

    /// When [`Rx::poll`] wants to run. None without traffic.
    pub fn deadline(&self, rtt: Duration) -> Option<Instant> {
        let hold = self.buffers.as_ref().filter(|b| b.holding()).and_then(|b| {
            let oldest = b.flows.values().filter_map(|o| {
                o.since
                    .iter()
                    .find(|(seq, ..)| o.held.contains_key(seq))
                    .map(|&(_, clock, wall)| (clock, wall))
            });
            oldest
                .map(|(clock, wall)| {
                    let by_wall = wall + self.hold + HOLD_GRACE;
                    let wait =
                        (clock + self.hold + Duration::from_micros(1)).saturating_sub(self.clock);
                    // silence does not count, so a longer wait waits for an
                    // arrival
                    match self.last_arrival {
                        Some(t) if wait <= HOLD_GAP => by_wall.min(t + wait),
                        _ => by_wall,
                    }
                })
                .min()
        });
        hold.into_iter().chain(self.report_due(rtt)).min()
    }

    /// Let held packets go whose time is up, and make the report if it is
    /// due: it is to be sent on the session it is given with.
    pub fn poll(
        &mut self,
        now: Instant,
        rtt: Duration,
        out: &mut Vec<Vec<u8>>,
    ) -> Option<(u32, Report)> {
        let silence = self
            .last_arrival
            .map(|t| now.saturating_duration_since(t))
            .unwrap_or_default();
        if !self.told {
            self.hold = hold_for(rtt).max(FIRST_HOLD);
        }
        let moment = Moment {
            clock: self.clock + silence.min(HOLD_GAP),
            wall: now,
        };
        let (session, highest, b) = (self.session?, self.highest?, self.buffers.as_mut()?);
        b.expire(moment, self.hold, highest, out);
        if self.report_due(rtt)? > now {
            return None;
        }
        let b = self.buffers.as_ref()?;
        // The oldest that is missing; but what a report cannot reach from
        // there counts for more than what has long been missing (a lost
        // report or acknowledgement among it, which nothing restores), so the
        // window ends at the newest.
        let mut missing = b.floor.min(highest + 1);
        if highest.saturating_sub(missing) > REPORTED {
            missing = highest - REPORTED;
            while missing <= highest {
                let s = &b.ring[(missing % RING as u64) as usize];
                if !(s.used && s.counter == missing && s.arrived) {
                    break;
                }
                missing += 1;
            }
        }
        let after = highest.saturating_sub(missing).min(REPORTED);
        let mut bitmap = vec![0u8; after.div_ceil(8) as usize];
        for i in 0..after {
            let c = missing + 1 + i;
            let s = &b.ring[(c % RING as u64) as usize];
            if s.used && s.counter == c && s.arrived {
                bitmap[(i / 8) as usize] |= 1 << (i % 8);
            }
        }
        let age = self
            .highest_at
            .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
        if self.unreported_since.is_none() {
            self.repeats += 1;
        }
        (self.unreported, self.unreported_since, self.gap_at) = (0, None, None);
        self.reported_at = Some(now);
        self.reports = self.reports.saturating_add(1);
        self.first_report.get_or_insert(now);
        self.reports_ever.0 = self.reports_ever.0.saturating_add(1);
        self.reports_ever.1.get_or_insert(now);
        let report = Report {
            highest,
            received: self.received.min(highest + 1),
            silent: self.silent.min(highest + 1),
            age_ms: u16::try_from(age.as_millis()).unwrap_or(u16::MAX),
            missing,
            bitmap,
        };
        Some((session, report))
    }

    /// Repairing with this peer ends for now: hand over all that is held and
    /// free the buffers.
    pub fn stop(&mut self, out: &mut Vec<Vec<u8>>) {
        if let Some(b) = &mut self.buffers {
            b.flush(0, out);
        }
        self.buffers = None;
        (self.unreported, self.unreported_since, self.gap_at) = (0, None, None);
    }

    /// Free the buffers if no data came for a while.
    pub fn expire(&mut self, now: Instant) {
        if self
            .data_at
            .is_some_and(|t| now.saturating_duration_since(t) >= IDLE)
        {
            self.data_at = None;
            self.buffers = None;
            (self.unreported, self.unreported_since, self.gap_at) = (0, None, None);
        }
        // the sender has stopped repairing: nothing is being waited for
        if let Some(b) = self.buffers.as_mut().filter(|b| !b.holding()) {
            if self
                .coded_at
                .is_some_and(|t| now.saturating_duration_since(t) >= IDLE)
            {
                self.coded_at = None;
                for s in &mut b.ring {
                    s.symbol = Vec::new();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
