//! The obfuscation layer: the outermost wrapping of every UDP datagram.
//!
//! Without the mesh secret a datagram is indistinguishable from random bytes,
//! and a sender who cannot produce a fresh, never-seen, validly tagged
//! datagram is never answered. (A recording of a real HS1 or enrollment
//! request is valid until its `ts` leaves the window; the [`ReplayCache`]
//! refuses to accept the same datagram twice in that time.) See DESIGN.md,
//! "Obfuscation", for the threat model; the layout is
//!
//! ```text
//! datagram = nonce [24, random] | masked | tag [8]
//! masked   = XChaCha20(k_mask, nonce) XOR ( ts u32 BE | len u16 BE | packet | padding )
//! tag      = BLAKE2s-MAC(k_tag, nonce | masked)[..8]
//! k_mask   = BLAKE2s-MAC(secret, "meshd-obfs-v4 k_mask")
//! k_tag    = BLAKE2s-MAC(secret, "meshd-obfs-v4 k_tag")
//! ```
//!
//! [`Obfs::open`] verifies the tag, in constant time, before it looks at
//! anything else; a datagram that fails is the caller's to drop silently (and
//! count, see [`Drops`]). Nothing here panics on any input, and opening
//! allocates nothing until the tag has verified, and then no more than the
//! datagram's own length.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::time::{Duration, Instant};

use blake2::digest::Mac;
use blake2::Blake2sMac256;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::Key;
use chacha20::{XChaCha20, XNonce};
use rand::Rng;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::limiter::{source_key, wide_key, IpLimiter, Limit};
use crate::secrets::SecretSet;
use crate::wire::{PKT_ENROLL_REQUEST, PKT_HS1, PKT_HS2, PKT_HS3};

/// Random nonce at the start of every datagram.
pub const NONCE_LEN: usize = 24;
/// Truncated MAC at the end.
pub const TAG_LEN: usize = 8;
/// `ts u32 | len u16`, inside the masked part.
pub const INNER_HEADER_LEN: usize = 6;
/// Bytes the layer adds to a packet, without padding.
pub const OVERHEAD: usize = NONCE_LEN + INNER_HEADER_LEN + TAG_LEN;
/// The largest datagram sent or accepted: what fits a 1500-byte path (IPv4
/// and UDP headers take 28).
pub const MAX_DATAGRAM: usize = 1472;
/// What a link of 1500 bytes carries in one datagram over IPv6.
pub const MAX_DATAGRAM6: usize = 1452;
/// The largest packet that can be wrapped.
pub const MAX_PACKET: usize = MAX_DATAGRAM - OVERHEAD;
/// Handshake-class datagrams (HS1, HS2, HS3, enrollment, and those wrapped
/// in a RELAY) are padded up to at least [`HANDSHAKE_FLOOR`] bytes, and then
/// by a uniform `0..=HANDSHAKE_PAD_MAX` more: whatever the type, the length
/// is uniform over `HANDSHAKE_FLOOR..=HANDSHAKE_FLOOR + HANDSHAKE_PAD_MAX`.
pub const HANDSHAKE_PAD_MAX: u8 = 255;
/// The size of the largest handshake-class datagram without padding: a
/// relayed HS2 or HS3 carrying a certificate with the longest name and the
/// most routes (a test builds it with the real encoders and checks this).
pub const HANDSHAKE_FLOOR: usize = 501;
/// Control messages (PING, PONG, REGISTER, PEER, CRL) get uniform random
/// padding `0..=CONTROL_PAD_MAX`, so keepalives are not a fixed-size pair.
pub const CONTROL_PAD_MAX: u16 = 63;
/// The largest `pad_data` accepted by the configuration.
pub const MAX_PAD_DATA: u32 = MAX_DATAGRAM as u32;
/// How long the nonce of an accepted HS1 or enrollment request is
/// remembered. Longer than the window on both sides of the receiver's clock:
/// a `ts` is accepted from `TS_WINDOW_SECS` before it until `TS_WINDOW_SECS`
/// after it, so 240 s apart at the most, plus up to a second more because
/// the window is inclusive and judged in whole seconds (241 s); the rest is
/// margin. A datagram can therefore never be accepted twice.
pub const REPLAY_TTL: Duration = Duration::from_secs(2 * TS_WINDOW_SECS as u64 + 5);
/// Nonces remembered at most. When the cache is full, new HS1s and
/// enrollment requests are dropped (and counted); live entries are never
/// evicted.
pub const REPLAY_CAPACITY: usize = 131_072;
/// HS1 and enrollment requests are refused when their `ts` is further than
/// this from the receiver's clock.
pub const TS_WINDOW_SECS: u32 = 120;

/// The wire format version is in these labels (and in the Noise prologue):
/// a release that changes the wire format bumps it, so that a peer of
/// another release is not misread but refused at the first datagram (and
/// recognised, see [`Reject::OtherVersion`]). v3: the RELAY message carries
/// a `pad` field. v4: REGISTER carries the secret epoch, and there is a SECRET
/// message (mesh secret rotation).
const DOMAIN_MASK: &[u8] = b"meshd-obfs-v4 k_mask";
const DOMAIN_TAG: &[u8] = b"meshd-obfs-v4 k_tag";
/// The key of the TCP stream's length mask (see [`crate::stream`]). A third
/// domain, so it is never the masking or the MAC key. Adding it changes no
/// UDP datagram, so the wire version stays 4.
const DOMAIN_STREAM: &[u8] = b"meshd-obfs-v4 k_stream";
/// The key of the mark that says whom a request is for (see [`Addressee`]).
/// New in 1.0: 0.8 and 0.9 neither make the mark nor look for it.
const DOMAIN_FOR: &[u8] = b"meshd-obfs-v4 k_for";
/// The tag label of the previous wire version, used only to recognise a
/// peer that speaks it (never to accept its datagrams).
const DOMAIN_TAG_PREVIOUS: &[u8] = b"meshd-obfs-v3 k_tag";
/// Datagrams without a valid tag are checked against the previous version
/// at most this often (a second MAC per junk datagram would be a cost to
/// the junk's sender no more).
const PREVIOUS_CHECK_GAP: Duration = Duration::from_millis(20);

/// What kind of datagram is being sent. The caller says (the layer cannot
/// tell from what it is given: the contents of DATA are encrypted), and it
/// only chooses the padding under [`PadPolicy::Auto`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketKind {
    /// HS1, HS2, HS3, the enrollment request and its replies, and a RELAY
    /// that carries a handshake packet (both legs): one common length range.
    Handshake,
    /// PING, PONG, REGISTER, PEER, CRL (and a RELAY carrying a PING).
    Control,
    /// Transport DATA carrying IP packets (and a RELAY carrying them).
    Data,
    /// Already sized by its sender, inside the message (a RELAY whose
    /// `pad` field holds the padding for the class of the packet it
    /// carries): the layer adds nothing.
    Sized,
}

/// The class of the wire packet inside a RELAY: HS1, HS2 and HS3 are
/// [`PacketKind::Handshake`], anything else is DATA. Only for a caller that
/// holds the inner packet in the clear (the sender, or the lighthouse after
/// decrypting the RELAY).
pub fn kind_of_relayed(inner: &[u8]) -> PacketKind {
    match inner.first() {
        Some(&PKT_HS1 | &PKT_HS2 | &PKT_HS3) => PacketKind::Handshake,
        _ => PacketKind::Data,
    }
}

/// The class of the datagram that carries `msg` in a DATA packet: IP packets
/// are DATA, a RELAY takes the class of what it carries, everything else is
/// control.
pub fn kind_of_message(msg: &crate::wire::Message) -> PacketKind {
    use crate::wire::Message;
    match msg {
        Message::Ip(_) | Message::FlowIp { .. } | Message::Repair { .. } => PacketKind::Data,
        Message::Relay { inner, .. } => kind_of_relayed(inner),
        Message::Ping(_)
        | Message::Pong(_)
        | Message::Register { .. }
        | Message::Register6(_)
        | Message::Peer6 { .. }
        | Message::Caps(_)
        | Message::PeerList(_)
        | Message::ProbeWait { .. }
        | Message::ProbeDone
        | Message::Peer { .. }
        | Message::Crl(_)
        | Message::PadData(_)
        | Message::Secret { .. }
        | Message::Web(_)
        | Message::WebAck(_)
        | Message::Rest { .. }
        | Message::RestAck(_)
        | Message::Ring(_)
        | Message::RestProbe { .. }
        | Message::ProbeRing(_)
        | Message::Report(_) => PacketKind::Control,
    }
}

/// How much padding to add.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadPolicy {
    None,
    /// Uniformly random `0..=max` bytes (less if the datagram would exceed
    /// [`MAX_DATAGRAM`]).
    Random(u16),
    /// Pad the whole datagram up to a multiple of this many bytes, but never
    /// beyond [`MAX_DATAGRAM`].
    Bucket(u16),
    /// Pad the whole datagram up to `floor` bytes if it is shorter, then add
    /// a uniform `0..=extra`.
    Range {
        floor: u16,
        extra: u16,
    },
    /// Pad the whole datagram up to exactly this many bytes (a constant
    /// size); one already as long, or longer, is left alone.
    To(u16),
    /// By [`PacketKind`]: handshake class `Range { HANDSHAKE_FLOOR,
    /// HANDSHAKE_PAD_MAX }`; control `Random(CONTROL_PAD_MAX)`; DATA and
    /// (when `pad_data` is set) control `Bucket(pad_data)`, none when 0.
    Auto {
        pad_data: u16,
    },
}

impl PadPolicy {
    /// How many padding bytes a datagram of class `kind` that is `base`
    /// bytes long without padding gets. Never takes it past
    /// [`MAX_DATAGRAM`]; a `base` already at or past it gets none.
    pub fn amount(self, kind: PacketKind, base: usize) -> usize {
        let room = MAX_DATAGRAM.saturating_sub(base);
        match self.resolve(kind) {
            PadPolicy::None | PadPolicy::Auto { .. } => 0,
            PadPolicy::Range { floor, extra } => {
                let total = base.max(usize::from(floor))
                    + rand::thread_rng().gen_range(0..=usize::from(extra));
                total.min(MAX_DATAGRAM).saturating_sub(base)
            }
            // (random padding alone never makes a datagram too long for IPv6)
            PadPolicy::Random(max) => {
                let room = MAX_DATAGRAM6.checked_sub(base).unwrap_or(room);
                rand::thread_rng().gen_range(0..=usize::from(max).min(room))
            }
            PadPolicy::To(len) => usize::from(len).min(MAX_DATAGRAM).saturating_sub(base),
            PadPolicy::Bucket(0) => 0,
            PadPolicy::Bucket(n) => {
                let n = usize::from(n);
                (base.div_ceil(n) * n).min(MAX_DATAGRAM).max(base) - base
            }
        }
    }

    /// The same padding, stopping short of a datagram of `max` bytes: what
    /// the path carries in one piece.
    pub fn within(self, kind: PacketKind, base: usize, max: usize) -> PadPolicy {
        let extra = self.amount(kind, base).min(max.saturating_sub(base));
        PadPolicy::To(u16::try_from(base + extra).unwrap_or(u16::MAX))
    }

    fn resolve(self, kind: PacketKind) -> PadPolicy {
        match (self, kind) {
            (PadPolicy::Auto { .. }, PacketKind::Sized) => PadPolicy::None,
            (PadPolicy::Auto { .. }, PacketKind::Handshake) => PadPolicy::Range {
                floor: HANDSHAKE_FLOOR as u16,
                extra: u16::from(HANDSHAKE_PAD_MAX),
            },
            (PadPolicy::Auto { pad_data: 0 }, PacketKind::Control) => {
                PadPolicy::Random(CONTROL_PAD_MAX)
            }
            (PadPolicy::Auto { pad_data: 0 }, PacketKind::Data) => PadPolicy::None,
            (PadPolicy::Auto { pad_data }, PacketKind::Control | PacketKind::Data) => {
                PadPolicy::Bucket(pad_data)
            }
            (p, _) => p,
        }
    }
}

/// A datagram that passed the tag check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// The sender's clock, Unix seconds (low 32 bits).
    pub ts: u32,
    /// The wrapped packet, padding removed.
    pub packet: Vec<u8>,
    /// The epoch of the key whose tag verified. Local knowledge, never on the
    /// wire: a reply to this datagram is sealed under it, so a peer that
    /// has not learned a new secret can still read the answer that brings
    /// it (see [`Obfs::seal_under`]).
    pub epoch: u32,
    /// The tag verified under the previous key, not the current one.
    pub previous: bool,
    /// The head of the padding, zeros if it is shorter (see [`Addressee`]).
    pub mark: [u8; TAG_LEN],
}

/// Whom an HS1 or enrollment request is for. The first [`TAG_LEN`] bytes of
/// its padding say so, under the tag like everything else, so that one
/// recorded or held back is not answered by another of the mesh. Zeros (0.8,
/// 0.9, a sender that does not know) are taken by everybody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addressee {
    Lighthouse,
    /// The computer with this mesh address.
    Node(Ipv4Addr),
}

/// Why a datagram was refused. Never sent to anyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Too short or long, a failed tag, or an inconsistent length field: not
    /// made by a holder of the secret (or damaged on the way).
    Invalid,
    /// Not valid, but its tag is valid under the previous wire version:
    /// sent by a holder of the secret that runs another meshd release.
    OtherVersion,
    /// Authentic, but an HS1 or enrollment request whose `ts` is outside the
    /// window: an old recording, or a clock that is off. `skew_secs` is the
    /// sender's clock minus ours (positive: the sender is ahead).
    Stale { skew_secs: i64 },
    /// Authentic and inside the window, but the same datagram (the same
    /// nonce) was accepted before: a replay.
    Replayed,
    /// Authentic and fresh, but not for this side to answer: a request it
    /// made itself, or one marked for another. Dropped without a word.
    NotForUs,
    /// Authentic and fresh, but the replay cache is full, so it is refused
    /// rather than risk accepting a replay later.
    ReplayFull,
    /// Authentic and fresh, but its source has sent too many of late, or
    /// holds its share of the replay cache: nothing is remembered.
    Limited { enroll: bool },
}

/// Is `ts` within [`TS_WINDOW_SECS`] of `now` (Unix seconds)? Wraps like the
/// 32-bit field does.
pub fn ts_in_window(ts: u32, now: u64) -> bool {
    let diff = ts.wrapping_sub(now as u32) as i32;
    diff.unsigned_abs() <= TS_WINDOW_SECS
}

/// The sender's clock minus ours, in seconds, from a `ts` and our Unix time.
pub fn skew_secs(ts: u32, now: u64) -> i64 {
    i64::from(ts.wrapping_sub(now as u32) as i32)
}

/// Packets whose `ts` must be fresh: the two kinds that make the receiver
/// answer a stranger-shaped request (the rest are protected by the Noise
/// replay windows).
pub fn is_ts_checked(packet: &[u8]) -> bool {
    matches!(packet.first(), Some(&PKT_HS1 | &PKT_ENROLL_REQUEST))
}

/// Counters for datagrams dropped by the layer. Shared between the socket
/// loop and whoever reports statistics.
#[derive(Debug, Default)]
pub struct Drops {
    invalid: AtomicU64,
    stale: AtomicU64,
    replayed: AtomicU64,
    replay_full: AtomicU64,
    limited_hs: AtomicU64,
    limited_enroll: AtomicU64,
    /// Datagrams from a peer that speaks the previous wire version.
    other_version: AtomicU64,
    version_log: Mutex<std::collections::HashMap<std::net::IpAddr, Instant>>,
    /// Datagrams accepted under the previous mesh secret (a rotation's grace
    /// window): nodes that have not updated yet, or have no way to.
    previous_key: AtomicU64,
    /// Packets this side could not send because they do not fit a datagram.
    oversize: AtomicU64,
    oversize_logged: Mutex<Option<Instant>>,
    skew_log: Mutex<std::collections::HashMap<std::net::IpAddr, Instant>>,
}

/// At most one clock-skew line per source this often.
pub const SKEW_LOG_EVERY: Duration = Duration::from_secs(60);
/// Sources remembered by the skew log; when full, no further source is
/// logged until entries age out.
const SKEW_LOG_MAX: usize = 1024;

impl Drops {
    pub fn count(&self, r: Reject) {
        let c = match r {
            Reject::Invalid => &self.invalid,
            Reject::Stale { .. } => &self.stale,
            Reject::Replayed => &self.replayed,
            Reject::NotForUs => return,
            Reject::ReplayFull => &self.replay_full,
            Reject::Limited { enroll: false } => &self.limited_hs,
            Reject::Limited { enroll: true } => &self.limited_enroll,
            Reject::OtherVersion => &self.other_version,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a refused datagram from `src`. For a stale one (its tag was
    /// valid, so the sender holds the secret) this also returns a line to log
    /// saying how far the sender's clock is off, at most one per source per
    /// [`SKEW_LOG_EVERY`]; nothing is ever logged for an invalid tag.
    pub fn reject(&self, r: Reject, src: impl Into<std::net::IpAddr>, who: &str) -> Option<String> {
        let src = crate::limiter::source_key(src);
        self.count(r);
        match r {
            Reject::Stale { skew_secs } => self.skew_line(src, skew_secs, who, Instant::now()),
            Reject::OtherVersion => self.version_line(src, who, Instant::now()),
            _ => None,
        }
    }

    /// The rate-limited line about a peer of another release (the clock is
    /// a parameter for tests): at most one per source per
    /// [`SKEW_LOG_EVERY`].
    pub fn version_line(
        &self,
        src: impl Into<std::net::IpAddr>,
        who: &str,
        now: Instant,
    ) -> Option<String> {
        let src = crate::limiter::source_key(src);
        let mut log = self
            .version_log
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if log.len() >= SKEW_LOG_MAX {
            log.retain(|_, t| now.saturating_duration_since(*t) < SKEW_LOG_EVERY);
        }
        match log.get(&src) {
            Some(t) if now.saturating_duration_since(*t) < SKEW_LOG_EVERY => return None,
            None if log.len() >= SKEW_LOG_MAX => return None,
            _ => {}
        }
        log.insert(src, now);
        Some(format!(
            "meshd: {who}: {src} speaks a different meshd wire version (an older release); \
             the lighthouse and every node must run the same release, so upgrade {src} (or \
             this machine) to match, lighthouse first. Its datagrams are not understood."
        ))
    }

    /// Count a packet that could not be sent for its size (`seal` returned
    /// `None`). Returns a line to log, at most one per minute.
    pub fn oversize(&self, len: usize) -> Option<String> {
        self.oversize.fetch_add(1, Ordering::Relaxed);
        let now = Instant::now();
        let mut last = self
            .oversize_logged
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if last.is_some_and(|t| now.saturating_duration_since(t) < SKEW_LOG_EVERY) {
            return None;
        }
        *last = Some(now);
        Some(format!(
            "meshd: dropped a {len}-byte packet that does not fit one datagram (at most \
             {MAX_PACKET} bytes); counted as `oversize`. A revocation list longer than {} \
             serials is the usual cause.",
            crate::cert::MAX_CRL_SERIALS
        ))
    }

    /// Packets not sent because they were too large.
    pub fn oversize_count(&self) -> u64 {
        self.oversize.load(Ordering::Relaxed)
    }

    /// The rate-limited skew line (the clock is a parameter for tests).
    pub fn skew_line(
        &self,
        src: impl Into<std::net::IpAddr>,
        skew_secs: i64,
        who: &str,
        now: Instant,
    ) -> Option<String> {
        let src = crate::limiter::source_key(src);
        let mut log = self.skew_log.lock().unwrap_or_else(PoisonError::into_inner);
        if log.len() >= SKEW_LOG_MAX {
            log.retain(|_, t| now.saturating_duration_since(*t) < SKEW_LOG_EVERY);
        }
        match log.get(&src) {
            Some(t) if now.saturating_duration_since(*t) < SKEW_LOG_EVERY => return None,
            None if log.len() >= SKEW_LOG_MAX => return None,
            _ => {}
        }
        log.insert(src, now);
        let n = skew_secs.unsigned_abs();
        let dir = if skew_secs < 0 { "behind" } else { "ahead of" };
        Some(format!(
            "meshd: {who}: the clock of {src} differs from this machine's by {n} s (it is {dir} \
             ours); handshakes and join requests more than {TS_WINDOW_SECS} s off are refused. \
             Fix the clock on {src}."
        ))
    }

    /// Count a datagram that was accepted under the previous mesh secret.
    pub fn count_previous_key(&self) {
        self.previous_key.fetch_add(1, Ordering::Relaxed);
    }

    /// Datagrams accepted under the previous mesh secret.
    pub fn previous_key(&self) -> u64 {
        self.previous_key.load(Ordering::Relaxed)
    }

    /// Datagrams without a valid tag, or malformed.
    pub fn invalid(&self) -> u64 {
        self.invalid.load(Ordering::Relaxed)
    }

    /// Authentic HS1 / enrollment requests outside the `ts` window.
    pub fn stale(&self) -> u64 {
        self.stale.load(Ordering::Relaxed)
    }

    /// Authentic HS1 / enrollment requests whose nonce was seen before.
    pub fn replayed(&self) -> u64 {
        self.replayed.load(Ordering::Relaxed)
    }

    /// Handshakes and enrollment requests refused for their source's limit
    /// or share of the replay cache.
    pub fn limited(&self) -> (u64, u64) {
        (
            self.limited_hs.load(Ordering::Relaxed),
            self.limited_enroll.load(Ordering::Relaxed),
        )
    }

    /// Authentic, fresh HS1 / enrollment requests refused because the replay
    /// cache was full.
    pub fn replay_full(&self) -> u64 {
        self.replay_full.load(Ordering::Relaxed)
    }

    /// Datagrams (counted among no others) from a peer that holds the secret
    /// but speaks the previous wire version.
    pub fn other_version(&self) -> u64 {
        self.other_version.load(Ordering::Relaxed)
    }
}

/// What the replay cache says about a nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    /// Not seen: now remembered.
    Fresh,
    /// Seen within the TTL.
    Seen,
    /// Not seen, but there is no room to remember it.
    Full,
    /// Not seen, and not remembered: its source is past its limit or share.
    Limited,
    /// One that this side made itself, see [`ReplayCache::own`].
    Own,
}

/// Nonces one source (an IPv4 address, an IPv6 /64) may hold at once, so that
/// none can fill the cache. More than the lighthouse's limit of 32 a second
/// after 64 at once can bring in [`REPLAY_TTL`] (7,904), so that whoever keeps
/// to the limit is never refused for the share. (Computers that wait for
/// approval count too, one request every 3 s: thirty behind one address are
/// 2,450.)
pub const REPLAY_SOURCE_SHARE: usize = REPLAY_CAPACITY / 16;
/// The same for an IPv6 /48 in all.
pub const REPLAY_NET_SHARE: usize = REPLAY_CAPACITY / 8;
/// Nonces of one's own requests remembered at once, beside the others and
/// taking nothing from their room. The oldest makes way.
pub const REPLAY_OWN: usize = 16_384;
/// Sources whose rate is followed at once.
const REPLAY_SOURCES: usize = 4096;

/// The nonces of accepted datagrams that must not be accepted again, for a
/// fixed time and in a fixed amount of memory. Entries expire by age and are
/// never evicted early: when the cache is full, new nonces are refused.
#[derive(Debug)]
pub struct ReplayCache {
    capacity: usize,
    ttl: Duration,
    seen: HashSet<[u8; NONCE_LEN]>,
    /// Insertion order, which is also expiry order (time only moves forward),
    /// with the keys each entry is counted under.
    order: VecDeque<(Instant, [u8; NONCE_LEN], [Option<IpAddr>; 2])>,
    /// How many entries each source, and each IPv6 /48, holds.
    held: HashMap<IpAddr, usize>,
    held_net: HashMap<IpAddr, usize>,
    /// How fast a source may add entries.
    rate: Option<IpLimiter>,
    own: HashSet<[u8; NONCE_LEN]>,
    own_order: VecDeque<(Instant, [u8; NONCE_LEN])>,
}

impl ReplayCache {
    pub fn new(capacity: usize, ttl: Duration) -> ReplayCache {
        ReplayCache {
            capacity,
            ttl,
            seen: HashSet::new(),
            order: VecDeque::new(),
            held: HashMap::new(),
            held_net: HashMap::new(),
            rate: None,
            own: HashSet::new(),
            own_order: VecDeque::new(),
        }
    }

    /// Let each source add entries no faster than `limit`.
    pub fn limit_sources(&mut self, limit: Limit) {
        self.rate = Some(IpLimiter::new(limit, REPLAY_SOURCES));
    }

    /// Look `nonce` up at `now` and remember it if it is new and there is
    /// room.
    pub fn check(&mut self, nonce: &[u8; NONCE_LEN], now: Instant) -> Replay {
        self.check_from(nonce, None, now)
    }

    /// Remember the nonce of a request this side has made: sent back to it,
    /// by someone who holds no secret, it must not be answered.
    pub fn own(&mut self, nonce: &[u8; NONCE_LEN], now: Instant) {
        self.expire(now);
        if self.own_order.len() >= REPLAY_OWN {
            if let Some((_, oldest)) = self.own_order.pop_front() {
                self.own.remove(&oldest);
            }
        }
        self.own.insert(*nonce);
        self.own_order.push_back((now, *nonce));
    }

    /// [`ReplayCache::check`] for a datagram from `source`, which is asked
    /// for its limit and share before anything is remembered. A repeat is a
    /// repeat whatever they say.
    pub fn check_from(
        &mut self,
        nonce: &[u8; NONCE_LEN],
        source: Option<IpAddr>,
        now: Instant,
    ) -> Replay {
        self.expire(now);
        if self.seen.contains(nonce) {
            return Replay::Seen;
        }
        if self.own.contains(nonce) {
            return Replay::Own;
        }
        let keys = [source.map(source_key), source.and_then(wide_key)];
        if let Some(src) = keys[0] {
            let full = |held: &HashMap<IpAddr, usize>, key: Option<IpAddr>, share| {
                key.is_some_and(|k| held.get(&k).copied().unwrap_or(0) >= share)
            };
            if full(&self.held, keys[0], REPLAY_SOURCE_SHARE)
                || full(&self.held_net, keys[1], REPLAY_NET_SHARE)
                || self.rate.as_mut().is_some_and(|r| !r.allow(src, now))
            {
                return Replay::Limited;
            }
        }
        if self.seen.len() >= self.capacity {
            return Replay::Full;
        }
        self.seen.insert(*nonce);
        self.order.push_back((now, *nonce, keys));
        if let Some(k) = keys[0] {
            *self.held.entry(k).or_insert(0) += 1;
        }
        if let Some(k) = keys[1] {
            *self.held_net.entry(k).or_insert(0) += 1;
        }
        Replay::Fresh
    }

    fn expire(&mut self, now: Instant) {
        while let Some((at, nonce)) = self.own_order.front() {
            if now.saturating_duration_since(*at) < self.ttl {
                break;
            }
            self.own.remove(nonce);
            self.own_order.pop_front();
        }
        while let Some((at, nonce, keys)) = self.order.front() {
            if now.saturating_duration_since(*at) < self.ttl {
                break;
            }
            self.seen.remove(nonce);
            for (held, key) in [&mut self.held, &mut self.held_net].into_iter().zip(keys) {
                let Some(k) = key else { continue };
                if let Some(n) = held.get_mut(k) {
                    *n -= 1;
                    if *n == 0 {
                        held.remove(k);
                    }
                }
            }
            self.order.pop_front();
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// The keys derived from one mesh secret, wiped when dropped.
struct KeySet {
    epoch: u32,
    k_mask: [u8; 32],
    k_tag: [u8; 32],
    k_stream: [u8; 32],
    k_for: [u8; 32],
    /// The tag key of the previous wire version, to recognise a peer that
    /// speaks it. Only the current secret has one.
    k_old_wire: Option<[u8; 32]>,
}

impl Drop for KeySet {
    fn drop(&mut self) {
        self.k_mask.zeroize();
        self.k_tag.zeroize();
        self.k_stream.zeroize();
        self.k_for.zeroize();
        if let Some(k) = &mut self.k_old_wire {
            k.zeroize();
        }
    }
}

fn derive(secret: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut mac = <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(*secret));
    mac.update(domain);
    mac.finalize().into_bytes().into()
}

/// The first [`TAG_LEN`] bytes of BLAKE2s-MAC(`key`, `body`).
fn mac_tag(key: &[u8; 32], body: &[u8]) -> [u8; TAG_LEN] {
    let mut mac = <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(*key));
    mac.update(body);
    let full = mac.finalize().into_bytes();
    let mut t = [0u8; TAG_LEN];
    t.copy_from_slice(&full[..TAG_LEN]);
    t
}

impl KeySet {
    fn new(epoch: u32, secret: &[u8; 32], recognise_old_wire: bool) -> KeySet {
        KeySet {
            epoch,
            k_mask: derive(secret, DOMAIN_MASK),
            k_tag: derive(secret, DOMAIN_TAG),
            k_stream: derive(secret, DOMAIN_STREAM),
            k_for: derive(secret, DOMAIN_FOR),
            k_old_wire: recognise_old_wire.then(|| derive(secret, DOMAIN_TAG_PREVIOUS)),
        }
    }

    fn mask(&self, nonce: &[u8; NONCE_LEN], data: &mut [u8]) {
        // Key and nonce sizes are fixed by the types, so there is no error
        // path that could leave `data` unmasked.
        let mut c = XChaCha20::new(&Key::from(self.k_mask), &XNonce::from(*nonce));
        c.apply_keystream(data);
    }

    fn mark_of(&self, who: Addressee) -> [u8; TAG_LEN] {
        match who {
            Addressee::Lighthouse => mac_tag(&self.k_for, b"lighthouse"),
            Addressee::Node(ip) => mac_tag(&self.k_for, &ip.octets()),
        }
    }

    fn tag_of(&self, body: &[u8]) -> [u8; TAG_LEN] {
        mac_tag(&self.k_tag, body)
    }
}

/// The key that masks the length fields of one TCP connection, derived from
/// one mesh secret. A connection holds the one its client used when it
/// connected until it ends (a rotation changes the datagrams at once, but not
/// the stream, which is why the node replaces its connection after adopting a
/// new secret and the lighthouse closes one whose secret is no longer
/// accepted), and wipes it on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct StreamKey {
    /// The epoch of the secret it comes from. Local knowledge.
    pub epoch: u32,
    key: [u8; 32],
}

impl StreamKey {
    /// The key itself, for [`crate::stream`].
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.key
    }

    /// A key from raw bytes (tests).
    pub fn from_bytes(epoch: u32, key: [u8; 32]) -> StreamKey {
        StreamKey { epoch, key }
    }
}

impl Drop for StreamKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl std::fmt::Debug for StreamKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StreamKey(epoch {}, <redacted>)", self.epoch)
    }
}

/// The keys in use: the current one and, during the grace window of a
/// rotation, the previous one with the Unix time it stops being accepted.
/// A datagram is tried against the current key and then the previous key, so
/// a datagram without a valid tag costs two MAC checks at most.
struct Ring {
    current: KeySet,
    previous: Option<(KeySet, u64)>,
}

impl Ring {
    fn from_set(set: &SecretSet, now: u64) -> Ring {
        Ring {
            current: KeySet::new(set.epoch(), set.current(), true),
            previous: set.live_previous(now).map(|(secret, until)| {
                (
                    KeySet::new(set.epoch().saturating_sub(1), secret, false),
                    until,
                )
            }),
        }
    }

    /// The previous key if it is still accepted at `now`.
    fn live_previous(&self, now: u64) -> Option<&KeySet> {
        self.previous
            .as_ref()
            .filter(|(_, until)| now < *until)
            .map(|(k, _)| k)
    }

    /// The key to seal with: the previous one, while it is accepted, if the
    /// caller names its epoch or an earlier one, else the newest.
    fn key_for(&self, epoch: Option<u32>, now: u64) -> &KeySet {
        match (epoch, self.live_previous(now)) {
            (Some(e), Some(prev)) if e <= prev.epoch && e != self.current.epoch => prev,
            _ => &self.current,
        }
    }
}

/// The obfuscation layer's keys and replay cache. Clones share both, so one
/// socket's threads see one key ring and one cache, and a key ring updated
/// through one clone (a rotation) is updated for all.
#[derive(Clone)]
pub struct Obfs {
    ring: Arc<RwLock<Ring>>,
    /// When the previous wire version was last checked (milliseconds since
    /// [`epoch`]); shared by clones.
    previous_checked: Arc<AtomicU64>,
    /// Nonces of accepted HS1s and enrollment requests. Shared by every
    /// clone, so one cache serves one socket however many threads read it.
    replay: Arc<Mutex<ReplayCache>>,
    /// Who this side is, on a side that answers requests.
    me: Arc<OnceLock<Addressee>>,
}

impl std::fmt::Debug for Obfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Obfs(<keys redacted>)")
    }
}

impl Obfs {
    /// A layer for a mesh at epoch 1 with this secret.
    pub fn new(secret: &[u8; 32]) -> Obfs {
        Obfs::with_replay_cache(secret, REPLAY_CAPACITY, REPLAY_TTL)
    }

    /// [`Obfs::new`] with another replay cache size and lifetime (tests).
    pub fn with_replay_cache(secret: &[u8; 32], capacity: usize, ttl: Duration) -> Obfs {
        Obfs::from_set_with_cache(
            &SecretSet::initial(*secret),
            crate::cert::now_unix(),
            capacity,
            ttl,
        )
    }

    /// A layer for `set`: its current key, and its previous key while it is
    /// still within its grace at the clock of this machine.
    pub fn with_secrets(set: &SecretSet) -> Obfs {
        Obfs::from_set_with_cache(set, crate::cert::now_unix(), REPLAY_CAPACITY, REPLAY_TTL)
    }

    fn from_set_with_cache(set: &SecretSet, now: u64, capacity: usize, ttl: Duration) -> Obfs {
        Obfs {
            ring: Arc::new(RwLock::new(Ring::from_set(set, now))),
            previous_checked: Arc::new(AtomicU64::new(u64::MAX)),
            replay: Arc::new(Mutex::new(ReplayCache::new(capacity, ttl))),
            me: Arc::new(OnceLock::new()),
        }
    }

    /// Who this side is: from now on a request marked for another is not
    /// taken. Said once (shared by clones).
    pub fn set_me(&self, me: Addressee) {
        let _ = self.me.set(me);
    }

    fn ring(&self) -> RwLockReadGuard<'_, Ring> {
        self.ring.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Switch to the keys of `set` (a rotation arrived): the replay cache
    /// is kept, the old keys are wiped as soon as the last datagram being
    /// opened under them is done. A previous key that is already past its
    /// time is not installed.
    pub fn install(&self, set: &SecretSet) {
        self.install_at(set, crate::cert::now_unix());
    }

    pub fn install_at(&self, set: &SecretSet, now: u64) {
        let new = Ring::from_set(set, now);
        let old = {
            let mut g = self.ring.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *g, new)
        };
        drop(old); // wipes
    }

    /// Switch to the keys of `set`, and also keep accepting (and, for a peer
    /// that last spoke under it, sealing with) the key of the secret that
    /// `set` replaces, labelled `old_epoch`, until the Unix time `until`.
    /// This is the lighthouse's short bridge while it sends the copies of a
    /// `--grace 0` rotation: nodes that have already switched are heard, and
    /// nodes that have not are still answered under the key they know. The
    /// bridge is not part of `set` and is never written anywhere.
    pub fn install_bridge(&self, set: &SecretSet, old_epoch: u32, old: &[u8; 32], until: u64) {
        let new = Ring {
            current: KeySet::new(set.epoch(), set.current(), true),
            previous: Some((KeySet::new(old_epoch, old, false), until)),
        };
        let replaced = {
            let mut g = self.ring.write().unwrap_or_else(PoisonError::into_inner);
            std::mem::replace(&mut *g, new)
        };
        drop(replaced); // wipes
    }

    /// Wipe the previous key if its time has come at `now`. True if one was
    /// wiped. (A previous key past its time is never accepted anyway, see
    /// [`Obfs::open_at`]; this is what takes it out of memory.)
    pub fn expire(&self, now: u64) -> bool {
        let old = {
            let mut g = self.ring.write().unwrap_or_else(PoisonError::into_inner);
            if g.previous.as_ref().is_some_and(|(_, until)| now >= *until) {
                g.previous.take()
            } else {
                None
            }
        };
        old.is_some()
    }

    /// The epoch of the current key.
    pub fn epoch(&self) -> u32 {
        self.ring().current.epoch
    }

    /// The stream keys a server may have to try for a connection's first
    /// frame at `now`: the current secret's, then the previous one's while
    /// it is still accepted. A client uses the newest it holds.
    pub fn stream_keys(&self, now: u64) -> Vec<StreamKey> {
        let ring = self.ring();
        let mut v = vec![StreamKey {
            epoch: ring.current.epoch,
            key: ring.current.k_stream,
        }];
        if let Some(p) = ring.live_previous(now) {
            v.push(StreamKey {
                epoch: p.epoch,
                key: p.k_stream,
            });
        }
        v
    }

    /// The stream key a client connecting now uses: the newest secret's.
    pub fn newest_stream_key(&self) -> StreamKey {
        let ring = self.ring();
        StreamKey {
            epoch: ring.current.epoch,
            key: ring.current.k_stream,
        }
    }

    /// The epoch and end of the previous key, if one is held.
    pub fn previous(&self) -> Option<(u32, u64)> {
        self.ring().previous.as_ref().map(|(k, u)| (k.epoch, *u))
    }

    /// Is this datagram's tag valid under the previous wire version? Asked
    /// only about datagrams that failed both current keys, and at most once
    /// per [`PREVIOUS_CHECK_GAP`] (shared by clones). Judged under the
    /// current secret only.
    fn is_previous_version(&self, datagram: &[u8]) -> bool {
        if !(OVERHEAD..=MAX_DATAGRAM).contains(&datagram.len()) {
            return false;
        }
        let now = u64::try_from(epoch().elapsed().as_millis()).unwrap_or(u64::MAX - 1);
        let last = self.previous_checked.load(Ordering::Relaxed);
        let gap = PREVIOUS_CHECK_GAP.as_millis() as u64;
        if last != u64::MAX && now.saturating_sub(last) < gap {
            return false;
        }
        self.previous_checked.store(now, Ordering::Relaxed);
        let (body, tag) = datagram.split_at(datagram.len() - TAG_LEN);
        let ring = self.ring();
        let Some(k) = &ring.current.k_old_wire else {
            return false;
        };
        bool::from(mac_tag(k, body).ct_eq(tag))
    }

    /// Wrap `packet` with the clock of this machine, under the newest key.
    /// `None` only if the packet is longer than [`MAX_PACKET`].
    pub fn seal(&self, kind: PacketKind, packet: &[u8], pad: PadPolicy) -> Option<Vec<u8>> {
        self.seal_at(kind, packet, pad, now_ts())
    }

    /// [`Obfs::seal`] with an explicit `ts` (tests; a replay is a datagram
    /// whose `ts` has grown old).
    pub fn seal_at(
        &self,
        kind: PacketKind,
        packet: &[u8],
        pad: PadPolicy,
        ts: u32,
    ) -> Option<Vec<u8>> {
        self.seal_under(None, kind, packet, pad, ts)
    }

    /// [`Obfs::seal_at`] under the previous key, if `epoch` is its epoch or
    /// an earlier one and it is still accepted: how a reply is made to a
    /// peer that has not learned the new secret yet. An earlier epoch is
    /// that of a peer last heard two changes ago, which was sent the one in
    /// between. A newer or unknown later epoch, none, and any epoch once the
    /// previous key is gone mean the newest key.
    pub fn seal_under(
        &self,
        epoch: Option<u32>,
        kind: PacketKind,
        packet: &[u8],
        pad: PadPolicy,
        ts: u32,
    ) -> Option<Vec<u8>> {
        self.seal_for(epoch, kind, packet, pad, ts, None)
    }

    fn seal_for(
        &self,
        epoch: Option<u32>,
        kind: PacketKind,
        packet: &[u8],
        pad: PadPolicy,
        ts: u32,
        to: Option<Addressee>,
    ) -> Option<Vec<u8>> {
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return None;
        }
        let base = OVERHEAD + packet.len();
        let pad_len = pad.amount(kind, base);
        let inner_len = INNER_HEADER_LEN + packet.len() + pad_len;
        let mut out = Vec::with_capacity(NONCE_LEN + inner_len + TAG_LEN);
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill(&mut nonce[..]);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&u16::try_from(packet.len()).ok()?.to_be_bytes());
        out.extend_from_slice(packet);
        out.resize(NONCE_LEN + inner_len, 0);
        let ring = self.ring();
        let key = ring.key_for(epoch, crate::cert::now_unix());
        if let Some(to) = to.filter(|_| is_ts_checked(packet) && pad_len >= TAG_LEN) {
            let at = NONCE_LEN + INNER_HEADER_LEN + packet.len();
            out[at..at + TAG_LEN].copy_from_slice(&key.mark_of(to));
        }
        key.mask(&nonce, &mut out[NONCE_LEN..]);
        let tag = key.tag_of(&out);
        drop(ring);
        out.extend_from_slice(&tag);
        Some(out)
    }

    /// [`Obfs::seal_under`] for a datagram that goes out. An HS1 or
    /// enrollment request is marked as being for `to`, and its nonce is
    /// remembered, so that this side answers none of its own that is sent
    /// back to it.
    pub fn seal_out(
        &self,
        epoch: Option<u32>,
        kind: PacketKind,
        packet: &[u8],
        pad: PadPolicy,
        ts: u32,
        to: Option<Addressee>,
    ) -> Option<Vec<u8>> {
        let datagram = self.seal_for(epoch, kind, packet, pad, ts, to)?;
        if is_ts_checked(packet) {
            let nonce = datagram[..NONCE_LEN].try_into().ok()?;
            self.replay
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .own(&nonce, Instant::now());
        }
        Some(datagram)
    }

    /// A cover datagram for the first flight of a TCP connection: validly
    /// sealed, padded into the handshake length range (random per datagram),
    /// and carrying a one-byte packet of a type nothing uses (0xFE), which the receiver opens
    /// and ignores.
    pub fn cover_datagram(&self) -> Option<Vec<u8>> {
        self.seal(
            PacketKind::Handshake,
            &[0xFE],
            PadPolicy::Auto { pad_data: 0 },
        )
    }

    /// Unwrap a datagram: the tag is checked first and in constant time,
    /// against the current key and then, within its grace, the previous one;
    /// a datagram that passes neither yields `None` and nothing else about
    /// it is looked at. The `ts` is returned, not judged (see
    /// [`Obfs::open_at`]).
    pub fn open(&self, datagram: &[u8]) -> Option<Opened> {
        self.open_counting(datagram, crate::cert::now_unix()).0
    }

    /// [`Obfs::open`] and how many MAC checks it took (at most two).
    fn open_counting(&self, datagram: &[u8], now: u64) -> (Option<Opened>, u8) {
        if !(OVERHEAD..=MAX_DATAGRAM).contains(&datagram.len()) {
            return (None, 0);
        }
        let (body, tag) = datagram.split_at(datagram.len() - TAG_LEN);
        let ring = self.ring();
        let mut macs = 1;
        let mut key = &ring.current;
        if !bool::from(key.tag_of(body).ct_eq(tag)) {
            let Some(prev) = ring.live_previous(now) else {
                return (None, macs);
            };
            macs = 2;
            if !bool::from(prev.tag_of(body).ct_eq(tag)) {
                return (None, macs);
            }
            key = prev;
        }
        let (nonce, masked) = body.split_at(NONCE_LEN);
        let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else {
            return (None, macs);
        };
        let mut inner = masked.to_vec();
        key.mask(&nonce, &mut inner);
        let epoch = key.epoch;
        let previous = epoch != ring.current.epoch;
        drop(ring);
        let parsed = (|| {
            let ts = u32::from_be_bytes(inner.get(0..4)?.try_into().ok()?);
            let len = usize::from(u16::from_be_bytes(inner.get(4..6)?.try_into().ok()?));
            let packet = inner.get(INNER_HEADER_LEN..INNER_HEADER_LEN + len)?;
            if packet.is_empty() {
                return None;
            }
            Some(Opened {
                ts,
                packet: packet.to_vec(),
                epoch,
                previous,
                mark: inner
                    .get(INNER_HEADER_LEN + len..INNER_HEADER_LEN + len + TAG_LEN)
                    .and_then(|m| m.try_into().ok())
                    .unwrap_or_default(),
            })
        })();
        (parsed, macs)
    }

    /// [`Obfs::open`] plus the replay rules at `now` (Unix seconds): after
    /// the tag, an HS1 or enrollment request must have a `ts` in the window
    /// and a nonce this socket has not accepted in the last [`REPLAY_TTL`].
    /// Only those two kinds are checked (everything else is protected by the
    /// Noise replay windows), and only a datagram that passed both is
    /// remembered. The rules are the same whichever key opened the
    /// datagram, and `now` also decides whether the previous key still
    /// counts.
    pub fn open_at(&self, datagram: &[u8], now: u64) -> Result<Opened, Reject> {
        self.open_at_mono(datagram, now, Instant::now())
    }

    /// [`Obfs::open_at`] with the monotonic clock of the replay cache given
    /// (tests).
    pub fn open_at_mono(&self, datagram: &[u8], now: u64, mono: Instant) -> Result<Opened, Reject> {
        self.open_replay(datagram, now, None, mono)
    }

    /// [`Obfs::open_at`] for a datagram from `source` on a side that answers
    /// whoever calls: see [`ReplayCache::check_from`].
    pub fn open_from(&self, datagram: &[u8], now: u64, source: IpAddr) -> Result<Opened, Reject> {
        self.open_replay(datagram, now, Some(source), Instant::now())
    }

    /// Let each source of [`Obfs::open_from`] be remembered no faster than
    /// `limit` (shared by clones).
    pub fn limit_sources(&self, limit: Limit) {
        self.replay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .limit_sources(limit);
    }

    fn open_replay(
        &self,
        datagram: &[u8],
        now: u64,
        source: Option<IpAddr>,
        mono: Instant,
    ) -> Result<Opened, Reject> {
        let Some(o) = self.open_counting(datagram, now).0 else {
            return Err(if self.is_previous_version(datagram) {
                Reject::OtherVersion
            } else {
                Reject::Invalid
            });
        };
        if !is_ts_checked(&o.packet) {
            return Ok(o);
        }
        if !ts_in_window(o.ts, now) {
            return Err(Reject::Stale {
                skew_secs: skew_secs(o.ts, now),
            });
        }
        if let Some(me) = self.me.get().filter(|_| o.mark != [0; TAG_LEN]) {
            if o.mark != self.ring().key_for(Some(o.epoch), now).mark_of(*me) {
                return Err(Reject::NotForUs);
            }
        }
        // `open` verified the length, so the nonce is there
        let nonce: [u8; NONCE_LEN] = datagram[..NONCE_LEN]
            .try_into()
            .map_err(|_| Reject::Invalid)?;
        let verdict = self
            .replay
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_from(&nonce, source, mono);
        match verdict {
            Replay::Fresh => Ok(o),
            Replay::Seen => Err(Reject::Replayed),
            Replay::Own => Err(Reject::NotForUs),
            Replay::Full => Err(Reject::ReplayFull),
            Replay::Limited => Err(Reject::Limited {
                enroll: o.packet.first() == Some(&PKT_ENROLL_REQUEST),
            }),
        }
    }
}

/// The instant the layer's own millisecond clock counts from.
fn epoch() -> Instant {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// This machine's clock as the 32-bit `ts` field.
pub fn now_ts() -> u32 {
    crate::cert::now_unix() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One source past its rate or share is refused, another is still taken,
    /// a repeat stays a repeat, and time gives the share back.
    #[test]
    fn one_source_cannot_fill_the_replay_cache() {
        let t0 = Instant::now();
        let nonce = |i: usize| {
            let mut n = [0u8; NONCE_LEN];
            n[..8].copy_from_slice(&(i as u64).to_be_bytes());
            n
        };
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let (a, b) = (ip("198.51.100.1"), ip("198.51.100.2"));
        let mut c = ReplayCache::new(REPLAY_CAPACITY, REPLAY_TTL);
        for i in 0..REPLAY_SOURCE_SHARE {
            assert_eq!(c.check_from(&nonce(i), a, t0), Replay::Fresh);
        }
        let next = REPLAY_SOURCE_SHARE;
        assert_eq!(c.check_from(&nonce(next), a, t0), Replay::Limited);
        assert_eq!(c.len(), REPLAY_SOURCE_SHARE, "nothing was let go or added");
        assert_eq!(c.check_from(&nonce(0), a, t0), Replay::Seen);
        assert_eq!(c.check_from(&nonce(next), b, t0), Replay::Fresh);
        // not before the entries expire, then all of it
        let almost = t0 + REPLAY_TTL - Duration::from_secs(1);
        assert_eq!(c.check_from(&nonce(next + 1), a, almost), Replay::Limited);
        assert_eq!(
            c.check_from(&nonce(next + 1), a, t0 + REPLAY_TTL),
            Replay::Fresh
        );
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn the_sources_of_one_ipv6_48_share_a_cap() {
        let t0 = Instant::now();
        let mut c = ReplayCache::new(REPLAY_CAPACITY, REPLAY_TTL);
        let nonce = |i: usize| {
            let mut n = [0u8; NONCE_LEN];
            n[..8].copy_from_slice(&(i as u64).to_be_bytes());
            n
        };
        let in48 = |net: u16| IpAddr::from([0x2001, 0xdb8, 1, net, 0, 0, 0, 1]);
        for i in 0..REPLAY_NET_SHARE {
            // a /64 of its own for every half share
            let src = in48((i / (REPLAY_SOURCE_SHARE / 2)) as u16);
            assert_eq!(c.check_from(&nonce(i), Some(src), t0), Replay::Fresh, "{i}");
        }
        let fresh = Some(in48(999));
        assert_eq!(
            c.check_from(&nonce(REPLAY_NET_SHARE), fresh, t0),
            Replay::Limited
        );
        let other = Some(IpAddr::from([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]));
        assert_eq!(
            c.check_from(&nonce(REPLAY_NET_SHARE), other, t0),
            Replay::Fresh
        );
    }

    /// A source that keeps to the lighthouse's limit is never refused for its
    /// share, however long it does.
    #[test]
    fn the_share_is_more_than_the_allowed_rate_can_fill() {
        let limit = crate::lighthouse::Timing::default().handshake_per_ip;
        let mut c = ReplayCache::new(REPLAY_CAPACITY, REPLAY_TTL);
        c.limit_sources(limit);
        let (t0, a) = (Instant::now(), Some("198.51.100.1".parse().unwrap()));
        let burst = limit.burst as u64;
        for i in 0..burst + 600 * limit.per_sec as u64 {
            let mut nonce = [0u8; NONCE_LEN];
            nonce[..8].copy_from_slice(&i.to_be_bytes());
            let at = (i + 1).saturating_sub(burst) as f64 / limit.per_sec;
            let at = t0 + Duration::from_secs_f64(at + 0.001);
            assert_eq!(c.check_from(&nonce, a, at), Replay::Fresh, "{i}");
        }
    }

    /// The limit is asked before the nonce is remembered; thirty computers
    /// behind one address, all starting at once, are within it.
    #[test]
    fn a_source_past_its_rate_leaves_nothing_in_the_cache() {
        let (o, t0, now) = (obfs(), Instant::now(), 1_800_000_000);
        let limit = crate::lighthouse::Timing::default().handshake_per_ip;
        o.limit_sources(limit);
        let hs1 = Packet::Hs1 {
            init_idx: 1,
            msg: vec![1; 32],
        }
        .encode()
        .unwrap();
        let fresh = || {
            o.seal_at(
                PacketKind::Handshake,
                &hs1,
                PadPolicy::Auto { pad_data: 0 },
                now as u32,
            )
            .unwrap()
        };
        let a: IpAddr = "198.51.100.1".parse().unwrap();
        let from = |d: &[u8], src, at| o.open_replay(d, now, Some(src), at).map(|_| ());
        for _ in 0..30 {
            from(&fresh(), a, t0).unwrap();
        }
        for _ in 30..limit.burst as usize {
            from(&fresh(), a, t0).unwrap();
        }
        let refused = fresh();
        let limited = Err(Reject::Limited { enroll: false });
        assert_eq!(from(&refused, a, t0), limited);
        // it was not remembered: once the source may again, it is taken once
        let later = t0 + Duration::from_secs(1);
        assert_eq!(from(&refused, a, later), Ok(()));
        assert_eq!(from(&refused, a, later), Err(Reject::Replayed));
        assert_eq!(from(&fresh(), "198.51.100.2".parse().unwrap(), t0), Ok(()));
    }
    use crate::wire::{Message, Packet, AEAD_TAG_LEN};
    use rand::{rngs::StdRng, RngCore, SeedableRng};

    fn obfs() -> Obfs {
        Obfs::new(&[7u8; 32])
    }

    /// The class of a plain wire packet in these tests, from its type byte.
    fn kind_of(packet: &[u8]) -> PacketKind {
        match packet.first() {
            Some(0x01..=0x03 | 0x10..=0x13) => PacketKind::Handshake,
            _ => PacketKind::Data,
        }
    }

    /// `seal` with the class from the type byte and `Auto` padding.
    fn seal_packet(o: &Obfs, packet: &[u8], pad_data: u16) -> Option<Vec<u8>> {
        o.seal(kind_of(packet), packet, PadPolicy::Auto { pad_data })
    }

    /// One encoded packet of every type the protocol has.
    fn every_packet() -> Vec<Vec<u8>> {
        let ps = [
            Packet::Hs1 {
                init_idx: 1,
                msg: vec![1; 32],
            },
            Packet::Hs2 {
                resp_idx: 2,
                init_idx: 3,
                msg: vec![2; 300],
            },
            Packet::Hs3 {
                resp_idx: 4,
                msg: vec![3; 250],
            },
            Packet::Data {
                receiver_idx: 5,
                counter: 6,
                ciphertext: vec![4; 60],
            },
            Packet::EnrollRequest {
                pubkey: [5; 32],
                name: "studio".into(),
            },
            Packet::EnrollPending,
            Packet::EnrollIssued { cert: vec![6; 200] },
            Packet::EnrollTaken,
        ];
        ps.iter().map(|p| p.encode().unwrap()).collect()
    }

    #[test]
    fn round_trip_for_every_packet_type_and_padding() {
        let o = obfs();
        let now = crate::cert::now_unix();
        for pkt in every_packet() {
            for pad in [
                PadPolicy::None,
                PadPolicy::Auto { pad_data: 0 },
                PadPolicy::Auto { pad_data: 64 },
                PadPolicy::Random(255),
                PadPolicy::Bucket(128),
            ] {
                let d = o.seal(kind_of(&pkt), &pkt, pad).unwrap();
                let opened = o.open_at(&d, now).unwrap();
                assert_eq!(opened.packet, pkt, "{pad:?}");
                assert!(ts_in_window(opened.ts, now));
            }
        }
    }

    #[test]
    fn layout_matches_the_documentation() {
        let o = obfs();
        let pkt = vec![4u8; 50];
        let d = o
            .seal_at(PacketKind::Data, &pkt, PadPolicy::None, 0x0102_0304)
            .unwrap();
        assert_eq!(d.len(), OVERHEAD + 50);
        assert_eq!(OVERHEAD, 38);
        // undo the mask by hand, from the keys as documented
        let secret = [7u8; 32];
        let k_mask = derive(&secret, b"meshd-obfs-v4 k_mask");
        let mut inner = d[NONCE_LEN..d.len() - TAG_LEN].to_vec();
        let nonce: [u8; NONCE_LEN] = d[..NONCE_LEN].try_into().unwrap();
        XChaCha20::new(&Key::from(k_mask), &XNonce::from(nonce)).apply_keystream(&mut inner);
        assert_eq!(&inner[..4], &[1, 2, 3, 4]);
        assert_eq!(&inner[4..6], &[0, 50]);
        assert_eq!(&inner[6..], &pkt[..]);
        // and the tag, with the documented key
        let k_tag = derive(&secret, b"meshd-obfs-v4 k_tag");
        let mut mac =
            <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(k_tag));
        mac.update(&d[..d.len() - TAG_LEN]);
        assert_eq!(
            &mac.finalize().into_bytes()[..TAG_LEN],
            &d[d.len() - TAG_LEN..]
        );
    }

    /// A datagram of the previous wire version (`meshd-obfs-v3` labels).
    fn previous_version_datagram(secret: &[u8; 32], packet: &[u8]) -> Vec<u8> {
        let nonce = [9u8; NONCE_LEN];
        let mut inner = 5u32.to_be_bytes().to_vec();
        inner.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        inner.extend_from_slice(packet);
        let k_mask = derive(secret, b"meshd-obfs-v3 k_mask");
        XChaCha20::new(&Key::from(k_mask), &XNonce::from(nonce)).apply_keystream(&mut inner);
        let mut d = nonce.to_vec();
        d.extend_from_slice(&inner);
        let k_tag = derive(secret, DOMAIN_TAG_PREVIOUS);
        let mut mac =
            <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(k_tag));
        mac.update(&d);
        d.extend_from_slice(&mac.finalize().into_bytes()[..TAG_LEN]);
        d
    }

    /// A peer of the previous wire version is recognised (by its tag, which
    /// only a holder of the secret can make) and refused, never accepted;
    /// junk stays junk; and the check is rate-limited.
    #[test]
    fn the_previous_wire_version_is_recognised_and_refused() {
        let o = obfs();
        let old = previous_version_datagram(&[7u8; 32], &[0x04; 40]);
        assert!(o.open(&old).is_none(), "never accepted");
        assert_eq!(o.open_at(&old, 5), Err(Reject::OtherVersion));
        // right after, a second one is not looked at (rate limit)
        assert_eq!(o.open_at(&old, 5), Err(Reject::Invalid));
        std::thread::sleep(PREVIOUS_CHECK_GAP * 2);
        assert_eq!(o.open_at(&old, 5), Err(Reject::OtherVersion));
        // another mesh's previous-version datagram, and plain junk
        std::thread::sleep(PREVIOUS_CHECK_GAP * 2);
        let other = previous_version_datagram(&[8u8; 32], &[0x04; 40]);
        assert_eq!(o.open_at(&other, 5), Err(Reject::Invalid));
        std::thread::sleep(PREVIOUS_CHECK_GAP * 2);
        assert_eq!(o.open_at(&[3u8; 100], 5), Err(Reject::Invalid));
        // the log line names the source once per minute
        let d = Drops::default();
        let src = std::net::Ipv4Addr::new(192, 0, 2, 9);
        let t0 = Instant::now();
        let line = d.version_line(src, "lighthouse", t0).unwrap();
        assert!(
            line.contains("192.0.2.9 speaks a different meshd wire version"),
            "{line}"
        );
        assert!(d.version_line(src, "lighthouse", t0).is_none());
        assert!(d
            .version_line(src, "lighthouse", t0 + SKEW_LOG_EVERY)
            .is_some());
    }

    #[test]
    fn any_flipped_bit_is_rejected() {
        let o = obfs();
        for pkt in every_packet() {
            let d = seal_packet(&o, &pkt, 0).unwrap();
            assert!(o.open(&d).is_some());
            for byte in 0..d.len() {
                for bit in 0..8 {
                    let mut bad = d.clone();
                    bad[byte] ^= 1 << bit;
                    assert!(o.open(&bad).is_none(), "byte {byte} bit {bit}");
                }
            }
        }
    }

    #[test]
    fn a_different_secret_is_rejected() {
        let a = Obfs::new(&[1u8; 32]);
        let b = Obfs::new(&[2u8; 32]);
        let mut one_bit = [1u8; 32];
        one_bit[31] ^= 1;
        let c = Obfs::new(&one_bit);
        for pkt in every_packet() {
            let d = seal_packet(&a, &pkt, 0).unwrap();
            assert!(a.open(&d).is_some());
            assert!(b.open(&d).is_none());
            assert!(c.open(&d).is_none());
        }
    }

    #[test]
    fn short_empty_truncated_and_oversized_input_is_rejected_without_panic() {
        let o = obfs();
        assert!(o.open(&[]).is_none());
        for n in 0..OVERHEAD {
            assert!(o.open(&vec![0u8; n]).is_none(), "{n}");
        }
        let d = seal_packet(&o, &every_packet()[0], 0).unwrap();
        for n in 0..d.len() {
            assert!(o.open(&d[..n]).is_none(), "prefix {n}");
        }
        let mut longer = d.clone();
        longer.push(0);
        assert!(o.open(&longer).is_none());
        // far over any datagram, whatever the contents
        assert!(o.open(&vec![0xAB; 70_000]).is_none());
        assert!(o.open(&vec![0; MAX_DATAGRAM + 1]).is_none());
        // a packet that cannot be wrapped
        assert!(o
            .seal(PacketKind::Data, &vec![4; MAX_PACKET + 1], PadPolicy::None)
            .is_none());
        assert!(o.seal(PacketKind::Data, &[], PadPolicy::None).is_none());
        assert!(o
            .seal(PacketKind::Data, &vec![4; MAX_PACKET], PadPolicy::None)
            .is_some());
        // random input of every length up to the maximum
        let mut rng = StdRng::seed_from_u64(9);
        for len in 0..=MAX_DATAGRAM + 20 {
            let mut b = vec![0u8; len];
            rng.fill_bytes(&mut b);
            assert!(o.open(&b).is_none());
        }
    }

    #[test]
    fn an_authentic_datagram_with_an_impossible_length_field_is_rejected() {
        // Build a datagram by hand whose len field exceeds the body: only a
        // holder of the secret can make one, and it must still not panic.
        let o = obfs();
        let secret = [7u8; 32];
        let k_mask = derive(&secret, b"meshd-obfs-v4 k_mask");
        for (len, body) in [(100u16, 10usize), (0, 10), (u16::MAX, 40)] {
            let mut d = vec![9u8; NONCE_LEN];
            let mut inner = vec![0u8; INNER_HEADER_LEN + body];
            inner[4..6].copy_from_slice(&len.to_be_bytes());
            let nonce: [u8; NONCE_LEN] = d[..NONCE_LEN].try_into().unwrap();
            XChaCha20::new(&Key::from(k_mask), &XNonce::from(nonce)).apply_keystream(&mut inner);
            d.extend_from_slice(&inner);
            let tag = mac_tag(&derive(&secret, DOMAIN_TAG), &d);
            d.extend_from_slice(&tag);
            assert!(o.open(&d).is_none(), "len {len}");
        }
    }

    #[test]
    fn the_ts_window_applies_to_hs1_and_enrollment_requests_only() {
        let o = obfs();
        let now = crate::cert::now_unix();
        let at = |pkt: &[u8], skew: i64| {
            let ts = (now as i64 + skew) as u32;
            let d = o.seal_at(kind_of(pkt), pkt, PadPolicy::None, ts).unwrap();
            o.open_at(&d, now)
        };
        let pkts = every_packet();
        let (hs1, enroll) = (&pkts[0], &pkts[4]);
        for p in [hs1, enroll] {
            assert!(at(p, 0).is_ok());
            assert!(at(p, 120).is_ok());
            assert!(at(p, -120).is_ok());
            assert_eq!(at(p, 121), Err(Reject::Stale { skew_secs: 121 }));
            assert_eq!(at(p, -121), Err(Reject::Stale { skew_secs: -121 }));
            assert_eq!(at(p, -86_400), Err(Reject::Stale { skew_secs: -86_400 }));
            assert_eq!(
                at(p, 3_000_000),
                Err(Reject::Stale {
                    skew_secs: 3_000_000
                })
            );
        }
        // every other type ignores ts
        for (i, p) in pkts.iter().enumerate() {
            if i == 0 || i == 4 {
                continue;
            }
            assert!(at(p, -1_000_000).is_ok(), "type {i}");
            assert!(at(p, 1_000_000).is_ok(), "type {i}");
        }
        // an unauthentic datagram is Invalid, never Stale
        let mut bad = o
            .seal_at(PacketKind::Handshake, hs1, PadPolicy::None, 0)
            .unwrap();
        bad[30] ^= 1;
        assert_eq!(o.open_at(&bad, now), Err(Reject::Invalid));
    }

    #[test]
    fn the_ts_window_wraps_with_the_32_bit_field() {
        assert!(ts_in_window(5, u64::from(u32::MAX) + 1 + 3));
        assert!(ts_in_window(u32::MAX - 2, u64::from(u32::MAX) + 1 + 3));
        assert!(!ts_in_window(1_000_000, 5));
    }

    /// Every packet of the handshake class, including the enrollment
    /// packets, from the smallest (a lone HS1) to the largest.
    #[test]
    fn handshake_class_lengths_all_fall_in_one_common_range() {
        let o = obfs();
        let lo = HANDSHAKE_FLOOR;
        let hi = HANDSHAKE_FLOOR + usize::from(HANDSHAKE_PAD_MAX);
        let mut pkts: Vec<Vec<u8>> = every_packet()
            .into_iter()
            .filter(|p| kind_of(p) == PacketKind::Handshake)
            .collect();
        // a tiny one: a bare enrollment reply, 1 byte
        assert!(pkts.iter().any(|p| p.len() < 5));
        pkts.sort_by_key(Vec::len);
        for pkt in &pkts {
            let (mut min, mut max) = (usize::MAX, 0);
            let mut seen = std::collections::HashSet::new();
            for _ in 0..6000 {
                let d = o
                    .seal(PacketKind::Handshake, pkt, PadPolicy::Auto { pad_data: 0 })
                    .unwrap();
                min = min.min(d.len());
                max = max.max(d.len());
                seen.insert(d.len());
                assert_eq!(o.open(&d).unwrap().packet, *pkt);
            }
            let base = OVERHEAD + pkt.len();
            if base <= lo {
                // uniform over the common range, whatever the packet
                assert_eq!((min, max), (lo, hi), "{:#04x} len {}", pkt[0], pkt.len());
                assert_eq!(seen.len(), hi - lo + 1, "all lengths occur");
            }
        }
    }

    #[test]
    fn control_messages_get_up_to_63_bytes_of_random_padding() {
        let o = obfs();
        let ping = Message::Ping(7).encode().unwrap();
        let wire = Packet::Data {
            receiver_idx: 1,
            counter: 2,
            ciphertext: vec![0; ping.len() + AEAD_TAG_LEN],
        }
        .encode()
        .unwrap();
        let base = OVERHEAD + wire.len();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..8000 {
            let d = o
                .seal(PacketKind::Control, &wire, PadPolicy::Auto { pad_data: 0 })
                .unwrap();
            assert!((base..=base + 63).contains(&d.len()), "{}", d.len());
            seen.insert(d.len());
            assert_eq!(o.open(&d).unwrap().packet, wire);
        }
        assert_eq!(seen.len(), 64, "every length 0..=63 of padding occurs");
        // with pad_data set, control rounds up like DATA does
        let d = o
            .seal(
                PacketKind::Control,
                &wire,
                PadPolicy::Auto { pad_data: 128 },
            )
            .unwrap();
        assert_eq!(d.len() % 128, 0);
    }

    #[test]
    fn data_is_not_padded_by_default_and_buckets_with_pad_data() {
        let o = obfs();
        let data = every_packet()[3].clone();
        let plain = seal_packet(&o, &data, 0).unwrap();
        assert_eq!(plain.len(), OVERHEAD + data.len());
        for n in [16u16, 64, 100, 512, 1024] {
            for len in [
                1usize, 2, 15, 16, 17, 99, 100, 101, 500, 1000, 1300, 1330, 1400,
            ] {
                let pkt = vec![PKT_DATA_BYTE; len];
                let d = seal_packet(&o, &pkt, n).unwrap();
                let want = (OVERHEAD + len).div_ceil(usize::from(n)) * usize::from(n);
                assert_eq!(
                    d.len(),
                    want.min(MAX_DATAGRAM).max(OVERHEAD + len),
                    "n {n} len {len}"
                );
                assert_eq!(o.open(&d).unwrap().packet, pkt);
            }
        }
        // never beyond the maximum, even for a bucket that does not divide it
        let big = vec![PKT_DATA_BYTE; 1400];
        assert_eq!(seal_packet(&o, &big, 1000).unwrap().len(), MAX_DATAGRAM);
        // a full-size packet is left alone
        let full = vec![PKT_DATA_BYTE; MAX_PACKET];
        assert_eq!(seal_packet(&o, &full, 1472).unwrap().len(), MAX_DATAGRAM);
    }

    const PKT_DATA_BYTE: u8 = 0x04;

    /// The worst-case datagram for the mesh MTU, direct and relayed, and at
    /// the largest IP packet the engine carries.
    #[test]
    fn the_worst_case_datagram_fits_in_a_1500_byte_path() {
        use crate::platform::tun::MTU;
        use crate::routing::MAX_IP_PACKET;
        // the sizes below are built with the real encoders
        let data_packet = |plain_len: usize| {
            Packet::Data {
                receiver_idx: 1,
                counter: 1,
                ciphertext: vec![0; plain_len + AEAD_TAG_LEN],
            }
            .encode()
            .unwrap()
        };
        let ip_message = |ip_len: usize| Message::Ip(vec![0x45; ip_len]).encode().unwrap();
        let direct = |ip_len: usize| OVERHEAD + data_packet(ip_message(ip_len).len()).len();
        let relayed = |ip_len: usize| {
            let inner = data_packet(ip_message(ip_len).len());
            let relay = Message::Relay {
                ip: std::net::Ipv4Addr::new(10, 77, 0, 2),
                inner,
                pad: 0,
            }
            .encode()
            .unwrap();
            OVERHEAD + data_packet(relay.len()).len()
        };
        let mtu = MTU as usize;
        assert_eq!(direct(mtu), 1368);
        assert_eq!(relayed(mtu), 1404);
        assert!(relayed(mtu) <= MAX_DATAGRAM);
        // the engine carries IP packets up to MAX_IP_PACKET; the relayed worst
        // case at that size is exactly the datagram maximum
        assert_eq!(relayed(MAX_IP_PACKET), MAX_DATAGRAM);
        assert!(relayed(MAX_IP_PACKET + 1) > MAX_DATAGRAM);
        assert_eq!(
            data_packet(ip_message(MAX_IP_PACKET).len()).len(),
            crate::lighthouse::MAX_RELAY_INNER
        );
        // with the largest handshake padding: the top of the common range
        // (which starts at the largest datagram of the class)
        assert!(HANDSHAKE_FLOOR + usize::from(HANDSHAKE_PAD_MAX) <= MAX_DATAGRAM);
        assert_eq!(HANDSHAKE_FLOOR, largest_unpadded_handshake_datagram());
        // sealing at the limit really produces a datagram of that size
        let o = obfs();
        let top = vec![PKT_DATA_BYTE; MAX_PACKET];
        assert_eq!(seal_packet(&o, &top, 0).unwrap().len(), MAX_DATAGRAM);
    }

    #[test]
    fn nonces_are_fresh_and_output_hides_the_plaintext() {
        let o = obfs();
        let pkt = vec![PKT_DATA_BYTE; 100];
        let a = seal_packet(&o, &pkt, 0).unwrap();
        let b = seal_packet(&o, &pkt, 0).unwrap();
        assert_ne!(a[..NONCE_LEN], b[..NONCE_LEN]);
        assert_ne!(a, b);
        // no run of the plaintext survives
        assert!(!a.windows(8).any(|w| w == [PKT_DATA_BYTE; 8]));
    }

    /// Seal/open cost for a full-size packet. Printed with `--nocapture`;
    /// the numbers quoted in DESIGN.md come from a release build
    /// (`cargo test --release obfs::tests::seal_and_open_cost -- --nocapture`).
    /// The assertion is only a sanity bound so a slow CI machine passes.
    #[test]
    fn seal_and_open_cost() {
        let o = obfs();
        let pkt = vec![PKT_DATA_BYTE; 1330];
        let rounds = 20_000u32;
        let t = std::time::Instant::now();
        let mut last = Vec::new();
        for _ in 0..rounds {
            last = seal_packet(&o, &pkt, 0).unwrap();
        }
        let seal = t.elapsed() / rounds;
        let t = std::time::Instant::now();
        for _ in 0..rounds {
            assert!(o.open(&last).is_some());
        }
        let open = t.elapsed() / rounds;
        let t = std::time::Instant::now();
        let mut junk = last.clone();
        junk[0] ^= 1;
        for _ in 0..rounds {
            assert!(o.open(&junk).is_none());
        }
        let reject = t.elapsed() / rounds;
        crate::errln!("obfs per 1330-byte packet: seal {seal:?}, open {open:?}, reject {reject:?}");
        // Only a sanity bound: debug builds on a loaded machine are slow,
        // and a timing assertion must not make the suite flaky.
        let limit = std::time::Duration::from_millis(20);
        assert!(seal < limit && open < limit && reject < limit);
    }

    #[test]
    fn drops_are_counted_by_kind() {
        let d = Drops::default();
        d.count(Reject::Invalid);
        d.count(Reject::Invalid);
        d.count(Reject::Stale { skew_secs: 500 });
        d.count(Reject::Replayed);
        d.count(Reject::Replayed);
        d.count(Reject::Replayed);
        d.count(Reject::ReplayFull);
        assert_eq!(
            (d.invalid(), d.stale(), d.replayed(), d.replay_full()),
            (2, 1, 3, 1)
        );
    }

    // ----- replay cache -----

    /// A request marked for one is taken by that one only, under either
    /// secret; one without a mark by everybody, and a refused one is not
    /// remembered.
    #[test]
    fn a_request_is_taken_by_the_one_it_is_for() {
        let now = crate::cert::now_unix();
        let kind = PacketKind::Handshake;
        let studio = Addressee::Node(Ipv4Addr::new(10, 77, 0, 2));
        let nas = Addressee::Node(Ipv4Addr::new(10, 77, 0, 3));
        let pad = PadPolicy::Auto { pad_data: 0 };
        for packet in [&[PKT_HS1, 0, 0, 0, 1][..], &[PKT_ENROLL_REQUEST, 1]] {
            for to in [Addressee::Lighthouse, studio] {
                let d = obfs()
                    .seal_out(None, kind, packet, pad, now_ts(), Some(to))
                    .unwrap();
                for me in [Addressee::Lighthouse, studio, nas] {
                    let o = obfs();
                    o.set_me(me);
                    let want = if me == to {
                        Ok(())
                    } else {
                        Err(Reject::NotForUs)
                    };
                    assert_eq!(o.open_at(&d, now).map(|_| ()), want, "{to:?} at {me:?}");
                    assert_eq!(o.replay.lock().unwrap().is_empty(), want.is_err());
                }
                // one that does not say who it is takes it
                assert!(obfs().open_at(&d, now).is_ok());
            }
            let unmarked = obfs().seal_at(kind, packet, pad, now_ts()).unwrap();
            let o = obfs();
            o.set_me(studio);
            assert!(o.open_at(&unmarked, now).is_ok());
            // no room for a mark: it goes without
            let d = obfs()
                .seal_out(None, kind, packet, PadPolicy::None, now_ts(), Some(nas))
                .unwrap();
            assert!(o.open_at(&d, now).is_ok());
        }
        // under the secret before the current one
        let mut set = SecretSet::initial([7; 32]);
        set = set.rotate([8; 32], 600, now, false).unwrap();
        let o = Obfs::with_secrets(&set);
        o.set_me(studio);
        let hs1 = [PKT_HS1, 0, 0, 0, 1];
        let d = obfs()
            .seal_out(None, kind, &hs1, pad, now_ts(), Some(studio))
            .unwrap();
        assert!(o.open_at(&d, now).is_ok_and(|o| o.previous));
    }

    /// An HS1 sent back to whoever made it is not answered, by it or by a
    /// clone of its layer; anyone else takes it. Its own nonces take no room
    /// from those of others, and the oldest makes way.
    #[test]
    fn a_request_sent_back_to_its_maker_is_not_taken() {
        let (a, b) = (obfs(), obfs());
        let now = crate::cert::now_unix();
        let hs1 = [PKT_HS1, 0, 0, 0, 1];
        let kind = PacketKind::Handshake;
        let d = a
            .seal_out(None, kind, &hs1, PadPolicy::None, now_ts(), None)
            .unwrap();
        assert_eq!(a.clone().open_at(&d, now), Err(Reject::NotForUs));
        assert!(b.open_at(&d, now).is_ok());

        let mut c = ReplayCache::new(2, Duration::from_secs(10));
        let t0 = Instant::now();
        let nonce = |n: usize| {
            let mut x = [0u8; NONCE_LEN];
            x[..8].copy_from_slice(&(n as u64).to_be_bytes());
            x
        };
        for n in 0..=REPLAY_OWN {
            c.own(&nonce(n), t0);
        }
        assert_eq!(c.len(), 0);
        assert_eq!(c.check(&nonce(1), t0), Replay::Own);
        assert_eq!(c.check(&nonce(REPLAY_OWN), t0), Replay::Own);
        // the oldest made way
        assert_eq!(c.check(&nonce(0), t0), Replay::Fresh);
        let later = t0 + Duration::from_secs(10);
        assert_eq!(c.check(&nonce(1), later), Replay::Fresh);
    }

    fn nonce(n: u32) -> [u8; NONCE_LEN] {
        let mut b = [0u8; NONCE_LEN];
        b[..4].copy_from_slice(&n.to_be_bytes());
        b
    }

    #[test]
    fn the_replay_cache_remembers_for_the_ttl_and_then_forgets() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(240);
        let mut c = ReplayCache::new(100, ttl);
        assert_eq!(c.check(&nonce(1), t0), Replay::Fresh);
        assert_eq!(
            c.check(&nonce(2), t0 + Duration::from_secs(100)),
            Replay::Fresh
        );
        assert_eq!(
            c.check(&nonce(1), t0 + Duration::from_secs(1)),
            Replay::Seen
        );
        assert_eq!(
            c.check(&nonce(1), t0 + ttl - Duration::from_millis(1)),
            Replay::Seen
        );
        // one tick later the first is forgotten (and can be remembered
        // afresh); the younger one is still held
        assert_eq!(c.check(&nonce(1), t0 + ttl), Replay::Fresh);
        assert_eq!(c.check(&nonce(2), t0 + ttl), Replay::Seen);
        assert_eq!(c.len(), 2);
        // everything goes in the end, and the memory with it
        let end = t0 + Duration::from_secs(100) + ttl + ttl;
        assert_eq!(c.check(&nonce(3), end), Replay::Fresh);
        assert_eq!(c.len(), 1);
        assert_eq!(c.order.len(), 1, "the expiry queue shrinks with the set");
    }

    #[test]
    fn a_full_replay_cache_refuses_new_nonces_and_keeps_the_old_ones() {
        let t0 = Instant::now();
        let ttl = Duration::from_secs(240);
        let mut c = ReplayCache::new(4, ttl);
        for i in 0..4 {
            assert_eq!(
                c.check(&nonce(i), t0 + Duration::from_secs(u64::from(i))),
                Replay::Fresh
            );
        }
        let now = t0 + Duration::from_secs(10);
        // full: new nonces are refused, however many arrive, and the size
        // does not move
        for i in 100..1000 {
            assert_eq!(c.check(&nonce(i), now), Replay::Full);
        }
        assert_eq!(c.len(), 4);
        // nothing live was evicted: every old one is still a replay
        for i in 0..4 {
            assert_eq!(c.check(&nonce(i), now), Replay::Seen, "{i}");
        }
        // a refused nonce was not remembered: it is fresh once there is room
        let later = t0 + ttl + Duration::from_secs(1);
        // nonces 0 and 1 (t0, t0+1) have expired by now, 2 and 3 have not
        assert_eq!(c.check(&nonce(100), later), Replay::Fresh);
        assert_eq!(c.check(&nonce(101), later), Replay::Fresh);
        assert_eq!(c.check(&nonce(102), later), Replay::Full);
        assert_eq!(c.check(&nonce(2), later), Replay::Seen);
        assert_eq!(c.len(), 4);
    }

    fn hs1_and_data() -> (Vec<u8>, Vec<u8>) {
        let p = every_packet();
        (p[0].clone(), p[3].clone())
    }

    #[test]
    fn open_at_accepts_a_datagram_once() {
        let o = obfs();
        let now = crate::cert::now_unix();
        let t0 = Instant::now();
        let (hs1, data) = hs1_and_data();
        let enroll = every_packet()[4].clone();
        for pkt in [&hs1, &enroll] {
            let d = o.seal(kind_of(pkt), pkt, PadPolicy::None).unwrap();
            assert!(o.open_at_mono(&d, now, t0).is_ok());
            // the same bytes again: from anywhere, a moment or a minute later
            assert_eq!(o.open_at_mono(&d, now, t0), Err(Reject::Replayed));
            assert_eq!(
                o.open_at_mono(&d, now + 60, t0 + Duration::from_secs(60)),
                Err(Reject::Replayed)
            );
            // a freshly sealed copy of the same packet is a new datagram
            let again = o.seal(kind_of(pkt), pkt, PadPolicy::None).unwrap();
            assert_ne!(d, again);
            assert!(o.open_at_mono(&again, now, t0).is_ok());
        }
        // other types are not checked: the Noise layer has its own windows
        let d = o.seal(PacketKind::Data, &data, PadPolicy::None).unwrap();
        for _ in 0..3 {
            assert!(o.open_at_mono(&d, now, t0).is_ok());
        }
        // an unauthentic copy is Invalid, not Replayed
        let mut bad = o.seal(kind_of(&hs1), &hs1, PadPolicy::None).unwrap();
        assert!(o.open_at_mono(&bad, now, t0).is_ok());
        bad[40] ^= 1;
        assert_eq!(o.open_at_mono(&bad, now, t0), Err(Reject::Invalid));
    }

    #[test]
    fn a_stale_datagram_is_not_remembered_and_a_remembered_one_cannot_outlive_its_window() {
        let o = obfs();
        let now = crate::cert::now_unix();
        let t0 = Instant::now();
        let (hs1, _) = hs1_and_data();
        // stale ones never enter the cache
        let old = o
            .seal_at(
                PacketKind::Handshake,
                &hs1,
                PadPolicy::None,
                (now - 3600) as u32,
            )
            .unwrap();
        for _ in 0..3 {
            assert_eq!(
                o.open_at_mono(&old, now, t0),
                Err(Reject::Stale { skew_secs: -3600 })
            );
        }
        assert!(o.replay.lock().unwrap().is_empty());
        // The worst case: a datagram whose `ts` is as far ahead as accepted,
        // taken at the first moment it is. Whatever the clock does after, it
        // is never accepted again: a replay while inside the window, stale
        // once outside, and by then the cache has not yet forgotten it.
        let ts = now as u32 + 1000;
        let d = o
            .seal_at(PacketKind::Handshake, &hs1, PadPolicy::None, ts)
            .unwrap();
        let first = u64::from(ts) - u64::from(TS_WINDOW_SECS);
        assert!(o.open_at_mono(&d, first, t0).is_ok());
        for dt in 1..=(2 * u64::from(TS_WINDOW_SECS) + 100) {
            let r = o.open_at_mono(&d, first + dt, t0 + Duration::from_secs(dt));
            assert!(r.is_err(), "accepted again {dt} s later");
            if dt <= 2 * u64::from(TS_WINDOW_SECS) {
                assert_eq!(r, Err(Reject::Replayed), "{dt}");
            }
        }
        // the entry outlasts the window: at the last second the datagram
        // could be accepted, it is still remembered
        assert!(
            REPLAY_TTL
                > Duration::from_secs(2 * u64::from(TS_WINDOW_SECS)) - Duration::from_secs(1)
        );
    }

    #[test]
    fn open_at_refuses_new_datagrams_when_the_cache_is_full() {
        let o = Obfs::with_replay_cache(&[7u8; 32], 3, REPLAY_TTL);
        let now = crate::cert::now_unix();
        let t0 = Instant::now();
        let (hs1, data) = hs1_and_data();
        let fresh = || {
            o.seal(PacketKind::Handshake, &hs1, PadPolicy::None)
                .unwrap()
        };
        let held: Vec<Vec<u8>> = (0..3).map(|_| fresh()).collect();
        for d in &held {
            assert!(o.open_at_mono(d, now, t0).is_ok());
        }
        assert_eq!(o.open_at_mono(&fresh(), now, t0), Err(Reject::ReplayFull));
        for d in &held {
            assert_eq!(o.open_at_mono(d, now, t0), Err(Reject::Replayed));
        }
        // DATA does not need the cache
        let d = o.seal(PacketKind::Data, &data, PadPolicy::None).unwrap();
        assert!(o.open_at_mono(&d, now, t0).is_ok());
        // a clone shares the cache (one cache per socket)
        let clone = o.clone();
        assert_eq!(clone.open_at_mono(&held[0], now, t0), Err(Reject::Replayed));
    }

    /// The largest handshake-class datagram without padding, built with the
    /// real encoders and a real handshake between two certificates with the
    /// longest name and the most routes.
    fn largest_unpadded_handshake_datagram() -> usize {
        use crate::cert::{Cert, Kind, MAX_NAME_LEN, MAX_ROUTES};
        use crate::session::{generate_static_keypair, Initiator, Responder, TrustAnchor};
        use ed25519_dalek::SigningKey;
        use std::net::Ipv4Addr;
        let ca = SigningKey::generate(&mut rand::rngs::OsRng);
        let capub = ca.verifying_key().to_bytes();
        let party = |last: u8| {
            let kp = generate_static_keypair().unwrap();
            let mut cert = Cert {
                version: 1,
                kind: Kind::Node,
                serial: u64::MAX,
                name: "a".repeat(MAX_NAME_LEN),
                ip: Ipv4Addr::new(10, 77, 0, last),
                prefix: 24,
                pubkey: kp.public,
                exit: true,
                not_before: 0,
                not_after: u64::MAX,
                routes: (0..MAX_ROUTES as u8)
                    .map(|i| (Ipv4Addr::new(172, 16, i, 0), 24))
                    .collect(),
                signature: [0; 64],
            };
            cert.sign(&ca).unwrap();
            (kp, cert)
        };
        let (ka, ca_cert) = party(2);
        let (kb, cb_cert) = party(3);
        assert_eq!(ca_cert.encode().unwrap().len(), crate::cert::MAX_CERT_LEN);
        let anchor = TrustAnchor {
            ca_pub: &capub,
            crl: None,
            now: 100,
        };
        let mut i = Initiator::new(&ka.private, ca_cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&kb.private, cb_cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let m2 = r.write_msg2().unwrap();
        let acc = i.read_msg2(&m2, &anchor, |_| Ok(())).unwrap();
        let (m3, mut sess, _) = acc.write_msg3().unwrap();
        let hs = [
            Packet::Hs1 {
                init_idx: 1,
                msg: m1,
            }
            .encode()
            .unwrap(),
            Packet::Hs2 {
                resp_idx: 2,
                init_idx: 1,
                msg: m2,
            }
            .encode()
            .unwrap(),
            Packet::Hs3 {
                resp_idx: 2,
                msg: m3,
            }
            .encode()
            .unwrap(),
        ];
        let mut sizes = Vec::new();
        for h in &hs {
            sizes.push(OVERHEAD + h.len());
            // the same inside a RELAY, which is itself a DATA packet
            let relay = Message::Relay {
                ip: Ipv4Addr::new(10, 77, 0, 3),
                inner: h.clone(),
                pad: 0,
            }
            .encode()
            .unwrap();
            let (counter, ciphertext) = sess.seal(&relay).unwrap();
            let outer = Packet::Data {
                receiver_idx: 1,
                counter,
                ciphertext,
            }
            .encode()
            .unwrap();
            sizes.push(OVERHEAD + outer.len());
        }
        for p in [
            Packet::EnrollRequest {
                pubkey: [1; 32],
                name: "a".repeat(MAX_NAME_LEN),
            },
            Packet::EnrollPending,
            Packet::EnrollTaken,
            Packet::EnrollIssued {
                cert: ca_cert.encode().unwrap(),
            },
        ] {
            sizes.push(OVERHEAD + p.encode().unwrap().len());
        }
        sizes.into_iter().max().unwrap()
    }

    #[test]
    fn the_handshake_floor_is_the_largest_unpadded_handshake_datagram() {
        let largest = largest_unpadded_handshake_datagram();
        assert_eq!(HANDSHAKE_FLOOR, largest);
        // and the top of the range still fits a datagram, with room to spare
        assert!(HANDSHAKE_FLOOR + usize::from(HANDSHAKE_PAD_MAX) <= MAX_DATAGRAM);
    }

    #[test]
    fn the_skew_line_is_rate_limited_per_source_and_bounded() {
        let d = Drops::default();
        let t0 = Instant::now();
        let a = std::net::Ipv4Addr::new(1, 2, 3, 4);
        let b = std::net::Ipv4Addr::new(1, 2, 3, 5);
        let line = d.skew_line(a, -431, "lighthouse", t0).unwrap();
        assert!(line.contains("431 s") && line.contains("behind") && line.contains("1.2.3.4"));
        assert!(d
            .skew_line(a, -431, "lighthouse", t0 + Duration::from_secs(59))
            .is_none());
        assert!(d
            .skew_line(b, 500, "lighthouse", t0 + Duration::from_secs(1))
            .unwrap()
            .contains("ahead"));
        assert!(d
            .skew_line(a, -431, "lighthouse", t0 + SKEW_LOG_EVERY)
            .is_some());
        // many sources: the table stays bounded
        for i in 0..5000u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i);
            d.skew_line(ip, 999, "x", t0 + Duration::from_secs(200));
        }
        assert!(d.skew_log.lock().unwrap().len() <= SKEW_LOG_MAX);
        // only a stale datagram (valid tag) yields a line; an invalid one never does
        let d = Drops::default();
        assert!(d.reject(Reject::Invalid, a, "x").is_none());
        assert!(d.reject(Reject::Replayed, a, "x").is_none());
        assert!(d
            .reject(
                Reject::Stale { skew_secs: 300 },
                std::net::Ipv4Addr::new(9, 9, 9, 9),
                "x"
            )
            .is_some());
        assert_eq!(d.invalid(), 1);
    }

    /// The most serials a CRL is given: found with the real encoders, a CRL
    /// of `n` serials in a CRL message in a DATA packet, sealed (with the
    /// largest control padding it may be given). It fits a datagram over
    /// IPv6; the 166 of earlier releases still fit one over IPv4.
    #[test]
    fn max_crl_serials_is_the_largest_list_that_fits_an_ipv6_datagram() {
        // 1500 less the IPv6 and UDP headers
        const IPV6: usize = 1452;
        let length = |n: usize| {
            let crl = crate::cert::Crl::new(1, (1..=n as u64).collect())
                .encode()
                .unwrap();
            let msg = Message::Crl(crl).encode().unwrap();
            let wire = Packet::Data {
                receiver_idx: 1,
                counter: 1,
                ciphertext: vec![0; msg.len() + AEAD_TAG_LEN],
            }
            .encode()
            .unwrap();
            obfs()
                .seal(PacketKind::Control, &wire, PadPolicy::Auto { pad_data: 0 })
                .map(|d| d.len())
        };
        // (the length without the padding a control packet is given)
        let fits =
            |n: usize, limit: usize| (0..50).all(|_| length(n).is_some_and(|len| len <= limit));
        assert!(fits(crate::cert::MAX_CRL_SERIALS, IPV6));
        assert!(!fits(crate::cert::MAX_CRL_SERIALS + 1, IPV6));
        assert!(fits(166, MAX_DATAGRAM));
        assert!(length(167).is_none_or(|len| len > MAX_DATAGRAM));
    }

    // ----- secret rotation: the key ring -----

    const NOW: u64 = 1_800_000_000;

    fn two_epochs(grace: u64) -> (Obfs, SecretSet, SecretSet) {
        let old = SecretSet::initial([1u8; 32]);
        let new = old.rotate([2u8; 32], grace, NOW, false).unwrap();
        (Obfs::with_secrets(&new), old, new)
    }

    /// `Obfs` for `set` with the clock pinned to `NOW`.
    fn ring_at(set: &SecretSet) -> Obfs {
        let o = Obfs::new(&[0u8; 32]);
        o.install_at(set, NOW);
        o
    }

    fn sealed(set: &SecretSet, pkt: &[u8]) -> Vec<u8> {
        let o = ring_at(set);
        o.seal_at(kind_of(pkt), pkt, PadPolicy::None, NOW as u32)
            .unwrap()
    }

    #[test]
    fn a_ring_opens_under_the_current_key_and_then_the_previous_one() {
        let (_, old, new) = two_epochs(600);
        let o = ring_at(&new);
        assert_eq!((o.epoch(), o.previous()), (2, Some((1, NOW + 600))));
        let pkt = [0x04u8; 40];
        // a datagram from a node that has the new secret
        let n = o.open_counting(&sealed(&new, &pkt), NOW);
        let opened = n.0.expect("current key");
        assert_eq!((opened.epoch, opened.previous, n.1), (2, false, 1));
        // and one from a node that only has the old one
        let p = o.open_counting(&sealed(&old, &pkt), NOW);
        let opened = p.0.expect("previous key");
        assert_eq!((opened.epoch, opened.previous, p.1), (1, true, 2));
        assert_eq!(opened.packet, pkt);
        // a third secret opens under neither
        let other = SecretSet::initial([3u8; 32]);
        assert!(o.open_counting(&sealed(&other, &pkt), NOW).0.is_none());
    }

    #[test]
    fn a_datagram_that_opens_under_neither_key_costs_at_most_two_mac_checks() {
        let (_, _, new) = two_epochs(600);
        let o = ring_at(&new);
        let junk = vec![0x5Au8; 120];
        assert_eq!(o.open_counting(&junk, NOW), (None, 2), "grace: both keys");
        // out of range lengths cost nothing
        assert_eq!(o.open_counting(&[0u8; 10], NOW).1, 0);
        assert_eq!(o.open_counting(&vec![0u8; MAX_DATAGRAM + 1], NOW).1, 0);
        // after the grace only the current key is tried
        assert_eq!(o.open_counting(&junk, NOW + 600), (None, 1));
        // and with no previous key at all, one
        let solo = ring_at(&SecretSet::initial([1u8; 32]));
        assert_eq!(solo.open_counting(&junk, NOW), (None, 1));
        // the whole receive path for junk: the two checks, plus the
        // rate-limited look for an older wire version, never more
        assert_eq!(o.open_at(&junk, NOW), Err(Reject::Invalid));
    }

    #[test]
    fn the_previous_key_stops_counting_at_its_time_on_the_receivers_clock() {
        let (_, old, new) = two_epochs(600);
        let o = ring_at(&new);
        let pkt = [0x04u8; 40];
        let d = sealed(&old, &pkt);
        assert!(o.open_at(&d, NOW + 599).is_ok());
        // the timer has not run, yet the key is no longer accepted
        assert_eq!(o.open_at(&d, NOW + 600), Err(Reject::Invalid));
        assert_eq!(o.open_at(&d, NOW + 100_000), Err(Reject::Invalid));
        assert!(o.previous().is_some(), "still in memory until expire()");
        // the current key is unaffected
        assert!(o.open_at(&sealed(&new, &pkt), NOW + 100_000).is_ok());
    }

    #[test]
    fn expiry_erases_the_previous_key_and_only_then() {
        let (_, old, new) = two_epochs(600);
        let o = ring_at(&new);
        assert!(!o.expire(NOW + 599));
        assert!(o.previous().is_some());
        assert!(o.expire(NOW + 600));
        assert_eq!(o.previous(), None);
        assert!(!o.expire(NOW + 601), "nothing left");
        // gone for good: even at a time inside the old window
        let d = sealed(&old, &[0x04u8; 40]);
        assert!(o.open_counting(&d, NOW).0.is_none());
        assert_eq!(o.epoch(), 2);
    }

    #[test]
    fn install_swaps_the_keys_and_keeps_the_replay_cache() {
        let o = Obfs::new(&[1u8; 32]);
        let old = SecretSet::initial([1u8; 32]);
        let now = crate::cert::now_unix();
        let hs1 = [0x01u8, 0, 0, 0, 1, 9, 9, 9];
        let d = o
            .seal_at(PacketKind::Handshake, &hs1, PadPolicy::None, now as u32)
            .unwrap();
        assert!(o.open_at(&d, now).is_ok());
        // rotate underneath it
        let new = old.rotate([2u8; 32], 600, now, false).unwrap();
        o.install_at(&new, now);
        assert_eq!((o.epoch(), o.previous()), (2, Some((1, now + 600))));
        // a clone sees the same ring
        let c = o.clone();
        assert_eq!(c.epoch(), 2);
        // the datagram accepted before is still a replay under the old key,
        // which is the previous key now
        assert_eq!(o.open_at(&d, now), Err(Reject::Replayed));
        // a grace-0 install leaves no previous key
        let z = new.rotate([3u8; 32], 0, now + 1, true).unwrap();
        o.install_at(&z, now + 1);
        assert_eq!((o.epoch(), o.previous()), (3, None));
        assert!(o.open_at(&d, now).is_err());
        // an expired previous key is not even installed
        let mut stale = new.clone();
        stale.expire(now + 10_000);
        o.install_at(&new, now + 10_000);
        assert_eq!(o.previous(), None);
        let _ = stale;
    }

    #[test]
    fn the_replay_and_ts_rules_are_the_same_under_either_key() {
        let (_, old, new) = two_epochs(600);
        let o = ring_at(&new);
        let now = NOW;
        let hs1 = [0x01u8, 0, 0, 0, 1, 7, 7, 7, 7];
        let enroll_req = {
            let mut v = vec![0x10u8];
            v.extend_from_slice(&[5u8; 32]);
            v.push(1);
            v.push(b'a');
            v
        };
        for (set, label) in [(&new, "current"), (&old, "previous")] {
            let ring = ring_at(set);
            for pkt in [&hs1[..], &enroll_req[..]] {
                // fresh: accepted once, then a replay
                let d = ring
                    .seal_at(PacketKind::Handshake, pkt, PadPolicy::None, now as u32)
                    .unwrap();
                assert!(o.open_at(&d, now).is_ok(), "{label}");
                assert_eq!(o.open_at(&d, now), Err(Reject::Replayed), "{label}");
                // a recording from long ago: stale, not remembered
                let old_ts = ring
                    .seal_at(
                        PacketKind::Handshake,
                        pkt,
                        PadPolicy::None,
                        (now - 500) as u32,
                    )
                    .unwrap();
                assert!(
                    matches!(o.open_at(&old_ts, now), Err(Reject::Stale { .. })),
                    "{label}"
                );
            }
            // DATA ignores `ts`, as ever
            let data = ring
                .seal_at(PacketKind::Data, &[4u8; 30], PadPolicy::None, 7)
                .unwrap();
            assert!(o.open_at(&data, now).is_ok(), "{label}");
        }
    }

    #[test]
    fn a_reply_is_sealed_under_the_key_the_request_used_while_that_key_lasts() {
        let (_, old, new) = two_epochs(600);
        let o = ring_at(&new);
        let pkt = [0x04u8; 40];
        let seal_under = |e: Option<u32>| {
            let ring = ring_at(&new);
            ring.seal_under(e, PacketKind::Data, &pkt, PadPolicy::None, NOW as u32)
                .unwrap()
        };
        let reader_old = ring_at(&old);
        let reader_new = ring_at(&SecretSet::from_parts(2, [2u8; 32], None).unwrap());
        // asked for epoch 1 (the previous key): only an old-key reader opens it
        let d = seal_under(Some(1));
        assert!(reader_old.open_counting(&d, NOW).0.is_some());
        assert!(reader_new.open_counting(&d, NOW).0.is_none());
        // epoch 2, later ones and no preference: the newest key
        for e in [Some(2), Some(9), None] {
            let d = seal_under(e);
            assert!(reader_new.open_counting(&d, NOW).0.is_some(), "{e:?}");
            assert!(reader_old.open_counting(&d, NOW).0.is_none(), "{e:?}");
        }
        // after the previous key expires, asking for it falls forward
        assert!(o.expire(NOW + 600));
        let d = o
            .seal_under(Some(1), PacketKind::Data, &pkt, PadPolicy::None, NOW as u32)
            .unwrap();
        assert!(reader_new.open_counting(&d, NOW).0.is_some());
        assert!(reader_old.open_counting(&d, NOW).0.is_none());
    }

    #[test]
    fn an_epoch_before_the_previous_key_means_that_key_while_it_lasts() {
        // what a lighthouse holds after two changes close together: it last
        // heard the computer under epoch 2, and the computer has 3 by now
        let set = SecretSet::from_parts(4, [4u8; 32], None).unwrap();
        let o = ring_at(&set);
        o.install_bridge(&set, 3, &[3u8; 32], u64::from(u32::MAX));
        let pkt = [0x04u8; 40];
        let middle = ring_at(&SecretSet::from_parts(3, [3u8; 32], None).unwrap());
        let newest = ring_at(&set);
        let seal = |e: Option<u32>| {
            o.seal_under(e, PacketKind::Data, &pkt, PadPolicy::None, NOW as u32)
                .unwrap()
        };
        for e in [Some(2), Some(1), Some(3)] {
            let d = seal(e);
            assert!(middle.open_counting(&d, NOW).0.is_some(), "{e:?}");
            assert!(newest.open_counting(&d, NOW).0.is_none(), "{e:?}");
        }
        for e in [Some(4), Some(5), None] {
            assert!(newest.open_counting(&seal(e), NOW).0.is_some(), "{e:?}");
        }
        // and with that key gone there is only the newest
        assert!(o.expire(u64::from(u32::MAX)));
        assert!(newest.open_counting(&seal(Some(2)), NOW).0.is_some());
    }

    #[test]
    fn the_other_wire_version_is_still_recognised_with_a_previous_key_held() {
        let (_, _, new) = two_epochs(600);
        let o = ring_at(&new);
        let old = previous_version_datagram(&[2u8; 32], &[0x04; 40]);
        assert_eq!(o.open_at(&old, NOW), Err(Reject::OtherVersion));
        // judged under the current secret only
        std::thread::sleep(PREVIOUS_CHECK_GAP * 2);
        let under_prev = previous_version_datagram(&[1u8; 32], &[0x04; 40]);
        assert_eq!(o.open_at(&under_prev, NOW), Err(Reject::Invalid));
    }

    #[test]
    fn previous_key_acceptances_are_counted() {
        let d = Drops::default();
        assert_eq!(d.previous_key(), 0);
        d.count_previous_key();
        d.count_previous_key();
        assert_eq!(d.previous_key(), 2);
    }
}
