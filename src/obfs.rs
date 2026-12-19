//! The obfuscation layer: the outermost wrapping of every UDP datagram.
//!
//! Without the mesh secret a datagram is indistinguishable from random bytes,
//! and nothing a sender without the secret transmits is ever answered. See
//! DESIGN.md, "Obfuscation", for the threat model; the layout is
//!
//! ```text
//! datagram = nonce [24, random] | masked | tag [8]
//! masked   = XChaCha20(k_mask, nonce) XOR ( ts u32 BE | len u16 BE | packet | padding )
//! tag      = BLAKE2s-MAC(k_tag, nonce | masked)[..8]
//! k_mask   = BLAKE2s-MAC(secret, "meshd-obfs-v2 k_mask")
//! k_tag    = BLAKE2s-MAC(secret, "meshd-obfs-v2 k_tag")
//! ```
//!
//! [`Obfs::open`] verifies the tag, in constant time, before it looks at
//! anything else; a datagram that fails is the caller's to drop silently (and
//! count, see [`Drops`]). Nothing here panics on any input, and opening
//! allocates nothing until the tag has verified, and then no more than the
//! datagram's own length.

use std::sync::atomic::{AtomicU64, Ordering};

use blake2::digest::Mac;
use blake2::Blake2sMac256;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::Key;
use chacha20::{XChaCha20, XNonce};
use rand::Rng;
use subtle::ConstantTimeEq;

use crate::wire::{PKT_ENROLL_REQUEST, PKT_HS1};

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
/// The largest packet that can be wrapped.
pub const MAX_PACKET: usize = MAX_DATAGRAM - OVERHEAD;
/// Padding of handshake and enrollment packets is uniform in `0..=255`.
pub const HANDSHAKE_PAD_MAX: u8 = 255;
/// HS1 and enrollment requests are refused when their `ts` is further than
/// this from the receiver's clock.
pub const TS_WINDOW_SECS: u32 = 120;
/// The largest `pad_data` accepted by the configuration.
pub const MAX_PAD_DATA: u32 = MAX_DATAGRAM as u32;

const DOMAIN_MASK: &[u8] = b"meshd-obfs-v2 k_mask";
const DOMAIN_TAG: &[u8] = b"meshd-obfs-v2 k_tag";

/// What kind of packet is being wrapped; it only chooses the padding under
/// [`PadPolicy::Auto`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketKind {
    /// HS1, HS2, HS3.
    Handshake,
    /// Enrollment request and replies.
    Enroll,
    /// Transport DATA.
    Data,
}

impl PacketKind {
    /// The kind of an encoded packet, from its type byte. Anything that is
    /// not a handshake or enrollment packet counts as DATA.
    pub fn of(packet: &[u8]) -> PacketKind {
        match packet.first() {
            Some(0x01..=0x03) => PacketKind::Handshake,
            Some(0x10..=0x13) => PacketKind::Enroll,
            _ => PacketKind::Data,
        }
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
    /// Handshake and enrollment packets: `Random(255)`. DATA: `Bucket` of
    /// the node's `pad_data` (none when 0).
    Auto {
        pad_data: u16,
    },
}

impl PadPolicy {
    fn resolve(self, kind: PacketKind) -> PadPolicy {
        match (self, kind) {
            (PadPolicy::Auto { .. }, PacketKind::Handshake | PacketKind::Enroll) => {
                PadPolicy::Random(u16::from(HANDSHAKE_PAD_MAX))
            }
            (PadPolicy::Auto { pad_data: 0 }, PacketKind::Data) => PadPolicy::None,
            (PadPolicy::Auto { pad_data }, PacketKind::Data) => PadPolicy::Bucket(pad_data),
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
}

/// Why a datagram was refused. Never sent to anyone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Too short or long, a failed tag, or an inconsistent length field: not
    /// made by a holder of the secret (or damaged on the way).
    Invalid,
    /// Authentic, but an HS1 or enrollment request whose `ts` is outside the
    /// window: a replay, or a clock that is off.
    Stale,
}

/// Is `ts` within [`TS_WINDOW_SECS`] of `now` (Unix seconds)? Wraps like the
/// 32-bit field does.
pub fn ts_in_window(ts: u32, now: u64) -> bool {
    let diff = ts.wrapping_sub(now as u32) as i32;
    diff.unsigned_abs() <= TS_WINDOW_SECS
}

/// Packets whose `ts` must be fresh: the two kinds that make the receiver
/// answer a stranger-shaped request (the rest are protected by the Noise
/// replay windows).
pub fn is_ts_checked(packet: &[u8]) -> bool {
    matches!(packet.first(), Some(&PKT_HS1 | &PKT_ENROLL_REQUEST))
}

impl Opened {
    /// The replay rule: HS1 and enrollment requests must carry a `ts` within
    /// the window; everything else is accepted whatever its `ts`.
    pub fn ts_acceptable(&self, now: u64) -> bool {
        !is_ts_checked(&self.packet) || ts_in_window(self.ts, now)
    }
}

/// Counters for datagrams dropped by the layer. Shared between the socket
/// loop and whoever reports statistics.
#[derive(Debug, Default)]
pub struct Drops {
    invalid: AtomicU64,
    stale: AtomicU64,
}

impl Drops {
    pub fn count(&self, r: Reject) {
        let c = match r {
            Reject::Invalid => &self.invalid,
            Reject::Stale => &self.stale,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// Datagrams without a valid tag, or malformed.
    pub fn invalid(&self) -> u64 {
        self.invalid.load(Ordering::Relaxed)
    }

    /// Authentic HS1 / enrollment requests outside the `ts` window.
    pub fn stale(&self) -> u64 {
        self.stale.load(Ordering::Relaxed)
    }
}

/// The two keys derived from the mesh secret.
#[derive(Clone)]
pub struct Obfs {
    k_mask: [u8; 32],
    /// The tag MAC keyed with `k_tag`, cloned for every datagram.
    tag_mac: Blake2sMac256,
}

impl std::fmt::Debug for Obfs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Obfs(<keys redacted>)")
    }
}

fn derive(secret: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut mac = <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(*secret));
    mac.update(domain);
    mac.finalize().into_bytes().into()
}

impl Obfs {
    pub fn new(secret: &[u8; 32]) -> Obfs {
        let k_tag = derive(secret, DOMAIN_TAG);
        Obfs {
            k_mask: derive(secret, DOMAIN_MASK),
            tag_mac: <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(
                k_tag,
            )),
        }
    }

    fn tag_of(&self, body: &[u8]) -> [u8; TAG_LEN] {
        let mut mac = self.tag_mac.clone();
        mac.update(body);
        let full = mac.finalize().into_bytes();
        let mut t = [0u8; TAG_LEN];
        t.copy_from_slice(&full[..TAG_LEN]);
        t
    }

    fn mask(&self, nonce: &[u8; NONCE_LEN], data: &mut [u8]) {
        // Key and nonce sizes are fixed by the types, so there is no error
        // path that could leave `data` unmasked.
        let mut c = XChaCha20::new(&Key::from(self.k_mask), &XNonce::from(*nonce));
        c.apply_keystream(data);
    }

    /// Wrap `packet` with the clock of this machine. `None` only if the
    /// packet is longer than [`MAX_PACKET`].
    pub fn seal(&self, kind: PacketKind, packet: &[u8], pad: PadPolicy) -> Option<Vec<u8>> {
        self.seal_at(kind, packet, pad, now_ts())
    }

    /// [`Obfs::seal`] for a packet of the kind its type byte says, with the
    /// default padding (`pad_data` as in the node configuration).
    pub fn seal_packet(&self, packet: &[u8], pad_data: u16) -> Option<Vec<u8>> {
        self.seal(PacketKind::of(packet), packet, PadPolicy::Auto { pad_data })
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
        if packet.is_empty() || packet.len() > MAX_PACKET {
            return None;
        }
        let base = OVERHEAD + packet.len();
        let room = MAX_DATAGRAM - base;
        let pad_len = match pad.resolve(kind) {
            PadPolicy::None | PadPolicy::Auto { .. } => 0,
            PadPolicy::Random(max) => rand::thread_rng().gen_range(0..=usize::from(max).min(room)),
            PadPolicy::Bucket(0) => 0,
            PadPolicy::Bucket(n) => {
                let n = usize::from(n);
                (base.div_ceil(n) * n).min(MAX_DATAGRAM).max(base) - base
            }
        };
        let inner_len = INNER_HEADER_LEN + packet.len() + pad_len;
        let mut out = Vec::with_capacity(NONCE_LEN + inner_len + TAG_LEN);
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill(&mut nonce[..]);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ts.to_be_bytes());
        out.extend_from_slice(&u16::try_from(packet.len()).ok()?.to_be_bytes());
        out.extend_from_slice(packet);
        out.resize(NONCE_LEN + inner_len, 0);
        self.mask(&nonce, &mut out[NONCE_LEN..]);
        let tag = self.tag_of(&out);
        out.extend_from_slice(&tag);
        Some(out)
    }

    /// Unwrap a datagram: the tag is checked first and in constant time; a
    /// datagram that does not pass yields `None` and nothing else about it is
    /// looked at. The `ts` is returned, not judged (see [`Obfs::open_at`]).
    pub fn open(&self, datagram: &[u8]) -> Option<Opened> {
        if !(OVERHEAD..=MAX_DATAGRAM).contains(&datagram.len()) {
            return None;
        }
        let (body, tag) = datagram.split_at(datagram.len() - TAG_LEN);
        if !bool::from(self.tag_of(body).ct_eq(tag)) {
            return None;
        }
        let (nonce, masked) = body.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        let mut inner = masked.to_vec();
        self.mask(&nonce, &mut inner);
        let ts = u32::from_be_bytes(inner.get(0..4)?.try_into().ok()?);
        let len = usize::from(u16::from_be_bytes(inner.get(4..6)?.try_into().ok()?));
        let packet = inner.get(INNER_HEADER_LEN..INNER_HEADER_LEN + len)?;
        if packet.is_empty() {
            return None;
        }
        Some(Opened {
            ts,
            packet: packet.to_vec(),
        })
    }

    /// [`Obfs::open`] plus the replay rule at `now` (Unix seconds).
    pub fn open_at(&self, datagram: &[u8], now: u64) -> Result<Opened, Reject> {
        let o = self.open(datagram).ok_or(Reject::Invalid)?;
        if o.ts_acceptable(now) {
            Ok(o)
        } else {
            Err(Reject::Stale)
        }
    }
}

/// This machine's clock as the 32-bit `ts` field.
pub fn now_ts() -> u32 {
    crate::cert::now_unix() as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Message, Packet, AEAD_TAG_LEN};
    use rand::{rngs::StdRng, RngCore, SeedableRng};

    fn obfs() -> Obfs {
        Obfs::new(&[7u8; 32])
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
                let d = o.seal(PacketKind::of(&pkt), &pkt, pad).unwrap();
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
        let k_mask = derive(&secret, b"meshd-obfs-v2 k_mask");
        let mut inner = d[NONCE_LEN..d.len() - TAG_LEN].to_vec();
        let nonce: [u8; NONCE_LEN] = d[..NONCE_LEN].try_into().unwrap();
        XChaCha20::new(&Key::from(k_mask), &XNonce::from(nonce)).apply_keystream(&mut inner);
        assert_eq!(&inner[..4], &[1, 2, 3, 4]);
        assert_eq!(&inner[4..6], &[0, 50]);
        assert_eq!(&inner[6..], &pkt[..]);
        // and the tag, with the documented key
        let k_tag = derive(&secret, b"meshd-obfs-v2 k_tag");
        let mut mac =
            <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(k_tag));
        mac.update(&d[..d.len() - TAG_LEN]);
        assert_eq!(
            &mac.finalize().into_bytes()[..TAG_LEN],
            &d[d.len() - TAG_LEN..]
        );
    }

    #[test]
    fn any_flipped_bit_is_rejected() {
        let o = obfs();
        for pkt in every_packet() {
            let d = o.seal_packet(&pkt, 0).unwrap();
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
            let d = a.seal_packet(&pkt, 0).unwrap();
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
        let d = o.seal_packet(&every_packet()[0], 0).unwrap();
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
        let k_mask = derive(&secret, b"meshd-obfs-v2 k_mask");
        for (len, body) in [(100u16, 10usize), (0, 10), (u16::MAX, 40)] {
            let mut d = vec![9u8; NONCE_LEN];
            let mut inner = vec![0u8; INNER_HEADER_LEN + body];
            inner[4..6].copy_from_slice(&len.to_be_bytes());
            let nonce: [u8; NONCE_LEN] = d[..NONCE_LEN].try_into().unwrap();
            XChaCha20::new(&Key::from(k_mask), &XNonce::from(nonce)).apply_keystream(&mut inner);
            d.extend_from_slice(&inner);
            let tag = o.tag_of(&d);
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
            let d = o
                .seal_at(PacketKind::of(pkt), pkt, PadPolicy::None, ts)
                .unwrap();
            o.open_at(&d, now)
        };
        let pkts = every_packet();
        let (hs1, enroll) = (&pkts[0], &pkts[4]);
        for p in [hs1, enroll] {
            assert!(at(p, 0).is_ok());
            assert!(at(p, 120).is_ok());
            assert!(at(p, -120).is_ok());
            assert_eq!(at(p, 121), Err(Reject::Stale));
            assert_eq!(at(p, -121), Err(Reject::Stale));
            assert_eq!(at(p, -86_400), Err(Reject::Stale));
            assert_eq!(at(p, 3_000_000), Err(Reject::Stale));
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

    #[test]
    fn handshake_and_enrollment_padding_is_uniform_in_range() {
        let o = obfs();
        for pkt in every_packet() {
            if PacketKind::of(&pkt) == PacketKind::Data {
                continue;
            }
            let (mut min, mut max) = (usize::MAX, 0);
            let mut seen = std::collections::HashSet::new();
            for _ in 0..4000 {
                let d = o.seal_packet(&pkt, 0).unwrap();
                let pad = d.len() - OVERHEAD - pkt.len();
                min = min.min(pad);
                max = max.max(pad);
                seen.insert(pad);
                assert_eq!(o.open(&d).unwrap().packet, pkt);
            }
            assert_eq!(min, 0, "{:#04x}", pkt[0]);
            assert_eq!(max, 255, "{:#04x}", pkt[0]);
            assert_eq!(seen.len(), 256, "all 256 lengths occur");
        }
    }

    #[test]
    fn data_is_not_padded_by_default_and_buckets_with_pad_data() {
        let o = obfs();
        let data = every_packet()[3].clone();
        let plain = o.seal_packet(&data, 0).unwrap();
        assert_eq!(plain.len(), OVERHEAD + data.len());
        for n in [16u16, 64, 100, 512, 1024] {
            for len in [
                1usize, 2, 15, 16, 17, 99, 100, 101, 500, 1000, 1300, 1330, 1400,
            ] {
                let pkt = vec![PKT_DATA_BYTE; len];
                let d = o.seal_packet(&pkt, n).unwrap();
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
        assert_eq!(o.seal_packet(&big, 1000).unwrap().len(), MAX_DATAGRAM);
        // a full-size packet is left alone
        let full = vec![PKT_DATA_BYTE; MAX_PACKET];
        assert_eq!(o.seal_packet(&full, 1472).unwrap().len(), MAX_DATAGRAM);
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
            }
            .encode()
            .unwrap();
            OVERHEAD + data_packet(relay.len()).len()
        };
        let mtu = MTU as usize;
        assert_eq!(direct(mtu), 1368);
        assert_eq!(relayed(mtu), 1402);
        assert!(relayed(mtu) <= MAX_DATAGRAM);
        // the engine carries IP packets up to MAX_IP_PACKET; the relayed worst
        // case at that size is exactly the datagram maximum
        assert_eq!(relayed(MAX_IP_PACKET), MAX_DATAGRAM);
        assert!(relayed(MAX_IP_PACKET + 1) > MAX_DATAGRAM);
        assert_eq!(
            data_packet(ip_message(MAX_IP_PACKET).len()).len(),
            crate::lighthouse::MAX_RELAY_INNER
        );
        // with the largest handshake padding
        let max_cert = 1 + 1 + 8 + 1 + 32 + 4 + 1 + 32 + 1 + 8 + 8 + 1 + 32 * 5 + 64;
        let hs3 = 1 + 4 + 48 + max_cert + AEAD_TAG_LEN;
        let hs2 = 1 + 4 + 4 + 32 + 48 + max_cert + AEAD_TAG_LEN;
        assert!(OVERHEAD + usize::from(HANDSHAKE_PAD_MAX) + hs2.max(hs3) <= MAX_DATAGRAM);
        // sealing at the limit really produces a datagram of that size
        let o = obfs();
        let top = vec![PKT_DATA_BYTE; MAX_PACKET];
        assert_eq!(o.seal_packet(&top, 0).unwrap().len(), MAX_DATAGRAM);
    }

    #[test]
    fn nonces_are_fresh_and_output_hides_the_plaintext() {
        let o = obfs();
        let pkt = vec![PKT_DATA_BYTE; 100];
        let a = o.seal_packet(&pkt, 0).unwrap();
        let b = o.seal_packet(&pkt, 0).unwrap();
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
            last = o.seal_packet(&pkt, 0).unwrap();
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
        println!("obfs per 1330-byte packet: seal {seal:?}, open {open:?}, reject {reject:?}");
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
        d.count(Reject::Stale);
        assert_eq!((d.invalid(), d.stale()), (2, 1));
    }
}
