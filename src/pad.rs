//! `pad_data`: how much padding DATA datagrams get.
//!
//! A [`PadData`] is the setting itself (off, round up to a multiple of `N`,
//! or constant size), as written in `config.toml` and `mesh.toml`, given on
//! the command line, and advertised by the lighthouse. [`PadData::policy`]
//! turns it into the [`PadPolicy`] for one datagram, which is what the
//! obfuscation layer applies; the sizes it needs are computed here from the
//! real header lengths. See DESIGN.md, "Padding and overhead".

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::obfs::{
    PacketKind, PadPolicy, CONTROL_PAD_MAX, HANDSHAKE_FLOOR, HANDSHAKE_PAD_MAX, MAX_PAD_DATA,
    OVERHEAD,
};
use crate::wire::{DATA_HEADER_LEN, RELAY_HEADER_LEN};

/// Smallest bucket size accepted. 1 would round to a multiple of 1: no
/// padding at all, which is `0`.
pub const MIN_BUCKET: u16 = 2;
/// The value of [`PadData::Mtu`] in a message.
const WIRE_MTU: u16 = u16::MAX;

/// The tunnel MTU the constant size is computed for.
fn mtu() -> usize {
    crate::platform::tun::MTU as usize
}

/// The datagram that carries a full-MTU IP packet straight to a peer: the
/// IP packet, 1 message type, the AEAD tag, the DATA header and the
/// obfuscation overhead. 1368 bytes for an MTU of 1300.
pub fn direct_max() -> usize {
    mtu() + 1 + crate::wire::AEAD_TAG_LEN + DATA_HEADER_LEN + OVERHEAD
}

/// The datagram that carries a full-MTU IP packet through the lighthouse
/// (on either leg): the inner DATA packet inside a RELAY message inside
/// another DATA packet. 1404 bytes for an MTU of 1300. This is also the
/// constant size on the link between a node and the lighthouse.
pub fn relayed_max() -> usize {
    let inner = DATA_HEADER_LEN + crate::wire::AEAD_TAG_LEN + 1 + mtu();
    OVERHEAD + DATA_HEADER_LEN + crate::wire::AEAD_TAG_LEN + RELAY_HEADER_LEN + inner
}

/// Which link a datagram travels, for the constant size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// To another node.
    Peer,
    /// Between a node and the lighthouse: the size of a relayed packet, so
    /// that the relays and the lighthouse's own messages look alike.
    Lighthouse,
}

/// The `pad_data` setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PadData {
    /// No padding of DATA (control messages still get random padding).
    #[default]
    Off,
    /// Round every datagram that carries DATA up to a multiple of this many
    /// bytes (2 to 1472), but never past 1472.
    Bucket(u16),
    /// Constant size: pad every datagram that carries DATA to the largest
    /// one the tunnel MTU allows for the link.
    Mtu,
}

impl PadData {
    /// From a number: 0 is off, 1 and anything above the largest datagram
    /// are refused.
    pub fn from_number(n: u64) -> Result<PadData, String> {
        match n {
            0 => Ok(PadData::Off),
            1 => Err("pad_data 1 would pad nothing; use 0 to turn padding off".to_owned()),
            n if n > u64::from(MAX_PAD_DATA) => Err(format!(
                "pad_data {n} is larger than the largest datagram ({MAX_PAD_DATA})"
            )),
            n => Ok(PadData::Bucket(n as u16)),
        }
    }

    /// The encoding in a lighthouse message: 0 off, 0xFFFF constant size,
    /// otherwise the bucket size. `None` for a value that is no setting.
    pub fn from_wire(v: u16) -> Option<PadData> {
        match v {
            WIRE_MTU => Some(PadData::Mtu),
            v => PadData::from_number(u64::from(v)).ok(),
        }
    }

    pub fn to_wire(self) -> u16 {
        match self {
            PadData::Off => 0,
            PadData::Bucket(n) => n,
            PadData::Mtu => WIRE_MTU,
        }
    }

    pub fn is_off(self) -> bool {
        self == PadData::Off
    }

    /// The padding for one datagram of class `kind` on `link`.
    ///
    /// Handshake-class datagrams always use their common length range. With
    /// padding off a control message gets a random `0..=63` bytes and DATA
    /// none; otherwise control messages and DATA are padded alike.
    pub fn policy(self, kind: PacketKind, link: Link) -> PadPolicy {
        match (kind, self) {
            (PacketKind::Sized, _) => PadPolicy::None,
            (PacketKind::Handshake, _) => PadPolicy::Range {
                floor: HANDSHAKE_FLOOR as u16,
                extra: u16::from(HANDSHAKE_PAD_MAX),
            },
            (PacketKind::Control, PadData::Off) => PadPolicy::Random(CONTROL_PAD_MAX),
            (PacketKind::Data, PadData::Off) => PadPolicy::None,
            (_, PadData::Bucket(n)) => PadPolicy::Bucket(n),
            (_, PadData::Mtu) => PadPolicy::To(match link {
                Link::Peer => direct_max(),
                Link::Lighthouse => relayed_max(),
            } as u16),
        }
    }

    /// The `pad` of a RELAY message that carries `inner_len` bytes of a
    /// packet of class `kind` to the lighthouse: what the sender adds so
    /// that the datagram on both legs is padded as that class is. The
    /// handshake class is padded by the obfuscation layer instead (0).
    pub fn relay_pad(self, kind: PacketKind, inner_len: usize) -> u16 {
        if matches!(kind, PacketKind::Handshake | PacketKind::Sized) {
            return 0;
        }
        let base = relay_base(inner_len);
        let policy = self.policy(kind, Link::Lighthouse);
        u16::try_from(policy.amount(kind, base)).unwrap_or(0)
    }
}

/// A datagram that carries a RELAY of `inner_len` bytes, without padding.
fn relay_base(inner_len: usize) -> usize {
    OVERHEAD + DATA_HEADER_LEN + crate::wire::AEAD_TAG_LEN + RELAY_HEADER_LEN + inner_len
}

/// As much of the `pad` of a RELAY as still fits a datagram of `max` bytes.
pub fn relay_pad_within(pad: u16, inner_len: usize, max: usize) -> u16 {
    let room = max.saturating_sub(relay_base(inner_len));
    pad.min(u16::try_from(room).unwrap_or(u16::MAX))
}

impl fmt::Display for PadData {
    /// The way the setting is written: `0`, `256`, `mtu`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PadData::Off => f.write_str("0"),
            PadData::Bucket(n) => write!(f, "{n}"),
            PadData::Mtu => f.write_str("mtu"),
        }
    }
}

impl FromStr for PadData {
    type Err = String;

    /// A number (see [`PadData::from_number`]) or `mtu`.
    fn from_str(s: &str) -> Result<PadData, String> {
        let t = s.trim();
        if t.eq_ignore_ascii_case("mtu") {
            return Ok(PadData::Mtu);
        }
        match t.parse::<u64>() {
            Ok(n) => PadData::from_number(n),
            Err(_) => Err(format!(
                "pad_data must be 0 (off), a number from {MIN_BUCKET} to {MAX_PAD_DATA}, or \
                 \"mtu\", not {t:?}"
            )),
        }
    }
}

impl Serialize for PadData {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            PadData::Mtu => s.serialize_str("mtu"),
            other => s.serialize_u16(other.to_wire()),
        }
    }
}

impl<'de> Deserialize<'de> for PadData {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<PadData, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = PadData;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("0, a number from 2 to 1472, or \"mtu\"")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<PadData, E> {
                PadData::from_number(v).map_err(E::custom)
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<PadData, E> {
                u64::try_from(v)
                    .map_err(|_| E::custom("pad_data must not be negative"))
                    .and_then(|v| self.visit_u64(v))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<PadData, E> {
                v.parse().map_err(E::custom)
            }
        }
        d.deserialize_any(V)
    }
}

/// Where a node's effective `pad_data` comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PadSource {
    /// Set in the node's own `config.toml` (an explicit `0` included).
    Config,
    /// Not set there; the lighthouse's mesh-wide default.
    Lighthouse,
    /// Set nowhere (or the lighthouse has not been heard yet): off.
    Off,
}

impl fmt::Display for PadSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PadSource::Config => "config",
            PadSource::Lighthouse => "lighthouse",
            PadSource::Off => "off",
        })
    }
}

/// A node's setting and the lighthouse's default, and what they make.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PadChoice {
    /// `pad_data` in `config.toml`, if it is there.
    pub local: Option<PadData>,
    /// The mesh-wide default the lighthouse last advertised.
    pub advertised: Option<PadData>,
}

impl PadChoice {
    /// The node's own setting wins, `0` included.
    pub fn effective(&self) -> (PadData, PadSource) {
        match (self.local, self.advertised) {
            (Some(p), _) => (p, PadSource::Config),
            (None, Some(p)) if !p.is_off() => (p, PadSource::Lighthouse),
            _ => (PadData::Off, PadSource::Off),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_accepts_zero_numbers_in_range_and_mtu() {
        assert_eq!("0".parse(), Ok(PadData::Off));
        assert_eq!("2".parse(), Ok(PadData::Bucket(2)));
        assert_eq!(" 256 ".parse(), Ok(PadData::Bucket(256)));
        assert_eq!("1472".parse(), Ok(PadData::Bucket(1472)));
        assert_eq!("mtu".parse(), Ok(PadData::Mtu));
        assert_eq!("MTU".parse(), Ok(PadData::Mtu));
        for bad in [
            "1",
            "1473",
            "65535",
            "65536",
            "-1",
            "",
            "abc",
            "off",
            "256b",
            "0x10",
            "2.5",
            "mtu2",
            "99999999999999999999",
        ] {
            assert!(bad.parse::<PadData>().is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn the_wire_encoding_round_trips_and_refuses_nonsense() {
        for p in [
            PadData::Off,
            PadData::Bucket(2),
            PadData::Bucket(256),
            PadData::Bucket(1472),
            PadData::Mtu,
        ] {
            assert_eq!(PadData::from_wire(p.to_wire()), Some(p));
            assert_eq!(p.to_string().parse(), Ok(p));
        }
        for v in [1u16, 1473, 4000, 0xFFFE] {
            assert_eq!(PadData::from_wire(v), None, "{v}");
        }
    }

    #[test]
    fn toml_takes_numbers_and_the_word_mtu() {
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct T {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pad_data: Option<PadData>,
        }
        for (text, want) in [
            ("", None),
            ("pad_data = 0", Some(PadData::Off)),
            ("pad_data = 256", Some(PadData::Bucket(256))),
            ("pad_data = \"mtu\"", Some(PadData::Mtu)),
            ("pad_data = \"512\"", Some(PadData::Bucket(512))),
        ] {
            let t: T = toml::from_str(text).unwrap();
            assert_eq!(t, T { pad_data: want }, "{text}");
            let back: T = toml::from_str(&toml::to_string(&t).unwrap()).unwrap();
            assert_eq!(back, t);
        }
        for bad in [
            "pad_data = 1",
            "pad_data = 1473",
            "pad_data = -5",
            "pad_data = \"on\"",
            "pad_data = \"\"",
            "pad_data = true",
            "pad_data = 2.5",
            "pad_data = [1]",
        ] {
            assert!(toml::from_str::<T>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_constant_sizes_follow_from_the_real_header_lengths() {
        assert_eq!(mtu(), 1300);
        assert_eq!(direct_max(), 1368);
        assert_eq!(relayed_max(), 1404);
        assert!(relayed_max() <= crate::obfs::MAX_DATAGRAM);
    }

    #[test]
    fn padding_stops_at_what_an_ipv6_path_carries() {
        use crate::obfs::MAX_DATAGRAM6;
        for p in [PadData::Bucket(1472), PadData::Bucket(1000), PadData::Mtu] {
            for base in [OVERHEAD + 1, 1001, 1400, MAX_DATAGRAM6, MAX_DATAGRAM6 + 1] {
                let policy = p.policy(PacketKind::Data, Link::Peer);
                let extra = policy
                    .within(PacketKind::Data, base, MAX_DATAGRAM6)
                    .amount(PacketKind::Data, base);
                assert!(
                    base + extra <= MAX_DATAGRAM6.max(base),
                    "{p} {base} {extra}"
                );
                // and no less than the path allows
                let free = policy.amount(PacketKind::Data, base);
                assert_eq!(
                    extra,
                    free.min(MAX_DATAGRAM6.saturating_sub(base)),
                    "{p} {base}"
                );
            }
            // the padding inside a RELAY, the same
            for inner in [1, 100, 1000, 1330] {
                let pad = p.relay_pad(PacketKind::Data, inner);
                let fit = relay_pad_within(pad, inner, MAX_DATAGRAM6);
                assert!(relay_base(inner) + usize::from(fit) <= MAX_DATAGRAM6);
                assert!(fit == pad || relay_base(inner) + usize::from(fit) == MAX_DATAGRAM6);
            }
        }
    }

    #[test]
    fn the_policy_follows_the_mode_and_the_class() {
        use PacketKind::{Control, Data, Handshake};
        let hs = PadPolicy::Range {
            floor: 501,
            extra: 255,
        };
        for p in [PadData::Off, PadData::Bucket(64), PadData::Mtu] {
            assert_eq!(p.policy(Handshake, Link::Peer), hs);
            assert_eq!(p.policy(Handshake, Link::Lighthouse), hs);
        }
        assert_eq!(
            PadData::Off.policy(Control, Link::Peer),
            PadPolicy::Random(63)
        );
        assert_eq!(PadData::Off.policy(Data, Link::Peer), PadPolicy::None);
        for k in [Control, Data] {
            assert_eq!(
                PadData::Bucket(64).policy(k, Link::Peer),
                PadPolicy::Bucket(64)
            );
            assert_eq!(PadData::Mtu.policy(k, Link::Peer), PadPolicy::To(1368));
            assert_eq!(
                PadData::Mtu.policy(k, Link::Lighthouse),
                PadPolicy::To(1404)
            );
        }
    }

    #[test]
    fn explicit_setting_beats_the_default_including_zero() {
        let mut c = PadChoice::default();
        assert_eq!(c.effective(), (PadData::Off, PadSource::Off));
        c.advertised = Some(PadData::Bucket(256));
        assert_eq!(c.effective(), (PadData::Bucket(256), PadSource::Lighthouse));
        c.local = Some(PadData::Off);
        assert_eq!(c.effective(), (PadData::Off, PadSource::Config));
        c.local = Some(PadData::Mtu);
        assert_eq!(c.effective(), (PadData::Mtu, PadSource::Config));
        c.local = None;
        c.advertised = Some(PadData::Off);
        assert_eq!(c.effective(), (PadData::Off, PadSource::Off));
    }

    // ---- the math at the boundaries ----

    use crate::obfs::{Obfs, MAX_DATAGRAM};
    use crate::wire::{Message, Packet, AEAD_TAG_LEN};
    use std::net::Ipv4Addr;

    const MODES: [PadData; 8] = [
        PadData::Off,
        PadData::Bucket(2),
        PadData::Bucket(64),
        PadData::Bucket(100),
        PadData::Bucket(256),
        PadData::Bucket(1000),
        PadData::Bucket(1472),
        PadData::Mtu,
    ];

    /// The length of a datagram of `base` bytes without padding, after the
    /// padding of `policy` (the real arithmetic, without sealing anything).
    fn padded(policy: PadPolicy, kind: PacketKind, base: usize) -> usize {
        base + policy.amount(kind, base)
    }

    #[test]
    fn bucket_math_at_every_boundary() {
        for n in [2usize, 3, 16, 64, 100, 256, 736, 1000, 1471, 1472] {
            let last = (MAX_DATAGRAM / n) * n;
            let mut sizes = vec![OVERHEAD + 1, OVERHEAD + 2, MAX_DATAGRAM - 1, MAX_DATAGRAM];
            for k in 1..=MAX_DATAGRAM / n {
                for d in [-1i64, 0, 1] {
                    let b = (k * n) as i64 + d;
                    if (OVERHEAD as i64..=MAX_DATAGRAM as i64).contains(&b) {
                        sizes.push(b as usize);
                    }
                }
            }
            for base in sizes {
                let want = if base > last {
                    // past the last multiple: the cap itself
                    MAX_DATAGRAM
                } else {
                    base.div_ceil(n) * n
                };
                let kind = PacketKind::Data;
                let got = padded(
                    PadData::Bucket(n as u16).policy(kind, Link::Peer),
                    kind,
                    base,
                );
                assert_eq!(got, want, "n {n} base {base}");
                // control messages are bucketed the same way
                let k2 = PacketKind::Control;
                assert_eq!(
                    padded(PadData::Bucket(n as u16).policy(k2, Link::Peer), k2, base),
                    want,
                    "control, n {n} base {base}"
                );
            }
        }
    }

    #[test]
    fn constant_size_math_at_every_boundary() {
        for (link, max) in [
            (Link::Peer, direct_max()),
            (Link::Lighthouse, relayed_max()),
        ] {
            for kind in [PacketKind::Data, PacketKind::Control] {
                for base in [OVERHEAD + 1, 100, max - 1, max, max + 1, MAX_DATAGRAM] {
                    let got = padded(PadData::Mtu.policy(kind, link), kind, base);
                    assert_eq!(got, base.max(max), "{link:?} {kind:?} base {base}");
                }
            }
        }
    }

    #[test]
    fn off_pads_control_randomly_and_data_not_at_all() {
        let base = 100;
        let none = padded(
            PadData::Off.policy(PacketKind::Data, Link::Peer),
            PacketKind::Data,
            base,
        );
        assert_eq!(none, base);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..6000 {
            let k = PacketKind::Control;
            seen.insert(padded(PadData::Off.policy(k, Link::Peer), k, base) - base);
        }
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            (0..=63).collect::<Vec<_>>()
        );
        // never past the cap, however near it
        for b in MAX_DATAGRAM - 3..=MAX_DATAGRAM {
            for _ in 0..200 {
                let k = PacketKind::Control;
                assert!(padded(PadData::Off.policy(k, Link::Peer), k, b) <= MAX_DATAGRAM);
            }
        }
    }

    fn data_packet(plain_len: usize) -> Vec<u8> {
        Packet::Data {
            receiver_idx: 1,
            counter: 1,
            ciphertext: vec![0; plain_len + AEAD_TAG_LEN],
        }
        .encode()
        .unwrap()
    }

    /// The datagram length when `inner` is relayed by a sender with `mode`
    /// (leg to the lighthouse) and a lighthouse with `lh` (leg from it).
    fn relayed_legs(
        o: &Obfs,
        mode: PadData,
        lh: PadData,
        kind: PacketKind,
        inner: &[u8],
    ) -> (usize, usize) {
        let pad = mode.relay_pad(kind, inner.len());
        let relay = |pad| {
            Message::Relay {
                ip: Ipv4Addr::new(10, 77, 0, 2),
                inner: inner.to_vec(),
                pad,
            }
            .encode()
            .unwrap()
        };
        let outer = data_packet(relay(pad).len());
        let a = o
            .seal(
                PacketKind::Sized,
                &outer,
                mode.policy(PacketKind::Sized, Link::Lighthouse),
            )
            .unwrap();
        // the lighthouse repeats the amount and applies its own setting
        let b = o
            .seal(
                PacketKind::Data,
                &outer,
                lh.policy(PacketKind::Data, Link::Lighthouse),
            )
            .unwrap();
        (a.len(), b.len())
    }

    /// Every padding mode, direct and relayed, at every IP packet size that
    /// matters: nothing goes past the 1472-byte cap, and each mode gives the
    /// lengths it promises.
    #[test]
    fn the_cap_holds_in_every_mode_direct_and_relayed() {
        use crate::routing::MAX_IP_PACKET;
        let o = Obfs::new(&[3u8; 32]);
        let mtu = mtu();
        let ip_msg = |n: usize| Message::Ip(vec![0x45; n]).encode().unwrap().len();
        let sizes = [
            1usize,
            20,
            28,
            60,
            576,
            1000,
            1228,
            1229,
            1230,
            mtu - 1,
            mtu,
            mtu + 1,
            MAX_IP_PACKET - 1,
            MAX_IP_PACKET,
        ];
        for ip_len in sizes {
            let direct = data_packet(ip_msg(ip_len));
            let inner = data_packet(ip_msg(ip_len));
            for mode in MODES {
                // straight to a peer
                for kind in [PacketKind::Data, PacketKind::Control] {
                    let d = o
                        .seal(kind, &direct, mode.policy(kind, Link::Peer))
                        .unwrap();
                    assert!(
                        d.len() <= MAX_DATAGRAM,
                        "{mode:?} direct {ip_len}: {}",
                        d.len()
                    );
                    check_shape(
                        mode,
                        d.len(),
                        OVERHEAD + direct.len(),
                        direct_max(),
                        ip_len <= mtu,
                    );
                }
                // through the lighthouse, with every lighthouse setting
                for lh in MODES {
                    let (a, b) = relayed_legs(&o, mode, lh, PacketKind::Data, &inner);
                    assert!(
                        a <= MAX_DATAGRAM && b <= MAX_DATAGRAM,
                        "{mode:?}/{lh:?} {ip_len}: {a} {b}"
                    );
                    let natural = OVERHEAD + data_packet(RELAY_HEADER_LEN + inner.len()).len();
                    check_shape(mode, a, natural, relayed_max(), ip_len <= mtu);
                    // the second leg: the sender's padding is repeated and the
                    // lighthouse's setting applies on top (it cannot take
                    // padding away, so a constant size needs the first leg
                    // to be no longer than it)
                    check_shape(lh, b, a, relayed_max(), ip_len <= mtu && a <= relayed_max());
                }
            }
        }
    }

    /// `len` is what `mode` promises for a datagram of `natural` bytes
    /// unpadded, when `max` is its constant size.
    fn check_shape(mode: PadData, len: usize, natural: usize, max: usize, fits_mtu: bool) {
        match mode {
            PadData::Off => assert!(len >= natural),
            PadData::Bucket(n) => {
                let n = usize::from(n);
                let last = MAX_DATAGRAM / n * n;
                assert!(
                    len.is_multiple_of(n) || len == MAX_DATAGRAM,
                    "{mode:?}: {len} (natural {natural})"
                );
                assert!(len >= natural);
                if natural > last {
                    assert_eq!(len, MAX_DATAGRAM);
                }
            }
            PadData::Mtu => {
                if fits_mtu {
                    assert_eq!(len, max, "constant size, natural {natural}");
                } else {
                    assert!(len >= natural);
                }
            }
        }
    }

    #[test]
    fn a_relayed_keepalive_is_padded_by_its_class_on_both_legs() {
        // a PING inside a relayed session, lighthouse and sender not padding
        let o = Obfs::new(&[3u8; 32]);
        let inner = data_packet(Message::Ping(1).encode().unwrap().len());
        let mut a_lens = std::collections::BTreeSet::new();
        for _ in 0..4000 {
            let (a, b) = relayed_legs(&o, PadData::Off, PadData::Off, PacketKind::Control, &inner);
            assert_eq!(a, b, "the lighthouse repeats the sender's padding");
            a_lens.insert(a);
        }
        assert_eq!(a_lens.len(), 64, "random over 0..=63 bytes of padding");
    }
}
