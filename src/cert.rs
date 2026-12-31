//! Compact binary certificates and revocation lists, plus small helpers
//! (CIDR arithmetic, verification codes).
//!
//! Layouts follow docs/DESIGN.md; integers are big-endian.

use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use snow::params::DHChoice;
use snow::resolvers::{CryptoResolver, DefaultResolver};

use crate::codec::Reader;
use crate::error::{Error, Result};

pub const CERT_VERSION: u8 = 1;
pub const MAX_NAME_LEN: usize = 32;
pub const MAX_ROUTES: usize = 32;
/// The most serials a revocation list is given: the lighthouse sends it as
/// one CRL message in one DATA datagram, which over IPv6 is at most 1452
/// bytes (76 + 8 per serial inside a message, plus the Noise, packet and
/// obfuscation overhead). A test builds one with the real encoders and
/// checks this is the largest that fits. The list is never fragmented;
/// `meshd revoke` prunes expired serials and refuses to grow past this. A
/// longer one of an earlier release (up to 166, which fits IPv4 and TCP) is
/// read and sent as it is.
pub const MAX_CRL_SERIALS: usize = 163;
/// The longest encoded certificate: the longest name, the most routes, plus
/// the signature (a test builds one and checks).
pub const MAX_CERT_LEN: usize =
    1 + 1 + 8 + 1 + MAX_NAME_LEN + 4 + 1 + 32 + 1 + 8 + 8 + 1 + 5 * MAX_ROUTES + 64;
/// `not_before` is set this far in the past to tolerate clock skew.
pub(crate) const BACKDATE_SECS: u64 = 300;
/// A certificate is renewed when less than this is left of it...
const RENEW_BEFORE_SECS: u64 = 90 * 86_400;
/// ...or, if it was issued for less than this, less than a third of its life.
const SHORT_LIFE_SECS: u64 = 270 * 86_400;
/// A certificate with less than this left that has not been renewed is
/// warned about.
const WARN_BEFORE_SECS: u64 = 30 * 86_400;
const CERT_DOMAIN: &[u8] = b"meshd-cert-v1";
const CRL_DOMAIN: &[u8] = b"meshd-crl-v1";
const FLAG_EXIT: u8 = 0x01;

/// Current time as seconds since the Unix epoch.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Node = 0,
    Lighthouse = 1,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub version: u8,
    pub kind: Kind,
    pub serial: u64,
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub pubkey: [u8; 32],
    pub exit: bool,
    pub not_before: u64,
    pub not_after: u64,
    pub routes: Vec<(Ipv4Addr, u8)>,
    pub signature: [u8; 64],
}

/// Names are `[a-z0-9-]{1,32}`.
pub fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(Error::invalid("name must match [a-z0-9-]{1,32}"))
    }
}

fn signing_input(domain: &[u8], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + body.len());
    m.extend_from_slice(domain);
    m.extend_from_slice(body);
    m
}

fn verify_sig(ca_pub: &[u8; 32], domain: &[u8], body: &[u8], sig: &[u8; 64]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(ca_pub).map_err(|_| Error::invalid("bad CA public key"))?;
    let sig = Signature::from_bytes(sig);
    vk.verify_strict(&signing_input(domain, body), &sig)
        .map_err(|_| Error::BadSignature)
}

/// A route must have a prefix of at most 32 and no host bits set.
fn check_route(ip: Ipv4Addr, prefix: u8) -> Result<()> {
    if prefix > 32 {
        return Err(Error::invalid("route prefix longer than 32"));
    }
    if u32::from(ip) & !mask(prefix) != 0 {
        return Err(Error::invalid("route has host bits set"));
    }
    Ok(())
}

fn check_not_zero(key: &[u8; 32]) -> Result<()> {
    if key.iter().all(|&b| b == 0) {
        return Err(Error::invalid("all-zero public key"));
    }
    Ok(())
}

/// With a public key that is a point of low order the DH result is zero
/// whatever the other side's key is: a certificate for one would be usable by
/// anyone, without a private key. There are several such keys, the all-zero
/// one among them; every clamped scalar gives zero with exactly these, so one
/// DH finds them all.
pub(crate) fn check_pubkey(key: &[u8; 32]) -> Result<()> {
    check_not_zero(key)?;
    let mut dh = DefaultResolver
        .resolve_dh(&DHChoice::Curve25519)
        .ok_or_else(|| Error::crypto("no X25519"))?;
    dh.set(&[1; 32]);
    let mut shared = [0u8; 32];
    dh.dh(key, &mut shared).map_err(Error::crypto)?;
    if shared.iter().all(|&b| b == 0) {
        return Err(Error::invalid("public key of low order"));
    }
    Ok(())
}

impl Cert {
    /// How long the certificate was issued for, the backdating left out.
    pub fn life(&self) -> u64 {
        self.not_after
            .saturating_sub(self.not_before)
            .saturating_sub(BACKDATE_SECS)
    }

    fn renewal_window(&self) -> u64 {
        if self.life() < SHORT_LIFE_SECS {
            self.life() / 3
        } else {
            RENEW_BEFORE_SECS
        }
    }

    /// From when on it is [`Cert::renewal_due`].
    pub fn due_since(&self) -> u64 {
        self.not_after.saturating_sub(self.renewal_window())
    }

    /// Is it time to renew: still valid, with less than 90 days left (a third
    /// of its life for one issued for less than 270 days)?
    pub fn renewal_due(&self, now: u64) -> bool {
        now <= self.not_after && self.not_after - now < self.renewal_window()
    }

    /// Should the operator be told: less than 30 days left (less for a short
    /// certificate: half of the renewal window), or expired?
    pub fn expiry_warning(&self, now: u64) -> bool {
        self.not_after.saturating_sub(now) < WARN_BEFORE_SECS.min(self.renewal_window() / 2)
            || now > self.not_after
    }

    /// `valid until DATE, renews by itself`, or what is wrong: the line of
    /// `meshd status` and `meshd list`.
    pub fn validity(&self, now: u64) -> String {
        let date = format_date(self.not_after);
        if now > self.not_after {
            format!("EXPIRED on {date}: join again")
        } else if self.expiry_warning(now) {
            let days = (self.not_after - now) / 86_400;
            format!(
                "expires {date} (in {days} days) and has NOT been renewed: see `meshd-renew.timer` \
                 on the lighthouse"
            )
        } else {
            format!("valid until {date}, renews by itself")
        }
    }

    /// Check structural limits (the same ones `decode` enforces).
    pub fn validate(&self) -> Result<()> {
        if self.version != CERT_VERSION {
            return Err(Error::invalid("unsupported certificate version"));
        }
        validate_name(&self.name)?;
        if self.prefix > 32 {
            return Err(Error::invalid("prefix longer than 32"));
        }
        if self.routes.len() > MAX_ROUTES {
            return Err(Error::invalid("too many routes"));
        }
        for &(ip, p) in &self.routes {
            check_route(ip, p)?;
        }
        check_pubkey(&self.pubkey)?;
        Ok(())
    }

    /// Everything the signature covers (all bytes but the signature).
    ///
    /// Fails only if a length does not fit its one-byte field; it never
    /// clamps, so it cannot emit a malformed body. (Use [`Cert::validate`]
    /// for the full set of structural limits.)
    pub fn body(&self) -> Result<Vec<u8>> {
        let name_len =
            u8::try_from(self.name.len()).map_err(|_| Error::invalid("name too long to encode"))?;
        let route_count = u8::try_from(self.routes.len())
            .map_err(|_| Error::invalid("too many routes to encode"))?;
        let mut b = Vec::with_capacity(160);
        b.push(self.version);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.serial.to_be_bytes());
        b.push(name_len);
        b.extend_from_slice(self.name.as_bytes());
        b.extend_from_slice(&self.ip.octets());
        b.push(self.prefix);
        b.extend_from_slice(&self.pubkey);
        b.push(if self.exit { FLAG_EXIT } else { 0 });
        b.extend_from_slice(&self.not_before.to_be_bytes());
        b.extend_from_slice(&self.not_after.to_be_bytes());
        b.push(route_count);
        for (ip, p) in &self.routes {
            b.extend_from_slice(&ip.octets());
            b.push(*p);
        }
        Ok(b)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = self.body()?;
        b.extend_from_slice(&self.signature);
        Ok(b)
    }

    /// Strict decoder: rejects trailing bytes, unknown version/kind/flags,
    /// invalid names, prefixes over 32, an all-zero public key, routes with
    /// host bits set and more than 32 routes.
    pub fn decode(buf: &[u8]) -> Result<Cert> {
        let mut r = Reader::new(buf);
        let version = r.u8()?;
        if version != CERT_VERSION {
            return Err(Error::invalid("unsupported certificate version"));
        }
        let kind = match r.u8()? {
            0 => Kind::Node,
            1 => Kind::Lighthouse,
            _ => return Err(Error::invalid("unknown certificate kind")),
        };
        let serial = r.u64()?;
        let name_len = usize::from(r.u8()?);
        let name = std::str::from_utf8(r.take(name_len)?)
            .map_err(|_| Error::invalid("name is not utf-8"))?
            .to_owned();
        validate_name(&name)?;
        let ip = Ipv4Addr::from(r.array::<4>()?);
        let prefix = r.u8()?;
        if prefix > 32 {
            return Err(Error::invalid("prefix longer than 32"));
        }
        let pubkey = r.array::<32>()?;
        // (the others are refused where a certificate is judged: one that
        // was issued for such a key can still be read, and revoked)
        check_not_zero(&pubkey)?;
        let flags = r.u8()?;
        if flags & !FLAG_EXIT != 0 {
            return Err(Error::invalid("unknown certificate flags"));
        }
        let not_before = r.u64()?;
        let not_after = r.u64()?;
        let count = usize::from(r.u8()?);
        if count > MAX_ROUTES {
            return Err(Error::invalid("too many routes"));
        }
        let mut routes = Vec::with_capacity(count);
        for _ in 0..count {
            let rip = Ipv4Addr::from(r.array::<4>()?);
            let rp = r.u8()?;
            check_route(rip, rp)?;
            routes.push((rip, rp));
        }
        let signature = r.array::<64>()?;
        r.finish()?;
        Ok(Cert {
            version,
            kind,
            serial,
            name,
            ip,
            prefix,
            pubkey,
            exit: flags & FLAG_EXIT != 0,
            not_before,
            not_after,
            routes,
            signature,
        })
    }

    /// Sign with the CA key, replacing `signature`.
    pub fn sign(&mut self, ca: &SigningKey) -> Result<()> {
        self.validate()?;
        let sig = ca.sign(&signing_input(CERT_DOMAIN, &self.body()?));
        self.signature = sig.to_bytes();
        Ok(())
    }

    /// Accept only if the signature is valid (strict), `now` lies within
    /// `[not_before, not_after]` (inclusive) and the serial is not revoked.
    /// The caller is responsible for having verified the CRL itself.
    pub fn verify(&self, ca_pub: &[u8; 32], now: u64, crl: Option<&Crl>) -> Result<()> {
        self.validate()?;
        verify_sig(ca_pub, CERT_DOMAIN, &self.body()?, &self.signature)?;
        if now < self.not_before {
            return Err(Error::NotYetValid);
        }
        if now > self.not_after {
            return Err(Error::Expired);
        }
        if let Some(crl) = crl {
            if crl.contains(self.serial) {
                return Err(Error::Revoked);
            }
        }
        Ok(())
    }
}

/// Signed revocation list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crl {
    pub version: u64,
    pub serials: Vec<u64>,
    pub signature: [u8; 64],
}

impl Crl {
    /// Build an unsigned list. Serials are sorted and de-duplicated so the
    /// encoding is canonical.
    pub fn new(version: u64, mut serials: Vec<u64>) -> Self {
        serials.sort_unstable();
        serials.dedup();
        Crl {
            version,
            serials,
            signature: [0; 64],
        }
    }

    pub fn contains(&self, serial: u64) -> bool {
        self.serials.contains(&serial)
    }

    /// Fails if the serials are not strictly ascending (the only form
    /// `decode` accepts) or do not fit the `u32` count.
    fn body(&self) -> Result<Vec<u8>> {
        if self.serials.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::invalid(
                "revocation list serials must be strictly ascending",
            ));
        }
        let n = u32::try_from(self.serials.len())
            .map_err(|_| Error::invalid("too many revoked serials to encode"))?;
        let mut b = Vec::with_capacity(12 + self.serials.len() * 8);
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&n.to_be_bytes());
        for s in &self.serials {
            b.extend_from_slice(&s.to_be_bytes());
        }
        Ok(b)
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = self.body()?;
        b.extend_from_slice(&self.signature);
        Ok(b)
    }

    pub fn decode(buf: &[u8]) -> Result<Crl> {
        let mut r = Reader::new(buf);
        let version = r.u64()?;
        let count = usize::try_from(r.u32()?).map_err(|_| Error::invalid("bad count"))?;
        let need = count
            .checked_mul(8)
            .and_then(|n| n.checked_add(64))
            .ok_or_else(|| Error::invalid("bad count"))?;
        if r.remaining() != need {
            return Err(Error::invalid("revocation list length mismatch"));
        }
        let mut serials = Vec::with_capacity(count);
        for _ in 0..count {
            let s = r.u64()?;
            if serials.last().is_some_and(|&prev| prev >= s) {
                return Err(Error::invalid(
                    "revocation list serials must be strictly ascending",
                ));
            }
            serials.push(s);
        }
        let signature = r.array::<64>()?;
        r.finish()?;
        Ok(Crl {
            version,
            serials,
            signature,
        })
    }

    pub fn sign(&mut self, ca: &SigningKey) -> Result<()> {
        self.signature = ca
            .sign(&signing_input(CRL_DOMAIN, &self.body()?))
            .to_bytes();
        Ok(())
    }

    pub fn verify(&self, ca_pub: &[u8; 32]) -> Result<()> {
        verify_sig(ca_pub, CRL_DOMAIN, &self.body()?, &self.signature)
    }
}

// ---------- CIDR helpers ----------

fn mask(prefix: u8) -> u32 {
    match prefix {
        0 => 0,
        p if p >= 32 => u32::MAX,
        p => u32::MAX << (32 - u32::from(p)),
    }
}

/// Parse `a.b.c.d/len`. Host bits must be zero.
pub fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip, len) = s
        .split_once('/')
        .ok_or_else(|| Error::invalid(format!("expected CIDR like 10.0.0.0/24, got {s:?}")))?;
    let ip: Ipv4Addr = ip
        .parse()
        .map_err(|_| Error::invalid(format!("bad IPv4 address in {s:?}")))?;
    let len: u8 = len
        .parse()
        .map_err(|_| Error::invalid(format!("bad prefix length in {s:?}")))?;
    if len > 32 {
        return Err(Error::invalid(format!("prefix length over 32 in {s:?}")));
    }
    if u32::from(ip) & !mask(len) != 0 {
        return Err(Error::invalid(format!("host bits set in {s:?}")));
    }
    Ok((ip, len))
}

pub fn format_cidr(ip: Ipv4Addr, prefix: u8) -> String {
    format!("{ip}/{prefix}")
}

/// Does `net/prefix` contain `ip`?
pub fn net_contains(net: Ipv4Addr, prefix: u8, ip: Ipv4Addr) -> bool {
    let m = mask(prefix);
    u32::from(net) & m == u32::from(ip) & m
}

/// Do two networks share any address?
pub fn nets_overlap(a: Ipv4Addr, pa: u8, b: Ipv4Addr, pb: u8) -> bool {
    let m = mask(pa.min(pb));
    u32::from(a) & m == u32::from(b) & m
}

/// First eight bytes of SHA-256(name || pubkey), printed `XXXX-XXXX-XXXX-XXXX`.
///
/// 64 bits keep an on-path attacker who sees the cleartext enrollment request
/// from grinding a different key to the same code.
pub fn verification_code(name: &str, pubkey: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(pubkey);
    let d = h.finalize();
    let mut out = String::with_capacity(19);
    for (i, b) in d.iter().take(8).enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push('-');
        }
        out.push_str(&format!("{b:02X}"));
    }
    out
}

/// Canonicalise a user-typed verification code: case-insensitive, dashes
/// optional (and ignored wherever they appear). Returns the
/// `XXXX-XXXX-XXXX-XXXX` form, or an error if it is not 16 hex digits.
pub fn normalize_code(input: &str) -> Result<String> {
    let digits: String = input
        .trim()
        .chars()
        .filter(|&c| c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if digits.len() != 16 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::invalid(
            "verification code must be 16 hex digits, like 1A2B-3C4D-5E6F-7A8B",
        ));
    }
    Ok(digits
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-"))
}

/// `YYYY-MM-DD` (UTC) for a Unix timestamp.
pub fn format_date(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(i64::MAX / 2);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DD HH:MM:SS UTC` for a Unix timestamp.
pub fn format_time(unix: u64) -> String {
    let secs = unix % 86_400;
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        format_date(unix),
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    fn ca() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    fn sample(ca: &SigningKey) -> Cert {
        let mut c = Cert {
            version: 1,
            kind: Kind::Node,
            serial: 7,
            name: "studio".into(),
            ip: Ipv4Addr::new(10, 77, 0, 5),
            prefix: 24,
            pubkey: [9; 32],
            exit: true,
            not_before: 1000,
            not_after: 2000,
            routes: vec![(Ipv4Addr::new(192, 168, 1, 0), 24)],
            signature: [0; 64],
        };
        c.sign(ca).unwrap();
        c
    }

    fn pubkey(ca: &SigningKey) -> [u8; 32] {
        ca.verifying_key().to_bytes()
    }

    /// Every point of low order, with and without the top bit that X25519
    /// ignores, and none of an ordinary key.
    #[test]
    fn public_keys_of_low_order_are_refused() {
        // little endian: 0, 1, p-1, p, p+1 and the two of order 8
        let p_plus = |n: u8| {
            let mut k = [0xff; 32];
            k[0] = 0xed_u8.wrapping_add(n);
            k[31] = 0x7f;
            k
        };
        let mut one = [0u8; 32];
        one[0] = 1;
        let order8 = [
            "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
            "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        ]
        .map(|hex| {
            let mut k = [0u8; 32];
            for (i, b) in k.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
            }
            k
        });
        let p_minus_1 = p_plus(0xff);
        let low = [[0; 32], one, p_minus_1, p_plus(0), p_plus(1)];
        for mut k in low.into_iter().chain(order8) {
            for top in [0, 0x80] {
                k[31] |= top;
                assert!(check_pubkey(&k).is_err(), "{k:02x?}");
            }
        }
        let ordinary = crate::session::generate_static_keypair().unwrap().public;
        assert!(check_pubkey(&ordinary).is_ok());
    }

    #[test]
    fn roundtrip_and_verify() {
        let ca = ca();
        let c = sample(&ca);
        let d = Cert::decode(&c.encode().unwrap()).unwrap();
        assert_eq!(c, d);
        d.verify(&pubkey(&ca), 1500, None).unwrap();
    }

    #[test]
    fn every_flipped_byte_is_rejected() {
        let ca = ca();
        let enc = sample(&ca).encode().unwrap();
        for i in 0..enc.len() {
            for bit in [0x01u8, 0x80] {
                let mut t = enc.clone();
                t[i] ^= bit;
                let ok = Cert::decode(&t)
                    .and_then(|c| c.verify(&pubkey(&ca), 1500, None))
                    .is_ok();
                assert!(!ok, "flip of byte {i} bit {bit:#x} was accepted");
            }
        }
    }

    #[test]
    fn wrong_ca_rejected() {
        let ca1 = ca();
        let ca2 = ca();
        let c = sample(&ca1);
        assert!(matches!(
            c.verify(&pubkey(&ca2), 1500, None),
            Err(Error::BadSignature)
        ));
    }

    #[test]
    fn validity_window_and_revocation() {
        let ca = ca();
        let c = sample(&ca);
        let pk = pubkey(&ca);
        assert!(matches!(c.verify(&pk, 999, None), Err(Error::NotYetValid)));
        assert!(c.verify(&pk, 1000, None).is_ok());
        assert!(c.verify(&pk, 2000, None).is_ok());
        assert!(matches!(c.verify(&pk, 2001, None), Err(Error::Expired)));
        let mut crl = Crl::new(1, vec![7]);
        crl.sign(&ca).unwrap();
        assert!(matches!(
            c.verify(&pk, 1500, Some(&crl)),
            Err(Error::Revoked)
        ));
        let mut other = Crl::new(2, vec![8]);
        other.sign(&ca).unwrap();
        assert!(c.verify(&pk, 1500, Some(&other)).is_ok());
    }

    #[test]
    fn strict_decode_rules() {
        let ca = ca();
        let good = sample(&ca).encode().unwrap();
        // trailing byte
        let mut t = good.clone();
        t.push(0);
        assert!(Cert::decode(&t).is_err());
        // every truncation
        for n in 0..good.len() {
            assert!(Cert::decode(&good[..n]).is_err());
        }
        // bad version
        let mut t = good.clone();
        t[0] = 2;
        assert!(Cert::decode(&t).is_err());
        // bad kind
        let mut t = good.clone();
        t[1] = 2;
        assert!(Cert::decode(&t).is_err());
        // uppercase name
        let mut c = sample(&ca);
        c.name = "Studio".into();
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        assert!(c.clone().sign(&ca).is_err());
        c.name = String::new();
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        c.name = "a".repeat(33);
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        c.name = "a".repeat(32);
        assert!(Cert::decode(&c.encode().unwrap()).is_ok());
        // prefix > 32
        let mut c = sample(&ca);
        c.prefix = 33;
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        assert!(c.sign(&ca).is_err());
        // route prefix > 32
        let mut c = sample(&ca);
        c.routes = vec![(Ipv4Addr::new(1, 0, 0, 0), 40)];
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        // too many routes
        let mut c = sample(&ca);
        c.routes = vec![(Ipv4Addr::new(1, 0, 0, 0), 8); 33];
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        c.routes.truncate(32);
        assert!(Cert::decode(&c.encode().unwrap()).is_ok());
        // unknown flag bit
        let mut c = sample(&ca);
        c.name = "x".into();
        let mut enc = c.encode().unwrap();
        let flag_idx = 1 + 1 + 8 + 1 + 1 + 4 + 1 + 32;
        enc[flag_idx] |= 0x02;
        assert!(Cert::decode(&enc).is_err());
    }

    #[test]
    fn zero_pubkey_rejected() {
        let ca = ca();
        let mut c = sample(&ca);
        c.pubkey = [0; 32];
        assert!(c.validate().is_err());
        assert!(c.sign(&ca).is_err());
        // a validly-shaped encoding with a zero key must not decode either
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        c.pubkey[31] = 1;
        c.sign(&ca).unwrap();
        assert!(Cert::decode(&c.encode().unwrap()).is_ok());
    }

    #[test]
    fn route_host_bits_rejected() {
        let ca = ca();
        let mut c = sample(&ca);
        c.routes = vec![(Ipv4Addr::new(192, 168, 1, 1), 24)];
        assert!(c.validate().is_err());
        assert!(c.sign(&ca).is_err());
        assert!(Cert::decode(&c.encode().unwrap()).is_err());
        c.routes = vec![
            (Ipv4Addr::new(192, 168, 1, 1), 32),
            (Ipv4Addr::UNSPECIFIED, 0),
        ];
        c.sign(&ca).unwrap();
        assert!(Cert::decode(&c.encode().unwrap()).is_ok());
        c.routes = vec![(Ipv4Addr::new(10, 0, 0, 1), 0)];
        assert!(c.validate().is_err());
    }

    #[test]
    fn encoders_refuse_instead_of_clamping() {
        let ca = ca();
        let mut c = sample(&ca);
        c.name = "a".repeat(256);
        assert!(c.body().is_err());
        assert!(c.encode().is_err());
        let mut c = sample(&ca);
        c.routes = vec![(Ipv4Addr::new(1, 0, 0, 0), 8); 256];
        assert!(c.body().is_err());
        // out-of-range but representable values encode, then fail validation
        c.routes.truncate(33);
        assert!(c.encode().is_ok() && c.validate().is_err());
        let mut crl = Crl::new(1, vec![]);
        crl.serials = vec![5, 3];
        assert!(crl.sign(&ca).is_err());
        assert!(crl.encode().is_err());
    }

    #[test]
    fn crl_is_canonical() {
        let ca = ca();
        let crl = Crl::new(1, vec![9, 2, 9, 5, 2]);
        assert_eq!(crl.serials, vec![2, 5, 9]);
        // hand-built encodings with duplicate / unsorted serials are refused
        for serials in [vec![5u64, 5], vec![5, 3], vec![1, 2, 2], vec![u64::MAX, 0]] {
            let mut raw = Vec::new();
            raw.extend_from_slice(&1u64.to_be_bytes());
            raw.extend_from_slice(&(serials.len() as u32).to_be_bytes());
            for s in &serials {
                raw.extend_from_slice(&s.to_be_bytes());
            }
            raw.extend_from_slice(&[0u8; 64]);
            assert!(Crl::decode(&raw).is_err(), "{serials:?}");
        }
        let mut ok = Crl::new(1, vec![1, 2]);
        ok.sign(&ca).unwrap();
        assert!(Crl::decode(&ok.encode().unwrap()).is_ok());
    }

    #[test]
    fn lighthouse_kind_roundtrips() {
        let ca = ca();
        let mut c = sample(&ca);
        c.kind = Kind::Lighthouse;
        c.sign(&ca).unwrap();
        assert_eq!(
            Cert::decode(&c.encode().unwrap()).unwrap().kind,
            Kind::Lighthouse
        );
    }

    #[test]
    fn crl_roundtrip_and_tamper() {
        let ca = ca();
        let pk = pubkey(&ca);
        let mut crl = Crl::new(3, vec![2, 5, 9]);
        crl.sign(&ca).unwrap();
        let d = Crl::decode(&crl.encode().unwrap()).unwrap();
        assert_eq!(crl, d);
        d.verify(&pk).unwrap();
        assert!(d.contains(5) && !d.contains(6));
        let enc = crl.encode().unwrap();
        for i in 0..enc.len() {
            let mut t = enc.clone();
            t[i] ^= 1;
            let ok = Crl::decode(&t).and_then(|c| c.verify(&pk)).is_ok();
            assert!(!ok, "flip of byte {i} accepted");
        }
        for n in 0..enc.len() {
            assert!(Crl::decode(&enc[..n]).is_err());
        }
        let mut t = enc.clone();
        t.push(0);
        assert!(Crl::decode(&t).is_err());
        // huge declared count must not allocate or panic
        let mut t = vec![0u8; 8];
        t.extend_from_slice(&u32::MAX.to_be_bytes());
        t.extend_from_slice(&[0u8; 64]);
        assert!(Crl::decode(&t).is_err());
        // empty list
        let mut e = Crl::new(0, vec![]);
        e.sign(&ca).unwrap();
        assert!(Crl::decode(&e.encode().unwrap())
            .unwrap()
            .verify(&pk)
            .is_ok());
    }

    #[test]
    fn cert_and_crl_domains_do_not_mix() {
        let ca = ca();
        let c = sample(&ca);
        // A CRL signature must not validate as a cert signature and vice versa.
        let mut crl = Crl::new(1, vec![]);
        crl.sign(&ca).unwrap();
        let mut forged = c.clone();
        forged.signature = crl.signature;
        assert!(forged.verify(&pubkey(&ca), 1500, None).is_err());
    }

    #[test]
    fn cidr_helpers() {
        let (ip, p) = parse_cidr("10.77.0.0/24").unwrap();
        assert_eq!(format_cidr(ip, p), "10.77.0.0/24");
        assert!(parse_cidr("10.77.0.1/24").is_err());
        assert!(parse_cidr("10.77.0.0/33").is_err());
        assert!(parse_cidr("10.77.0.0").is_err());
        assert!(parse_cidr("nope/24").is_err());
        assert!(parse_cidr("0.0.0.0/0").is_ok());
        assert!(net_contains(ip, p, Ipv4Addr::new(10, 77, 0, 200)));
        assert!(!net_contains(ip, p, Ipv4Addr::new(10, 77, 1, 1)));
        assert!(net_contains(
            Ipv4Addr::UNSPECIFIED,
            0,
            Ipv4Addr::new(8, 8, 8, 8)
        ));
        assert!(net_contains(
            Ipv4Addr::new(1, 2, 3, 4),
            32,
            Ipv4Addr::new(1, 2, 3, 4)
        ));
        assert!(!net_contains(
            Ipv4Addr::new(1, 2, 3, 4),
            32,
            Ipv4Addr::new(1, 2, 3, 5)
        ));
        let a = Ipv4Addr::new(10, 0, 0, 0);
        assert!(nets_overlap(a, 8, Ipv4Addr::new(10, 5, 0, 0), 16));
        assert!(nets_overlap(Ipv4Addr::new(10, 5, 0, 0), 16, a, 8));
        assert!(!nets_overlap(a, 16, Ipv4Addr::new(10, 1, 0, 0), 16));
        assert!(nets_overlap(a, 0, Ipv4Addr::new(200, 0, 0, 0), 8));
    }

    #[test]
    fn code_format() {
        let c = verification_code("studio", &[1; 32]);
        assert_eq!(c.len(), 19);
        for i in [4, 9, 14] {
            assert_eq!(c.as_bytes()[i], b'-');
        }
        assert!(c
            .chars()
            .all(|ch| ch == '-' || ch.is_ascii_digit() || ('A'..='F').contains(&ch)));
        assert_eq!(c, verification_code("studio", &[1; 32]));
        assert_ne!(c, verification_code("studio2", &[1; 32]));
        // known vector: first 8 bytes of sha256("abc" || 32 zero bytes)
        let mut h = Sha256::new();
        h.update(b"abc");
        h.update([0u8; 32]);
        let d = h.finalize();
        assert_eq!(
            verification_code("abc", &[0; 32]),
            format!(
                "{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}",
                d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
            )
        );
    }

    #[test]
    fn code_normalisation() {
        let c = verification_code("studio", &[1; 32]);
        assert_eq!(normalize_code(&c).unwrap(), c);
        assert_eq!(normalize_code(&c.to_lowercase()).unwrap(), c);
        assert_eq!(normalize_code(&c.replace('-', "")).unwrap(), c);
        assert_eq!(normalize_code(&format!("  {c}\n")).unwrap(), c);
        for bad in [
            "",
            "ABCD-EF01",
            "ABCD-EF01-2345-6789-0",
            "GGGG-GGGG-GGGG-GGGG",
            "ABCD-EF01-2345-678",
        ] {
            assert!(normalize_code(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn dates() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(951_782_400), "2000-02-29");
        assert_eq!(format_date(1_766_102_400), "2025-12-19");
    }
}
