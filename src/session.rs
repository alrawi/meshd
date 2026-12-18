//! Noise XX handshake wrappers and the post-handshake transport session.
//!
//! A [`Session`] can only be produced by finishing a handshake in which the
//! peer's certificate payload decoded and its public key equalled the Noise
//! remote static key. Verifying the certificate against the CA (and any
//! expectations about *who* the peer is) is done by the caller through the
//! `verify` closure, which runs before our final handshake message is sent
//! (initiator) or before a session is returned (responder).

use snow::params::NoiseParams;
use snow::{Builder, HandshakeState, StatelessTransportState};

use crate::cert::Cert;
use crate::error::{Error, Result};
use crate::wire::AEAD_TAG_LEN;

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: &[u8] = b"meshd-v1";
const MAX_NOISE_MSG: usize = 65535;

/// X25519 static key pair.
#[derive(Clone)]
pub struct StaticKeypair {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl std::fmt::Debug for StaticKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticKeypair")
            .field("public", &self.public)
            .field("private", &"<redacted>")
            .finish()
    }
}

fn params() -> Result<NoiseParams> {
    NOISE_PARAMS.parse().map_err(Error::crypto)
}

fn to_key(b: &[u8]) -> Result<[u8; 32]> {
    b.try_into()
        .map_err(|_| Error::crypto("unexpected key length"))
}

pub fn generate_static_keypair() -> Result<StaticKeypair> {
    let kp = Builder::new(params()?)
        .generate_keypair()
        .map_err(Error::crypto)?;
    Ok(StaticKeypair {
        private: to_key(&kp.private)?,
        public: to_key(&kp.public)?,
    })
}

/// The authenticated-by-binding peer: its certificate (not yet checked
/// against the CA by this module) and the Noise static key it proved.
#[derive(Clone, Debug)]
pub struct PeerIdentity {
    pub cert: Cert,
    pub cert_bytes: Vec<u8>,
    pub static_key: [u8; 32],
}

fn new_state(private: &[u8; 32], initiator: bool) -> Result<HandshakeState> {
    let b = Builder::new(params()?)
        .local_private_key(private)
        .prologue(PROLOGUE);
    if initiator {
        b.build_initiator()
    } else {
        b.build_responder()
    }
    .map_err(Error::crypto)
}

fn read(hs: &mut HandshakeState, msg: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_NOISE_MSG];
    let n = hs.read_message(msg, &mut buf).map_err(Error::crypto)?;
    buf.truncate(n);
    Ok(buf)
}

fn write(hs: &mut HandshakeState, payload: &[u8]) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_NOISE_MSG];
    let n = hs.write_message(payload, &mut buf).map_err(Error::crypto)?;
    buf.truncate(n);
    Ok(buf)
}

/// Decode the certificate payload and bind it to the remote static key.
fn bind_peer(hs: &HandshakeState, payload: &[u8]) -> Result<PeerIdentity> {
    let rs = hs
        .get_remote_static()
        .ok_or_else(|| Error::crypto("peer static key missing"))?;
    let static_key = to_key(rs)?;
    let cert = Cert::decode(payload)?;
    if cert.pubkey != static_key {
        return Err(Error::KeyMismatch);
    }
    Ok(PeerIdentity {
        cert,
        cert_bytes: payload.to_vec(),
        static_key,
    })
}

fn into_session(hs: HandshakeState) -> Result<Session> {
    if !hs.is_handshake_finished() {
        return Err(Error::state("handshake not finished"));
    }
    let st = hs.into_stateless_transport_mode().map_err(Error::crypto)?;
    Ok(Session::new(st))
}

/// Initiator side: `write_msg1`, `read_msg2`, `write_msg3`.
pub struct Initiator {
    hs: HandshakeState,
    cert: Vec<u8>,
    peer: Option<PeerIdentity>,
}

impl Initiator {
    /// `cert` is our encoded certificate, sent as the msg3 payload.
    pub fn new(private: &[u8; 32], cert: Vec<u8>) -> Result<Self> {
        Ok(Initiator {
            hs: new_state(private, true)?,
            cert,
            peer: None,
        })
    }

    pub fn write_msg1(&mut self) -> Result<Vec<u8>> {
        write(&mut self.hs, &[])
    }

    /// Consume msg2. Fails unless the responder's certificate decodes and is
    /// bound to its static key; then `verify` decides whether to trust it.
    pub fn read_msg2(
        &mut self,
        msg: &[u8],
        verify: impl FnOnce(&PeerIdentity) -> Result<()>,
    ) -> Result<&PeerIdentity> {
        self.peer = None;
        let payload = read(&mut self.hs, msg)?;
        let peer = bind_peer(&self.hs, &payload)?;
        verify(&peer)?;
        Ok(self.peer.insert(peer))
    }

    /// Produce msg3 and the session. Only possible after a successful
    /// `read_msg2`.
    pub fn write_msg3(mut self) -> Result<(Vec<u8>, Session, PeerIdentity)> {
        let peer = self
            .peer
            .take()
            .ok_or_else(|| Error::state("msg2 not accepted yet"))?;
        let msg3 = write(&mut self.hs, &self.cert)?;
        let session = into_session(self.hs)?;
        Ok((msg3, session, peer))
    }
}

/// Responder side: `read_msg1`, `write_msg2`, `read_msg3`.
pub struct Responder {
    hs: HandshakeState,
    cert: Vec<u8>,
}

impl Responder {
    /// `cert` is our encoded certificate, sent as the msg2 payload.
    pub fn new(private: &[u8; 32], cert: Vec<u8>) -> Result<Self> {
        Ok(Responder {
            hs: new_state(private, false)?,
            cert,
        })
    }

    pub fn read_msg1(&mut self, msg: &[u8]) -> Result<()> {
        let payload = read(&mut self.hs, msg)?;
        if payload.is_empty() {
            Ok(())
        } else {
            Err(Error::invalid("msg1 carries no payload"))
        }
    }

    pub fn write_msg2(&mut self) -> Result<Vec<u8>> {
        write(&mut self.hs, &self.cert)
    }

    /// Consume msg3; yields a session only if the initiator's certificate is
    /// bound to its static key and accepted by `verify`.
    pub fn read_msg3(
        mut self,
        msg: &[u8],
        verify: impl FnOnce(&PeerIdentity) -> Result<()>,
    ) -> Result<(Session, PeerIdentity)> {
        let payload = read(&mut self.hs, msg)?;
        let peer = bind_peer(&self.hs, &payload)?;
        verify(&peer)?;
        let session = into_session(self.hs)?;
        Ok((session, peer))
    }
}

/// Sliding anti-replay window over the last 128 counters.
#[derive(Clone, Debug, Default)]
pub struct ReplayWindow {
    top: u64,
    /// Bit `i` set means counter `top - i` has been seen.
    bitmap: u128,
    started: bool,
}

impl ReplayWindow {
    pub const SIZE: u64 = 128;

    pub fn new() -> Self {
        Self::default()
    }

    /// Would this counter be accepted? Does not modify the window.
    pub fn check(&self, counter: u64) -> bool {
        if !self.started || counter > self.top {
            return true;
        }
        let diff = self.top - counter;
        diff < Self::SIZE && (self.bitmap >> diff) & 1 == 0
    }

    /// Record a counter. Call only after the packet authenticated.
    pub fn update(&mut self, counter: u64) {
        if !self.started {
            self.started = true;
            self.top = counter;
            self.bitmap = 1;
        } else if counter > self.top {
            let shift = counter - self.top;
            self.bitmap = if shift >= Self::SIZE {
                0
            } else {
                self.bitmap << shift
            };
            self.bitmap |= 1;
            self.top = counter;
        } else {
            let diff = self.top - counter;
            if diff < Self::SIZE {
                self.bitmap |= 1u128 << diff;
            }
        }
    }
}

/// Established transport keys with explicit counters.
pub struct Session {
    state: StatelessTransportState,
    send_counter: u64,
    window: ReplayWindow,
}

impl Session {
    fn new(state: StatelessTransportState) -> Self {
        Session {
            state,
            send_counter: 0,
            window: ReplayWindow::new(),
        }
    }

    /// Encrypt with the next counter. Returns `(counter, ciphertext)`.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
        // u64::MAX is reserved by Noise and never used.
        if self.send_counter == u64::MAX {
            return Err(Error::state("send counter exhausted; rekey"));
        }
        if plaintext.len() + AEAD_TAG_LEN > MAX_NOISE_MSG {
            return Err(Error::invalid("plaintext too large"));
        }
        let counter = self.send_counter;
        let mut out = vec![0u8; plaintext.len() + AEAD_TAG_LEN];
        let n = self
            .state
            .write_message(counter, plaintext, &mut out)
            .map_err(Error::crypto)?;
        out.truncate(n);
        self.send_counter += 1;
        Ok((counter, out))
    }

    /// Decrypt a packet. The replay window is consulted first and updated
    /// only if authentication succeeds.
    pub fn open(&mut self, counter: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if counter == u64::MAX || !self.window.check(counter) {
            return Err(Error::Replay);
        }
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(Error::invalid("ciphertext shorter than tag"));
        }
        let mut out = vec![0u8; ciphertext.len()];
        let n = self
            .state
            .read_message(counter, ciphertext, &mut out)
            .map_err(Error::crypto)?;
        self.window.update(counter);
        out.truncate(n);
        Ok(out)
    }

    /// Counter the next `seal` will use.
    pub fn next_counter(&self) -> u64 {
        self.send_counter
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::{Crl, Kind};
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;
    use std::net::Ipv4Addr;

    struct Party {
        kp: StaticKeypair,
        cert: Cert,
    }

    fn party(ca: &SigningKey, name: &str, last: u8) -> Party {
        let kp = generate_static_keypair().unwrap();
        let mut cert = Cert {
            version: 1,
            kind: Kind::Node,
            serial: u64::from(last),
            name: name.into(),
            ip: Ipv4Addr::new(10, 77, 0, last),
            prefix: 24,
            pubkey: kp.public,
            exit: false,
            not_before: 0,
            not_after: u64::MAX,
            routes: vec![],
            signature: [0; 64],
        };
        cert.sign(ca).unwrap();
        Party { kp, cert }
    }

    fn pair() -> (Session, Session, SigningKey) {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let ok = |p: &PeerIdentity| p.cert.verify(&capub, 100, None);

        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let m2 = r.write_msg2().unwrap();
        let peer_b = i.read_msg2(&m2, ok).unwrap().clone();
        assert_eq!(peer_b.cert.name, "beta");
        assert_eq!(peer_b.static_key, b.kp.public);
        let (m3, si, peer_b2) = i.write_msg3().unwrap();
        assert_eq!(peer_b2.cert_bytes, b.cert.encode().unwrap());
        let (sr, peer_a) = r.read_msg3(&m3, ok).unwrap();
        assert_eq!(peer_a.cert.name, "alpha");
        assert_eq!(peer_a.static_key, a.kp.public);
        (si, sr, ca)
    }

    #[test]
    fn handshake_and_bidirectional_transport() {
        let (mut a, mut b, _) = pair();
        let (c, ct) = a.seal(b"hello b").unwrap();
        assert_eq!(c, 0);
        assert_eq!(b.open(c, &ct).unwrap(), b"hello b");
        let (c, ct) = b.seal(b"hello a").unwrap();
        assert_eq!(a.open(c, &ct).unwrap(), b"hello a");
        let (c, ct) = a.seal(b"").unwrap();
        assert_eq!(c, 1);
        assert_eq!(ct.len(), AEAD_TAG_LEN);
        assert_eq!(b.open(c, &ct).unwrap(), b"");
        assert_eq!(a.next_counter(), 2);
    }

    #[test]
    fn out_of_order_and_replay() {
        let (mut a, mut b, _) = pair();
        let pk: Vec<(u64, Vec<u8>)> = (0..10)
            .map(|i| a.seal(format!("m{i}").as_bytes()).unwrap())
            .collect();
        for idx in [5usize, 2, 9, 0, 7] {
            let (c, ct) = &pk[idx];
            assert_eq!(b.open(*c, ct).unwrap(), format!("m{idx}").as_bytes());
        }
        // replays
        for idx in [5usize, 2, 9, 0, 7] {
            let (c, ct) = &pk[idx];
            assert!(matches!(b.open(*c, ct), Err(Error::Replay)));
        }
        // remaining still fine
        for idx in [1usize, 3, 4, 6, 8] {
            let (c, ct) = &pk[idx];
            assert!(b.open(*c, ct).is_ok());
        }
    }

    #[test]
    fn forged_packet_does_not_poison_window() {
        let (mut a, mut b, _) = pair();
        let (c, mut ct) = a.seal(b"payload").unwrap();
        let orig = ct.clone();
        ct[0] ^= 1;
        assert!(b.open(c, &ct).is_err());
        // a bogus far-future counter must not move the window either
        assert!(b.open(1_000_000, &orig).is_err());
        assert_eq!(b.open(c, &orig).unwrap(), b"payload");
        assert!(b.open(c, &ct[..3]).is_err());
        assert!(b.open(u64::MAX, &orig).is_err());
    }

    #[test]
    fn wrong_direction_and_cross_session_fail() {
        let (mut a, _b, _) = pair();
        let (mut a2, mut b2, _) = pair();
        let (c, ct) = a.seal(b"x").unwrap();
        // different session keys
        assert!(b2.open(c, &ct).is_err());
        assert!(a2.open(c, &ct).is_err());
        // reflection: a's own packet cannot be opened by a itself
        assert!(a.open(c, &ct).is_err());
    }

    #[test]
    fn pubkey_mismatch_rejected_by_initiator() {
        let ca = SigningKey::generate(&mut OsRng);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let other = party(&ca, "gamma", 4);
        // responder presents gamma's cert while using beta's static key
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, other.cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let m2 = r.write_msg2().unwrap();
        let mut called = false;
        let res = i.read_msg2(&m2, |_| {
            called = true;
            Ok(())
        });
        assert!(matches!(res, Err(Error::KeyMismatch)));
        assert!(!called, "verify must not run for an unbound cert");
        assert!(i.write_msg3().is_err());
    }

    #[test]
    fn pubkey_mismatch_rejected_by_responder() {
        let ca = SigningKey::generate(&mut OsRng);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let other = party(&ca, "gamma", 4);
        let mut i = Initiator::new(&a.kp.private, other.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let m2 = r.write_msg2().unwrap();
        i.read_msg2(&m2, |_| Ok(())).unwrap();
        let (m3, _, _) = i.write_msg3().unwrap();
        assert!(matches!(
            r.read_msg3(&m3, |_| Ok(())),
            Err(Error::KeyMismatch)
        ));
    }

    #[test]
    fn garbage_cert_payload_rejected() {
        let ca = SigningKey::generate(&mut OsRng);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, vec![1, 2, 3]).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let m2 = r.write_msg2().unwrap();
        assert!(i.read_msg2(&m2, |_| Ok(())).is_err());
    }

    #[test]
    fn verify_closure_can_reject() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut crl = Crl::new(1, vec![3]);
        crl.sign(&ca).unwrap();
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let m2 = r.write_msg2().unwrap();
        let res = i.read_msg2(&m2, |p| p.cert.verify(&capub, 100, Some(&crl)));
        assert!(matches!(res, Err(Error::Revoked)));
        assert!(i.write_msg3().is_err());
    }

    #[test]
    fn handshake_corruption_and_prologue() {
        let ca = SigningKey::generate(&mut OsRng);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let mut m2 = r.write_msg2().unwrap();
        let last = m2.len() - 1;
        m2[last] ^= 1;
        assert!(i.read_msg2(&m2, |_| Ok(())).is_err());
        // truncated msg1
        let mut r2 = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        assert!(r2.read_msg1(&m1[..10]).is_err());
        assert!(r2.read_msg1(&[]).is_err());
    }

    #[test]
    fn keypair_is_random_and_consistent() {
        let a = generate_static_keypair().unwrap();
        let b = generate_static_keypair().unwrap();
        assert_ne!(a.public, b.public);
        assert!(format!("{a:?}").contains("redacted"));
    }

    #[test]
    fn replay_window_in_order() {
        let mut w = ReplayWindow::new();
        for c in 0..300u64 {
            assert!(w.check(c));
            w.update(c);
            assert!(!w.check(c));
        }
    }

    #[test]
    fn replay_window_out_of_order_within_window() {
        let mut w = ReplayWindow::new();
        w.update(200);
        for c in [199u64, 150, 73, 100] {
            assert!(w.check(c), "{c}");
            w.update(c);
            assert!(!w.check(c));
        }
        // 200 - 127 = 73 is the oldest still tracked; 72 is too old
        assert!(!w.check(72));
        assert!(!w.check(0));
        assert!(w.check(74));
    }

    #[test]
    fn replay_window_duplicate_and_too_old() {
        let mut w = ReplayWindow::new();
        w.update(1000);
        assert!(!w.check(1000));
        assert!(w.check(1001));
        w.update(1001);
        assert!(!w.check(1000));
        assert!(!w.check(1001));
        // exactly at the edge
        assert!(w.check(1001 - 127));
        assert!(!w.check(1001 - 128));
        // updating a too-old counter is a no-op
        w.update(5);
        assert!(!w.check(5));
        assert!(w.check(1001 - 127));
    }

    #[test]
    fn replay_window_large_jump() {
        let mut w = ReplayWindow::new();
        for c in 0..10u64 {
            w.update(c);
        }
        w.update(10_000);
        assert!(!w.check(10_000));
        assert!(!w.check(5), "old counters fall out of the window");
        assert!(w.check(9_999));
        assert!(w.check(10_000 - 127));
        assert!(!w.check(10_000 - 128));
        w.update(u64::MAX - 1);
        assert!(!w.check(u64::MAX - 1));
        assert!(w.check(u64::MAX - 2));
        assert!(!w.check(10_000));
        // a jump of exactly 128 clears everything older
        let mut w = ReplayWindow::new();
        w.update(0);
        w.update(128);
        assert!(!w.check(0));
        assert!(w.check(1));
        let mut w = ReplayWindow::new();
        w.update(0);
        w.update(127);
        assert!(!w.check(0), "0 is still tracked at shift 127");
        assert!(w.check(1));
    }

    #[test]
    fn replay_window_first_packet_zero() {
        let mut w = ReplayWindow::new();
        assert!(w.check(0));
        w.update(0);
        assert!(!w.check(0));
        assert!(w.check(1));
    }
}
