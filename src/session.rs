//! Noise XX handshake wrappers and the post-handshake transport session.
//!
//! A [`Session`] can only be produced by finishing a handshake in which the
//! peer's certificate payload decoded, its public key equalled the Noise
//! remote static key, and the certificate verified against the caller's
//! [`TrustAnchor`] (CA signature, validity window, revocation list). That
//! verification happens inside this module, in that order; the caller's
//! `expect` closure only adds "is this the peer I wanted" checks (lighthouse
//! kind, expected mesh IP, ...) and runs last, so it cannot be used to skip
//! CA verification.
//!
//! Handshake steps that read a message take `self` by value, so a handshake
//! whose Noise state advanced can never be reused. There is one exception
//! that matters on a network anyone can write to: if the packet does not
//! even parse and authenticate at the Noise level (garbage, truncation, a
//! forged copy), `snow` rolls its state back, and the step hands the
//! untouched handshake object back inside [`ReadFailure::Unchanged`] so a
//! stray datagram cannot destroy a pending handshake. Only when the Noise
//! message was genuine and the *certificate* is refused is the handshake
//! spent ([`ReadFailure::Rejected`]). (Resend the cached msg1 instead of
//! calling `write_msg1` again.)

use snow::params::NoiseParams;
use snow::{Builder, HandshakeState, StatelessTransportState};

use crate::cert::{Cert, Crl};
use crate::error::{Error, Result};
use crate::wire::AEAD_TAG_LEN;

const NOISE_PARAMS: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
/// Names the wire format; changes with it, together with the labels in
/// `obfs` (v3: RELAY carries `pad`; v4: REGISTER carries the secret epoch and
/// SECRET exists).
const PROLOGUE: &[u8] = b"meshd-v4";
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

/// What a peer's certificate must satisfy to be accepted.
#[derive(Clone, Copy, Debug)]
pub struct TrustAnchor<'a> {
    /// The mesh CA's public key.
    pub ca_pub: &'a [u8; 32],
    /// The newest revocation list the caller holds, if any. Its signature is
    /// checked against `ca_pub` on every handshake.
    pub crl: Option<&'a Crl>,
    /// Current time (Unix seconds) used for the validity window.
    pub now: u64,
}

impl TrustAnchor<'_> {
    /// Full certificate verification for a bound peer.
    fn verify(&self, cert: &Cert) -> Result<()> {
        if let Some(crl) = self.crl {
            crl.verify(self.ca_pub)?;
        }
        cert.verify(self.ca_pub, self.now, self.crl)
    }
}

/// A CA-verified peer: its certificate, which verified against the
/// [`TrustAnchor`], and the Noise static key the certificate is bound to.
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

/// Why reading a handshake message failed.
pub enum ReadFailure<H> {
    /// The message failed at the Noise level and the state is as it was
    /// before: the handshake object is returned for further use.
    Unchanged(Box<H>, Error),
    /// The message was authentic but the peer was refused (certificate,
    /// binding, or the caller's check); the handshake is spent.
    Rejected(Error),
}

impl<H> ReadFailure<H> {
    pub fn error(&self) -> &Error {
        match self {
            ReadFailure::Unchanged(_, e) | ReadFailure::Rejected(e) => e,
        }
    }

    pub fn into_error(self) -> Error {
        match self {
            ReadFailure::Unchanged(_, e) | ReadFailure::Rejected(e) => e,
        }
    }
}

impl<H> std::fmt::Debug for ReadFailure<H> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReadFailure::Unchanged(_, e) => write!(f, "Unchanged({e:?})"),
            ReadFailure::Rejected(e) => write!(f, "Rejected({e:?})"),
        }
    }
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

/// Verify a decoded-and-bound peer, then run the caller's own check.
fn accept_peer(
    hs: &HandshakeState,
    payload: &[u8],
    anchor: &TrustAnchor<'_>,
    expect: impl FnOnce(&PeerIdentity) -> Result<()>,
) -> Result<PeerIdentity> {
    let peer = bind_peer(hs, payload)?;
    anchor.verify(&peer.cert)?;
    expect(&peer)?;
    Ok(peer)
}

/// Initiator side: `write_msg1`, `read_msg2`, then `write_msg3` on the
/// returned [`AcceptedInitiator`].
pub struct Initiator {
    hs: HandshakeState,
    cert: Vec<u8>,
}

impl Initiator {
    /// `cert` is our encoded certificate, sent as the msg3 payload.
    pub fn new(private: &[u8; 32], cert: Vec<u8>) -> Result<Self> {
        Ok(Initiator {
            hs: new_state(private, true)?,
            cert,
        })
    }

    pub fn write_msg1(&mut self) -> Result<Vec<u8>> {
        write(&mut self.hs, &[])
    }

    /// Consume msg2. Succeeds only if the responder's certificate decodes,
    /// is bound to its static key, verifies against `anchor`, and passes
    /// `expect`. If the message fails at the Noise level the initiator comes
    /// back in [`ReadFailure::Unchanged`]; any other failure spends it.
    pub fn read_msg2(
        mut self,
        msg: &[u8],
        anchor: &TrustAnchor<'_>,
        expect: impl FnOnce(&PeerIdentity) -> Result<()>,
    ) -> std::result::Result<AcceptedInitiator, ReadFailure<Initiator>> {
        let payload = match read(&mut self.hs, msg) {
            Ok(p) => p,
            Err(e) => return Err(ReadFailure::Unchanged(Box::new(self), e)),
        };
        let peer =
            accept_peer(&self.hs, &payload, anchor, expect).map_err(ReadFailure::Rejected)?;
        Ok(AcceptedInitiator {
            hs: self.hs,
            cert: self.cert,
            peer,
        })
    }
}

/// An initiator that has accepted the responder; the only way to msg3.
pub struct AcceptedInitiator {
    hs: HandshakeState,
    cert: Vec<u8>,
    peer: PeerIdentity,
}

impl AcceptedInitiator {
    pub fn peer(&self) -> &PeerIdentity {
        &self.peer
    }

    /// Produce msg3 and the session.
    pub fn write_msg3(mut self) -> Result<(Vec<u8>, Session, PeerIdentity)> {
        let msg3 = write(&mut self.hs, &self.cert)?;
        let session = into_session(self.hs)?;
        Ok((msg3, session, self.peer))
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
    /// bound to its static key, verifies against `anchor`, and passes
    /// `expect`. A message that fails at the Noise level hands the responder
    /// back in [`ReadFailure::Unchanged`]; any other failure spends it.
    pub fn read_msg3(
        mut self,
        msg: &[u8],
        anchor: &TrustAnchor<'_>,
        expect: impl FnOnce(&PeerIdentity) -> Result<()>,
    ) -> std::result::Result<(Session, PeerIdentity), ReadFailure<Responder>> {
        let payload = match read(&mut self.hs, msg) {
            Ok(p) => p,
            Err(e) => return Err(ReadFailure::Unchanged(Box::new(self), e)),
        };
        let peer =
            accept_peer(&self.hs, &payload, anchor, expect).map_err(ReadFailure::Rejected)?;
        let session = into_session(self.hs).map_err(ReadFailure::Rejected)?;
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

    const NOW: u64 = 100;

    fn anchor<'a>(ca_pub: &'a [u8; 32], crl: Option<&'a Crl>) -> TrustAnchor<'a> {
        TrustAnchor {
            ca_pub,
            crl,
            now: NOW,
        }
    }

    fn ok(_: &PeerIdentity) -> Result<()> {
        Ok(())
    }

    /// Run msgs 1-2 between `i` and a responder presenting `r`'s cert.
    fn run_to_msg2(i: &mut Initiator, r: &mut Responder) -> Vec<u8> {
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        r.write_msg2().unwrap()
    }

    fn pair() -> (Session, Session, SigningKey) {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let tr = anchor(&capub, None);

        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let acc = i.read_msg2(&m2, &tr, ok).unwrap();
        assert_eq!(acc.peer().cert.name, "beta");
        assert_eq!(acc.peer().static_key, b.kp.public);
        let (m3, si, peer_b2) = acc.write_msg3().unwrap();
        assert_eq!(peer_b2.cert_bytes, b.cert.encode().unwrap());
        let (sr, peer_a) = r.read_msg3(&m3, &tr, ok).unwrap();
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
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let other = party(&ca, "gamma", 4);
        // responder presents gamma's cert while using beta's static key
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, other.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let mut called = false;
        let res = i.read_msg2(&m2, &anchor(&capub, None), |_| {
            called = true;
            Ok(())
        });
        assert!(matches!(
            res,
            Err(ReadFailure::Rejected(Error::KeyMismatch))
        ));
        assert!(!called, "expect must not run for an unbound cert");
    }

    #[test]
    fn pubkey_mismatch_rejected_by_responder() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let other = party(&ca, "gamma", 4);
        let tr = anchor(&capub, None);
        let mut i = Initiator::new(&a.kp.private, other.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let (m3, _, _) = i.read_msg2(&m2, &tr, ok).unwrap().write_msg3().unwrap();
        assert!(matches!(
            r.read_msg3(&m3, &tr, ok),
            Err(ReadFailure::Rejected(Error::KeyMismatch))
        ));
    }

    #[test]
    fn a_garbage_message_leaves_the_handshake_usable() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let tr = anchor(&capub, None);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);

        // garbage, a truncated message and a bit-flipped one: each hands the
        // initiator back, and the genuine msg2 then still works
        let mut flipped = m2.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        for bad in [vec![0u8; 5], m2[..m2.len() / 2].to_vec(), flipped] {
            i = match i.read_msg2(&bad, &tr, ok) {
                Err(ReadFailure::Unchanged(i, _)) => *i,
                Ok(_) => panic!("garbage was accepted"),
                Err(e) => panic!("expected Unchanged, got {e:?}"),
            };
        }
        let (m3, _, _) = i.read_msg2(&m2, &tr, ok).unwrap().write_msg3().unwrap();

        // the same for the responder's msg3
        let mut flipped = m3.clone();
        flipped[10] ^= 1;
        for bad in [vec![9u8; 7], m3[..20].to_vec(), flipped] {
            r = match r.read_msg3(&bad, &tr, ok) {
                Err(ReadFailure::Unchanged(r, _)) => *r,
                Ok(_) => panic!("garbage was accepted"),
                Err(e) => panic!("expected Unchanged, got {e:?}"),
            };
        }
        assert!(r.read_msg3(&m3, &tr, ok).is_ok());
    }

    #[test]
    fn a_refused_certificate_spends_the_handshake() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let tr = anchor(&capub, None);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let res = i.read_msg2(&m2, &tr, |_| Err(Error::invalid("not who we wanted")));
        assert!(matches!(res, Err(ReadFailure::Rejected(_))));
    }

    #[test]
    fn garbage_cert_payload_rejected() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, vec![1, 2, 3]).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        assert!(i.read_msg2(&m2, &anchor(&capub, None), ok).is_err());
    }

    /// Run two full handshakes between A (initiator) and B (responder).
    /// Returns `(A's verdict on B's cert, B's verdict on A's cert)`, both
    /// judged under `tr`.
    fn handshake_with(
        a_cert: &Cert,
        a_kp: &StaticKeypair,
        b_cert: &Cert,
        b_kp: &StaticKeypair,
        tr: &TrustAnchor<'_>,
    ) -> (Result<()>, Result<()>) {
        // initiator checks responder
        let mut i = Initiator::new(&a_kp.private, a_cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b_kp.private, b_cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let init_side = i
            .read_msg2(&m2, tr, ok)
            .map(|_| ())
            .map_err(ReadFailure::into_error);
        // responder checks initiator (fresh handshake so the initiator proceeds)
        let tr_permissive = TrustAnchor {
            ca_pub: tr.ca_pub,
            crl: None,
            now: 0,
        };
        let mut i = Initiator::new(&a_kp.private, a_cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b_kp.private, b_cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let resp_side = match i.read_msg2(&m2, &tr_permissive, ok) {
            Ok(acc) => {
                let (m3, _, _) = acc.write_msg3().unwrap();
                r.read_msg3(&m3, tr, ok)
                    .map(|_| ())
                    .map_err(ReadFailure::into_error)
            }
            Err(e) => Err(e.into_error()),
        };
        (init_side, resp_side)
    }

    #[test]
    fn ca_verification_cannot_be_skipped() {
        // A "peer" with a perfectly bound cert that a different (attacker)
        // CA signed. An always-OK `expect` closure must not let it through.
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let evil = SigningKey::generate(&mut OsRng);
        let good = party(&ca, "alpha", 2);
        let forged = party(&evil, "beta", 3);
        let tr = anchor(&capub, None);
        // forged responder, honest initiator
        let (verdict_on_responder, _) =
            handshake_with(&good.cert, &good.kp, &forged.cert, &forged.kp, &tr);
        assert!(matches!(verdict_on_responder, Err(Error::BadSignature)));
        // forged initiator, honest responder
        let (_, forged_initiator) =
            handshake_with(&forged.cert, &forged.kp, &good.cert, &good.kp, &tr);
        assert!(matches!(forged_initiator, Err(Error::BadSignature)));
    }

    #[test]
    fn revoked_expired_and_not_yet_valid_peers_rejected() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut crl = Crl::new(1, vec![3]);
        crl.sign(&ca).unwrap();
        let (r1, r2) = handshake_with(&a.cert, &a.kp, &b.cert, &b.kp, &anchor(&capub, Some(&crl)));
        assert!(matches!(r1, Err(Error::Revoked)));
        // alpha (serial 2) is not revoked, so the responder accepts it
        assert!(r2.is_ok());
        let mut crl2 = Crl::new(2, vec![2]);
        crl2.sign(&ca).unwrap();
        let (_, r2) = handshake_with(&a.cert, &a.kp, &b.cert, &b.kp, &anchor(&capub, Some(&crl2)));
        assert!(matches!(r2, Err(Error::Revoked)));

        let mut short = party(&ca, "gamma", 4);
        short.cert.not_after = 50;
        short.cert.sign(&ca).unwrap();
        let (r1, _) = handshake_with(
            &a.cert,
            &a.kp,
            &short.cert,
            &short.kp,
            &anchor(&capub, None),
        );
        assert!(matches!(r1, Err(Error::Expired)));
        let mut future = party(&ca, "delta", 5);
        future.cert.not_before = 500;
        future.cert.sign(&ca).unwrap();
        let (r1, _) = handshake_with(
            &a.cert,
            &a.kp,
            &future.cert,
            &future.kp,
            &anchor(&capub, None),
        );
        assert!(matches!(r1, Err(Error::NotYetValid)));
    }

    #[test]
    fn crl_with_bad_signature_is_rejected() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let evil = SigningKey::generate(&mut OsRng);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut forged = Crl::new(9, vec![]);
        forged.sign(&evil).unwrap();
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let res = i.read_msg2(&m2, &anchor(&capub, Some(&forged)), ok);
        assert!(matches!(
            res,
            Err(ReadFailure::Rejected(Error::BadSignature))
        ));
    }

    #[test]
    fn expect_closure_can_still_reject() {
        let ca = SigningKey::generate(&mut OsRng);
        let capub = ca.verifying_key().to_bytes();
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m2 = run_to_msg2(&mut i, &mut r);
        let res = i.read_msg2(&m2, &anchor(&capub, None), |p| {
            if p.cert.kind == Kind::Lighthouse {
                Ok(())
            } else {
                Err(Error::invalid("expected the lighthouse"))
            }
        });
        assert!(matches!(res, Err(ReadFailure::Rejected(Error::Invalid(_)))));
    }

    #[test]
    fn handshake_corruption_and_prologue() {
        let ca = SigningKey::generate(&mut OsRng);
        let a = party(&ca, "alpha", 2);
        let b = party(&ca, "beta", 3);
        let capub = ca.verifying_key().to_bytes();
        let mut i = Initiator::new(&a.kp.private, a.cert.encode().unwrap()).unwrap();
        let mut r = Responder::new(&b.kp.private, b.cert.encode().unwrap()).unwrap();
        let m1 = i.write_msg1().unwrap();
        r.read_msg1(&m1).unwrap();
        let mut m2 = r.write_msg2().unwrap();
        let last = m2.len() - 1;
        m2[last] ^= 1;
        assert!(i.read_msg2(&m2, &anchor(&capub, None), ok).is_err());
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
