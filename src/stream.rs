//! Framing of obfuscated datagrams on a TCP stream (the TCP fallback, see
//! DESIGN.md, "TCP fallback").
//!
//! A TCP connection between a node and the lighthouse carries the very same
//! sealed datagrams as UDP (`crate::obfs`), one after the other. Nothing in
//! the byte stream may be structure an observer without the mesh secret can
//! see, so there is no magic and no cleartext length:
//!
//! ```text
//! client -> server   nonce_c [24, random] | frame | frame | ...
//! server -> client   nonce_s [24, random] | frame | frame | ...   (only after the
//!                    client's first frame has authenticated)
//! frame              len u16 BE  XOR  keystream  |  datagram [len]
//! keystream          XChaCha20(key = BLAKE2s-MAC(k_stream, "c2s" | "s2c"),
//!                              nonce = the sender's nonce), two bytes per frame,
//!                    consumed strictly in order
//! datagram           a normal sealed datagram: nonce | masked | tag
//! ```
//!
//! `len` is `OBFS_OVERHEAD..=MAX_DATAGRAM`; a decoded length outside that
//! range is a protocol violation, and so is a frame whose tag fails (the
//! caller opens the datagram). The keystream of a direction is used once and
//! in order, so it is never reused; after [`MAX_FRAMES`] frames (far fewer
//! than the cipher's limit) the connection must be replaced.
//!
//! Everything here is pure (no sockets, no clocks), so it can be driven with
//! arbitrary read fragmentations in tests.

use blake2::digest::Mac;
use blake2::Blake2sMac256;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use chacha20::{Key, XChaCha20, XNonce};
use zeroize::Zeroize;

use crate::obfs::{StreamKey, MAX_DATAGRAM, NONCE_LEN, OVERHEAD};

/// Shortest and longest datagram a frame may carry.
pub const MIN_FRAME: usize = OVERHEAD;
pub const MAX_FRAME: usize = MAX_DATAGRAM;
/// Frames in one direction of one connection. Two keystream bytes each, so
/// this is a small fraction of the cipher's 2^38-byte limit.
pub const MAX_FRAMES: u64 = 1 << 32;
/// Bytes of the length field.
pub const LEN_BYTES: usize = 2;

/// The two directions of a connection; each has its own key and nonce.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    ClientToServer,
    ServerToClient,
}

impl Dir {
    fn label(self) -> &'static [u8] {
        match self {
            Dir::ClientToServer => b"meshd-stream c2s",
            Dir::ServerToClient => b"meshd-stream s2c",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// A length outside `MIN_FRAME..=MAX_FRAME` (zero included).
    BadLength(usize),
    /// [`MAX_FRAMES`] frames have been used in this direction.
    CounterExhausted,
    /// The stream ended inside a frame.
    Truncated,
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FrameError::BadLength(n) => write!(f, "frame length {n} is out of range"),
            FrameError::CounterExhausted => f.write_str("frame counter exhausted"),
            FrameError::Truncated => f.write_str("stream ended inside a frame"),
        }
    }
}

/// The keystream that masks the length fields of one direction.
pub struct LenMask {
    cipher: XChaCha20,
    frame: u64,
}

impl LenMask {
    pub fn new(key: &StreamKey, dir: Dir, nonce: &[u8; NONCE_LEN]) -> LenMask {
        LenMask::at(key, dir, nonce, 0).expect("frame 0 is in range")
    }

    /// The mask positioned at frame `frame` (tests, and a counter that is
    /// close to its limit).
    pub fn at(
        key: &StreamKey,
        dir: Dir,
        nonce: &[u8; NONCE_LEN],
        frame: u64,
    ) -> Result<LenMask, FrameError> {
        if frame > MAX_FRAMES {
            return Err(FrameError::CounterExhausted);
        }
        let mut mac =
            <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(*key.bytes()));
        mac.update(dir.label());
        let mut k: [u8; 32] = mac.finalize().into_bytes().into();
        let mut cipher = XChaCha20::new(&Key::from(k), &XNonce::from(*nonce));
        k.zeroize();
        cipher.seek(frame * LEN_BYTES as u64);
        Ok(LenMask { cipher, frame })
    }

    /// Frames masked or unmasked so far.
    pub fn frame(&self) -> u64 {
        self.frame
    }

    /// XOR the next two keystream bytes into `len` (masking and unmasking
    /// are the same operation) and move on to the next frame.
    pub fn apply(&mut self, len: &mut [u8; LEN_BYTES]) -> Result<(), FrameError> {
        if self.frame >= MAX_FRAMES {
            return Err(FrameError::CounterExhausted);
        }
        self.cipher
            .try_apply_keystream(len)
            .map_err(|_| FrameError::CounterExhausted)?;
        self.frame += 1;
        Ok(())
    }
}

/// Decode the length field under `mask`, checking the range.
fn decode_len(mask: &mut LenMask, raw: [u8; LEN_BYTES]) -> Result<usize, FrameError> {
    let mut b = raw;
    mask.apply(&mut b)?;
    let n = usize::from(u16::from_be_bytes(b));
    if (MIN_FRAME..=MAX_FRAME).contains(&n) {
        Ok(n)
    } else {
        Err(FrameError::BadLength(n))
    }
}

/// Builds the frames of one direction.
pub struct FrameWriter {
    mask: LenMask,
}

impl FrameWriter {
    pub fn new(mask: LenMask) -> FrameWriter {
        FrameWriter { mask }
    }

    /// Frames written so far.
    pub fn frames(&self) -> u64 {
        self.mask.frame()
    }

    /// Append the frame for `datagram` to `out`. Nothing is appended on an
    /// error, and the keystream does not move.
    pub fn encode(&mut self, datagram: &[u8], out: &mut Vec<u8>) -> Result<(), FrameError> {
        if !(MIN_FRAME..=MAX_FRAME).contains(&datagram.len()) {
            return Err(FrameError::BadLength(datagram.len()));
        }
        let mut len = (datagram.len() as u16).to_be_bytes();
        self.mask.apply(&mut len)?;
        out.extend_from_slice(&len);
        out.extend_from_slice(datagram);
        Ok(())
    }
}

/// Cuts the frames of one direction out of a stream that arrives in pieces
/// of any size. Memory is bounded by one frame plus what the caller pushed.
pub struct FrameReader {
    mask: LenMask,
    buf: Vec<u8>,
    /// Length of the frame being read, once its field is decoded (the
    /// keystream must not be consumed twice for one frame).
    want: Option<usize>,
}

impl FrameReader {
    pub fn new(mask: LenMask) -> FrameReader {
        FrameReader {
            mask,
            buf: Vec::new(),
            want: None,
        }
    }

    /// A reader that carries on after a first frame was taken apart by
    /// hand ([`first_frame_candidates`]) and holds `rest`, the bytes that
    /// followed it.
    pub fn resume(mask: LenMask, rest: &[u8]) -> FrameReader {
        FrameReader {
            mask,
            buf: rest.to_vec(),
            want: None,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Bytes held that do not make a whole frame yet.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// True at a frame boundary: nothing is held (so an end of stream now is
    /// a clean one).
    pub fn at_boundary(&self) -> bool {
        self.buf.is_empty() && self.want.is_none()
    }

    /// The next whole datagram, `Ok(None)` if more bytes are needed.
    pub fn next_frame(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let n = match self.want {
            Some(n) => n,
            None => {
                if self.buf.len() < LEN_BYTES {
                    return Ok(None);
                }
                let n = decode_len(&mut self.mask, [self.buf[0], self.buf[1]])?;
                self.buf.drain(..LEN_BYTES);
                self.want = Some(n);
                n
            }
        };
        if self.buf.len() < n {
            return Ok(None);
        }
        self.want = None;
        let rest = self.buf.split_off(n);
        Ok(Some(std::mem::replace(&mut self.buf, rest)))
    }

    /// The stream ended: an error unless it ended between frames.
    pub fn finish(&self) -> Result<(), FrameError> {
        if self.at_boundary() {
            Ok(())
        } else {
            Err(FrameError::Truncated)
        }
    }
}

/// One way the first frame of a connection may be read: the client's length
/// field decoded under one candidate key.
pub struct Candidate {
    /// The key that decoded this length.
    pub key: StreamKey,
    /// The decoded length, in range.
    pub len: usize,
    /// The mask, one frame in, to keep if this candidate turns out right.
    pub mask: LenMask,
}

/// A server that holds one or two secrets (a rotation's grace) cannot tell
/// which one a client used until the datagram's tag verifies: decode the
/// first length field under each key and return those that land in range,
/// shortest frame first. The caller reads the frame of each in turn and
/// keeps the one whose datagram opens.
pub fn first_frame_candidates(
    keys: &[StreamKey],
    nonce: &[u8; NONCE_LEN],
    raw_len: [u8; LEN_BYTES],
) -> Vec<Candidate> {
    let mut v: Vec<Candidate> = keys
        .iter()
        .filter_map(|k| {
            let mut mask = LenMask::new(k, Dir::ClientToServer, nonce);
            let len = decode_len(&mut mask, raw_len).ok()?;
            Some(Candidate {
                key: k.clone(),
                len,
                mask,
            })
        })
        .collect();
    v.sort_by_key(|c| c.len);
    v
}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng};

    use super::*;

    fn key(n: u8) -> StreamKey {
        StreamKey::from_bytes(1, [n; 32])
    }

    fn nonce(n: u8) -> [u8; NONCE_LEN] {
        [n; NONCE_LEN]
    }

    fn datagrams(rng: &mut impl Rng, count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|_| {
                let n = rng.gen_range(MIN_FRAME..=MAX_FRAME);
                let mut d = vec![0u8; n];
                rng.fill(&mut d[..]);
                d
            })
            .collect()
    }

    fn encode_all(k: &StreamKey, n: &[u8; NONCE_LEN], ds: &[Vec<u8>]) -> Vec<u8> {
        let mut w = FrameWriter::new(LenMask::new(k, Dir::ClientToServer, n));
        let mut out = Vec::new();
        for d in ds {
            w.encode(d, &mut out).unwrap();
        }
        out
    }

    #[test]
    fn frames_round_trip_across_any_fragmentation() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let (k, n) = (key(1), nonce(9));
        for _ in 0..60 {
            let count = rng.gen_range(1..12);
            let ds = datagrams(&mut rng, count);
            let wire = encode_all(&k, &n, &ds);
            // random split points, from one byte at a time to one piece
            let mut r = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
            let mut got = Vec::new();
            let mut at = 0;
            while at < wire.len() {
                let step = match rng.gen_range(0..4) {
                    0 => 1,
                    1 => rng.gen_range(1..8),
                    2 => rng.gen_range(1..300),
                    _ => rng.gen_range(1..5000),
                }
                .min(wire.len() - at);
                r.push(&wire[at..at + step]);
                at += step;
                while let Some(d) = r.next_frame().unwrap() {
                    got.push(d);
                }
            }
            assert_eq!(got, ds);
            r.finish().unwrap();
        }
    }

    #[test]
    fn one_byte_at_a_time_and_all_at_once_agree() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(8);
        let (k, n) = (key(2), nonce(3));
        let ds = datagrams(&mut rng, 5);
        let wire = encode_all(&k, &n, &ds);
        let mut all = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
        all.push(&wire);
        let mut a = Vec::new();
        while let Some(d) = all.next_frame().unwrap() {
            a.push(d);
        }
        let mut one = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
        let mut b = Vec::new();
        for byte in &wire {
            one.push(&[*byte]);
            while let Some(d) = one.next_frame().unwrap() {
                b.push(d);
            }
        }
        assert_eq!(a, ds);
        assert_eq!(b, ds);
    }

    #[test]
    fn the_length_is_masked_and_the_keystream_is_never_reused() {
        let (k, n) = (key(1), nonce(5));
        // the same datagram length 1000 times: the masked length field must
        // not repeat (a reused keystream would repeat it every time)
        let d = vec![0xAAu8; 600];
        let mut w = FrameWriter::new(LenMask::new(&k, Dir::ClientToServer, &n));
        let mut seen = std::collections::HashSet::new();
        let mut plain_hits = 0;
        for _ in 0..1000 {
            let mut out = Vec::new();
            w.encode(&d, &mut out).unwrap();
            let field = [out[0], out[1]];
            if field == 600u16.to_be_bytes() {
                plain_hits += 1;
            }
            seen.insert(field);
        }
        // 1000 draws from 65536 values: nearly all distinct, and the
        // cleartext length shows up about once in 65536
        assert!(seen.len() > 980, "{} distinct masked lengths", seen.len());
        assert!(plain_hits <= 2, "{plain_hits} cleartext lengths");
        // directions and nonces give different keystreams
        let first = |dir, n: &[u8; NONCE_LEN], k: &StreamKey| {
            let mut m = LenMask::new(k, dir, n);
            let mut b = [0u8; 2];
            m.apply(&mut b).unwrap();
            b
        };
        let streams = [
            first(Dir::ClientToServer, &nonce(5), &k),
            first(Dir::ServerToClient, &nonce(5), &k),
            first(Dir::ClientToServer, &nonce(6), &k),
            first(Dir::ClientToServer, &nonce(5), &key(2)),
        ];
        for i in 0..streams.len() {
            for j in i + 1..streams.len() {
                assert_ne!(streams[i], streams[j], "{i} and {j}");
            }
        }
    }

    #[test]
    fn each_frame_uses_fresh_keystream_bytes() {
        let (k, n) = (key(4), nonce(4));
        let mut m = LenMask::new(&k, Dir::ClientToServer, &n);
        let mut stream = Vec::new();
        for _ in 0..4096 {
            let mut b = [0u8; 2];
            m.apply(&mut b).unwrap();
            stream.extend_from_slice(&b);
        }
        // masking zeros yields the keystream itself; positioned masks must
        // reproduce exactly the same bytes at the same frame numbers
        for frame in [0u64, 1, 31, 32, 33, 1000, 4000] {
            let mut at = LenMask::at(&k, Dir::ClientToServer, &n, frame).unwrap();
            let mut b = [0u8; 2];
            at.apply(&mut b).unwrap();
            let i = frame as usize * 2;
            assert_eq!(b, [stream[i], stream[i + 1]], "frame {frame}");
        }
        // and the keystream is not a short repeating pattern
        let distinct: std::collections::HashSet<_> = stream.chunks(2).collect();
        assert!(distinct.len() > 3500);
    }

    #[test]
    fn zero_and_oversize_lengths_are_violations() {
        let (k, n) = (key(1), nonce(1));
        for bad in [0u16, 1, 37, 1473, 2000, 65535] {
            // build the wire form by masking `bad` by hand
            let mut m = LenMask::new(&k, Dir::ClientToServer, &n);
            let mut field = bad.to_be_bytes();
            m.apply(&mut field).unwrap();
            let mut r = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
            r.push(&field);
            assert_eq!(
                r.next_frame(),
                Err(FrameError::BadLength(usize::from(bad))),
                "{bad}"
            );
        }
        // the writer refuses what the reader would
        let mut w = FrameWriter::new(LenMask::new(&k, Dir::ClientToServer, &n));
        let mut out = Vec::new();
        assert_eq!(w.encode(&[], &mut out), Err(FrameError::BadLength(0)));
        assert_eq!(
            w.encode(&vec![0; MAX_FRAME + 1], &mut out),
            Err(FrameError::BadLength(MAX_FRAME + 1))
        );
        assert!(out.is_empty());
        assert_eq!(w.frames(), 0, "a refused frame must not use keystream");
        w.encode(&[0; MIN_FRAME], &mut out).unwrap();
        w.encode(&vec![0; MAX_FRAME], &mut out).unwrap();
    }

    #[test]
    fn a_truncated_stream_is_not_clean() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(9);
        let (k, n) = (key(1), nonce(1));
        let ds = datagrams(&mut rng, 3);
        let wire = encode_all(&k, &n, &ds);
        for cut in [1, 2, 3, 40, wire.len() - 1] {
            let mut r = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
            r.push(&wire[..cut]);
            let mut whole = 0;
            while r.next_frame().unwrap().is_some() {
                whole += 1;
            }
            assert!(whole < 3);
            assert_eq!(r.finish(), Err(FrameError::Truncated), "cut at {cut}");
        }
        let mut r = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
        r.push(&wire);
        while r.next_frame().unwrap().is_some() {}
        r.finish().unwrap();
        // an empty stream is clean too
        FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n))
            .finish()
            .unwrap();
    }

    #[test]
    fn the_frame_counter_stops_at_its_limit() {
        let (k, n) = (key(1), nonce(1));
        let mut w =
            FrameWriter::new(LenMask::at(&k, Dir::ClientToServer, &n, MAX_FRAMES - 2).unwrap());
        let mut out = Vec::new();
        let d = vec![1u8; 100];
        w.encode(&d, &mut out).unwrap();
        w.encode(&d, &mut out).unwrap();
        assert_eq!(w.frames(), MAX_FRAMES);
        let before = out.len();
        assert_eq!(w.encode(&d, &mut out), Err(FrameError::CounterExhausted));
        assert_eq!(out.len(), before);
        // a reader at the same place agrees, and stops the same way
        let mut r =
            FrameReader::new(LenMask::at(&k, Dir::ClientToServer, &n, MAX_FRAMES - 2).unwrap());
        r.push(&out);
        assert_eq!(r.next_frame().unwrap().unwrap(), d);
        assert_eq!(r.next_frame().unwrap().unwrap(), d);
        r.push(&[0, 0]);
        assert_eq!(r.next_frame(), Err(FrameError::CounterExhausted));
        // nothing beyond the limit can even be positioned
        assert!(LenMask::at(&k, Dir::ClientToServer, &n, MAX_FRAMES + 1).is_err());
    }

    #[test]
    fn the_first_frame_is_found_under_the_right_key_only() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(10);
        let (old, new) = (key(1), StreamKey::from_bytes(2, [2; 32]));
        let n = nonce(7);
        let ds = datagrams(&mut rng, 2);
        // a client on the old secret
        let wire = encode_all(&old, &n, &ds);
        let cands = first_frame_candidates(&[new.clone(), old.clone()], &n, [wire[0], wire[1]]);
        let right = cands
            .iter()
            .find(|c| c.key == old)
            .expect("the right key lands in range");
        assert_eq!(right.len, ds[0].len());
        assert_eq!(right.mask.frame(), 1);
        // carrying on from there reads the second frame
        let rest = &wire[LEN_BYTES + right.len..];
        let mut r = FrameReader::resume(
            first_frame_candidates(std::slice::from_ref(&old), &n, [wire[0], wire[1]])
                .remove(0)
                .mask,
            rest,
        );
        assert_eq!(r.next_frame().unwrap().unwrap(), ds[1]);
        // the wrong key mostly lands out of range, and never decodes the
        // true length
        for c in &cands {
            if c.key != old {
                assert_ne!(c.len, ds[0].len());
            }
        }
        // candidates come shortest first
        let sorted: Vec<usize> = cands.iter().map(|c| c.len).collect();
        assert!(sorted.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn a_reader_does_not_consume_keystream_twice_for_one_frame() {
        let (k, n) = (key(3), nonce(3));
        let d = vec![9u8; 500];
        let wire = encode_all(&k, &n, &[d.clone(), d.clone()]);
        let mut r = FrameReader::new(LenMask::new(&k, Dir::ClientToServer, &n));
        // header first, then the body trickling in: the length field is
        // decoded once
        r.push(&wire[..2]);
        assert_eq!(r.next_frame().unwrap(), None);
        assert_eq!(r.next_frame().unwrap(), None);
        r.push(&wire[2..100]);
        assert_eq!(r.next_frame().unwrap(), None);
        r.push(&wire[100..]);
        assert_eq!(r.next_frame().unwrap().unwrap(), d);
        assert_eq!(r.next_frame().unwrap().unwrap(), d);
    }
}
