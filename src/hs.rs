//! Responder-side handshake bookkeeping shared by the node and the lighthouse:
//! a bounded table of half-open handshakes with a duplicate-HS1 cache, capped
//! overall and per source so that no single source can fill it.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::limiter::{source_key, wide_key, NET_SHARES};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::session::Responder;

/// Half-open handshakes kept at once (the lighthouse; a node splits its
/// budget, see [`NODE_HALF_OPEN_DIRECT`]).
pub const HALF_OPEN_CAP: usize = 256;
/// The lighthouse's per-source-IP share of its table (nodes behind one NAT
/// share an address).
pub const LH_HALF_OPEN_PER_SOURCE: usize = 32;
/// A node's half-open table for HS1s that arrived directly over UDP...
pub const NODE_HALF_OPEN_DIRECT: usize = 128;
/// ...and its separate one for HS1s relayed by the lighthouse, so a flood on
/// one path cannot starve the other.
pub const NODE_HALF_OPEN_RELAYED: usize = 128;
/// Half-open entries one source may hold in a node's table: a direct source
/// IP, or one relayed mesh IP. A peer retransmits one HS1 and starts a new
/// handshake at most once per second, so this is generous for honest peers.
pub const NODE_HALF_OPEN_PER_SOURCE: usize = 4;
/// How long a half-open handshake waits for msg3.
pub const HALF_OPEN_EXPIRY: Duration = Duration::from_secs(10);

pub type Hs1Key = (u32, [u8; 32]);

/// A responder that has answered msg1 and awaits msg3.
pub struct HalfOpen<T> {
    responder: Option<Responder>,
    /// The exact HS2 wire packet sent, replayed for duplicate HS1s.
    pub hs2: Vec<u8>,
    pub init_idx: u32,
    pub created: Instant,
    /// Caller context (for example the path the HS1 arrived on).
    pub ctx: T,
    key: Hs1Key,
    src: IpAddr,
    resp_idx: u32,
    /// Third messages that did not fit.
    failures: u8,
}

/// A half-open handshake is let go after this many third messages that do not
/// fit. Each costs Diffie-Hellman work, which only the first message is
/// limited for. The price: somebody with the join string who hears the packets
/// and can send, but cannot hold any back (on the same Wi-Fi, say), can end a
/// handshake this way; a new one is then started.
pub const HS3_TRIES: u8 = 4;

impl<T> HalfOpen<T> {
    /// The Noise state, to be consumed by reading msg3. Hand it back with
    /// [`HalfOpen::with_responder`] if the message turns out to be garbage.
    pub fn take_responder(&mut self) -> Option<Responder> {
        self.responder.take()
    }

    pub fn with_responder(mut self, r: Responder) -> Self {
        self.responder = Some(r);
        self
    }
}

pub struct HalfOpenTable<T> {
    map: HashMap<u32, HalfOpen<T>>,
    dups: HashMap<Hs1Key, u32>,
    per_src: HashMap<IpAddr, usize>,
    per_net: HashMap<IpAddr, usize>,
    cap: usize,
    per_source_cap: usize,
    expiry: Duration,
}

fn drop_one(of: &mut HashMap<IpAddr, usize>, key: IpAddr) {
    if let Some(n) = of.get_mut(&key) {
        *n -= 1;
        if *n == 0 {
            of.remove(&key);
        }
    }
}

/// Cache key for an HS1: the initiator's index plus a hash of the message.
pub fn hs1_key(init_idx: u32, msg: &[u8]) -> Hs1Key {
    (init_idx, Sha256::digest(msg).into())
}

impl<T> HalfOpenTable<T> {
    /// At most `cap` entries, of which one source address may hold
    /// `per_source_cap`, each for `expiry`.
    pub fn new(cap: usize, per_source_cap: usize, expiry: Duration) -> Self {
        HalfOpenTable {
            map: HashMap::new(),
            dups: HashMap::new(),
            per_src: HashMap::new(),
            per_net: HashMap::new(),
            cap,
            per_source_cap,
            expiry,
        }
    }

    /// The cached HS2 packet for an HS1 we already answered, if still half
    /// open.
    pub fn cached_hs2(&self, key: &Hs1Key) -> Option<&[u8]> {
        let idx = self.dups.get(key)?;
        self.map.get(idx).map(|h| h.hs2.as_slice())
    }

    pub fn purge(&mut self, now: Instant) {
        let expiry = self.expiry;
        let dead: Vec<u32> = self
            .map
            .iter()
            .filter(|(_, h)| now.saturating_duration_since(h.created) >= expiry)
            .map(|(i, _)| *i)
            .collect();
        for i in dead {
            self.take(i);
        }
    }

    pub fn is_full(&self) -> bool {
        self.map.len() >= self.cap
    }

    /// Does `src`, or the IPv6 /48 it lies in, already hold its share?
    pub fn source_full(&self, src: impl Into<IpAddr>) -> bool {
        let src = source_key(src);
        let held = |of: &HashMap<IpAddr, usize>, k| of.get(&k).copied().unwrap_or(0);
        held(&self.per_src, src) >= self.per_source_cap
            || wide_key(src).is_some_and(|net| {
                held(&self.per_net, net) >= self.per_source_cap.saturating_mul(NET_SHARES)
            })
    }

    /// Is there room for one more handshake from `src`?
    pub fn has_room(&self, src: impl Into<IpAddr>) -> bool {
        let src = source_key(src);
        !self.is_full() && !self.source_full(src)
    }

    /// Entries held by `src`.
    pub fn held_by(&self, src: impl Into<IpAddr>) -> usize {
        let src = source_key(src);
        self.per_src.get(&src).copied().unwrap_or(0)
    }

    pub fn contains(&self, resp_idx: u32) -> bool {
        self.map.contains_key(&resp_idx)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns false (and stores nothing) if the table, or `src`'s share of
    /// it, is full.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        resp_idx: u32,
        key: Hs1Key,
        src: impl Into<IpAddr>,
        responder: Responder,
        hs2: Vec<u8>,
        now: Instant,
        ctx: T,
    ) -> bool {
        let src = source_key(src);
        if !self.has_room(src) {
            return false;
        }
        self.put(HalfOpen {
            responder: Some(responder),
            hs2,
            init_idx: key.0,
            created: now,
            ctx,
            key,
            src,
            resp_idx,
            failures: 0,
        });
        true
    }

    fn put(&mut self, h: HalfOpen<T>) {
        *self.per_src.entry(h.src).or_insert(0) += 1;
        if let Some(net) = wide_key(h.src) {
            *self.per_net.entry(net).or_insert(0) += 1;
        }
        self.dups.insert(h.key, h.resp_idx);
        self.map.insert(h.resp_idx, h);
    }

    /// Return an entry that was taken but whose msg3 turned out to be
    /// garbage, so a stray datagram cannot cancel a real handshake. Keeps the
    /// original creation time, so it still expires on schedule.
    /// After [`HS3_TRIES`] such tries it stays out.
    pub fn put_back(&mut self, mut h: HalfOpen<T>) {
        h.failures = h.failures.saturating_add(1);
        if h.failures < HS3_TRIES {
            self.put(h);
        }
    }

    pub fn take(&mut self, resp_idx: u32) -> Option<HalfOpen<T>> {
        let h = self.map.remove(&resp_idx)?;
        if self.dups.get(&h.key) == Some(&resp_idx) {
            self.dups.remove(&h.key);
        }
        drop_one(&mut self.per_src, h.src);
        if let Some(net) = wide_key(h.src) {
            drop_one(&mut self.per_net, net);
        }
        Some(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::generate_static_keypair;
    use std::net::Ipv4Addr;

    const SRC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    fn responder() -> Responder {
        let kp = generate_static_keypair().unwrap();
        Responder::new(&kp.private, vec![1, 2, 3]).unwrap()
    }

    #[test]
    fn cap_expiry_and_dup_cache() {
        let t0 = Instant::now();
        let mut t: HalfOpenTable<()> = HalfOpenTable::new(2, 2, Duration::from_secs(10));
        let k1 = hs1_key(1, b"aaa");
        let k2 = hs1_key(2, b"bbb");
        assert!(t.insert(100, k1, SRC, responder(), vec![7], t0, ()));
        assert!(t.insert(101, k2, SRC, responder(), vec![8], t0, ()));
        assert!(t.is_full());
        assert!(!t.insert(102, hs1_key(3, b"c"), SRC, responder(), vec![9], t0, ()));
        assert_eq!(t.cached_hs2(&k1), Some(&[7u8][..]));
        // same index, different bytes: a different handshake
        assert!(t.cached_hs2(&hs1_key(1, b"zzz")).is_none());
        t.purge(t0 + Duration::from_secs(9));
        assert_eq!(t.len(), 2);
        t.purge(t0 + Duration::from_secs(10));
        assert!(t.is_empty());
        assert!(t.cached_hs2(&k1).is_none());
    }

    #[test]
    fn take_clears_the_cache() {
        let t0 = Instant::now();
        let mut t: HalfOpenTable<u8> = HalfOpenTable::new(4, 4, Duration::from_secs(10));
        let k = hs1_key(5, b"x");
        t.insert(50, k, SRC, responder(), vec![1], t0, 42);
        let h = t.take(50).unwrap();
        assert_eq!((h.init_idx, h.ctx), (5, 42));
        assert!(t.cached_hs2(&k).is_none());
        assert!(t.take(50).is_none());
    }

    #[test]
    fn a_handshake_has_a_few_tries_at_its_third_message() {
        let t0 = Instant::now();
        let mut t: HalfOpenTable<()> = HalfOpenTable::new(4, 4, Duration::from_secs(10));
        let k = hs1_key(5, b"x");
        t.insert(50, k, SRC, responder(), vec![1], t0, ());
        for tried in 1..HS3_TRIES {
            let h = t.take(50).unwrap();
            t.put_back(h);
            assert!(t.contains(50), "after {tried}");
        }
        let h = t.take(50).unwrap();
        t.put_back(h);
        assert!(!t.contains(50));
        assert!(t.cached_hs2(&k).is_none());
        assert_eq!((t.held_by(SRC), t.len()), (0, 0));
    }

    #[test]
    fn the_sources_of_one_ipv6_48_share_a_part_of_the_table() {
        let t0 = Instant::now();
        let in48 = |net: u16| IpAddr::from([0x2001, 0xdb8, 1, net, 0, 0, 0, 1]);
        let other = IpAddr::from([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]);
        let mut t: HalfOpenTable<()> = HalfOpenTable::new(100, 2, Duration::from_secs(10));
        let mut put = |i: u32, src| t.insert(i, hs1_key(i, b"x"), src, responder(), vec![], t0, ());
        for i in 0..8 {
            assert!(put(i, in48(i as u16 / 2)), "{i}");
        }
        assert!(!put(8, in48(9)), "the /48 holds its share");
        assert!(put(9, other));
        t.take(0).unwrap();
        assert!(t.has_room(in48(9)));
        t.purge(t0 + Duration::from_secs(10));
        assert!(t.per_net.is_empty() && t.per_src.is_empty());
    }

    #[test]
    fn one_source_cannot_fill_the_table() {
        let t0 = Instant::now();
        let a = Ipv4Addr::new(192, 0, 2, 1);
        let b = Ipv4Addr::new(192, 0, 2, 2);
        let mut t: HalfOpenTable<()> = HalfOpenTable::new(10, 3, Duration::from_secs(10));
        for i in 0..3u32 {
            assert!(t.insert(i + 1, hs1_key(i, b"x"), a, responder(), vec![], t0, ()));
        }
        assert!(t.source_full(a));
        assert!(!t.insert(9, hs1_key(9, b"x"), a, responder(), vec![], t0, ()));
        // another source still has room, and taking an entry frees a's share
        assert!(t.insert(10, hs1_key(10, b"x"), b, responder(), vec![], t0, ()));
        assert_eq!((t.held_by(a), t.held_by(b), t.len()), (3, 1, 4));
        let h = t.take(1).unwrap();
        assert_eq!(t.held_by(a), 2);
        assert!(t.has_room(a));
        // put_back restores the entry, the counts and the duplicate cache
        let k = hs1_key(0, b"x");
        assert!(t.cached_hs2(&k).is_none());
        t.put_back(h);
        assert_eq!((t.held_by(a), t.len()), (3, 4));
        assert!(t.cached_hs2(&k).is_some());
        // expiry releases the share
        t.purge(t0 + Duration::from_secs(10));
        assert_eq!((t.held_by(a), t.held_by(b), t.len()), (0, 0, 0));
    }
}
