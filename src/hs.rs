//! Responder-side handshake bookkeeping shared by the node and the lighthouse:
//! a bounded table of half-open handshakes with a duplicate-HS1 cache.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::session::Responder;

/// Half-open handshakes kept at once.
pub const HALF_OPEN_CAP: usize = 256;
/// How long a half-open handshake waits for msg3.
pub const HALF_OPEN_EXPIRY: Duration = Duration::from_secs(10);

pub type Hs1Key = (u32, [u8; 32]);

/// A responder that has answered msg1 and awaits msg3.
pub struct HalfOpen<T> {
    pub responder: Responder,
    /// The exact HS2 wire packet sent, replayed for duplicate HS1s.
    pub hs2: Vec<u8>,
    pub init_idx: u32,
    pub created: Instant,
    /// Caller context (for example the path the HS1 arrived on).
    pub ctx: T,
    key: Hs1Key,
}

pub struct HalfOpenTable<T> {
    map: HashMap<u32, HalfOpen<T>>,
    dups: HashMap<Hs1Key, u32>,
    cap: usize,
    expiry: Duration,
}

/// Cache key for an HS1: the initiator's index plus a hash of the message.
pub fn hs1_key(init_idx: u32, msg: &[u8]) -> Hs1Key {
    (init_idx, Sha256::digest(msg).into())
}

impl<T> HalfOpenTable<T> {
    pub fn new(cap: usize, expiry: Duration) -> Self {
        HalfOpenTable {
            map: HashMap::new(),
            dups: HashMap::new(),
            cap,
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

    pub fn contains(&self, resp_idx: u32) -> bool {
        self.map.contains_key(&resp_idx)
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns false (and stores nothing) if the table is full.
    pub fn insert(
        &mut self,
        resp_idx: u32,
        key: Hs1Key,
        responder: Responder,
        hs2: Vec<u8>,
        now: Instant,
        ctx: T,
    ) -> bool {
        if self.is_full() {
            return false;
        }
        self.dups.insert(key, resp_idx);
        self.map.insert(
            resp_idx,
            HalfOpen {
                responder,
                hs2,
                init_idx: key.0,
                created: now,
                ctx,
                key,
            },
        );
        true
    }

    pub fn take(&mut self, resp_idx: u32) -> Option<HalfOpen<T>> {
        let h = self.map.remove(&resp_idx)?;
        if self.dups.get(&h.key) == Some(&resp_idx) {
            self.dups.remove(&h.key);
        }
        Some(h)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::generate_static_keypair;

    fn responder() -> Responder {
        let kp = generate_static_keypair().unwrap();
        Responder::new(&kp.private, vec![1, 2, 3]).unwrap()
    }

    #[test]
    fn cap_expiry_and_dup_cache() {
        let t0 = Instant::now();
        let mut t: HalfOpenTable<()> = HalfOpenTable::new(2, Duration::from_secs(10));
        let k1 = hs1_key(1, b"aaa");
        let k2 = hs1_key(2, b"bbb");
        assert!(t.insert(100, k1, responder(), vec![7], t0, ()));
        assert!(t.insert(101, k2, responder(), vec![8], t0, ()));
        assert!(t.is_full());
        assert!(!t.insert(102, hs1_key(3, b"c"), responder(), vec![9], t0, ()));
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
        let mut t: HalfOpenTable<u8> = HalfOpenTable::new(4, Duration::from_secs(10));
        let k = hs1_key(5, b"x");
        t.insert(50, k, responder(), vec![1], t0, 42);
        let h = t.take(50).unwrap();
        assert_eq!((h.init_idx, h.ctx), (5, 42));
        assert!(t.cached_hs2(&k).is_none());
        assert!(t.take(50).is_none());
    }
}
