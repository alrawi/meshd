//! Token-bucket rate limiting, per source IP, with a bounded table.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

/// `burst` tokens, refilled at `per_sec` tokens per second.
#[derive(Clone, Copy, Debug)]
pub struct Limit {
    pub burst: f64,
    pub per_sec: f64,
}

#[derive(Clone, Copy, Debug)]
pub struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(limit: Limit, now: Instant) -> Self {
        TokenBucket {
            tokens: limit.burst,
            last: now,
        }
    }

    fn refill(&mut self, limit: Limit, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * limit.per_sec).min(limit.burst);
        self.last = now;
    }

    /// Take one token if there is one.
    pub fn allow(&mut self, limit: Limit, now: Instant) -> bool {
        self.take(limit, now, 1.0)
    }

    /// Take `n` tokens, all or nothing: with fewer than `n` in the bucket
    /// nothing is taken and the answer is false.
    pub fn take(&mut self, limit: Limit, now: Instant, n: f64) -> bool {
        self.refill(limit, now);
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }
}

/// One bucket per source address. The table never exceeds `max_entries`: when
/// it is full the least recently used bucket is evicted, so an attacker
/// spraying spoofed addresses cannot grow memory (or lock everyone out).
/// What a source counts as: an IPv4 address, or an IPv6 /64, of which one
/// computer usually has all.
pub fn source_key(ip: impl Into<IpAddr>) -> IpAddr {
    match ip.into() {
        IpAddr::V6(a) => {
            let mut o = a.octets();
            o[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(o))
        }
        v4 => v4,
    }
}

/// The /48 an IPv6 source lies in: a line or a server often has a whole one,
/// and so as many sources as it likes.
pub fn wide_key(ip: impl Into<IpAddr>) -> Option<IpAddr> {
    match ip.into() {
        IpAddr::V6(a) => {
            let mut o = a.octets();
            o[6..].fill(0);
            Some(IpAddr::V6(Ipv6Addr::from(o)))
        }
        IpAddr::V4(_) => None,
    }
}

/// How many shares of one source the sources of an IPv6 /48 may hold in all.
pub const NET_SHARES: usize = 4;

#[derive(Debug)]
pub struct IpLimiter {
    limit: Limit,
    max_entries: usize,
    buckets: HashMap<IpAddr, TokenBucket>,
}

impl IpLimiter {
    pub fn new(limit: Limit, max_entries: usize) -> Self {
        IpLimiter {
            limit,
            max_entries: max_entries.max(1),
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, ip: impl Into<IpAddr>, now: Instant) -> bool {
        self.take(ip, 1.0, now)
    }

    /// Take `n` tokens from the bucket of `ip`, all or nothing.
    pub fn take(&mut self, ip: impl Into<IpAddr>, n: f64, now: Instant) -> bool {
        let ip = source_key(ip);
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= self.max_entries {
            self.evict_oldest_eighth();
        }
        let limit = self.limit;
        self.buckets
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(limit, now))
            .take(limit, now, n)
    }

    /// Make room by dropping the least recently used eighth of the table in
    /// one pass, so a flood of new (spoofed) sources pays an O(n) scan once
    /// per n/8 packets rather than on every packet.
    fn evict_oldest_eighth(&mut self) {
        let k = (self.buckets.len() / 8).max(1);
        let mut by_age: Vec<(Instant, IpAddr)> =
            self.buckets.iter().map(|(ip, b)| (b.last, *ip)).collect();
        by_age.select_nth_unstable(k - 1);
        for (_, ip) in &by_age[..k] {
            self.buckets.remove(ip);
        }
    }

    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    const L: Limit = Limit {
        burst: 3.0,
        per_sec: 1.0,
    };

    #[test]
    fn burst_then_refill() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(L, t0);
        assert!(b.allow(L, t0));
        assert!(b.allow(L, t0));
        assert!(b.allow(L, t0));
        assert!(!b.allow(L, t0));
        assert!(!b.allow(L, t0 + Duration::from_millis(500)));
        assert!(b.allow(L, t0 + Duration::from_millis(1100)));
        assert!(!b.allow(L, t0 + Duration::from_millis(1200)));
        // refill is capped at the burst size
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(b.allow(L, later));
        }
        assert!(!b.allow(L, later));
    }

    #[test]
    fn an_ipv6_source_is_its_64() {
        let mut l = IpLimiter::new(
            Limit {
                per_sec: 1.0,
                burst: 1.0,
            },
            10,
        );
        let now = Instant::now();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let same: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(l.allow(a, now));
        assert!(!l.allow(same, now));
        assert!(l.allow(other, now));
        assert_eq!(l.len(), 2);
    }

    #[test]
    fn take_is_all_or_nothing() {
        let t0 = Instant::now();
        let l = Limit {
            burst: 100.0,
            per_sec: 10.0,
        };
        let mut b = TokenBucket::new(l, t0);
        assert!(b.take(l, t0, 60.0));
        assert!(!b.take(l, t0, 60.0), "only 40 left: nothing is taken");
        assert!(b.take(l, t0, 40.0), "the refused take left the 40 alone");
        assert!(!b.take(l, t0, 1.0));
        assert!(b.take(l, t0 + Duration::from_secs(2), 20.0));
    }

    #[test]
    fn sources_are_independent_and_table_is_bounded() {
        let t0 = Instant::now();
        let mut l = IpLimiter::new(L, 4);
        let a = Ipv4Addr::new(1, 1, 1, 1);
        let b = Ipv4Addr::new(2, 2, 2, 2);
        for _ in 0..3 {
            assert!(l.allow(a, t0));
        }
        assert!(!l.allow(a, t0));
        assert!(l.allow(b, t0));
        for i in 0..100u8 {
            l.allow(
                Ipv4Addr::new(9, 9, 9, i),
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        assert!(l.len() <= 4);
    }

    #[test]
    fn a_full_table_makes_room_in_batches_and_keeps_the_newest() {
        let t0 = Instant::now();
        let mut l = IpLimiter::new(L, 64);
        let ip = |i: u32| Ipv4Addr::from(0x0a00_0000 + i);
        for i in 0..64u32 {
            l.allow(ip(i), t0 + Duration::from_millis(u64::from(i)));
        }
        assert_eq!(l.len(), 64);
        // one more source: the 8 least recently used go at once
        l.allow(ip(64), t0 + Duration::from_millis(64));
        assert_eq!(l.len(), 64 - 8 + 1);
        // those were the oldest; a recently used source kept its bucket
        // (still limited), an evicted one starts fresh
        for _ in 0..2 {
            assert!(l.allow(ip(63), t0 + Duration::from_millis(65)));
        }
        assert!(!l.allow(ip(63), t0 + Duration::from_millis(65)));
        assert!(l.allow(ip(0), t0 + Duration::from_millis(66)));
        // the following new sources do not scan again until the room is used
        let len = l.len();
        for i in 100..103u32 {
            l.allow(ip(i), t0 + Duration::from_millis(70));
        }
        assert!(l.len() <= 64 && l.len() >= len);
    }
}
