//! Token-bucket rate limiting, per source IP, with a bounded table.

use std::collections::HashMap;
use std::net::Ipv4Addr;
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
        self.refill(limit, now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// One bucket per source address. The table never exceeds `max_entries`: when
/// it is full the least recently used bucket is evicted, so an attacker
/// spraying spoofed addresses cannot grow memory (or lock everyone out).
#[derive(Debug)]
pub struct IpLimiter {
    limit: Limit,
    max_entries: usize,
    buckets: HashMap<Ipv4Addr, TokenBucket>,
}

impl IpLimiter {
    pub fn new(limit: Limit, max_entries: usize) -> Self {
        IpLimiter {
            limit,
            max_entries: max_entries.max(1),
            buckets: HashMap::new(),
        }
    }

    pub fn allow(&mut self, ip: Ipv4Addr, now: Instant) -> bool {
        if !self.buckets.contains_key(&ip) && self.buckets.len() >= self.max_entries {
            if let Some(oldest) = self
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last)
                .map(|(k, _)| *k)
            {
                self.buckets.remove(&oldest);
            }
        }
        let limit = self.limit;
        self.buckets
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(limit, now))
            .allow(limit, now)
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
}
