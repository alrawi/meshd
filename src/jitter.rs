//! Uniform timer jitter: a timer set for `d` fires after `d * (1 + u * f)`
//! with `u` uniform in `[-1, 1]` and `f` the jitter fraction (default 0.2),
//! so that the intervals between keepalives, registrations and handshake
//! retries are not a fixed number to count.
//!
//! Deterministic when seeded, so tests can fix the sequence, and off with a
//! fraction of 0.

use std::time::Duration;

use rand::{rngs::StdRng, Rng, SeedableRng};

/// Jitter used by the daemons: plus or minus 20 %.
pub const DEFAULT_FRACTION: f64 = 0.2;

pub struct Jitter {
    frac: f64,
    rng: StdRng,
}

impl Jitter {
    /// `frac` is clamped to `0.0..=0.9`. With a seed the sequence is
    /// reproducible; without, it comes from the operating system.
    pub fn new(frac: f64, seed: Option<u64>) -> Jitter {
        let frac = if frac.is_finite() {
            frac.clamp(0.0, 0.9)
        } else {
            0.0
        };
        Jitter {
            frac,
            rng: match seed {
                Some(s) => StdRng::seed_from_u64(s),
                None => StdRng::from_entropy(),
            },
        }
    }

    /// `d` scaled by a fresh random factor in `[1 - f, 1 + f]`.
    pub fn apply(&mut self, d: Duration) -> Duration {
        if self.frac == 0.0 {
            return d;
        }
        let u: f64 = self.rng.gen_range(-1.0..=1.0);
        d.mul_f64(1.0 + u * self.frac)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_within_the_fraction_and_covers_it() {
        let mut j = Jitter::new(0.2, None);
        let d = Duration::from_secs(10);
        let (mut lo, mut hi) = (d, d);
        for _ in 0..10_000 {
            let x = j.apply(d);
            assert!(
                x >= Duration::from_secs(8) && x <= Duration::from_secs(12),
                "{x:?}"
            );
            lo = lo.min(x);
            hi = hi.max(x);
        }
        assert!(lo < Duration::from_millis(8_100), "{lo:?}");
        assert!(hi > Duration::from_millis(11_900), "{hi:?}");
    }

    #[test]
    fn zero_is_off_and_a_seed_is_reproducible() {
        let d = Duration::from_millis(1234);
        let mut off = Jitter::new(0.0, None);
        assert!((0..100).all(|_| off.apply(d) == d));
        let mut nan = Jitter::new(f64::NAN, None);
        assert_eq!(nan.apply(d), d);
        let mut a = Jitter::new(0.2, Some(7));
        let mut b = Jitter::new(0.2, Some(7));
        let mut c = Jitter::new(0.2, Some(8));
        let (sa, sb, sc): (Vec<_>, Vec<_>, Vec<_>) = (
            (0..20).map(|_| a.apply(d)).collect(),
            (0..20).map(|_| b.apply(d)).collect(),
            (0..20).map(|_| c.apply(d)).collect(),
        );
        assert_eq!(sa, sb);
        assert_ne!(sa, sc);
        let mut big = Jitter::new(5.0, Some(1));
        assert!((0..1000).all(|_| big.apply(d) >= d.mul_f64(0.1)));
    }
}
