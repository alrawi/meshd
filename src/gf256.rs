//! Arithmetic in GF(2^8) with the polynomial 0x11d: what the repair code
//! ([`crate::repair`]) is made of. This is coding, not cryptography: nothing
//! here protects anything.
//!
//! What costs is adding multiples of symbols: [`Sum`] where many are added up,
//! [`mul_add`] for one. Both are plain XORs and shifts over whole blocks, which
//! the compiler turns into SIMD on its own. No `unsafe` and no intrinsics: what
//! they add up comes from the network, and meshd runs as root.

use crate::wire::MAX_SYMBOL;
const POLY: u16 = 0x11d;

/// Shift-and-add multiplication, for building the tables at compile time.
const fn mul_slow(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut r) = (a as u16, b, 0u16);
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= POLY;
        }
        b >>= 1;
    }
    r as u8
}

/// `table(shift)[c][n]` is `c * (n << shift)`.
const fn table(shift: u32) -> [[u8; 16]; 256] {
    let mut t = [[0; 16]; 256];
    let mut c = 0;
    while c < 256 {
        let mut n = 0;
        while n < 16 {
            t[c][n] = mul_slow(c as u8, (n << shift) as u8);
            n += 1;
        }
        c += 1;
    }
    t
}

static LOW: [[u8; 16]; 256] = table(0);
static HIGH: [[u8; 16]; 256] = table(4);

/// `a * b`.
pub fn mul(a: u8, b: u8) -> u8 {
    LOW[usize::from(a)][usize::from(b & 15)] ^ HIGH[usize::from(a)][usize::from(b >> 4)]
}

/// The inverse of `a`; 0 for 0.
pub fn inv(a: u8) -> u8 {
    // a^254, by squaring: the group of the non-zero elements has 255 of them
    let (mut r, mut power) = (1, a);
    for _ in 0..7 {
        power = mul(power, power);
        r = mul(r, power);
    }
    r
}

/// Bytes [`mul_add`] works on at a time.
const BLOCK: usize = 32;

/// `x *= 2`, each byte.
fn double(x: &mut [u8]) {
    for b in x {
        // the arithmetic shift makes a mask of the top bit
        *b = (*b << 1) ^ (((*b as i8) >> 7) as u8 & POLY as u8);
    }
}

/// `dst[i] ^= src[i]`, for as many bytes as both have.
fn xor(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= s;
    }
}

/// `dst[i] += c * src[i]` for as many bytes as both have: by doubling `src`
/// once per bit of `c`, a block at a time.
pub fn mul_add(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let n = dst.len().min(src.len());
    let (blocks, rest) = dst[..n].as_chunks_mut::<BLOCK>();
    let (from, from_rest) = src[..n].as_chunks::<BLOCK>();
    for (d, s) in blocks.iter_mut().zip(from) {
        let (mut power, mut bits) = (*s, c);
        loop {
            // masked, not branched: the loop stays one vector operation
            let mask = 0u8.wrapping_sub(bits & 1);
            for (d, p) in d.iter_mut().zip(&power) {
                *d ^= p & mask;
            }
            bits >>= 1;
            if bits == 0 {
                break;
            }
            double(&mut power);
        }
    }
    for (d, s) in rest.iter_mut().zip(from_rest) {
        *d ^= mul(c, *s);
    }
}

/// A sum of `c * symbol` over many symbols: one plain XOR sum per bit of the
/// coefficients, multiplied out once at the end. On the stack, about 11 kB.
pub struct Sum {
    bits: [[u8; MAX_SYMBOL]; 8],
    /// The length of the longest symbol added.
    len: usize,
}

impl Default for Sum {
    fn default() -> Sum {
        Sum {
            bits: [[0; MAX_SYMBOL]; 8],
            len: 0,
        }
    }
}

impl Sum {
    /// Add `c * src`; a shorter symbol counts as padded with zeros. No symbol
    /// is longer than [`MAX_SYMBOL`].
    pub fn add(&mut self, src: &[u8], c: u8) {
        self.len = self.len.max(src.len().min(MAX_SYMBOL));
        for (k, sum) in self.bits.iter_mut().enumerate() {
            if c >> k & 1 != 0 {
                xor(sum, src);
            }
        }
    }

    /// `dst += ` the sum, `dst` growing to the longest symbol's length.
    pub fn add_to(mut self, dst: &mut Vec<u8>) {
        if dst.len() < self.len {
            dst.resize(self.len, 0);
        }
        // Horner: from the highest bit down, doubling between
        let [lower @ .., total] = &mut self.bits;
        let total = &mut total[..self.len];
        for sum in lower.iter().rev() {
            double(total);
            xor(total, sum);
        }
        xor(dst, total);
    }
}

/// `v[i] *= c`.
pub fn scale(v: &mut [u8], c: u8) {
    for x in v {
        *x = mul(c, *x);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    #[test]
    fn the_field() {
        // x * x^7 = x^8 = the polynomial without its top term
        assert_eq!(mul(2, 0x80), 0x1d);
        assert_eq!(inv(0), 0);
        for a in 1..=255u8 {
            assert_eq!(mul(a, inv(a)), 1, "{a}");
            assert_eq!(mul(a, 1), a);
            assert_eq!(mul(a, 0), 0);
        }
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..10_000 {
            let (a, b, c): (u8, u8, u8) = rng.gen();
            assert_eq!(mul(a, b), mul_slow(a, b));
            assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
            assert_eq!(mul(a, mul(b, c)), mul(mul(a, b), c));
        }
    }

    /// [`mul_add`] and the plain definition agree, for every length and
    /// alignment, and nothing outside the slice is touched.
    #[test]
    fn mul_add_agrees_with_the_definition() {
        let mut rng = StdRng::seed_from_u64(2);
        let src: Vec<u8> = (0..1500).map(|_| rng.gen()).collect();
        let before: Vec<u8> = (0..1500).map(|_| rng.gen()).collect();
        let check = |from: usize, to: usize, len: usize, c: u8| {
            let mut want = before.clone();
            for i in 0..len {
                want[to + i] ^= mul_slow(c, src[from + i]);
            }
            let mut got = before.clone();
            mul_add(&mut got[to..to + len], &src[from..from + len], c);
            assert_eq!(got, want, "len {len} from {from} to {to} c {c}");
        };
        for len in 0..=200 {
            for from in 0..16 {
                for to in 0..16 {
                    check(from, to, len, rng.gen());
                }
            }
        }
        for len in 201..=1400 {
            check(len % 32, (len / 32) % 32, len, rng.gen());
        }
        for c in 0..=255 {
            check(1, 3, 333, c);
        }
        // the shorter of the two counts
        let mut d = [1u8; 40];
        mul_add(&mut d, &[2; 33], 1);
        assert_eq!(d[..33], [3; 33]);
        assert_eq!(d[33..], [1; 7]);
    }

    /// [`Sum`] agrees with the plain definition too: symbols of every length
    /// and alignment, one or many, added to something shorter or longer.
    #[test]
    fn a_sum_agrees_with_the_definition() {
        let mut rng = StdRng::seed_from_u64(3);
        let src: Vec<u8> = (0..MAX_SYMBOL + 16).map(|_| rng.gen()).collect();
        let mut check = |symbols: &[(usize, usize, u8)], start: usize| {
            let before: Vec<u8> = (0..start).map(|_| rng.gen()).collect();
            let longest = symbols.iter().map(|s| s.1).max().unwrap_or(0);
            let mut want = before.clone();
            want.resize(start.max(longest), 0);
            let mut sum = Sum::default();
            for &(from, len, c) in symbols {
                for i in 0..len {
                    want[i] ^= mul_slow(c, src[from + i]);
                }
                sum.add(&src[from..from + len], c);
            }
            let mut got = before;
            sum.add_to(&mut got);
            assert_eq!(got, want, "{symbols:?} onto {start} bytes");
        };
        for len in 0..=MAX_SYMBOL {
            check(&[(len % 16, len, (len * 7) as u8)], (len * 3) % 90);
        }
        for c in 0..=255 {
            check(&[(1, 333, c)], 0);
        }
        for n in 0..100 {
            let symbols: Vec<_> = (0..n)
                .map(|i| (i % 16, (i * 131 + n * 17) % MAX_SYMBOL, (i * 29 + n) as u8))
                .collect();
            check(&symbols, n * 13);
        }
    }
}
