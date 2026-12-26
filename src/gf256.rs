//! Arithmetic in GF(2^8) with the polynomial 0x11d: what the repair code
//! ([`crate::repair`]) is made of. This is coding, not cryptography: nothing
//! here protects anything.
//!
//! The one operation that costs is [`mul_add`], `dst += c * src`. It has a
//! scalar form and, where the processor has a byte shuffle, a SIMD one
//! (SSSE3, detected at run time; NEON, always there on aarch64). All of them
//! split a byte into its two nibbles and look each up in a 16-entry table.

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

/// `dst[i] += c * src[i]` for as many bytes as both have.
pub fn mul_add(dst: &mut [u8], src: &[u8], c: u8) {
    if c == 0 {
        return;
    }
    let n = dst.len().min(src.len());
    let (dst, src) = (&mut dst[..n], &src[..n]);
    #[cfg(test)]
    if FORCE_SCALAR.get() {
        return mul_add_scalar(dst, src, c);
    }
    let done = simd::mul_add(dst, src, c);
    mul_add_scalar(&mut dst[done..], &src[done..], c);
}

/// `v[i] *= c`.
pub fn scale(v: &mut [u8], c: u8) {
    for x in v {
        *x = mul(c, *x);
    }
}

/// The nibble tables of `c`, expanded once into all 256 products: one lookup
/// a byte instead of two, which is what keeps a repair over 240 packets
/// within its time without SIMD.
fn mul_add_scalar(dst: &mut [u8], src: &[u8], c: u8) {
    // not worth 256 products for a few bytes
    if dst.len() < 64 {
        for (d, s) in dst.iter_mut().zip(src) {
            *d ^= mul(c, *s);
        }
        return;
    }
    let (low, high) = (&LOW[usize::from(c)], &HIGH[usize::from(c)]);
    let mut full = [0u8; 256];
    for (row, h) in full.as_chunks_mut::<16>().0.iter_mut().zip(high) {
        for (p, l) in row.iter_mut().zip(low) {
            *p = h ^ l;
        }
    }
    let (words, rest) = dst.as_chunks_mut::<8>();
    let (from, from_rest) = src.as_chunks::<8>();
    for (d, s) in words.iter_mut().zip(from) {
        let product = u64::from_ne_bytes(s.map(|b| full[usize::from(b)]));
        *d = (u64::from_ne_bytes(*d) ^ product).to_ne_bytes();
    }
    for (d, s) in rest.iter_mut().zip(from_rest) {
        *d ^= full[usize::from(*s)];
    }
}

#[cfg(test)]
thread_local! {
    /// Lets a test measure what a processor without SIMD would.
    pub(crate) static FORCE_SCALAR: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
mod simd {
    #![allow(unsafe_code)]

    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    /// Does the leading whole blocks; returns how many bytes that was.
    pub fn mul_add(dst: &mut [u8], src: &[u8], c: u8) -> usize {
        if !std::arch::is_x86_feature_detected!("ssse3") {
            return 0;
        }
        // SAFETY: the processor has SSSE3.
        unsafe { ssse3(dst, src, c) }
    }

    #[target_feature(enable = "ssse3")]
    fn ssse3(dst: &mut [u8], src: &[u8], c: u8) -> usize {
        let (dst, _) = dst.as_chunks_mut::<16>();
        let (src, _) = src.as_chunks::<16>();
        // SAFETY: each pointer is to 16 readable bytes, and the load is one
        // that needs no alignment.
        let load = |p: &[u8; 16]| unsafe { _mm_loadu_si128(p.as_ptr().cast()) };
        let low = load(&super::LOW[usize::from(c)]);
        let high = load(&super::HIGH[usize::from(c)]);
        let nibble = _mm_set1_epi8(15);
        let blocks = dst.len().min(src.len());
        for (d, s) in dst.iter_mut().zip(src) {
            let v = load(s);
            let product = _mm_xor_si128(
                _mm_shuffle_epi8(low, _mm_and_si128(v, nibble)),
                _mm_shuffle_epi8(high, _mm_and_si128(_mm_srli_epi64(v, 4), nibble)),
            );
            let sum = _mm_xor_si128(product, load(d));
            // SAFETY: `d` is 16 writable bytes; the store needs no alignment.
            unsafe { _mm_storeu_si128(d.as_mut_ptr().cast(), sum) };
        }
        blocks * 16
    }
}

#[cfg(target_arch = "aarch64")]
mod simd {
    #![allow(unsafe_code)]

    use std::arch::aarch64::*;

    /// Does the leading whole blocks; returns how many bytes that was. NEON
    /// is part of every aarch64.
    pub fn mul_add(dst: &mut [u8], src: &[u8], c: u8) -> usize {
        let (dst, _) = dst.as_chunks_mut::<16>();
        let (src, _) = src.as_chunks::<16>();
        // SAFETY: each pointer is to 16 readable bytes.
        let load = |p: &[u8; 16]| unsafe { vld1q_u8(p.as_ptr()) };
        let blocks = dst.len().min(src.len());
        // SAFETY: NEON is there, and `d` is 16 writable bytes.
        unsafe {
            let low = load(&super::LOW[usize::from(c)]);
            let high = load(&super::HIGH[usize::from(c)]);
            for (d, s) in dst.iter_mut().zip(src) {
                let v = load(s);
                let product = veorq_u8(
                    vqtbl1q_u8(low, vandq_u8(v, vdupq_n_u8(15))),
                    vqtbl1q_u8(high, vshrq_n_u8(v, 4)),
                );
                vst1q_u8(d.as_mut_ptr(), veorq_u8(product, load(d)));
            }
        }
        blocks * 16
    }
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
mod simd {
    pub fn mul_add(_dst: &mut [u8], _src: &[u8], _c: u8) -> usize {
        0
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

    /// The SIMD form where there is one, the scalar form and the plain
    /// definition agree, for every length and alignment, and nothing outside
    /// the slice is touched.
    #[test]
    fn all_variants_agree() {
        let mut rng = StdRng::seed_from_u64(2);
        let src: Vec<u8> = (0..1500).map(|_| rng.gen()).collect();
        let before: Vec<u8> = (0..1500).map(|_| rng.gen()).collect();
        let check = |from: usize, to: usize, len: usize, c: u8| {
            let mut want = before.clone();
            for i in 0..len {
                want[to + i] ^= mul_slow(c, src[from + i]);
            }
            let mut simd = before.clone();
            mul_add(&mut simd[to..to + len], &src[from..from + len], c);
            assert_eq!(simd, want, "len {len} from {from} to {to} c {c}");
            let mut scalar = before.clone();
            mul_add_scalar(&mut scalar[to..to + len], &src[from..from + len], c);
            assert_eq!(scalar, want, "scalar, len {len} from {from} to {to} c {c}");
        };
        for len in 0..=200 {
            for from in 0..16 {
                for to in 0..16 {
                    check(from, to, len, rng.gen());
                }
            }
        }
        for len in 201..=1400 {
            check(len % 16, (len / 16) % 16, len, rng.gen());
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
}
