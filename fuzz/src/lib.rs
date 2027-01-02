//! What the targets share: the keys of the test vectors (so that the seeds
//! verify), a datagram sealed around any plaintext, and a bound on what is
//! allocated.

use std::alloc::System;

use blake2::digest::{KeyInit, Mac};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use stats_alloc::{Region, StatsAlloc, INSTRUMENTED_SYSTEM};

pub const SECRET: [u8; 32] = [0x11; 32];
pub const CA_SEED: [u8; 32] = [0x21; 32];
pub const LH_KEY: [u8; 32] = [0x31; 32];
pub const ALPHA_KEY: [u8; 32] = [0x32; 32];
/// The clock of the test vectors.
pub const NOW: u64 = 1_800_000_000;

pub fn ca_pub() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&CA_SEED)
        .verifying_key()
        .to_bytes()
}

fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut m = <blake2::Blake2sMac<blake2::digest::consts::U32> as KeyInit>::new(key.into());
    Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

/// A datagram with a good tag whose inside is `plain`, whatever that says.
pub fn seal_raw(plain: &[u8]) -> Vec<u8> {
    let nonce = [0x51u8; 24];
    let mut body = plain.to_vec();
    let k_mask = mac(&SECRET, b"meshd-obfs-v4 k_mask");
    chacha20::XChaCha20::new(&k_mask.into(), &nonce.into()).apply_keystream(&mut body);
    let mut d = [&nonce[..], &body].concat();
    let tag = mac(&mac(&SECRET, b"meshd-obfs-v4 k_tag"), &d);
    d.extend_from_slice(&tag[..8]);
    d
}

#[global_allocator]
static ALLOCATOR: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// Run `f`; all it allocates, freed again or not, may be `limit` bytes at the
/// most. A length field that is believed before the bytes are there shows
/// here, and so does work that grows with it.
pub fn bounded<T>(limit: usize, f: impl FnOnce() -> T) -> T {
    let region = Region::new(ALLOCATOR);
    let out = f();
    let used = region.change().bytes_allocated;
    assert!(used <= limit, "{used} bytes allocated, limit {limit}");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Without the first half a bound that never fires would look like a bound
    // that holds. (One test: the allocator counts for the whole process, and a
    // second test beside this one would be counted too.)
    #[test]
    fn the_bound_fails_on_more_and_holds_on_less() {
        let more = std::panic::catch_unwind(|| {
            bounded(1024, || std::hint::black_box(vec![0u8; 1 << 20]));
        });
        let said = more.unwrap_err().downcast::<String>().unwrap();
        assert!(said.contains("bytes allocated, limit"), "{said}");
        bounded(1 << 20, || std::hint::black_box(vec![0u8; 1024]));
    }
}
