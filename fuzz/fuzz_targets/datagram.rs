#![no_main]
//! The obfuscated datagram. First byte even: the bytes as they arrive. Odd:
//! the bytes are what the sender masked, under a good tag (a member of the
//! mesh, or the secret in wrong hands).
use libfuzzer_sys::fuzz_target;
use meshd::obfs::Obfs;
use meshd_fuzz::{bounded, seal_raw, NOW, SECRET};

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let datagram = if mode & 1 == 0 {
        rest.to_vec()
    } else {
        seal_raw(rest)
    };
    let obfs = Obfs::new(&SECRET);
    // (the replay cache of HS1 may take its table here)
    if let Ok(opened) = bounded(1 << 22, || obfs.open_at(&datagram, NOW)) {
        assert!(opened.packet.len() + meshd::obfs::OVERHEAD <= datagram.len());
    }
});
