#![no_main]
//! A certificate.
use libfuzzer_sys::fuzz_target;
use meshd::cert::Cert;
use meshd_fuzz::{bounded, ca_pub, NOW};

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = bounded(2 * data.len() + 256, || Cert::decode(data)) {
        assert_eq!(c.encode().expect("what was read can be written"), data);
        let _ = c.verify(&ca_pub(), NOW, None);
    }
});
