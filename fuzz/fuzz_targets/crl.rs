#![no_main]
//! A revocation list.
use libfuzzer_sys::fuzz_target;
use meshd::cert::Crl;
use meshd_fuzz::{bounded, ca_pub};

fuzz_target!(|data: &[u8]| {
    if let Ok(c) = bounded(2 * data.len() + 256, || Crl::decode(data)) {
        assert_eq!(c.encode().expect("what was read can be written"), data);
        let _ = c.verify(&ca_pub());
        let _ = c.contains(1);
    }
});
