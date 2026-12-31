#![no_main]
//! The packet inside a datagram: handshake and enrollment messages, DATA.
use libfuzzer_sys::fuzz_target;
use meshd::wire::Packet;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = bounded(2 * data.len() + 256, || Packet::decode(data)) {
        assert_eq!(p.encode().expect("what was read can be written"), data);
    }
});
