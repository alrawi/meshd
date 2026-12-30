#![no_main]
//! A packet from the mesh or from the machine, before it is routed.
use libfuzzer_sys::fuzz_target;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let _ = bounded(256, || meshd::routing::parse_ipv4(data));
});
