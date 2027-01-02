#![no_main]
//! The answer of a name server (anybody who can forge one), and the list of
//! name servers as the system prints it.
#![allow(dead_code)]
use libfuzzer_sys::fuzz_target;
use meshd_fuzz::bounded;

#[path = "../../src/dns.rs"]
mod dns;

fuzz_target!(|data: &[u8]| {
    let Some((which, reply)) = data.split_first() else {
        return;
    };
    let limit = 64 * reply.len() + 4096;
    let sent = dns::query(0x1234, "lighthouse.example.com", which & 1 == 1).unwrap();
    let _ = bounded(limit, || dns::answer(&sent, reply));
    if let Ok(text) = std::str::from_utf8(reply) {
        let _ = bounded(limit, || dns::name_servers(text));
    }
});
