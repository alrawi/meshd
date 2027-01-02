#![no_main]
//! The web server's answer to the upgrade, as a computer reads it.
use libfuzzer_sys::fuzz_target;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let limit = 8 * data.len() + 1024;
    let answer = bounded(limit, || {
        meshd::webtls::check_upgrade(data, "dGhlIHNhbXBsZSBub25jZQ==")
    });
    if let Err(why) = answer {
        // (it goes to a terminal)
        assert!(!why.chars().any(char::is_control), "{why:?}");
    }
});
