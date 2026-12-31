#![no_main]
//! The text files: mesh.secrets, config.toml, the cache of peers, the
//! measured profiles of stealth.
use libfuzzer_sys::fuzz_target;
use meshd::secrets::SecretSet;
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let Some((which, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    // the TOML reader's tree, linear: worst measured 754 a byte, inline tables nested (x={a={a=1}})
    let limit = 1024 * text.len() + 4096;
    match which % 4 {
        0 => {
            if let Ok(s) = bounded(limit, || SecretSet::from_toml(text)) {
                let again = SecretSet::from_toml(&s.to_toml()).expect("read again");
                assert_eq!(s.epoch(), again.epoch());
                assert_eq!(s.current(), again.current());
                assert_eq!(s.previous(), again.previous());
            }
        }
        1 => {
            let _ = bounded(limit, || meshd::config::fuzz_parse_config(text));
        }
        2 => {
            let _ = bounded(limit, || meshd::peers::parse(text));
        }
        _ => {
            let _ = bounded(limit, || meshd::stealth::Profiles::parse(text));
        }
    }
});
