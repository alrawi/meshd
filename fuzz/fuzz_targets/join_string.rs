#![no_main]
//! The join string, the web address in it, and the other things a person
//! types or pastes: a CIDR, a verification code, a name.
use libfuzzer_sys::fuzz_target;
use meshd::ca::{make_join_string_tcp, parse_join_string};
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    // a refusal quotes the web address escaped ({:?}, up to 6 characters for one), and twice
    if let Ok(j) = bounded(16 * s.len() + 1024, || parse_join_string(s)) {
        // written again from its parts, it says the same
        let mut again =
            make_join_string_tcp(&j.endpoint, &j.ca_pub, &j.secret, j.epoch, j.tcp.as_deref());
        if let Some(web) = &j.web {
            again.push(if j.tcp.is_some() { '&' } else { '?' });
            again.push_str("web=");
            again.push_str(web);
        }
        assert!(
            parse_join_string(&again).ok() == Some(j),
            "{s:?} -> {again:?}"
        );
    }
    let _ = meshd::web::WebAddr::parse(s);
    let _ = meshd::cert::parse_cidr(s);
    let _ = meshd::cert::normalize_code(s);
    let _ = meshd::cert::validate_name(s);
});
