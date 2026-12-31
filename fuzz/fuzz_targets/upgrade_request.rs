#![no_main]
//! The HTTP request a web server passes on to the lighthouse, with its
//! X-Forwarded-For.
use libfuzzer_sys::fuzz_target;
use meshd::web::{head_end, parse_request};
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let paths = ["/AAAAAAAAAAAAAAAAAAAAAAAA".to_owned()];
    let end = head_end(data);
    assert!(end.is_none_or(|e| e >= 4 && e <= data.len()));
    let head = &data[..end.unwrap_or(data.len())];
    if let Some(h) = bounded(4 * head.len() + 1024, || parse_request(head, &paths)) {
        assert!(end.is_some(), "a head with no end");
        // the client is the last entry of the last X-Forwarded-For line
        let text = std::str::from_utf8(head).unwrap();
        let last = text
            .split("\r\n")
            .filter_map(|l| l.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case("x-forwarded-for"))
            .last()
            .and_then(|(_, v)| v.rsplit(',').next())
            .unwrap();
        let ip: std::net::IpAddr = last.trim().parse().unwrap();
        assert_eq!(h.client, ip.to_canonical());
        let _ = meshd::web::switching_protocols(&h.key);
    }
});
