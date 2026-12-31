#![no_main]
//! What ip, route, netstat, nft, iptables, scutil and pfctl print. A machine's
//! other software decides much of it (interface names, routes of a VPN).
use std::net::Ipv4Addr;

use libfuzzer_sys::fuzz_target;
use meshd::platform::{marks, nat, net, routes, veth};
use meshd_fuzz::bounded;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let text = &*text;
    let mesh = Ipv4Addr::new(10, 77, 0, 0);
    bounded(64 * text.len() + 4096, || {
        let _ = net::parse_linux_default(text, "mesh0");
        let defaults = net::parse_macos_defaults(text);
        let primary = net::macos_primary(&defaults, "utun3");
        let _ = net::parse_macos_routes(text);
        let _ = routes::classify_rule(text, 0xcabc, 51900);
        let _ = routes::classify_rule6(text, 0xcabc, 51900);
        let _ = routes::parse_rules(text);
        let _ = routes::parse_table(text, "mesh0");
        let _ = routes::macos_route_is(text, mesh, 24, "utun3");
        let _ = routes::macos_interface_has_addr(text, "10.77.0.2");
        if let Some(gateway) = primary {
            routes::fuzz_macos_parsers(text, &gateway, "::/1");
        }
        let _ = marks::nft_mark_intact(text, 51820);
        let _ = nat::nft_table_intact(text, "mesh0");
        let _ = nat::fuzz_split_words(text);
        let _ = nat::parse_pf_token(text);
        let _ = veth::fuzz_parse_link_mac(text);
    });
});
