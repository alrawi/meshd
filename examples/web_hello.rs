//! Makes one TLS connection as the HTTPS fallback does, for CI: `web_hello ADDR DOMAIN`.
//! The fingerprint comparison (tests/e2e/fingerprint.py) points it at its capture server,
//! which reads the ClientHello and closes; the handshake is not expected to finish.
//! `web_hello --request DOMAIN:PORT` prints the upgrade request instead.

use meshd::webtls::{self, Connector};
use std::net::TcpStream;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(addr), Some(domain)) = (args.next(), args.next()) else {
        meshd::errln!("usage: web_hello ADDR DOMAIN");
        return ExitCode::from(2);
    };
    if addr == "--request" {
        let path = "/AAAAAAAAAAAAAAAAAAAAAA";
        let Ok(web) = meshd::web::WebAddr::parse(&format!("{domain}{path}")) else {
            meshd::errln!("web_hello: not a DOMAIN:PORT: {domain}");
            return ExitCode::from(2);
        };
        let key = webtls::new_websocket_key();
        meshd::outln!("{}", webtls::upgrade_request(&web, &key).trim_end());
        return ExitCode::SUCCESS;
    }
    let result = TcpStream::connect(&addr)
        .and_then(|s| {
            s.set_read_timeout(Some(Duration::from_secs(5)))?;
            s.set_write_timeout(Some(Duration::from_secs(5)))?;
            Ok(s)
        })
        .map_err(|e| e.to_string())
        .and_then(|s| {
            Connector::web()
                .and_then(|c| c.connect(&domain, s))
                .map_err(|e| e.to_string())
        });
    match result {
        Ok(_) => meshd::outln!("handshake done"),
        Err(e) => meshd::outln!("{e}"),
    }
    ExitCode::SUCCESS
}
