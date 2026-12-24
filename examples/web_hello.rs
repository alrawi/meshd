//! Makes one TLS connection as the HTTPS fallback does, for CI: `web_hello ADDR DOMAIN`.
//! The fingerprint comparison (tests/e2e/fingerprint.py) points it at its capture server,
//! which reads the ClientHello and closes; the handshake is not expected to finish.
//! `web_hello --request DOMAIN:PORT` prints the upgrade request instead.
//! `web_hello --site HOST[:PORT]` is the check against a real public site: a full
//! handshake, verified against the built-in roots, and one HEAD request. Exit
//! status 1: the certificate was refused or TLS failed; 75: the network did.

use meshd::webtls::{self, Connector};
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const NETWORK: u8 = 75;

/// A socket that remembers whether it failed, to tell the network's failures
/// from those of TLS.
struct Watched(TcpStream, Arc<AtomicBool>);

impl Watched {
    fn note(&self, r: io::Result<usize>) -> io::Result<usize> {
        if matches!(r, Ok(0) | Err(_)) {
            self.1.store(true, Ordering::Relaxed);
        }
        r
    }
}

impl Read for Watched {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.0.read(buf);
        self.note(r)
    }
}

impl Write for Watched {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let r = self.0.write(buf);
        self.note(r)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

fn site(target: &str) -> ExitCode {
    let (host, port) = target.split_once(':').unwrap_or((target, "443"));
    let ten = Some(Duration::from_secs(10));
    let addrs = match format!("{host}:{port}").to_socket_addrs() {
        Ok(a) => a,
        Err(e) => {
            meshd::outln!("network: cannot look up {host}: {e}");
            return ExitCode::from(NETWORK);
        }
    };
    let mut refused = io::Error::other("no address");
    let mut socket = None;
    for a in addrs {
        match TcpStream::connect_timeout(&a, Duration::from_secs(10)) {
            Ok(s) => {
                socket = Some(s);
                break;
            }
            Err(e) => refused = e,
        }
    }
    let Some(socket) = socket else {
        meshd::outln!("network: cannot connect to {host}:{port}: {refused}");
        return ExitCode::from(NETWORK);
    };
    if let Err(e) = socket
        .set_read_timeout(ten)
        .and_then(|()| socket.set_write_timeout(ten))
    {
        meshd::outln!("network: {e}");
        return ExitCode::from(NETWORK);
    }
    let failed = Arc::new(AtomicBool::new(false));
    let watched = Watched(socket, failed.clone());
    let mut tls = match Connector::web().and_then(|c| c.connect(host, watched)) {
        Ok(t) => t,
        Err(e) => {
            let network =
                matches!(e, webtls::Error::Handshake(_)) && failed.load(Ordering::Relaxed);
            meshd::outln!("{}{e}", if network { "network: " } else { "" });
            return ExitCode::from(if network { NETWORK } else { 1 });
        }
    };
    let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    let mut head = [0; 12];
    match tls
        .write_all(request.as_bytes())
        .and_then(|()| tls.read_exact(&mut head))
    {
        Ok(()) if head.starts_with(b"HTTP/1.1 ") => {
            meshd::outln!(
                "{host}: certificate verified, {}",
                String::from_utf8_lossy(&head)
            );
            ExitCode::SUCCESS
        }
        Ok(()) => {
            meshd::outln!("{host}: not an HTTP answer");
            ExitCode::from(1)
        }
        Err(e) if failed.load(Ordering::Relaxed) => {
            meshd::outln!("network: {e}");
            ExitCode::from(NETWORK)
        }
        Err(e) => {
            meshd::outln!("{host}: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(addr), Some(domain)) = (args.next(), args.next()) else {
        meshd::errln!("usage: web_hello ADDR DOMAIN");
        return ExitCode::from(2);
    };
    if addr == "--site" {
        return site(&domain);
    }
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
