//! The lighthouse side of the HTTPS fallback: the `[web]` settings and the one
//! HTTP request the loopback listener reads before a connection becomes the
//! stream of the TCP fallback. See DESIGN.md, "HTTPS fallback".
//!
//! Everything here reads untrusted input: a request from anyone who can reach
//! the loopback port, and a `mesh.toml` whose values go into a Caddyfile and
//! onto a command line. Nothing is interpreted beyond what is listed.

use std::net::{IpAddr, SocketAddrV4};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{Error, Result};

/// The longest request head that is read.
pub const MAX_HEAD: usize = 8192;

/// Where the loopback listener is when nobody says otherwise.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:9446";

/// The answer to everything that is not the one expected request.
pub const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// `[web]` in `mesh.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebConfig {
    /// The name of the website in front of the lighthouse.
    #[serde(default)]
    pub domain: String,
    /// The port the web server is reached on, when it is not 443.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// The secret path: `/` and 128 random bits in base64url.
    #[serde(default)]
    pub path: String,
    /// The path before a change of `path`, for as long as the web server may
    /// still have only that one. Until it is announced, nodes and join
    /// strings are given this one, and both are accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_path: Option<String>,
    /// The loopback address the web server hands that path to.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Whether nodes are told the address. `meshd-setup` turns the listener
    /// on without, checks from outside that the web server passes the path
    /// on, and only then turns this on: nodes take up only an address that
    /// works.
    #[serde(default = "default_announce", skip_serializing_if = "is_true")]
    pub announce: bool,
    /// Turned off again. The section stays so that the lighthouse goes on
    /// telling nodes that had the address to forget it; a mesh that never had
    /// one is told nothing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub off: bool,
}

fn default_announce() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

fn default_listen() -> String {
    DEFAULT_LISTEN.into()
}

/// Where a node finds the HTTPS fallback: `lighthouse_web` in `config.toml`,
/// the `web=` part of a join string, and what the lighthouse sends over the
/// node's session. Written `DOMAIN[:PORT]/PATH`; the port is 443 unless said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAddr {
    pub domain: String,
    pub port: u16,
    pub path: String,
}

/// The longest written form of a [`WebAddr`]: domain, port and path.
pub const MAX_ADDR: usize = 253 + 6 + 65;

impl WebAddr {
    pub fn parse(s: &str) -> Result<WebAddr> {
        if s.len() > MAX_ADDR {
            return Err(Error::invalid("the web address is too long"));
        }
        let at = s
            .find('/')
            .ok_or_else(|| Error::invalid("the web address must be DOMAIN/PATH"))?;
        let (host, path) = s.split_at(at);
        let (domain, port) = match host.split_once(':') {
            None => (host, 443),
            Some((d, p)) => (
                d,
                p.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0 && p.to_string() == host[d.len() + 1..])
                    .ok_or_else(|| Error::invalid("the web address has a bad port"))?,
            ),
        };
        check_path(path)?;
        Ok(WebAddr {
            domain: check_domain(domain)?,
            port,
            path: path.to_owned(),
        })
    }

    /// `domain`, or `domain:port`: the `Host` header.
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.domain.clone()
        } else {
            format!("{}:{}", self.domain, self.port)
        }
    }
}

impl std::fmt::Display for WebAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.authority(), self.path)
    }
}

/// The request the listener accepts.
#[derive(Debug, PartialEq, Eq)]
pub struct Head {
    /// `Sec-WebSocket-Key`.
    pub key: String,
    /// The last `X-Forwarded-For` entry: whom the web server was talking to.
    pub client: IpAddr,
}

/// Lower-case `domain` if it is a host name that can go into a Caddyfile, a
/// command line, SNI and a `Host` header: two or more labels of letters,
/// digits and inner hyphens, and not an IP address.
pub fn check_domain(domain: &str) -> Result<String> {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    // the length first, and the labels one by one: nothing is collected
    let fits = domain.len() <= 253 && {
        let mut labels = 0;
        let mut last = "";
        domain.split('.').all(|l| {
            labels += 1;
            last = l;
            label(l)
        }) && labels >= 2
            && last.bytes().any(|b| b.is_ascii_alphabetic())
    };
    if fits {
        Ok(domain.to_ascii_lowercase())
    } else {
        Err(Error::invalid(format!(
            "{domain:?} is not a domain name such as example.org"
        )))
    }
}

/// Whether `path` has the form of one the lighthouse makes.
pub fn check_path(path: &str) -> Result<()> {
    let ok = path.strip_prefix('/').is_some_and(|rest| {
        (22..=64).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if ok {
        Ok(())
    } else {
        Err(Error::invalid(
            "the web path must be \"/\" and 22 to 64 letters, digits, \"-\" or \"_\"",
        ))
    }
}

/// A new secret path.
pub fn new_path() -> String {
    let mut bits = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bits);
    format!("/{}", URL_SAFE_NO_PAD.encode(bits))
}

/// A loopback `ADDR:PORT`.
pub fn check_listen(listen: &str) -> Result<SocketAddrV4> {
    listen
        .parse::<SocketAddrV4>()
        .ok()
        .filter(|a| a.ip().is_loopback())
        .ok_or_else(|| {
            Error::invalid(format!(
                "the web listener takes a loopback address such as {DEFAULT_LISTEN}, not {listen:?}"
            ))
        })
}

impl WebConfig {
    /// Check every field; returns the address to listen on.
    pub fn check(&self) -> Result<SocketAddrV4> {
        check_domain(&self.domain)?;
        if self.port == Some(0) {
            return Err(Error::invalid("the web server's port must be 1-65535"));
        }
        check_path(&self.path)?;
        if let Some(p) = &self.previous_path {
            check_path(p)?;
        }
        check_listen(&self.listen)
    }

    /// Where nodes find it.
    pub fn address(&self) -> WebAddr {
        WebAddr {
            domain: self.domain.to_ascii_lowercase(),
            port: self.port.unwrap_or(443),
            path: self.previous_path.as_ref().unwrap_or(&self.path).clone(),
        }
    }
}

/// `Sec-WebSocket-Accept` for `key` (RFC 6455, 4.2.2).
pub fn accept_key(key: &str) -> String {
    let mut data = key.as_bytes().to_vec();
    data.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    STANDARD.encode(boring::sha::sha1(&data))
}

/// The answer to the expected request.
pub fn switching_protocols(key: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\n\r\n",
        accept_key(key)
    )
}

/// Where the request head in `buf` ends (just past the empty line), if it is
/// all there.
pub fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Read a request head (as delimited by [`head_end`]). `Some` only for a
/// WebSocket upgrade of exactly one of `paths`, with a client address.
pub fn parse_request(head: &[u8], paths: &[String]) -> Option<Head> {
    if head.len() > MAX_HEAD {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?.strip_suffix("\r\n\r\n")?;
    let mut lines = text.split("\r\n");
    let target = lines
        .next()?
        .strip_prefix("GET ")?
        .strip_suffix(" HTTP/1.1")?;
    // every path is compared to the end, whatever matched: the time taken
    // says nothing about how much of a guess was right
    let known = paths.iter().fold(false, |found, p| {
        found | bool::from(p.as_bytes().ct_eq(target.as_bytes()))
    });
    if !known {
        return None;
    }
    let (mut key, mut forwarded) = (None, None);
    let (mut upgrade, mut connection, mut version) = (false, false, false);
    for line in lines {
        if line.starts_with([' ', '\t']) || line.contains(['\r', '\n']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.ends_with([' ', '\t']) {
            return None;
        }
        let value = value.trim_matches([' ', '\t']);
        match name.to_ascii_lowercase().as_str() {
            "upgrade" => upgrade |= value.eq_ignore_ascii_case("websocket"),
            "connection" => {
                connection |= value
                    .split(',')
                    .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
            }
            "sec-websocket-version" => version |= value == "13",
            "sec-websocket-key" => {
                if key.replace(value).is_some() {
                    return None;
                }
            }
            // several lines are one list: the last entry of the last line
            "x-forwarded-for" => forwarded = value.rsplit(',').next().map(str::trim),
            _ => {}
        }
    }
    // 16 random bytes in base64
    let key = key.filter(|k| k.len() == 24 && STANDARD.decode(k).is_ok_and(|b| b.len() == 16))?;
    // (an IPv4 address written as IPv6 is the IPv4 one)
    let client = forwarded?.parse::<IpAddr>().ok()?.to_canonical();
    (upgrade && connection && version).then(|| Head {
        key: key.to_owned(),
        client,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATH: &str = "/AAAAAAAAAAAAAAAAAAAAAA";

    fn paths() -> Vec<String> {
        vec![PATH.to_string()]
    }

    fn request(line: &str, headers: &[&str]) -> Vec<u8> {
        let mut s = format!("{line}\r\n");
        for h in headers {
            s.push_str(h);
            s.push_str("\r\n");
        }
        s.push_str("\r\n");
        s.into_bytes()
    }

    const GOOD: [&str; 6] = [
        "Host: example.org",
        "Connection: Upgrade",
        "Upgrade: websocket",
        "Sec-WebSocket-Version: 13",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "X-Forwarded-For: 203.0.113.9",
    ];

    fn line() -> String {
        format!("GET {PATH} HTTP/1.1")
    }

    fn with(i: usize, header: &str) -> Vec<u8> {
        let mut h = GOOD.to_vec();
        h[i] = header;
        request(&line(), &h)
    }

    fn without(i: usize) -> Vec<u8> {
        let mut h = GOOD.to_vec();
        h.remove(i);
        request(&line(), &h)
    }

    fn client(head: &[u8]) -> Option<IpAddr> {
        parse_request(head, &paths()).map(|h| h.client)
    }

    #[test]
    fn the_expected_upgrade_is_accepted() {
        let h = parse_request(&request(&line(), &GOOD), &paths()).unwrap();
        assert_eq!(h.key, "dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(h.client, IpAddr::from([203, 0, 113, 9]));
        // header names and these values are case-insensitive, and Connection
        // is a list
        let h = request(
            &line(),
            &[
                "host: example.org",
                "CONNECTION: keep-alive, upgrade",
                "upgrade: WebSocket",
                "sec-websocket-version:13",
                "sec-websocket-key:  dGhlIHNhbXBsZSBub25jZQ== ",
                "x-forwarded-for: 203.0.113.9",
            ],
        );
        assert!(parse_request(&h, &paths()).is_some());
    }

    #[test]
    fn the_accept_key_is_rfc_6455s_example() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let r = switching_protocols("dGhlIHNhbXBsZSBub25jZQ==");
        assert!(r.starts_with("HTTP/1.1 101 "), "{r}");
        assert!(
            r.ends_with("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"),
            "{r}"
        );
    }

    #[test]
    fn anything_else_is_refused() {
        for bad in [
            "GET /other HTTP/1.1".to_string(),
            format!("GET {PATH}x HTTP/1.1"),
            format!("GET {PATH}/ HTTP/1.1"),
            format!("GET {PATH}?a=1 HTTP/1.1"),
            format!("GET {} HTTP/1.1", PATH.to_lowercase()),
            format!("POST {PATH} HTTP/1.1"),
            format!("GET {PATH} HTTP/1.0"),
            format!("GET  {PATH} HTTP/1.1"),
            format!("GET {PATH} HTTP/1.1 x"),
        ] {
            assert_eq!(client(&request(&bad, &GOOD)), None, "{bad}");
        }
        // every header is needed, `Host` excepted
        for (i, header) in GOOD.iter().enumerate().skip(1) {
            assert_eq!(client(&without(i)), None, "without {header}");
        }
        for (i, h) in [
            (1, "Connection: keep-alive"),
            (2, "Upgrade: h2c"),
            (3, "Sec-WebSocket-Version: 8"),
            (4, "Sec-WebSocket-Key: short"),
            (4, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ!="),
            (0, " folded: header"),
            (0, "no colon here"),
            (0, "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="),
            (0, "Bare\nnewline: x"),
        ] {
            assert_eq!(client(&with(i, h)), None, "{h:?}");
        }
        let mut junk = request(&line(), &GOOD);
        junk[20] = 0xff;
        assert_eq!(client(&junk), None);
        assert_eq!(client(b"\r\n\r\n"), None);
        assert_eq!(client(&[]), None);
    }

    #[test]
    fn only_the_last_forwarded_address_counts() {
        let v6 = with(5, "X-Forwarded-For: 2001:db8::1");
        assert_eq!(client(&v6), "2001:db8::1".parse().ok());
        let want = Some(IpAddr::from([198, 51, 100, 2]));
        // what a client put there comes first; the web server's own is last
        assert_eq!(
            client(&with(5, "X-Forwarded-For: 10.0.0.1, 1.2.3.4,198.51.100.2")),
            want
        );
        let mut h = GOOD.to_vec();
        h.push("X-Forwarded-For: 198.51.100.2");
        assert_eq!(client(&request(&line(), &h)), want);
        assert_eq!(
            client(&with(5, "X-Forwarded-For: ::ffff:198.51.100.2")),
            want
        );
        for bad in [
            "X-Forwarded-For: ",
            "X-Forwarded-For: 198.51.100.2,",
            "X-Forwarded-For: 198.51.100.2, unknown",
            "X-Forwarded-For: 198.51.100.2:4711",
            // the mesh runs over IPv4: an IPv6 visitor is not a node
            "X-Forwarded-For: [2001:db8::1]",
            "X-Forwarded-For: 2001:db8::1%eth0",
        ] {
            assert_eq!(client(&with(5, bad)), None, "{bad}");
        }
    }

    #[test]
    fn the_head_ends_at_the_empty_line_however_it_arrives() {
        let r = request(&line(), &GOOD);
        for n in 0..r.len() {
            assert_eq!(head_end(&r[..n]), None, "{n}");
        }
        assert_eq!(head_end(&r), Some(r.len()));
        let mut more = r.clone();
        more.extend_from_slice(b"stream bytes\r\n\r\n");
        assert_eq!(head_end(&more), Some(r.len()));
    }

    #[test]
    fn a_web_address_is_read_and_written() {
        let p = new_path();
        let a = WebAddr::parse(&format!("Example.org{p}")).unwrap();
        assert_eq!((a.domain.as_str(), a.port), ("example.org", 443));
        assert_eq!(a.path, p);
        assert_eq!(a.to_string(), format!("example.org{p}"));
        let a = WebAddr::parse(&format!("example.org:8443{p}")).unwrap();
        assert_eq!(a.to_string(), format!("example.org:8443{p}"));
        assert_eq!(a.authority(), "example.org:8443");
        // 443 written out is not written back
        let a = WebAddr::parse(&format!("example.org:443{p}")).unwrap();
        assert_eq!(a.authority(), "example.org");
        for bad in [
            "".to_string(),
            "example.org".into(),
            p.clone(),
            format!("example.org:0{p}"),
            format!("example.org:{p}"),
            format!("example.org:+1{p}"),
            format!("example.org:65536{p}"),
            format!("https://example.org{p}"),
            format!("user@example.org{p}"),
            format!("example.org{p}?x"),
            format!("example.org{p}\n"),
            format!("{}.org{p}", "a.".repeat(200)),
        ] {
            assert!(WebAddr::parse(&bad).is_err(), "{bad:?}");
        }
    }

    // At the edges of the two length and label rules, the answer and the words.
    #[test]
    fn a_domain_at_the_edges() {
        let of = |n: usize| {
            let head = "a".repeat(63);
            let last = "a".repeat(n - 3 * 64);
            format!("{head}.{head}.{head}.{last}")
        };
        assert_eq!((of(253).len(), of(254).len()), (253, 254));
        for good in [of(253), "a.b".to_string(), "1.b2".to_string()] {
            assert_eq!(check_domain(&good).unwrap(), good);
        }
        let many = ".".repeat(5000);
        for bad in [
            of(254).as_str(),
            "",
            ".",
            "a",
            "a.",
            ".a",
            "a..b",
            "a.1",
            "a.b.123",
            many.as_str(),
        ] {
            let said = check_domain(bad).unwrap_err().to_string();
            let want = format!("{bad:?} is not a domain name such as example.org");
            assert!(said.ends_with(&want), "{said}");
        }
    }

    #[test]
    fn domains_paths_and_listen_addresses_are_strict() {
        for (good, want) in [
            ("example.org", "example.org"),
            ("My-Site.Example.COM", "my-site.example.com"),
            ("xn--bcher-kva.example", "xn--bcher-kva.example"),
            ("1.2.example", "1.2.example"),
        ] {
            assert_eq!(check_domain(good).unwrap(), want);
        }
        let long = format!("{}.org", "a".repeat(64));
        let longer = vec!["a".repeat(60); 5].join(".");
        for bad in [
            "",
            "localhost",
            "1.2.3.4",
            "example.org.",
            ".example.org",
            "a..org",
            "-a.org",
            "a-.org",
            "a_b.org",
            "a b.org",
            "a.org/x",
            "a.org:443",
            "a.org\nx",
            "a.org;reboot",
            "{a}.org",
            "*.org",
            "bücher.example",
            long.as_str(),
            longer.as_str(),
        ] {
            assert!(check_domain(bad).is_err(), "{bad:?}");
        }
        let made = new_path();
        check_path(&made).unwrap();
        assert_eq!(made.len(), 23);
        assert_ne!(made, new_path());
        for bad in [
            "",
            "/",
            "/short",
            "AAAAAAAAAAAAAAAAAAAAAAA",
            "/AAAAAAAAAAAAAAAAAAAAA*",
            "/AAAAAAAAAAAA/AAAAAAAAAAA",
            "/AAAAAAAAAAAAAAAAAAAAA }",
            "/AAAAAAAAAAAAAAAAAAAAAA\n",
            &format!("/{}", "a".repeat(65)),
        ] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
        assert_eq!(check_listen("127.0.0.1:9446").unwrap().port(), 9446);
        assert!(check_listen("127.5.5.5:1").is_ok());
        for bad in [
            "0.0.0.0:9446",
            "10.0.0.1:9446",
            "localhost:9446",
            "[::1]:9446",
            "127.0.0.1",
        ] {
            assert!(check_listen(bad).is_err(), "{bad}");
        }
        let c = WebConfig {
            domain: "example.org".into(),
            port: None,
            path: new_path(),
            previous_path: None,
            listen: DEFAULT_LISTEN.into(),
            announce: true,
            off: false,
        };
        c.check().unwrap();
        assert!(WebConfig {
            domain: "Example.org".into(),
            ..c.clone()
        }
        .check()
        .is_ok());
        assert!(WebConfig {
            listen: "0.0.0.0:1".into(),
            ..c
        }
        .check()
        .is_err());
    }
}
