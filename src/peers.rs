//! `peers.cache`: what a node remembers of the others between runs, so that
//! two computers that can reach each other directly still find each other
//! while the lighthouse is away. Text, one line per peer. Nothing in it is
//! trusted: a certificate counts only once it verifies.

use std::fmt::Write as _;
use std::net::SocketAddrV4;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::cert::Cert;

const HEADER: &str = "meshd peers 1";
/// A file larger than this is not ours.
pub const MAX_BYTES: u64 = 4 << 20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub cert: Cert,
    /// The addresses the lighthouse listed.
    pub endpoints: Vec<SocketAddrV4>,
    /// The address last proven direct.
    pub direct: Option<SocketAddrV4>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Cache {
    /// The UDP port this node had, so that the others find it again.
    pub port: Option<u16>,
    pub peers: Vec<Entry>,
}

pub fn render(port: u16, peers: &[&Entry]) -> String {
    let mut s = format!("{HEADER}\nport {port}\n");
    for e in peers {
        let Ok(cert) = e.cert.encode() else {
            continue;
        };
        let direct = e.direct.map_or_else(|| "-".to_owned(), |a| a.to_string());
        let listed: Vec<String> = e.endpoints.iter().map(ToString::to_string).collect();
        let listed = if listed.is_empty() {
            "-".to_owned()
        } else {
            listed.join(",")
        };
        let _ = writeln!(s, "peer {} {direct} {listed}", B64.encode(cert));
    }
    s
}

/// `None` if any of it is not as written by [`render`].
pub fn parse(text: &str) -> Option<Cache> {
    let mut lines = text.strip_suffix('\n')?.split('\n');
    if lines.next()? != HEADER {
        return None;
    }
    let port = lines.next()?.strip_prefix("port ")?.parse().ok()?;
    let mut peers = Vec::new();
    for line in lines {
        let mut f = line.strip_prefix("peer ")?.split(' ');
        let cert = Cert::decode(&B64.decode(f.next()?).ok()?).ok()?;
        let direct = match f.next()? {
            "-" => None,
            a => Some(a.parse().ok()?),
        };
        let endpoints = match f.next()? {
            "-" => Vec::new(),
            l => l
                .split(',')
                .map(|a| a.parse().ok())
                .collect::<Option<_>>()?,
        };
        if f.next().is_some() {
            return None;
        }
        peers.push(Entry {
            cert,
            endpoints,
            direct,
        });
    }
    Some(Cache {
        port: Some(port).filter(|p| *p != 0),
        peers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert::Kind;

    fn entry() -> Entry {
        Entry {
            cert: Cert {
                version: 1,
                kind: Kind::Node,
                serial: 3,
                name: "studio".into(),
                ip: "10.77.0.2".parse().unwrap(),
                prefix: 24,
                pubkey: [7; 32],
                exit: false,
                not_before: 1,
                not_after: 2,
                routes: Vec::new(),
                signature: [9; 64],
            },
            endpoints: vec![
                "198.51.100.1:4000".parse().unwrap(),
                "203.0.113.5:4000".parse().unwrap(),
            ],
            direct: Some("198.51.100.1:4000".parse().unwrap()),
        }
    }

    #[test]
    fn what_is_written_is_read_back() {
        let a = entry();
        let mut b = entry();
        b.cert.name = "nas".into();
        b.endpoints.clear();
        b.direct = None;
        let c = parse(&render(4000, &[&a, &b])).unwrap();
        assert_eq!(c.port, Some(4000));
        assert_eq!(c.peers, [a, b]);
    }

    #[test]
    fn a_damaged_file_is_refused_whole() {
        let good = render(4000, &[&entry()]);
        for bad in [
            "",
            "garbage\n",
            "meshd peers 2\nport 1\n",
            "meshd peers 1\n",
            // cut short
            &good[..good.len() - 1],
            &good[..good.len() - 30],
            &format!("{good}junk\n"),
            &format!("{good}peer !!! - -\n"),
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }
}
