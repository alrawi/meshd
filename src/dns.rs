//! meshd's own question to the system's name servers, for one case only: the
//! exit node is dead and the lighthouse has a new address. The ordinary
//! lookup then goes into the dead tunnel; this one is sent from a socket that
//! keeps off it, like every packet of meshd's own.
//!
//! An A or an AAAA query and nothing else. A forged answer can only name a
//! wrong address: the lighthouse is authenticated by
//! the handshake that follows.
//!
//! No I/O here: bytes and text in, results out. The asking is in `node.rs`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

/// The query for the A records of `name`, or with `v6` for the AAAA ones;
/// `None` for a name that cannot be written in one.
pub fn query(id: u16, name: &str, v6: bool) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend(id.to_be_bytes());
    // recursion desired; one question
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let len = u8::try_from(label.len()).ok()?;
        if len == 0 || len > 63 {
            return None;
        }
        q.push(len);
        q.extend(label.as_bytes());
    }
    q.push(0);
    q.extend(if v6 { TYPE_AAAA } else { TYPE_A }.to_be_bytes());
    q.extend(CLASS_IN.to_be_bytes());
    Some(q)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

/// The name at `at`, in lower case, and where what follows it begins.
/// Compression pointers must lead backwards, so reading ends.
fn name_at(b: &[u8], mut at: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut end = None;
    let mut before = at;
    loop {
        let len = *b.get(at)?;
        match len >> 6 {
            0 if len == 0 => return Some((name, end.unwrap_or(at + 1))),
            0 => {
                let label = b.get(at + 1..at + 1 + usize::from(len))?;
                name.push(len);
                name.extend(label.iter().map(u8::to_ascii_lowercase));
                if name.len() > 255 {
                    return None;
                }
                at += 1 + usize::from(len);
            }
            3 => {
                let to = usize::from(u16_at(b, at)? & 0x3fff);
                if to >= before {
                    return None;
                }
                end.get_or_insert(at + 2);
                (at, before) = (to, to);
            }
            _ => return None,
        }
    }
}

/// The address that `reply` gives for the question `sent`: a record of the
/// kind asked for, of the name or of what the CNAME records in this same
/// reply lead to.
pub fn answer(sent: &[u8], reply: &[u8]) -> Option<IpAddr> {
    let asked = u16_at(sent, sent.len().checked_sub(4)?)?;
    let flags = u16_at(reply, 2)?;
    // our id, a response to a standard query, no error, one question
    if reply.get(..2)? != sent.get(..2)? || flags & 0xf80f != 0x8000 || u16_at(reply, 4)? != 1 {
        return None;
    }
    let count = u16_at(reply, 6)?;
    let (mut wanted, mut at) = name_at(reply, 12)?;
    if wanted != name_at(sent, 12)?.0 || reply.get(at..at + 4)? != sent.get(sent.len() - 4..)? {
        return None;
    }
    at += 4;
    let mut aliases = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..count {
        let (owner, next) = name_at(reply, at)?;
        let (kind, class) = (u16_at(reply, next)?, u16_at(reply, next + 2)?);
        let len = usize::from(u16_at(reply, next + 8)?);
        let data = reply.get(next + 10..next + 10 + len)?;
        if class == CLASS_IN && kind == asked {
            let address: IpAddr = match asked {
                TYPE_A => Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into(),
                _ => Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into(),
            };
            addresses.push((owner, address));
        } else if class == CLASS_IN && kind == TYPE_CNAME {
            aliases.push((owner, name_at(reply, next + 10)?.0));
        }
        at = next + 10 + len;
    }
    // (each alias is followed once, so a circle of them ends)
    while let Some(i) = aliases.iter().position(|(from, _)| *from == wanted) {
        wanted = aliases.swap_remove(i).1;
    }
    addresses
        .into_iter()
        .find(|(owner, _)| *owner == wanted)
        .map(|(_, a)| a)
}

/// The `nameserver` lines of a `resolv.conf`, or those of `scutil --dns`
/// (`nameserver[0] : 192.168.1.1`). Link-local ones, which need the name of
/// an interface, are left out.
pub fn name_servers(text: &str) -> Vec<IpAddr> {
    let mut all = Vec::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let Some(first) = words.next() else {
            continue;
        };
        if first != "nameserver" && !first.starts_with("nameserver[") {
            continue;
        }
        let address: Option<IpAddr> = words.find(|w| *w != ":").and_then(|w| w.parse().ok());
        let usable = |a: &IpAddr| {
            !all.contains(a) && !matches!(a, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80)
        };
        if let Some(a) = address.filter(usable) {
            all.push(a);
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reply to `sent` with these records: owner (`None`: the question's,
    /// by pointer), type and data.
    fn reply(sent: &[u8], records: &[(Option<&str>, u16, Vec<u8>)]) -> Vec<u8> {
        let mut r = sent.to_vec();
        r[2..4].copy_from_slice(&[0x81, 0x80]);
        r[7] = records.len() as u8;
        for (owner, kind, data) in records {
            match owner {
                None => r.extend([0xc0, 12]),
                Some(name) => r.extend(wire(name)),
            }
            r.extend(kind.to_be_bytes());
            r.extend([0, 1, 0, 0, 0, 60]);
            r.extend((data.len() as u16).to_be_bytes());
            r.extend(data);
        }
        r
    }

    fn wire(name: &str) -> Vec<u8> {
        let q = query(0, name, false).unwrap();
        q[12..q.len() - 4].to_vec()
    }

    #[test]
    fn the_answer_to_a_query() {
        let sent = query(0x1234, "lh.Example.com", false).unwrap();
        let a = vec![203, 0, 113, 7];
        let found = Some(IpAddr::from([203, 0, 113, 7]));
        let plain = reply(&sent, &[(None, TYPE_A, a.clone())]);
        assert_eq!(answer(&sent, &plain), found);
        // through CNAMEs, in any order, and in another case
        let chain = reply(
            &sent,
            &[
                (Some("b.example.com"), TYPE_A, a.clone()),
                (Some("a.example.com"), TYPE_CNAME, wire("B.example.com")),
                (None, TYPE_CNAME, wire("a.example.com")),
            ],
        );
        assert_eq!(answer(&sent, &chain), found);
        // an address of some other name is not ours
        let other = reply(&sent, &[(Some("other.example.com"), TYPE_A, a)]);
        assert_eq!(answer(&sent, &other), None);
    }

    #[test]
    fn the_answer_to_a_query_for_ipv6() {
        let sent = query(9, "lh.example.com", true).unwrap();
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let both = reply(
            &sent,
            &[
                (None, TYPE_A, vec![203, 0, 113, 7]),
                (None, TYPE_AAAA, ip.octets().to_vec()),
            ],
        );
        assert_eq!(answer(&sent, &both), Some(IpAddr::V6(ip)));
        // the question in the reply is the one asked
        let other = reply(&query(9, "lh.example.com", false).unwrap(), &[]);
        assert_eq!(answer(&sent, &other), None);
        let short = reply(&sent, &[(None, TYPE_AAAA, vec![1, 2, 3, 4])]);
        assert_eq!(answer(&sent, &short), None);
    }

    #[test]
    fn broken_and_foreign_answers_give_nothing() {
        let sent = query(7, "lh.example.com", false).unwrap();
        let good = reply(&sent, &[(None, TYPE_A, vec![203, 0, 113, 7])]);
        for n in 0..good.len() {
            assert_eq!(answer(&sent, &good[..n]), None, "cut at {n}");
        }
        let changed = |at: usize, to: u8| {
            let mut r = good.clone();
            r[at] = to;
            answer(&sent, &r)
        };
        assert_eq!(changed(1, 8), None, "another id");
        assert_eq!(changed(2, 0x01), None, "a query");
        assert_eq!(changed(3, 0x83), None, "no such name");
        assert_eq!(changed(5, 2), None, "two questions");
        assert_eq!(changed(13, b'x'), None, "another name");
        // an address of the wrong length, a pointer to itself, circles
        let short = reply(&sent, &[(None, TYPE_A, vec![1, 2, 3])]);
        assert_eq!(answer(&sent, &short), None);
        let mut own = good.clone();
        let at = sent.len();
        own[at + 1] = at as u8;
        assert_eq!(answer(&sent, &own), None);
        let circle = reply(
            &sent,
            &[
                (None, TYPE_CNAME, wire("a.example.com")),
                (Some("a.example.com"), TYPE_CNAME, wire("lh.example.com")),
            ],
        );
        assert_eq!(answer(&sent, &circle), None);
        // no panic whatever the bytes are
        for _ in 0..20_000 {
            let mut r = good.clone();
            let at = rand::random::<usize>() % r.len();
            r[at] = rand::random();
            let _ = answer(&sent, &r);
        }
    }

    #[test]
    fn names_that_fit_no_query() {
        for name in ["", ".", "a..b", &"x".repeat(64), &"a.".repeat(130)] {
            assert!(query(1, name, false).is_none(), "{name}");
        }
    }

    #[test]
    fn name_servers_of_resolv_conf_and_scutil() {
        let conf = "# comment\nsearch lan\nnameserver 192.168.1.1\nnameserver fd00::1\n\
                    nameserver 203.0.113.53\n";
        let scutil = "resolver #1\n  nameserver[0] : 192.168.1.1\n  nameserver[1] : 9.9.9.9\n\
                      resolver #2\n  nameserver[0] : 192.168.1.1\n";
        let a = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            name_servers(conf),
            [a("192.168.1.1"), a("fd00::1"), a("203.0.113.53")]
        );
        assert!(name_servers("nameserver fe80::1%en0\nnameserver fe80::1\n").is_empty());
        assert_eq!(name_servers(scutil), [a("192.168.1.1"), a("9.9.9.9")]);
    }
}
