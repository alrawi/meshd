//! One of the other computers, for tests/e2e/macos-peers.sh: the engine with a
//! virtual device, as in tests/common, run as a program of its own.
//!
//!     player <node directory> <this machine's address>
//!
//! The node directory is one that `meshd join` made. What the mesh delivers to
//! this computer is answered from user space, whatever address it was sent to
//! (so the same program is a peer, a host behind a subnet router, and the
//! internet behind an exit node): ping, DNS (UDP 53, every name is
//! 192.0.2.53), UDP echo (port 7) and TCP echo (any port; the echo says who
//! answered and which source it saw).
//!
//! `<node directory>/probes` lists what this computer sends itself, twice a
//! second, from its mesh address: `ping ADDR`, `dns ADDR`, `syn ADDR PORT`,
//! `load ADDR PORT` (100 datagrams of 1000 bytes).
//! Answers are printed as `reply ...` lines, what it answered as `served ...`,
//! and every `dns` and `syn` it sends as `sent ...`.

use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use meshd::config::load_node;
use meshd::device::{mem_pair, MemOs};
use meshd::node::{Node, NodeOpts};

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;
const PING_ID: [u8; 2] = [0x6d, 0x70];
/// Source ports of the probes are above this.
const PROBE_PORT: u16 = 40000;

fn sum(parts: &[&[u8]]) -> u16 {
    let mut total = 0u32;
    for part in parts {
        for pair in part.chunks(2) {
            total += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
        }
    }
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

/// An IPv4 packet around `body`, whose checksum (at `at`) is filled in.
fn ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, mut body: Vec<u8>, at: usize) -> Vec<u8> {
    let len = (body.len() as u16).to_be_bytes();
    let pseudo = [&src.octets()[..], &dst.octets()[..], &[0, proto], &len[..]].concat();
    body[at..at + 2].fill(0);
    let c = match proto {
        ICMP => sum(&[&body]),
        _ => sum(&[&pseudo, &body]),
    };
    body[at..at + 2].copy_from_slice(&c.to_be_bytes());
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + body.len()) as u16).to_be_bytes());
    p[8] = 64;
    p[9] = proto;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let c = sum(&[&p]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&body);
    p
}

fn udp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, data: &[u8]) -> Vec<u8> {
    let mut b = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    b.extend_from_slice(&((8 + data.len()) as u16).to_be_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(data);
    ipv4(UDP, src, dst, b, 6)
}

#[allow(clippy::too_many_arguments)]
fn tcp(
    src: Ipv4Addr,
    sport: u16,
    dst: Ipv4Addr,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut b = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&ack.to_be_bytes());
    // a SYN carries an MSS of 1200
    let words = if flags & SYN != 0 { 6 } else { 5 };
    b.extend_from_slice(&[words << 4, flags, 0xff, 0xff, 0, 0, 0, 0]);
    if flags & SYN != 0 {
        b.extend_from_slice(&[2, 4, 4, 176]);
    }
    b.extend_from_slice(data);
    ipv4(TCP, src, dst, b, 16)
}

/// The answer to a DNS query: one A record, 192.0.2.53.
fn dns_answer(q: &[u8]) -> Option<Vec<u8>> {
    let mut end = 12;
    while *q.get(end)? != 0 {
        end += 1 + usize::from(q[end]);
    }
    end += 5;
    let mut a = q.get(..end)?.to_vec();
    a[2..4].copy_from_slice(&[0x81, 0x80]);
    a[4..12].copy_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]);
    a.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 192, 0, 2, 53]);
    Some(a)
}

fn say(line: String) {
    // TRIAL: every second answer to a probe is thrown away on arrival
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    if std::env::var("TRIAL").as_deref() == Ok("halfdrop")
        && (line.starts_with("reply dns") || line.starts_with("reply syn"))
        && N.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 2 == 1
    {
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{line}");
}

/// What this computer does with a packet the mesh delivered to it.
fn answer(name: &str, os: &MemOs, p: &[u8]) {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return;
    }
    let ihl = usize::from(p[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([p[2], p[3]])).min(p.len());
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let Some(b) = p.get(ihl..total).filter(|b| b.len() >= 8) else {
        return;
    };
    let port = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]);
    match p[9] {
        ICMP if b[0] == 8 => {
            let mut r = b.to_vec();
            r[0] = 0;
            os.inject(&ipv4(ICMP, dst, src, r, 2));
            say(format!("served ping from {src} to {dst}"));
        }
        ICMP if b[0] == 0 && b[4..6] == PING_ID => say(format!("reply ping {src}")),
        UDP => {
            let (sport, dport, data) = (port(0), port(2), &b[8..]);
            if dport > PROBE_PORT && sport == 53 {
                say(format!("reply dns {src} {dport}"));
            } else if dport == 53 {
                if let Some(a) = dns_answer(data) {
                    os.inject(&udp(dst, dport, src, sport, &a));
                    say(format!("served dns from {src} to {dst}"));
                }
            } else if dport > PROBE_PORT {
                say(format!("udp from {src}:{sport} to port {dport}"));
            } else if dport == 7 {
                os.inject(&udp(dst, dport, src, sport, data));
                say(format!("served udp from {src} to {dst}"));
            }
        }
        TCP if b.len() >= 20 => {
            let (sport, dport) = (port(0), port(2));
            let seq = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
            let ack = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
            let flags = b[13];
            let off = usize::from(b[12] >> 4) * 4;
            let data = b.get(off..).unwrap_or(&[]);
            let reply = |seq: u32, ack: u32, flags: u8, data: &[u8]| {
                os.inject(&tcp(dst, dport, src, sport, seq, ack, flags, data));
            };
            // (what the machine under test sends to port 443 is other programs'
            // HTTPS, which the exit route brings here too: no answer lets them
            // wait and try again; any bytes of ours would break them at once)
            if flags & RST != 0 || dport == 443 {
            } else if flags & (SYN | ACK) == SYN | ACK {
                if dport > PROBE_PORT {
                    say(format!("reply syn {src} {sport} {dport}"));
                    reply(ack, seq.wrapping_add(1), RST, &[]);
                }
            } else if flags & SYN != 0 {
                reply(1000, seq.wrapping_add(1), SYN | ACK, &[]);
                say(format!("served tcp from {src} to {dst} port {dport}"));
            } else if !data.is_empty() {
                // no state: what the other side has acknowledged is where we are
                let mut echo = format!("{name} saw {src}: ").into_bytes();
                echo.extend_from_slice(data);
                let fin = flags & FIN;
                let next = seq.wrapping_add(data.len() as u32 + u32::from(fin != 0));
                reply(ack, next, PSH | ACK | fin, &echo);
            } else if flags & FIN != 0 {
                reply(ack, seq.wrapping_add(1), FIN | ACK, &[]);
            }
        }
        _ => {}
    }
}

/// One round of what `probes` asks for; `n` numbers the round.
fn probe(dir: &std::path::Path, me: Ipv4Addr, os: &MemOs, n: u16) {
    let list = std::fs::read_to_string(dir.join("probes")).unwrap_or_default();
    for (i, line) in list.lines().enumerate() {
        let mut w = line.split_whitespace();
        let (Some(kind), Some(Ok(to))) = (w.next(), w.next().map(str::parse::<Ipv4Addr>)) else {
            continue;
        };
        let sport = PROBE_PORT + 1 + (n.wrapping_mul(8).wrapping_add(i as u16)) % 20000;
        match kind {
            "ping" => {
                let mut b = vec![8, 0, 0, 0];
                b.extend_from_slice(&PING_ID);
                b.extend_from_slice(&n.to_be_bytes());
                b.extend_from_slice(b"meshd player");
                os.inject(&ipv4(ICMP, me, to, b, 2));
            }
            "dns" => {
                let q = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
                os.inject(&udp(me, sport, to, 53, q));
                say(format!("sent dns {to} {sport}"));
            }
            "syn" => {
                let Some(Ok(port)) = w.next().map(str::parse::<u16>) else {
                    continue;
                };
                os.inject(&tcp(me, sport, to, port, 7, 0, SYN, &[]));
                say(format!("sent syn {to} {sport}"));
            }
            "load" => {
                let Some(Ok(port)) = w.next().map(str::parse::<u16>) else {
                    continue;
                };
                for _ in 0..100 {
                    os.inject(&udp(me, sport, to, port, &[0x6d; 1000]));
                }
            }
            _ => {}
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let usage = "usage: player <node directory> <this machine's address>";
    let dir = PathBuf::from(args.next().expect(usage));
    let local: Ipv4Addr = args.next().expect(usage).parse().expect(usage);
    let files = load_node(&dir).expect("load the node directory");
    let (name, me) = (files.cert.name.clone(), files.cert.ip);
    let (dev, os) = mem_pair("player");
    let mut opts = NodeOpts::new(
        dir.clone(),
        files.config,
        files.cert,
        files.key,
        files.secrets,
        dev,
    );
    opts.local_ips = vec![local];
    let node = Node::start(opts).expect("start the node");
    say(format!(
        "{name} is up as {me}, UDP port {}",
        node.local_addr().port()
    ));
    let mut next = Instant::now();
    let mut n = 0u16;
    // ended by SIGTERM or SIGKILL
    loop {
        if let Some(p) = os.recv_timeout(Duration::from_millis(100)) {
            answer(&name, &os, &p);
        }
        if Instant::now() >= next {
            next = Instant::now() + Duration::from_millis(500);
            n = n.wrapping_add(1);
            probe(&dir, me, &os, n);
        }
        if let Some(e) = node.fatal_error() {
            say(format!("fatal: {e}"));
            std::process::exit(1);
        }
    }
}
