//! `repair` between real nodes: every packet through a link that loses some,
//! and nothing new on the wire where there must be nothing.

mod common;

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use common::*;
use meshd::cert::Kind;
use meshd::config::RepairMode;
use meshd::device::MemOs;
use meshd::wire::{Message, Packet, Report, Set};
use rand::{rngs::StdRng, Rng, SeedableRng};

const SEC: Duration = Duration::from_secs(1);

/// A UDP relay in front of the lighthouse for one node: it delays everything
/// and, while `lossy` is set, loses 1 % in each direction (2 % of what goes
/// from one node to the other).
struct Link {
    addr: SocketAddr,
    lossy: Arc<AtomicBool>,
}

impl Link {
    fn start(to: SocketAddr, delay: Duration, seed: u64) -> Link {
        let front = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let back = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        back.connect(to).unwrap();
        let addr = front.local_addr().unwrap();
        let lossy = Arc::new(AtomicBool::new(false));
        let client = Arc::new(Mutex::new(None));
        for up in [true, false] {
            let (tx, rx) = channel::<(Instant, Vec<u8>)>();
            let (from, lossy, seen) = (
                if up { &front } else { &back }.clone(),
                lossy.clone(),
                client.clone(),
            );
            // (the threads end with the test process)
            std::thread::spawn(move || {
                let mut rng = StdRng::seed_from_u64(seed * 2 + u64::from(up));
                let mut buf = [0u8; 2048];
                while let Ok((n, a)) = from.recv_from(&mut buf) {
                    if up {
                        *seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(a);
                    }
                    if lossy.load(Ordering::Relaxed) && rng.gen_bool(0.01) {
                        continue;
                    }
                    if tx
                        .send((Instant::now() + delay, buf[..n].to_vec()))
                        .is_err()
                    {
                        return;
                    }
                }
            });
            let (front, back, client) = (front.clone(), back.clone(), client.clone());
            std::thread::spawn(move || {
                let mut waiting: VecDeque<(Instant, Vec<u8>)> = VecDeque::new();
                loop {
                    let wait = waiting
                        .front()
                        .map_or(SEC, |(at, _)| at.saturating_duration_since(Instant::now()));
                    match rx.recv_timeout(wait) {
                        Ok(d) => waiting.push_back(d),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => return,
                    }
                    while waiting.front().is_some_and(|(at, _)| *at <= Instant::now()) {
                        let (_, d) = waiting.pop_front().unwrap();
                        let to = *client.lock().unwrap_or_else(PoisonError::into_inner);
                        let _ = match to {
                            _ if up => back.send(&d),
                            Some(a) => front.send_to(&d, a),
                            None => continue,
                        };
                    }
                }
            });
        }
        Link { addr, lossy }
    }
}

/// A TCP segment with data: `seq` says which.
fn segment(src: Ipv4Addr, dst: Ipv4Addr, seq: u32) -> Vec<u8> {
    // (short: an unoptimized build encrypts and combines many times slower)
    let mut p = sized_packet(src, dst, 200, 0);
    p[9] = 6;
    p[20..24].copy_from_slice(&[0x9c, 0x40, 0x13, 0x88]);
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x10;
    p
}

fn seq_of(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[24], p[25], p[26], p[27]])
}

/// Take what `os` got of the peer's flow, checking it is what was sent.
fn take(os: &MemOs, src: Ipv4Addr, dst: Ipv4Addr, got: &mut Vec<u32>) {
    while let Some(p) = os.try_recv() {
        assert_eq!(p, segment(src, dst, seq_of(&p)));
        got.push(seq_of(&p));
    }
}

/// Packets each way in a download over lossy links.
const N: u32 = 500;
/// The downloads run one at a time: they measure what repairing gets back, and
/// an unoptimized build on a small machine has no time for two at once.
static ALONE: Mutex<()> = Mutex::new(());

/// What a [`download`] came to.
struct Downloaded {
    /// For each end: what it did not get of the first [`N`], and how many
    /// packets came after a later one.
    got: [(Vec<u32>, usize); 2],
    /// Since the losses began, both ways together: packets sent, those of
    /// them that went unrepaired as repair was held off, changes of session,
    /// and datagrams lost on the way (by the links, and by a machine too
    /// busy to take them in).
    sent: u64,
    held_off: u64,
    changes: u64,
    /// Times a receiver started its flows over, the sender having held off.
    restarts: u64,
    lost: u64,
}

impl Downloaded {
    /// Repair promises nothing for what is sent while it is held off (the
    /// guard closes for a queue, which a machine that stalls makes; a new
    /// session is not repaired before its first report), nor for what is
    /// under way when the session changes: so much may be missing as was
    /// lost of those, and few of the rest, as a repair can be lost too.
    /// Without repairing, most of the datagrams lost would be packets missing
    /// here. A change, or a sender that goes on repairing after it held off,
    /// may also make one packet come late: the receiver takes the first it
    /// sees of a flow for its start, and that may not be the first that was
    /// sent.
    fn check(&self) {
        // about a round trip of sending
        const UNDER_WAY: u64 = 20;
        let missing: usize = self.got.iter().map(|g| g.0.len()).sum();
        let late: usize = self.got.iter().map(|g| g.1).sum();
        let unrepaired = (self.held_off + self.changes * UNDER_WAY).min(self.sent);
        let allowed = self.lost * unrepaired / self.sent + self.lost / 8;
        let said = format!(
            "{missing} missing, {allowed} allowed, {late} late: {} datagrams lost, {} of {} \
             packets held off, {} changes of session, {} restarts",
            self.lost, self.held_off, self.sent, self.changes, self.restarts
        );
        println!("{said}");
        for (lost, late) in &self.got {
            println!("missing: {lost:?}, late: {late}");
        }
        assert!(missing as u64 <= allowed, "{said}");
        assert!(late as u64 <= 2 + self.changes + self.restarts, "{said}");
    }
}

/// A mesh for nodes that renew their sessions every second or two, those with
/// the lighthouse as well. It keeps four for each node: what was not heard
/// lately goes first, so that the one a node still sends on until the new one
/// answers stays. Lately is a minute, far longer than a session here lives,
/// and relayed packets would be lost at every renewal.
fn renewing_mesh() -> Mesh {
    Mesh::with_lighthouse_timing(meshd::lighthouse::Timing {
        peer_fresh: SEC / 2,
        ..fast_lh_timing()
    })
}

/// Both ends send at once, over the relay, through links that together lose
/// 2 % of it, on sessions renewed every `rekey_after`. With `at_once` the two
/// call each other at the same moment, which makes two sessions, and each may
/// send on the one the other does not. No packet comes twice.
fn download(rekey_after: Duration, at_once: bool) -> Downloaded {
    // no more than this under way: a busy machine must not turn the sender
    // into a queue that the guard rightly closes for
    const AHEAD: u32 = 100;
    // sent before the losses begin: the receiver takes the first packet it
    // sees of a flow for its start
    const WARM: u32 = 20;
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let mesh = renewing_mesh();
    let delay = Duration::from_millis(40);
    let links = [
        Link::start(mesh.lh_addr, delay, 1),
        Link::start(mesh.lh_addr, delay, 2),
    ];
    let node = |name: &str, link: &Link, repair| {
        mesh.node(
            name,
            NodeCfg {
                repair,
                relay_only: true,
                lighthouse_host: Some(link.addr.to_string()),
                timing: Some(meshd::node::Timing {
                    rekey_after,
                    ..fast_timing()
                }),
                ..NodeCfg::default()
            },
        )
    };
    // one end asks for it, the other follows
    let a = node("a", &links[0], RepairMode::On);
    let b = node("b", &links[1], RepairMode::Auto);
    mesh.wait_peers(&[&a, &b]);
    if at_once {
        a.os.inject(&packet(a.ip(), b.ip(), 0));
        b.os.inject(&packet(b.ip(), a.ip(), 0));
    }
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 1), WAIT);
    deliver_eventually(&b.os, &a.os, &packet(b.ip(), a.ip(), 2), WAIT);
    std::thread::sleep(SEC / 2);
    let _ = (a.os.drain(), b.os.drain());

    // held off, changes of session, lost, restarts: both ways together
    let counts = || {
        [(&a, b.ip()), (&b, a.ip())]
            .map(|(n, peer)| {
                let peers = n.status().peers;
                let p = peers.iter().find(|p| p.ip == peer).unwrap();
                let (tx, rx) = p.repair_counts.unwrap_or_default();
                [tx.held_off, tx.sessions, rx.lost, rx.restarts]
            })
            .iter()
            .fold([0; 4], |sum, c| std::array::from_fn(|i| sum[i] + c[i]))
    };
    let mut before = [0; 4];
    let (mut at_a, mut at_b) = (Vec::new(), Vec::new());
    let start = Instant::now();
    let mut sent = 0;
    // past N only so that the last ones have something after them: what is
    // lost at the very end is TCP's to notice
    let furthest = |got: &[u32]| got.iter().max().map_or(0, |s| s + 1);
    while furthest(&at_a).min(furthest(&at_b)) < N + AHEAD {
        assert!(
            start.elapsed() < 90 * SEC,
            "{} and {} of {N} after {sent}",
            at_a.len(),
            at_b.len()
        );
        if sent == WARM && !links[0].lossy.load(Ordering::Relaxed) {
            before = counts();
            for l in &links {
                l.lossy.store(true, Ordering::Relaxed);
            }
        }
        if sent < furthest(&at_a).min(furthest(&at_b)) + AHEAD {
            a.os.inject(&segment(a.ip(), b.ip(), sent));
            b.os.inject(&segment(b.ip(), a.ip(), sent));
            sent += 1;
        }
        std::thread::sleep(Duration::from_millis(10));
        take(&a.os, b.ip(), a.ip(), &mut at_a);
        take(&b.os, a.ip(), b.ip(), &mut at_b);
    }
    // (right after a session changes, the end that was asked has no line until
    // it is asked on the new one: looked at only where the session stays)
    let stays = rekey_after > 60 * SEC;
    for (n, by) in [(&a, "this computer"), (&b, "the peer")]
        .into_iter()
        .filter(|_| stays)
    {
        let status = n.status().render();
        // (the line of the peer is indented, the one of the setting is not)
        let line = status
            .lines()
            .find(|l| l.starts_with(' ') && l.contains("repair: "));
        assert!(
            line.is_some_and(|l| l.contains("lost on the way") && l.contains(by)),
            "{status}"
        );
        println!("{}", line.unwrap_or_default());
    }
    let after = counts();
    let [held_off, changes, lost, restarts] = std::array::from_fn(|i| after[i] - before[i]);
    let got = [at_a, at_b].map(|mut got| {
        let late = got.windows(2).filter(|w| w[1] < w[0]).count();
        got.sort_unstable();
        assert!(got.windows(2).all(|w| w[0] < w[1]), "twice: {got:?}");
        let missing = (0..N).filter(|s| got.binary_search(s).is_err());
        (missing.collect(), late)
    });
    Downloaded {
        got,
        sent: u64::from(sent - WARM) * 2,
        held_off,
        changes,
        restarts,
        lost,
    }
}

#[test]
fn every_packet_arrives_in_order_over_lossy_links() {
    download(600 * SEC, false).check();
}

#[test]
fn two_nodes_that_call_at_once_are_repaired_both_ways() {
    download(600 * SEC, true).check();
}

/// The same with a new session taking over every two seconds, far more often
/// than real ones.
#[test]
fn a_new_session_in_the_middle_of_a_download_costs_only_what_was_under_way() {
    download(2 * SEC, true).check();
}

/// Two nodes that call each other at the same moment each send on the session
/// the other started, so neither is the initiator of its newest one. Their
/// sessions are renewed all the same, and nothing is lost in doing so.
#[test]
fn two_nodes_that_call_at_once_still_renew_their_sessions() {
    const PACKETS: u32 = 600;
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let mesh = renewing_mesh();
    let delay = Duration::from_millis(40);
    let links = [
        Link::start(mesh.lh_addr, delay, 1),
        Link::start(mesh.lh_addr, delay, 2),
    ];
    let node = |name: &str, link: &Link| {
        mesh.node(
            name,
            NodeCfg {
                // for its count of changes of session
                repair: RepairMode::On,
                relay_only: true,
                lighthouse_host: Some(link.addr.to_string()),
                timing: Some(meshd::node::Timing {
                    rekey_after: SEC,
                    ..fast_timing()
                }),
                ..NodeCfg::default()
            },
        )
    };
    let a = node("a", &links[0]);
    let b = node("b", &links[1]);
    mesh.wait_peers(&[&a, &b]);
    a.os.inject(&packet(a.ip(), b.ip(), 0));
    b.os.inject(&packet(b.ip(), a.ip(), 0));
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 1), WAIT);
    deliver_eventually(&b.os, &a.os, &packet(b.ip(), a.ip(), 2), WAIT);
    std::thread::sleep(SEC / 2);
    let _ = (a.os.drain(), b.os.drain());

    let changes = || {
        [(&a, b.ip()), (&b, a.ip())].map(|(n, peer)| {
            let peers = n.status().peers;
            let p = peers.iter().find(|p| p.ip == peer).unwrap();
            p.repair_counts.unwrap_or_default().0.sessions
        })
    };
    let before = changes();
    let start = Instant::now();
    let (mut at_a, mut at_b) = (Vec::new(), Vec::new());
    // about 6 s of traffic, or more on a busy machine
    for i in 0..PACKETS {
        a.os.inject(&segment(a.ip(), b.ip(), i));
        b.os.inject(&segment(b.ip(), a.ip(), i));
        std::thread::sleep(Duration::from_millis(10));
        take(&a.os, b.ip(), a.ip(), &mut at_a);
        take(&b.os, a.ip(), b.ip(), &mut at_b);
    }
    // one change for every second and a half at the least (the other end
    // waits a quarter of an interval, a handshake here takes a fifth)
    let least = (start.elapsed().as_millis() / 2000) as u64;
    let after = changes();
    let end = Instant::now() + WAIT;
    while at_a.len().min(at_b.len()) < PACKETS as usize && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
        take(&a.os, b.ip(), a.ip(), &mut at_a);
        take(&b.os, a.ip(), b.ip(), &mut at_b);
    }
    let said = format!(
        "{before:?} then {after:?} changes of session, {least} at least; {} and {} arrived",
        at_a.len(),
        at_b.len()
    );
    println!("{said}");
    for g in [&at_a, &at_b] {
        let miss: Vec<u32> = (0..PACKETS).filter(|s| !g.contains(s)).collect();
        println!("TMP missing {miss:?}");
    }
    for n in [&a, &b] {
        println!("TMP {}", n.status().render());
    }
    for (now, then) in after.iter().zip(before) {
        assert!(now - then >= least, "{said}");
    }
    assert_eq!([at_a.len(), at_b.len()], [PACKETS as usize; 2], "{said}");
}

/// A peer driven by hand, which answers PINGs and nothing else: what a node
/// older than 0.8 looks like. It has a direct path to the node.
fn old_peer(mesh: &Mesh, node: &TestNode) -> (Raw, Ipv4Addr) {
    let (cert, key) = issue(&mesh.ca_dir, "old", &[], false);
    let mut raw = Raw::connect(
        node.addr(),
        &mesh.secret,
        &cert,
        &key,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("no handshake");
    let end = Instant::now() + WAIT;
    while node.peer_path("old") != Some(meshd::node::PathState::Direct) {
        assert!(Instant::now() < end, "never direct");
        if let Some(Message::Ping(n)) = raw.recv(SEC / 10) {
            raw.send(&Message::Pong(n));
        }
    }
    (raw, cert.ip)
}

/// What the node sends the hand-driven peer while that sends it data for
/// `secs`, and gets data back.
fn talk(raw: &mut Raw, ip: Ipv4Addr, node: &TestNode, secs: u64) -> Vec<Message> {
    let mut heard = Vec::new();
    let end = Instant::now() + Duration::from_secs(secs);
    let mut seq = 0;
    while Instant::now() < end {
        for _ in 0..20 {
            raw.send(&Message::Ip(segment(ip, node.ip(), seq)));
            seq += 1;
        }
        node.os.inject(&segment(node.ip(), ip, seq));
        while let Some(m) = raw.recv(Duration::from_millis(20)) {
            if let Message::Ping(n) = m {
                raw.send(&Message::Pong(n));
            }
            heard.push(m);
        }
    }
    heard
}

fn is_new(m: &Message) -> bool {
    matches!(
        m,
        Message::FlowIp { .. } | Message::Repair { .. } | Message::Report(_)
    )
}

fn switched_on() -> NodeCfg {
    NodeCfg {
        repair: RepairMode::On,
        ..NodeCfg::default()
    }
}

#[test]
fn a_peer_that_never_answers_gets_a_few_reports_and_nothing_else_new() {
    let mesh = Mesh::new();
    let a = mesh.node("a", switched_on());
    let (mut raw, ip) = old_peer(&mesh, &a);
    let heard = talk(&mut raw, ip, &a, 8);
    let reports = heard.iter().filter(|m| matches!(m, Message::Report(_)));
    let reports = reports.count();
    assert!((1..=14).contains(&reports), "{reports} reports");
    assert_eq!(heard.iter().filter(|m| is_new(m)).count(), reports);
    assert!(heard.iter().any(|m| matches!(m, Message::Ip(_))));
    // and no more after a while
    let later = talk(&mut raw, ip, &a, 2);
    assert!(!later.iter().any(is_new), "{later:?}");
    let status = a.status().render();
    assert!(
        status.contains("repair: the peer does not repair (asked for by this computer)"),
        "{status}"
    );
}

/// The next datagram for the hand-driven peer: its counter, and its message
/// unless the replay window refuses it.
fn pull(raw: &mut Raw, wait: Duration) -> Option<(u64, Option<Message>)> {
    let mut buf = [0u8; 4096];
    raw.sock.set_read_timeout(Some(wait)).unwrap();
    loop {
        let n = raw.sock.recv(&mut buf).ok()?;
        let Some(o) = raw.obfs.open(&buf[..n]) else {
            continue;
        };
        let Ok(Packet::Data {
            counter,
            receiver_idx,
            ciphertext,
        }) = Packet::decode(&o.packet)
        else {
            continue;
        };
        if receiver_idx != raw.local_idx {
            continue;
        }
        let m = raw.sess.open(counter, &ciphertext).ok();
        let m = m.and_then(|p| Message::decode(&p).ok());
        if let Some(Message::Ping(n)) = &m {
            raw.send(&Message::Pong(*n));
        }
        return Some((counter, m));
    }
}

/// All the node sends for `d`: counters and messages.
fn listen(raw: &mut Raw, d: Duration) -> Vec<(u64, Option<Message>)> {
    let end = Instant::now() + d;
    let mut heard = Vec::new();
    while Instant::now() < end {
        heard.extend(pull(raw, SEC / 50));
    }
    heard
}

/// What the node sends until nothing but PINGs (it never stops those) has
/// come for 200 ms.
fn drain(raw: &mut Raw) -> Vec<(u64, Option<Message>)> {
    let start = Instant::now();
    let mut last = start;
    let mut heard: Vec<(u64, Option<Message>)> = Vec::new();
    while last.elapsed() < SEC / 5 {
        if let Some(got) = pull(raw, SEC / 50) {
            if !matches!(got.1, Some(Message::Ping(_))) {
                last = Instant::now();
            }
            heard.push(got);
        }
        assert!(
            start.elapsed() < 20 * SEC,
            "never quiet, {} heard, the last: {:?}",
            heard.len(),
            heard.iter().rev().take(5).collect::<Vec<_>>()
        );
    }
    heard
}

/// A peer that stops reporting, then stops answering at all, with packets
/// missing on both sides: what repairing sends ends soon, and it is little.
#[test]
fn a_peer_that_falls_silent_is_soon_left_in_peace() {
    let new = |heard: &[(u64, Option<Message>)]| {
        heard
            .iter()
            .filter(|h| h.1.as_ref().is_some_and(is_new))
            .count()
    };
    // (reports name the last data: a PING is sent at any time, and the round
    // trip taken from one would be anything)
    let data = |heard: &[(u64, Option<Message>)]| -> Vec<u64> {
        heard
            .iter()
            .filter(|h| matches!(h.1, Some(Message::Ip(_) | Message::FlowIp { .. })))
            .map(|h| h.0)
            .collect()
    };
    for answers in [true, false] {
        let mesh = Mesh::new();
        let a = mesh.node("a", switched_on());
        let (mut raw, ip) = old_peer(&mesh, &a);
        // a first report, so that the node repairs from here on
        a.os.inject(&segment(a.ip(), ip, 0));
        let top = *data(&drain(&mut raw)).last().unwrap();
        raw.send(&Message::Report(Report {
            highest: top,
            received: top + 1,
            missing: top + 1,
            ..Report::default()
        }));
        // data both ways, the peer's with a hole in it
        for i in 0..30 {
            a.os.inject(&segment(a.ip(), ip, i));
            let m = Message::FlowIp {
                flow: 1,
                fseq: i as u16,
                packet: segment(ip, a.ip(), i),
            };
            if i == 10 {
                raw.sess.seal(b"never sent").unwrap();
            } else {
                raw.send(&m);
            }
        }
        // and a report that asks for the last few packets the node sent
        let heard = drain(&mut raw);
        let sent = data(&heard);
        let (top, missing) = (sent[sent.len() - 1], sent[sent.len() - 5]);
        raw.send(&Message::Report(Report {
            highest: top,
            received: missing,
            missing,
            ..Report::default()
        }));
        let early = if answers {
            listen(&mut raw, 2 * SEC)
        } else {
            raw.recv_all(SEC / 2)
                .into_iter()
                .map(|m| (0, Some(m)))
                .collect()
        };
        // (on a slow machine the reports may all have come before the last one
        // here, and the guard may see a queue in it and send no repair)
        let spoke = heard
            .iter()
            .chain(&early)
            .any(|h| matches!(h.1, Some(Message::Report(_) | Message::Repair { .. })));
        assert!(spoke, "answers {answers}: nothing to end");
        assert!(new(&early) <= 60, "{} messages: {early:?}", new(&early));
        let end = Instant::now() + 2 * SEC;
        let mut late = Vec::new();
        while Instant::now() < end {
            match answers {
                true => late.extend(listen(&mut raw, SEC / 10)),
                false => late.extend(raw.recv(SEC / 10).map(|m| (0, Some(m)))),
            }
        }
        assert_eq!(new(&late), 0, "answers {answers}: {late:?}");
    }
}

/// A report that asks for hundreds of packets again, while data goes on: the
/// repairs come spread out, and none so far behind the data that the peer's
/// replay window refuses it.
#[test]
fn repairs_by_the_hundred_are_not_refused_as_replays() {
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    let mesh = Mesh::new();
    let a = mesh.node("a", switched_on());
    let (mut raw, ip) = old_peer(&mesh, &a);
    let pkt = |seq| segment(a.ip(), ip, seq);
    // a first report, so that the node repairs from here on
    a.os.inject(&pkt(0));
    let top = drain(&mut raw).iter().map(|h| h.0).max().unwrap_or(0);
    raw.send(&Message::Report(Report {
        highest: top,
        received: top + 1,
        missing: top + 1,
        ..Report::default()
    }));
    std::thread::sleep(SEC / 5);
    let mut sent = Vec::new();
    for i in 0..900 {
        a.os.inject(&pkt(i));
        while let Some((c, m)) = pull(&mut raw, Duration::from_micros(300)) {
            if matches!(m, Some(Message::FlowIp { .. })) {
                sent.push(c);
            }
        }
    }
    for (c, m) in drain(&mut raw) {
        if matches!(m, Some(Message::FlowIp { .. })) {
            sent.push(c);
        }
    }
    let (first, last) = (sent[0], sent[sent.len() - 1]);
    assert!(sent.len() > 800, "{}", sent.len());
    let stop = AtomicBool::new(false);
    let (mut repairs, mut refused) = (0, 0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut i = 10_000;
            while !stop.load(Ordering::Relaxed) {
                a.os.inject(&pkt(i));
                i += 1;
                std::thread::sleep(Duration::from_micros(500));
            }
        });
        std::thread::sleep(SEC / 50);
        // all of those went in a dropout
        raw.send(&Message::Report(Report {
            highest: last,
            received: first,
            silent: last - first + 1,
            missing: first,
            ..Report::default()
        }));
        let end = Instant::now() + SEC;
        while Instant::now() < end {
            match pull(&mut raw, SEC / 50) {
                Some((_, Some(Message::Repair { .. }))) => repairs += 1,
                Some((_, None)) => refused += 1,
                _ => {}
            }
        }
        stop.store(true, Ordering::Relaxed);
    });
    println!("{repairs} repairs, {refused} refused");
    assert!(repairs > 600, "{repairs} repairs");
    assert_eq!(refused, 0);
}

/// Nothing new from a node left at `auto` until the peer says something new:
/// so two of them never do.
#[test]
fn left_alone_nothing_new_is_said_until_the_peer_does() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let (mut raw, ip) = old_peer(&mesh, &a);
    let heard = talk(&mut raw, ip, &a, 3);
    assert!(!heard.iter().any(is_new), "{heard:?}");
    assert!(heard.iter().any(|m| matches!(m, Message::Ip(_))));
    assert!(!a.status().render().contains("repair:"));
    // a peer that has it on sends its first report
    raw.send(&Message::Report(Report::default()));
    let heard = talk(&mut raw, ip, &a, 2);
    assert!(
        heard.iter().any(|m| matches!(m, Message::Report(_))),
        "{heard:?}"
    );
    let status = a.status().render();
    assert!(status.contains("asked for by the peer"), "{status}");
}

#[test]
fn switched_off_nothing_new_is_on_the_wire() {
    let mesh = Mesh::new();
    let a = mesh.node(
        "a",
        NodeCfg {
            repair: RepairMode::Off,
            ..NodeCfg::default()
        },
    );
    let (mut raw, ip) = old_peer(&mesh, &a);
    // even to a peer that speaks of it
    raw.send(&Message::Report(Report::default()));
    let heard = talk(&mut raw, ip, &a, 2);
    assert!(!heard.iter().any(is_new), "{heard:?}");
    assert!(heard.iter().any(|m| matches!(m, Message::Ip(_))));
    // and what such a peer may still send is delivered like any packet
    let _ = a.os.drain();
    let pkt = segment(ip, a.ip(), 7);
    raw.send(&Message::FlowIp {
        flow: 9,
        fseq: 500,
        packet: pkt.clone(),
    });
    expect_next(&a.os, &pkt);
    let status = a.status().render();
    assert!(status.contains("\nrepair: off\n"), "{status}");
    assert_eq!(status.matches("repair:").count(), 1, "{status}");
}

/// A report or a repair that comes late, to a node that has gone to rest, is
/// no traffic: the node goes on resting and says nothing.
#[test]
fn a_resting_node_is_not_woken_by_repair_traffic() {
    let mesh = Mesh::with_tcp();
    let a = mesh.node(
        "a",
        NodeCfg {
            repair: RepairMode::On,
            stealth: Some(vec![3]),
            timing: Some(meshd::node::Timing {
                peer_dead_after: 30 * SEC,
                stealth: meshd::stealth::Timing {
                    ring_margin: SEC,
                    ack_timeout: 2 * SEC,
                    open_timeout: 5 * SEC,
                    probe_margin: 2 * SEC,
                    probe_fuzz: 0.0,
                    check_margin: 2 * SEC,
                    stagger: (SEC / 10, SEC / 5),
                    ..meshd::stealth::Timing::default()
                },
                ..fast_timing()
            }),
            ..NodeCfg::default()
        },
    );
    let (mut raw, ip) = old_peer(&mesh, &a);
    let resting = || {
        let s = a.status().stealth.unwrap_or_default();
        s.starts_with("resting")
    };
    // data both ways, a report of ours among it, so that the node repairs
    let heard = talk(&mut raw, ip, &a, 1);
    assert!(heard.iter().any(|m| matches!(m, Message::Report(_))));
    wait_until("a to rest", WAIT, resting);
    let _ = listen(&mut raw, SEC / 2);
    let report = Report {
        highest: 3,
        received: 1,
        missing: 1,
        ..Report::default()
    };
    let mut set = Set::new(2).unwrap();
    set.insert(0);
    set.insert(1);
    for _ in 0..5 {
        raw.send(&Message::Report(report.clone()));
        raw.send(&Message::Repair {
            base: 1,
            set,
            seed: 1,
            hold_ms: 100,
            symbol: vec![1; 100],
        });
        std::thread::sleep(SEC / 10);
    }
    let heard = listen(&mut raw, SEC);
    assert!(resting(), "{:?}", a.status().stealth);
    assert!(
        !heard.iter().any(|h| h.1.as_ref().is_some_and(is_new)),
        "{heard:?}"
    );
}
