use std::time::{Duration, Instant};

use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

use super::sim::tcp_packet;
use super::*;
use crate::wire::MAX_SYMBOL;

const S: u32 = 7;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A UDP packet of the flow with source port `port`.
fn udp_packet(port: u16, len: usize, mark: u8) -> Vec<u8> {
    let mut p = vec![mark; len];
    p[0] = 0x45;
    p[6] = 0;
    p[7] = 0;
    p[9] = 17;
    p[12..20].copy_from_slice(&[10, 77, 0, 2, 10, 77, 0, 3]);
    p[20..22].copy_from_slice(&port.to_be_bytes());
    p[22..24].copy_from_slice(&53u16.to_be_bytes());
    p
}

/// One that looks like QUIC: from a port 443, the fixed bit set.
fn quic_packet(port: u16, len: usize) -> Vec<u8> {
    let mut p = udp_packet(443, len, 0x40);
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p
}

/// A sender and a receiver with nothing between them but what the test does.
struct Pair {
    tx: Tx,
    rx: Rx,
    now: Instant,
    counter: u64,
}

/// A datagram: its counter and its message.
type Datagram = (u64, Message);

impl Pair {
    /// A sender that has had its first report and assumes `loss`.
    fn new(loss: f64) -> Pair {
        Pair::from(loss, 0)
    }

    fn from(loss: f64, counter: u64) -> Pair {
        let mut tx = Tx::new();
        tx.use_session(S);
        tx.reported = true;
        tx.path.loss = loss;
        Pair {
            tx,
            rx: Rx::new(),
            now: Instant::now(),
            counter,
        }
    }

    fn seal(&mut self) -> u64 {
        self.counter += 1;
        self.counter - 1
    }

    /// The datagrams that carry `packet`: itself and the repairs due.
    fn send(&mut self, packet: Vec<u8>) -> Vec<Datagram> {
        let c = self.seal();
        let mut out = vec![(c, self.tx.wrap(self.now, S, c, packet))];
        out.extend(self.repairs());
        out
    }

    fn repairs(&mut self) -> Vec<Datagram> {
        let mut out = Vec::new();
        while let Some(m) = self.tx.take_repair(self.now, S, self.counter) {
            out.push((self.seal(), m));
        }
        out
    }

    /// Through the codec into the receiver.
    fn arrive(&mut self, d: &Datagram, out: &mut Vec<Vec<u8>>) {
        let m = Message::decode(&d.1.encode().unwrap()).unwrap();
        assert!(self.rx.receive(self.now, S, d.0, m, out).is_none());
    }

    fn report(&mut self, out: &mut Vec<Vec<u8>>) -> Option<Report> {
        let (session, r) = self.rx.poll(self.now, self.tx.rtt(), out)?;
        assert_eq!(session, S);
        let m = Message::Report(r.clone()).encode().unwrap();
        assert_eq!(Message::decode(&m).unwrap(), Message::Report(r.clone()));
        Some(r)
    }
}

fn seq_of(p: &[u8]) -> u32 {
    u32::from_be_bytes([p[24], p[25], p[26], p[27]])
}

#[test]
fn classification() {
    let data = tcp_packet(1, 1000, 1, 2);
    let Class::Protected { flow, udp: false } = classify(&data) else {
        panic!("{:?}", classify(&data));
    };
    assert_ne!(flow, 0);
    // the same flow, another
    assert_eq!(classify(&tcp_packet(1, 99, 5, 9)), classify(&data));
    assert_ne!(classify(&tcp_packet(2, 1000, 1, 2)), classify(&data));
    let mut ack = tcp_packet(1, 40, 1, 2);
    assert_eq!(classify(&ack), Class::PureAck);
    // with options it is still one; SYN, FIN and RST are not
    let mut options = tcp_packet(1, 52, 1, 2);
    options[32] = 8 << 4;
    assert_eq!(classify(&options), Class::PureAck);
    for flags in [0x11, 0x12, 0x14] {
        ack[33] = flags;
        assert_eq!(classify(&ack), classify(&data), "{flags:#x}");
    }
    // of UDP only what looks like QUIC may be held
    let held = |p: &[u8]| matches!(classify(p), Class::Protected { udp: true, flow } if flow != 0);
    assert!(held(&quic_packet(9, 100)));
    let mut to_443 = udp_packet(9, 100, 0x40);
    to_443[22..24].copy_from_slice(&443u16.to_be_bytes());
    assert!(held(&to_443));
    // another port, or without the bit
    assert!(!held(&udp_packet(9, 100, 0x40)));
    assert!(!held(&udp_packet(443, 100, 0x80)));
    // ICMP, a fragment of TCP without ports, rubbish
    let mut icmp = udp_packet(9, 100, 0);
    icmp[9] = 1;
    let other = Class::Protected {
        flow: 0,
        udp: false,
    };
    assert_eq!(classify(&icmp), other);
    assert_eq!(classify(&[0x45; 3]), other);
    let mut fragment = tcp_packet(1, 1000, 1, 2);
    fragment[6] = 0x20;
    let mut later = tcp_packet(2, 500, 1, 2);
    later[7] = 100;
    assert_eq!(classify(&fragment), classify(&later));
}

/// An IPv6 packet of `len` bytes with next header `protocol`.
fn ipv6_packet(protocol: u8, port: u16, len: usize) -> Vec<u8> {
    let mut p = vec![0u8; len];
    p[0] = 0x60;
    p[6] = protocol;
    p[8] = 0xfd;
    p[24] = 0xfd;
    p[40..42].copy_from_slice(&port.to_be_bytes());
    p[42..44].copy_from_slice(&5201u16.to_be_bytes());
    if protocol == 6 {
        p[52] = 5 << 4;
        p[53] = 0x10;
    } else {
        p[48] = 0x40;
    }
    p
}

#[test]
fn classification_of_ipv6() {
    let data = ipv6_packet(6, 1000, 1000);
    let Class::Protected { flow, udp: false } = classify(&data) else {
        panic!("{:?}", classify(&data));
    };
    assert_ne!(flow, 0);
    assert_eq!(classify(&ipv6_packet(6, 1000, 90)), classify(&data));
    assert_ne!(classify(&ipv6_packet(6, 1001, 1000)), classify(&data));
    assert_eq!(classify(&ipv6_packet(6, 1000, 60)), Class::PureAck);
    let held = |p: &[u8]| matches!(classify(p), Class::Protected { udp: true, flow } if flow != 0);
    assert!(held(&ipv6_packet(17, 443, 100)));
    assert!(!held(&ipv6_packet(17, 9, 100)));
    // behind an extension header nothing is looked at
    let other = Class::Protected {
        flow: 0,
        udp: false,
    };
    assert_eq!(classify(&ipv6_packet(44, 1000, 100)), other);
    assert_eq!(classify(&data[..39]), other);
}

#[test]
fn nothing_new_before_the_peer_has_reported() {
    let mut tx = Tx::new();
    let now = Instant::now();
    let p = tcp_packet(1, 500, 1, 0);
    assert_eq!(tx.wrap(now, S, 0, p.clone()), Message::Ip(p.clone()));
    assert!(tx.take_repair(now, S, 1).is_none() && tx.deadline().is_none());
    let report = Report {
        highest: 0,
        received: 1,
        missing: 1,
        ..Report::default()
    };
    // of another session, or of a counter never sent: not taken
    tx.on_report(now, S + 1, &report);
    tx.on_report(
        now,
        S,
        &Report {
            highest: 5,
            ..report.clone()
        },
    );
    assert!(!tx.repairing());
    tx.on_report(now, S, &report);
    assert!(matches!(
        tx.wrap(now, S, 1, p.clone()),
        Message::FlowIp { flow, fseq: 0, .. } if flow != 0
    ));
    // a new session starts over: the peer may be another version now
    assert_eq!(tx.wrap(now, S + 1, 0, p.clone()), Message::Ip(p));
    // a datagram of another session does not move it back
    tx.sent(now, S, 9);
    assert_eq!(tx.session, Some(S + 1));
}

#[test]
fn what_goes_in_a_flow() {
    let mut p = Pair::new(0.02);
    // an acknowledgement, and a packet too long to repair
    for packet in [
        tcp_packet(1, 40, 1, 2),
        tcp_packet(1, MAX_REPAIRED_PACKET + 1, 1, 2),
    ] {
        let d = p.send(packet);
        assert!(matches!(d[0].1, Message::FlowIp { flow: 0, .. }));
        assert_eq!(p.tx.stats().packets, 0);
    }
    // too long even for that
    let d = p.send(tcp_packet(1, MAX_FLOW_PACKET + 1, 1, 2));
    assert!(matches!(d[0].1, Message::Ip(_)));
    // the longest packet that is repaired, the relayed path's longest repair
    let d = p.send(tcp_packet(1, MAX_REPAIRED_PACKET, 1, 2));
    assert!(matches!(d[0].1, Message::FlowIp { flow, .. } if flow != 0));
    // QUIC: at once, until it is fast and long
    let mut flows = Vec::new();
    for _ in 0..200 {
        p.now += ms(2);
        match &p.send(quic_packet(7, 1200))[0].1 {
            Message::FlowIp { flow, .. } => flows.push(*flow),
            m => panic!("{m:?}"),
        }
    }
    assert_eq!(flows[0], 0);
    assert_ne!(flows[199], 0);
    // small packets as fast: a call or a game
    for _ in 0..600 {
        p.now += ms(2);
        p.send(quic_packet(8, 200));
    }
    let d = p.send(quic_packet(8, 200));
    assert!(matches!(d[0].1, Message::FlowIp { flow: 0, .. }));
    // other UDP, however fast and long, is never held, and repaired all the same
    let before = p.tx.stats().packets;
    for _ in 0..600 {
        p.now += ms(2);
        let d = p.send(udp_packet(9, 1200, 0x40));
        assert!(matches!(d[0].1, Message::FlowIp { flow: 0, .. }));
    }
    assert_eq!(p.tx.stats().packets, before + 600);
}

/// Random losses, packet sizes and spans, across the wrap of the low 32 bits
/// of the counter: with reports and the repairs they ask for, every packet
/// comes out, once, and in order.
#[test]
fn lost_packets_are_restored() {
    for seed in 0..60 {
        let mut rng = StdRng::seed_from_u64(seed);
        let loss = [0.01, 0.05, 0.15][seed as usize % 3];
        let start = if seed % 2 == 0 {
            0
        } else {
            u64::from(u32::MAX) - 200
        };
        let mut p = Pair::from(loss, start);
        // a first packet that arrives: where the counting starts
        let count = rng.gen_range(2..600);
        let sent: Vec<Vec<u8>> = (0..count)
            .map(|i| tcp_packet(1, rng.gen_range(41..=1300), i, 7))
            .collect();
        let mut got = Vec::new();
        // the guard would take such losses for a full queue's: not here
        let answer = |p: &mut Pair, r: &Report| {
            p.tx.path = Path::new();
            (p.tx.path.loss, p.tx.path.rtt) = (loss, 0.2);
            p.tx.on_report(p.now, S, r);
            p.repairs()
        };
        let deliver = |p: &mut Pair, rng: &mut StdRng, d: Vec<Datagram>, got: &mut Vec<_>| {
            for d in d {
                if d.0 == start || !rng.gen_bool(loss) {
                    p.arrive(&d, got);
                }
            }
        };
        for (i, packet) in sent.iter().enumerate() {
            p.now += ms(1);
            let d = p.send(packet.clone());
            deliver(&mut p, &mut rng, d, &mut got);
            if i % 16 == 15 {
                if let Some(r) = p.report(&mut got) {
                    let d = answer(&mut p, &r);
                    deliver(&mut p, &mut rng, d, &mut got);
                }
            }
        }
        // the end: the sender goes quiet but for what is asked for
        for _ in 0..100 {
            p.now += ms(40);
            let d = p.send(tcp_packet(2, 60, 0, 0));
            deliver(&mut p, &mut rng, d, &mut got);
            if let Some(r) = p.report(&mut got) {
                let d = answer(&mut p, &r);
                deliver(&mut p, &mut rng, d, &mut got);
            }
        }
        got.retain(|g| g[20..22] == [0, 1]);
        assert_eq!(got.len(), sent.len(), "seed {seed}");
        assert!(got == sent, "seed {seed}: out of order or changed");
    }
}

/// Ten packets and a repair over them; `lost` do not arrive.
fn ten(p: &mut Pair, lost: &[usize]) -> (Vec<Datagram>, Vec<Vec<u8>>) {
    let mut sent = Vec::new();
    for i in 0..10 {
        sent.extend(p.send(tcp_packet(1, 200, i, 0)));
    }
    let mut out = Vec::new();
    for (i, d) in sent.iter().enumerate() {
        if !lost.contains(&i) {
            p.arrive(d, &mut out);
        }
    }
    (sent, out)
}

#[test]
fn a_flow_is_held_in_order_until_the_hole_is_filled() {
    let mut p = Pair::new(0.0);
    let (sent, mut out) = ten(&mut p, &[3]);
    assert_eq!(out.iter().map(|o| seq_of(o)).collect::<Vec<_>>(), [0, 1, 2]);
    // another flow and flow 0 do not wait
    for packet in [tcp_packet(2, 100, 50, 0), tcp_packet(1, 40, 51, 0)] {
        let d = p.send(packet);
        p.arrive(&d[0], &mut out);
    }
    assert_eq!(out.len(), 5);
    out.clear();
    p.arrive(&sent[3], &mut out);
    assert_eq!(out.len(), 7);
    assert!(out.iter().map(|o| seq_of(o)).eq(3..10));
}

#[test]
fn a_held_flow_is_let_go_when_its_time_is_up() {
    let mut p = Pair::new(0.0);
    let (sent, mut out) = ten(&mut p, &[3]);
    out.clear();
    // silence does not count, for a while
    let came = p.now;
    p.now += ms(2000);
    assert!(p.rx.poll(p.now, ms(100), &mut out).is_some());
    said_it_all(&mut p, ms(100), &mut out);
    assert!(out.is_empty());
    assert_eq!(p.rx.deadline(ms(100)), Some(came + FIRST_HOLD + HOLD_GRACE));
    // with packets arriving, it does: 300 ms before any repair
    let mut waited = 0;
    while out.iter().all(|o| seq_of(o) != 4) {
        p.now += ms(10);
        waited += 10;
        let c = p.seal();
        assert_eq!(
            p.rx.receive(p.now, S, c, Message::Ping(1), &mut out),
            Some(Message::Ping(1))
        );
        p.rx.poll(p.now, ms(100), &mut out);
        assert!(waited <= 400);
    }
    // 60 of the 2 s count
    assert!((230..=260).contains(&waited), "{waited}");
    // and what comes late is still delivered
    out.clear();
    p.arrive(&sent[3], &mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn the_deadline_of_a_hold_is_when_it_ends() {
    let mut p = Pair::new(0.0);
    ten(&mut p, &[3]);
    let mut out = Vec::new();
    let rtt = ms(100);
    // reports first
    p.now += ms(20);
    assert!(p.rx.poll(p.now, rtt, &mut out).is_some());
    said_it_all(&mut p, ms(10), &mut out);
    for _ in 0..8 {
        p.now += ms(30);
        let c = p.seal();
        p.rx.receive(p.now, S, c, Message::Pong(1), &mut out);
    }
    let at = p.rx.deadline(rtt).unwrap();
    assert!(at > p.now && at <= p.now + HOLD_GAP);
    p.rx.poll(at, rtt, &mut out);
    assert_eq!(out.len(), 6);
    assert_eq!(p.rx.deadline(rtt), None);
}

#[test]
fn a_trickle_does_not_stretch_a_hold_without_end() {
    let mut p = Pair::new(0.0);
    let (_, mut out) = ten(&mut p, &[3]);
    let came = p.now;
    out.clear();
    // a packet now and then counts 60 ms each towards the 300
    while p.now - came < FIRST_HOLD + HOLD_GRACE - ms(600) {
        p.now += ms(600);
        let c = p.seal();
        p.rx.receive(p.now, S, c, Message::Pong(1), &mut out);
    }
    assert!(out.is_empty());
    let at = p.rx.deadline(ms(100)).unwrap();
    assert!(at <= came + FIRST_HOLD + HOLD_GRACE);
    p.rx.poll(came + FIRST_HOLD + HOLD_GRACE, ms(100), &mut out);
    assert_eq!(out.len(), 6);
}

#[test]
fn the_first_data_of_a_session_is_reported_at_once() {
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    for session in [S, S + 1] {
        p.rx.receive(p.now, session, 0, Message::Ip(vec![0x45]), &mut out);
        assert_eq!(p.rx.deadline(ms(100)), Some(p.now), "{session}");
        let (s, r) = p.rx.poll(p.now, ms(100), &mut out).unwrap();
        assert_eq!((s, r.highest, r.received), (session, 0, 1));
        // and only the first
        p.now += ms(1);
        p.rx.receive(p.now, session, 1, Message::Ip(vec![0x45]), &mut out);
        assert_eq!(p.rx.deadline(ms(100)), None);
    }
}

/// Before a repair has said how long to wait, a long path must not lose its
/// first losses to TCP: the receiver waits for its own round trip.
#[test]
fn before_the_first_repair_a_hold_suits_the_round_trip() {
    let mut p = Pair::new(0.0);
    let (_, mut out) = ten(&mut p, &[3]);
    let came = p.now;
    let rtt = ms(600);
    out.clear();
    while p.now - came < ms(1500) {
        p.now += ms(20);
        p.rx.poll(p.now, rtt, &mut out);
        let c = p.seal();
        p.rx.receive(p.now, S, c, Message::Pong(1), &mut out);
        assert!(out.is_empty(), "given up after {:?}", p.now - came);
    }
    p.now += ms(60);
    let c = p.seal();
    p.rx.receive(p.now, S, c, Message::Pong(1), &mut out);
    assert_eq!(out.len(), 6, "2.5 RTT + 40 ms are over");
}

#[test]
fn ip_hands_over_all_that_is_held() {
    let mut p = Pair::new(0.0);
    let (sent, mut out) = ten(&mut p, &[2, 5]);
    out.clear();
    let ip = tcp_packet(1, 100, 10, 0);
    let c = p.seal();
    p.rx.receive(p.now, S, c, Message::Ip(ip), &mut out);
    let order: Vec<u32> = out.iter().map(|o| seq_of(o)).collect();
    assert_eq!(order, [3, 4, 6, 7, 8, 9, 10]);
    // what was missing is forgotten
    p.now += ms(300);
    let r = p.report(&mut out).unwrap();
    assert_eq!((r.missing, r.bitmap.len()), (r.highest + 1, 0));
    // one sent before that arrives now: handed over, and no order is
    // expected of what follows
    out.clear();
    p.arrive(&sent[2], &mut out);
    let next = p.send(tcp_packet(1, 100, 11, 0));
    p.arrive(&next[0], &mut out);
    assert_eq!(out.len(), 2);
    // an `Ip` that is older than the newest coded one was only late
    let gap = p.send(tcp_packet(1, 100, 12, 0));
    let after = p.send(tcp_packet(1, 100, 13, 0));
    out.clear();
    p.arrive(&after[0], &mut out);
    p.rx.receive(p.now, S, gap[0].0 - 2, Message::Ip(vec![0x45]), &mut out);
    assert_eq!(out, [vec![0x45]]);
}

/// After the sender went without repairing, the receiver starts a flow with
/// what it sees first: if that was not sent first, the earlier one comes late.
#[test]
fn what_comes_first_after_an_ip_starts_the_flow_anew() {
    let mut p = Pair::new(0.0);
    let (_, mut out) = ten(&mut p, &[]);
    let c = p.seal();
    let ip = Message::Ip(tcp_packet(1, 200, 10, 0));
    p.rx.receive(p.now, S, c, ip, &mut out);
    assert_eq!(p.rx.stats().restarts, 1);
    let first = p.send(tcp_packet(1, 200, 11, 0));
    let second = p.send(tcp_packet(1, 200, 12, 0));
    out.clear();
    p.arrive(&second[0], &mut out);
    p.arrive(&first[0], &mut out);
    assert!(out.iter().map(|o| seq_of(o)).eq([12, 11]));
    assert_eq!(p.rx.stats().restarts, 1);
}

#[test]
fn a_new_session_hands_over_and_stragglers_do_not_go_back() {
    let mut p = Pair::new(0.0);
    let (sent, mut out) = ten(&mut p, &[1, 3]);
    out.clear();
    // a PING of another session moves nothing
    p.rx.receive(p.now, S + 1, 0, Message::Ping(2), &mut out);
    assert!(out.is_empty());
    let ip = Message::Ip(vec![0x45]);
    p.rx.receive(p.now, S + 1, 1, ip, &mut out);
    assert_eq!(out.len(), 7 + 1);
    out.clear();
    p.arrive(&sent[3], &mut out);
    assert_eq!((out.len(), p.rx.session), (1, Some(S + 1)));
}

/// Two sessions made at once: the peer may send on the newer one for a moment
/// and then on the other again.
#[test]
fn back_to_the_session_before_is_followed() {
    let mut rx = Rx::new();
    let now = Instant::now();
    let mut out = Vec::new();
    let ip = || Message::Ip(vec![0x45]);
    rx.receive(now, S, 0, ip(), &mut out);
    rx.receive(now, S + 1, 0, ip(), &mut out);
    // a few late ones move nothing
    for c in 1..10 {
        rx.receive(now, S, c, ip(), &mut out);
    }
    rx.receive(now, S + 1, 1, ip(), &mut out);
    for c in 10..25 {
        rx.receive(now, S, c, ip(), &mut out);
    }
    assert_eq!(rx.session, Some(S + 1));
    rx.receive(now, S, 25, ip(), &mut out);
    assert_eq!(rx.session, Some(S));
    assert!(rx.poll(now, ms(100), &mut out).is_some());
    assert_eq!(out.len(), 28);
}

/// Long missing counters that nothing will restore do not keep the newest
/// losses out of the report.
#[test]
fn the_report_reaches_the_newest_loss() {
    let mut rx = Rx::new();
    let now = Instant::now();
    let mut out = Vec::new();
    for c in (0..3000).filter(|c| ![5, 2990].contains(c)) {
        let m = Message::FlowIp {
            flow: 0,
            fseq: 0,
            packet: vec![0x45],
        };
        rx.receive(now, S, c, m, &mut out);
    }
    let (_, r) = rx.poll(now, ms(100), &mut out).unwrap();
    assert_eq!((r.highest, r.missing), (2999, 2990));
    assert!(!has(&r, 2990) && has(&r, 2991));
}

/// Packets that overtake each other are not taken for lost ones.
#[test]
fn reordering_does_not_bias_the_loss() {
    let mut tx = Tx::new();
    tx.use_session(S);
    let count = |highest, received| Counts {
        highest,
        received,
        silent: 0,
    };
    let (mut highest, mut received) = (100, 101);
    tx.measure_loss(count(highest, received));
    for i in 0..200 {
        highest += 100;
        // every other time 5 are still on their way, and then they are there
        received += if i % 2 == 0 { 95 } else { 105 };
        tx.measure_loss(count(highest, received));
    }
    assert!(tx.loss() < 0.005, "{}", tx.loss());
}

#[test]
fn a_clean_link_costs_nothing_and_no_timer_runs_without_traffic() {
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    for i in 0..5000 {
        p.now += ms(1);
        let d = p.send(tcp_packet(1, 1200, i, 0));
        assert_eq!(d.len(), 1);
        p.arrive(&d[0], &mut out);
        assert!(p.tx.deadline().is_none());
        p.report(&mut out);
    }
    p.now += ms(100);
    p.report(&mut out);
    assert_eq!(p.rx.deadline(ms(100)), None);
    assert_eq!(out.len(), 5000);
    // idle: the buffers go
    p.tx.expire(p.now + IDLE - ms(200));
    p.rx.expire(p.now + IDLE - ms(200));
    assert!(p.tx.ring.is_some() && p.rx.buffers.is_some());
    p.tx.expire(p.now + IDLE);
    p.rx.expire(p.now + IDLE);
    assert!(p.tx.ring.is_none() && p.tx.flows.is_none() && p.rx.buffers.is_none());
    // and come back with the counts intact
    p.now += IDLE;
    let d = p.send(tcp_packet(1, 100, 5000, 0));
    p.arrive(&d[0], &mut out);
    assert_eq!(out.len(), 5001);
    p.now += ms(30);
    let r = p.report(&mut out).unwrap();
    assert_eq!((r.highest, r.received, r.silent), (5000, 5001, 0));
}

#[test]
fn repairs_follow_the_loss_and_the_end_of_a_burst() {
    let mut p = Pair::new(0.02);
    let mut repairs = 0;
    for i in 0..3000 {
        p.now += ms(1);
        repairs += p.send(tcp_packet(1, 1200, i, 0)).len() - 1;
    }
    // 1.1 p and what a burst needs, but no more than 2 p + 1 %
    assert!((140..=150).contains(&repairs), "{repairs}");
    // the tail: 4 to 12 ms after the last packet
    p.send(tcp_packet(1, 1200, 3000, 0));
    let at = p.tx.deadline().unwrap();
    assert!((ms(4)..=ms(12)).contains(&(at - p.now)));
    p.now = at;
    p.tx.poll(at);
    assert!(!p.repairs().is_empty());
    assert_eq!(p.tx.deadline(), None);
    // one packet at a time: no more than 12 tails a second
    let mut tails = 0;
    for i in 0..100 {
        p.now += ms(20);
        p.send(tcp_packet(1, 100, i, 0));
        let at = p.tx.deadline().unwrap();
        p.tx.poll(at);
        tails += p.repairs().len();
    }
    assert!((10..=40).contains(&tails), "{tails} in 2 s");
}

/// A report that says the first counter of `n` arrived and `lost` of those
/// after it did not.
fn missing(highest: u64, lost: &[u64]) -> Report {
    let first = lost[0];
    let mut bitmap = vec![0u8; (highest - first).div_ceil(8) as usize];
    for c in first + 1..=highest {
        if !lost.contains(&c) {
            let i = c - first - 1;
            bitmap[(i / 8) as usize] |= 1 << (i % 8);
        }
    }
    Report {
        highest,
        received: highest + 1 - lost.len() as u64,
        silent: 0,
        age_ms: 0,
        missing: first,
        bitmap,
    }
}

fn members(d: &Datagram) -> Vec<u64> {
    let Message::Repair { base, set, .. } = &d.1 else {
        panic!("{d:?}");
    };
    set.iter().map(|i| u64::from(*base) + i as u64).collect()
}

#[test]
fn what_is_missing_is_repaired_in_groups() {
    let mut p = Pair::new(0.0);
    for i in 0..400 {
        p.send(tcp_packet(1, 500, i, 0));
    }
    p.now += ms(100);
    // 40 lost, and the newest but one, which may only be late
    let mut lost: Vec<u64> = (10..50).collect();
    lost.push(398);
    p.tx.since_report = 400;
    p.tx.ask(p.now - ms(100), &missing(399, &lost));
    let repairs = p.repairs();
    assert_eq!(repairs.len(), 40);
    assert_eq!(members(&repairs[0]), (10..42).collect::<Vec<_>>());
    assert_eq!(members(&repairs[39]), (42..50).collect::<Vec<_>>());
    // not asked again within 1.1 RTT; the newest after one RTT
    let asked = p.now - ms(100);
    p.tx.since_report = 400;
    p.tx.ask(asked + ms(105), &missing(399, &lost));
    let repairs = p.repairs();
    assert_eq!(repairs.len(), 1);
    assert_eq!(members(&repairs[0]), [398]);
    // again after that
    p.tx.since_report = 400;
    p.tx.ask(asked + ms(111), &missing(399, &lost));
    assert_eq!(p.repairs().len(), 40);
}

#[test]
fn repairs_of_a_group_allow_for_their_own_loss() {
    for (loss, of_one, of_twenty) in [(0.0, 1, 20), (0.004, 2, 21), (0.02, 2, 21), (0.2, 2, 28)] {
        for (n, want) in [(1, of_one), (20, of_twenty)] {
            let mut p = Pair::new(loss);
            for i in 0..100 {
                p.send(tcp_packet(1, 500, i, 0));
            }
            p.repairs();
            p.now += ms(200);
            p.tx.since_report = 100;
            let lost: Vec<u64> = (0..100)
                .filter(|c| p.tx.sent_at(*c).is_some_and(|s| !s.symbol.is_empty()))
                .take(n)
                .collect();
            let highest = p.counter - 1;
            p.tx.ask(p.now, &missing(highest, &lost));
            assert_eq!(p.repairs().len(), want, "loss {loss}, {n}");
        }
    }
}

/// A long dropout is not answered with a flood: no more than was sent since
/// the last report, never fewer than 16, the rest with the next.
#[test]
fn repairs_asked_for_are_bounded_by_what_was_sent() {
    let mut p = Pair::new(0.0);
    for i in 0..1000 {
        p.send(tcp_packet(1, 500, i, 0));
    }
    p.now += ms(500);
    let lost: Vec<u64> = (100..900).collect();
    let report = missing(999, &lost);
    // 16 spare ones every 8 ms, however often a report comes
    for (after, sent, want) in [(0, 0, 16), (1, 0, 0), (1, 5, 5), (6, 5, 16), (8, 50, 50)] {
        p.now += ms(after);
        p.tx.since_report = sent;
        p.tx.ask(p.now, &report);
        assert_eq!(p.repairs().len(), want);
    }
    assert!(p.tx.sent_at(100).unwrap().asked.is_some());
    assert!(p.tx.sent_at(100 + 87).unwrap().asked.is_none());
}

/// On a path of 2 ms, what is missing is not asked for again for 10 ms.
#[test]
fn what_was_asked_for_is_not_asked_again_at_once() {
    let mut p = Pair::new(0.0);
    for i in 0..100 {
        p.send(tcp_packet(1, 500, i, 0));
    }
    p.tx.path.rtt = 0.002;
    p.now += ms(100);
    for (after, want) in [(0, 1), (9, 0), (1, 1)] {
        p.now += ms(after);
        p.tx.since_report = 100;
        p.tx.ask(p.now, &missing(99, &[10]));
        assert_eq!(p.repairs().len(), want, "after {after} ms");
    }
}

#[test]
fn a_path_change_starts_the_estimates_afresh() {
    let mut p = Pair::new(0.1);
    p.tx.path.rtt = 1.5;
    p.send(tcp_packet(1, 500, 0, 0));
    p.tx.path_changed();
    assert_eq!((p.tx.loss(), p.tx.rtt()), (0.0, ms(100)));
    // the peer still knows the messages
    assert!(p.tx.repairing() && p.tx.deadline().is_none());
}

#[test]
fn a_report_says_what_arrived() {
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    let sent: Vec<Datagram> = (0..20)
        .flat_map(|i| p.send(tcp_packet(1, 100, i, 0)))
        .collect();
    for d in sent.iter().filter(|d| ![4, 5, 17].contains(&d.0)) {
        p.arrive(d, &mut out);
    }
    p.now += ms(7);
    let r = p.report(&mut out).unwrap();
    assert_eq!((r.highest, r.received, r.silent), (19, 17, 0));
    assert_eq!((r.missing, r.age_ms), (4, 7));
    assert_eq!(r.bitmap, [0b1111_1110, 0b0110_1111]);
    for c in 0..22 {
        assert_eq!(has(&r, c), ![4, 5, 17].contains(&c) && c < 20, "{c}");
    }
    // a dropout: nothing for more than 80 ms, and more than a few gone
    p.now += ms(500);
    p.counter = 220;
    let d = p.send(tcp_packet(1, 100, 20, 0));
    p.arrive(&d[0], &mut out);
    p.now += ms(30);
    let r = p.report(&mut out).unwrap();
    assert_eq!((r.highest, r.received, r.silent), (220, 18, 200));
}

#[test]
fn how_often_reports_go() {
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    let rtt = ms(100);
    // coded data: the first at once, then every RTT / 8
    let mut times = Vec::new();
    let start = p.now;
    for i in 0..100 {
        let d = p.send(tcp_packet(1, 100, i, 0));
        p.arrive(&d[0], &mut out);
        if p.report(&mut out).is_some() {
            times.push((p.now - start).as_millis());
        }
        p.now += ms(1);
    }
    assert_eq!(times[..3], [0, 13, 26]);
    // 4 ms after a new gap
    p.now += ms(20);
    p.report(&mut out);
    p.seal();
    let d = p.send(tcp_packet(1, 100, 100, 0));
    p.arrive(&d[0], &mut out);
    assert_eq!(p.rx.deadline(rtt), Some(p.now + ms(4)));

    // plain data: every 250 ms with 32 new, 25 ms after a gap
    let mut rx = Rx::new();
    let mut now = start;
    rx.receive(now, S, 0, Message::Ip(vec![0x45]), &mut out);
    assert!(rx.poll(now, rtt, &mut out).is_some());
    now += ms(300);
    for c in 1..32 {
        rx.receive(now, S, c, Message::Ip(vec![0x45]), &mut out);
    }
    assert_eq!(rx.deadline(rtt), None);
    rx.receive(now, S, 32, Message::Ip(vec![0x45]), &mut out);
    assert_eq!(rx.deadline(rtt), Some(now));
    assert!(rx.poll(now, rtt, &mut out).is_some());
    for c in 33..65 {
        rx.receive(now, S, c, Message::Ip(vec![0x45]), &mut out);
    }
    assert_eq!(rx.deadline(rtt), Some(now + ms(250)));
    now += ms(10);
    rx.receive(now, S, 66, Message::Ip(vec![0x45]), &mut out);
    assert_eq!(rx.deadline(rtt), Some(now + ms(25)));
    // a PING is no data: nothing to report
    assert!(rx.poll(now + ms(25), rtt, &mut out).is_some());
    rx.receive(now + ms(30), S, 70, Message::Ping(1), &mut out);
    assert_eq!(rx.deadline(rtt), None);
}

#[test]
fn an_old_peer_stops_getting_reports() {
    let count = |speaks: bool| {
        let mut rx = Rx::new();
        let mut now = Instant::now();
        let mut out = Vec::new();
        let mut reports = 0;
        for c in 0..20_000 {
            now += ms(1);
            rx.receive(now, S, c, Message::Ip(vec![0x45]), &mut out);
            if speaks && c == 500 {
                rx.receive(now, S, c, Message::Report(Report::default()), &mut out);
            }
            reports += u32::from(rx.poll(now, ms(100), &mut out).is_some());
        }
        reports
    };
    // the status says so from then on, over a change of session too
    let mut rx = Rx::new();
    let (mut now, mut out) = (Instant::now(), Vec::new());
    for c in 0..4000 {
        now += ms(1);
        let session = if c < 3900 { S } else { S + 1 };
        rx.receive(now, session, c, Message::Ip(vec![0x45]), &mut out);
        let _ = rx.poll(now, ms(100), &mut out);
        assert_eq!(rx.unanswered(now), c >= 3000, "{c}");
    }
    // at least 3, over 3 s
    assert!((3..=14).contains(&count(false)), "{}", count(false));
    assert!(count(true) >= 75);
}

/// Let a receiver with something missing say so all the times it will.
fn said_it_all(p: &mut Pair, rtt: Duration, out: &mut Vec<Vec<u8>>) {
    for _ in 0..REPEATS {
        p.now += REPEAT_AFTER.max(rtt / 2);
        assert!(p.rx.poll(p.now, rtt, out).is_some());
    }
}

/// What is lost long after the last data is no packet: nothing is repeated.
#[test]
fn an_idle_pair_that_loses_a_ping_stays_quiet() {
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    for i in 0..10 {
        for d in p.send(tcp_packet(1, 500, i, 0)) {
            p.arrive(&d, &mut out);
        }
    }
    p.rx.receive(
        p.now,
        S,
        p.counter,
        Message::Report(Report::default()),
        &mut out,
    );
    assert!(p.report(&mut out).is_some());
    // 20 s later a PING is lost, and the next arrives
    p.now += Duration::from_secs(20);
    let c = p.counter + 2;
    p.rx.receive(p.now, S, c, Message::Ping(1), &mut out);
    for _ in 0..100 {
        p.now += ms(100);
        assert!(p.report(&mut out).is_none());
    }
}

/// Two packets back to back, the first lost, on a path of 20 ms: restored
/// and handed over within 60 ms, also when the first report of it is lost.
#[test]
fn a_loss_with_little_after_it_is_restored_soon() {
    for lose_a_report in [false, true] {
        let mut p = Pair::new(0.0);
        let mut out = Vec::new();
        // a packet there and its report back: all that is known of the path
        let first = p.send(tcp_packet(1, 500, 0, 0));
        p.now += ms(10);
        p.arrive(&first[0], &mut out);
        let r = p.report(&mut out).unwrap();
        p.now += ms(10);
        p.tx.on_report(p.now, S, &r);
        assert_eq!(p.tx.rtt(), ms(20), "the first sample counts");

        p.now += ms(100);
        let start = p.now;
        let _lost = p.send(tcp_packet(1, 500, 1, 0));
        let second = p.send(tcp_packet(1, 500, 2, 0));
        // (when, what), there and back
        let mut there = vec![(start + ms(10), second[0].clone())];
        let mut back: Vec<(Instant, Report)> = Vec::new();
        let mut reports = 0;
        out.clear();
        while out.len() < 2 {
            p.now += ms(1);
            assert!(p.now - start <= ms(60), "{lose_a_report}: {}", out.len());
            while there.first().is_some_and(|(t, _)| *t <= p.now) {
                let d = there.remove(0).1;
                p.arrive(&d, &mut out);
            }
            if let Some(r) = p.report(&mut out) {
                reports += 1;
                if !(lose_a_report && reports == 1) {
                    back.push((p.now + ms(10), r));
                }
            }
            while back.first().is_some_and(|(t, _)| *t <= p.now) {
                let r = back.remove(0).1;
                p.tx.on_report(p.now, S, &r);
                there.extend(p.repairs().into_iter().map(|d| (p.now + ms(10), d)));
            }
        }
        assert_eq!(out.iter().map(|p| seq_of(p)).collect::<Vec<_>>(), [1, 2]);
    }
}

/// What the buffers take is counted, given back when nothing has been
/// repaired for a while, and not taken when there is no room.
#[test]
fn the_buffers_are_counted_and_given_back() {
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    assert_eq!((p.tx.memory(), p.rx.memory()), (0, 0));
    for i in 0..2000 {
        let d = p.send(tcp_packet(1, 1000, i, 0));
        p.arrive(&d[0], &mut out);
        if i == 100 {
            let r = p.report(&mut out).unwrap();
            p.now += ms(200);
            p.tx.on_report(p.now, S, &r);
        }
    }
    let full = (p.tx.memory(), p.rx.memory());
    assert!(full.0 > 2_000_000 && full.1 > 2_000_000, "{full:?}");
    // the sender's guard closes, and stays closed
    let mut r = p.report(&mut out).unwrap();
    r.received /= 2;
    p.now += ms(200);
    p.tx.on_report(p.now, S, &r);
    assert!(!p.tx.repairing(), "half is lost");
    let c = p.seal();
    p.tx.wrap(p.now, S, c, tcp_packet(1, 1000, 2000, 0));
    p.now += IDLE;
    p.tx.used = Some(p.now);
    p.tx.expire(p.now);
    p.rx.data_at = Some(p.now);
    p.rx.expire(p.now);
    let left = (p.tx.memory(), p.rx.memory());
    assert!(left.0 < full.0 / 4 && left.1 < full.1 / 4, "{left:?}");

    // no room: packets are handed over, nothing is kept or said
    let mut rx = Rx::new();
    rx.full = true;
    out.clear();
    let packet = tcp_packet(1, 1000, 0, 0);
    let m = Message::FlowIp {
        flow: 3,
        fseq: 5,
        packet: packet.clone(),
    };
    assert_eq!(rx.receive(p.now, S, 0, m, &mut out), None);
    assert_eq!(out, [packet]);
    assert_eq!(rx.memory(), 0);
    assert!(rx.poll(p.now + IDLE, ms(100), &mut out).is_none());
}

/// Repairs that stop getting through while packets do are given up, but not
/// for one spell of it, such as an outage makes.
#[test]
fn repairs_are_given_up_when_twice_in_a_row_they_are_lost() {
    let mut p = Pair::new(0.3);
    let mut out = Vec::new();
    let (mut seq, mut repairs) = (0, 0);
    // packets all arrive; of the repairs, those from the `from`th to the
    // `to`th do not
    let mut run = |p: &mut Pair, packets: u32, from: u32, to: u32| {
        for _ in 0..packets {
            p.now += ms(2);
            for d in p.send(tcp_packet(1, 100, seq, 0)) {
                let repair = matches!(d.1, Message::Repair { .. });
                repairs += u32::from(repair);
                if !repair || !(from..to).contains(&repairs) {
                    p.arrive(&d, &mut out);
                }
            }
            seq += 1;
            if let Some(r) = p.report(&mut out) {
                p.tx.on_report(p.now, S, &r);
                // the loss these repairs are sent for stays
                p.tx.path.loss = 0.3;
            }
        }
        (p.tx.blocked(), repairs)
    };
    let (blocked, so_far) = run(&mut p, 100, 0, 0);
    assert!(!blocked && so_far > 20, "{so_far}");
    let (blocked, so_far) = run(&mut p, 200, so_far + 1, so_far + 18);
    assert!(!blocked, "one spell");
    let (blocked, _) = run(&mut p, 200, so_far, u32::MAX);
    assert!(blocked);
}

/// `repair = "auto"`: a receiver that waits to be asked says nothing until the
/// peer has used a new message on the session, and again on the next one.
#[test]
fn waiting_to_be_asked_nothing_is_reported() {
    let mut rx = Rx::new();
    rx.wait_to_be_asked();
    let (rtt, mut now) = (ms(100), Instant::now());
    let mut out = Vec::new();
    let ip = || Message::Ip(vec![0x45]);
    for (session, from) in [(S, 0), (S + 1, 1000)] {
        for c in from..from + 100 {
            now += ms(1);
            rx.receive(now, session, c, ip(), &mut out);
        }
        assert!(!rx.asked());
        assert_eq!(rx.deadline(rtt), None);
        assert!(rx.poll(now + ms(500), rtt, &mut out).is_none());
        let ask = Message::Report(Report::default());
        rx.receive(now, session, from + 100, ask, &mut out);
        assert!(rx.asked());
        // what came before is counted
        let (s, r) = rx.poll(now + ms(1), rtt, &mut out).unwrap();
        assert_eq!((s, r.highest), (session, from + 100));
        now += ms(1000);
    }
}

/// Two sessions made at once: the peer's data comes on one, and its reports
/// about ours on the one we send on. That asks too; the session of a peer
/// that has since started anew does not.
#[test]
fn asked_on_the_session_we_send_on() {
    let mut rx = Rx::new();
    rx.wait_to_be_asked();
    let (mut now, mut out) = (Instant::now(), Vec::new());
    let ip = || Message::Ip(vec![0x45]);
    rx.sends_on(Some(S));
    for c in 0..10 {
        now += ms(1);
        rx.receive(now, S + 1, c, ip(), &mut out);
    }
    assert!(!rx.asked());
    let report = Message::Report(Report::default());
    rx.receive(now, S, 0, report, &mut out);
    assert!(rx.asked());
    rx.receive(now, S + 1, 10, ip(), &mut out);
    let (session, r) = rx.poll(now + ms(1), ms(100), &mut out).unwrap();
    assert_eq!((session, r.highest), (S + 1, 10));
    // the peer starts anew, and we send on the new session
    rx.sends_on(Some(S + 2));
    rx.receive(now, S + 2, 0, ip(), &mut out);
    assert!(!rx.asked());
}

/// Peers that never ask cost nothing, however many, and one that asks gets
/// its buffers, with what came before counted.
#[test]
fn peers_that_never_ask_cost_nothing() {
    let (mut now, mut out) = (Instant::now(), Vec::new());
    let mut peers: Vec<Rx> = (0..200).map(|_| Rx::new()).collect();
    for rx in &mut peers {
        rx.wait_to_be_asked();
        for c in 0..50 {
            now += ms(1);
            rx.receive(now, S, c, Message::Ip(vec![0x45; 1300]), &mut out);
        }
        assert!(!rx.takes_part());
        assert_eq!((rx.memory(), rx.deadline(ms(100))), (0, None));
    }
    let rx = &mut peers[0];
    let report = Message::Report(Report::default());
    rx.receive(now, S, 50, report, &mut out);
    assert!(rx.takes_part() && rx.memory() > 0);
    let (_, r) = rx.poll(now + ms(1), ms(100), &mut out).unwrap();
    assert_eq!(r.highest, 50);
}

/// With the buffers of all peers full, those there are do not grow: packets
/// still go, unrepaired.
#[test]
fn full_buffers_do_not_grow() {
    let mut p = Pair::new(0.02);
    let mut out = Vec::new();
    // as much again as the ring of either end, in short packets
    for i in 0..5000 {
        for d in p.send(tcp_packet(1, 100, i, 0)) {
            p.arrive(&d, &mut out);
        }
    }
    let before = (p.tx.memory(), p.rx.memory());
    (p.tx.full, p.rx.full) = (true, true);
    out.clear();
    for i in 5000..10_000 {
        for d in p.send(tcp_packet(1, 1300, i, 0)) {
            p.arrive(&d, &mut out);
        }
    }
    assert_eq!(out.len(), 5000);
    // (a repair over what is there may still be taken up)
    assert!(p.tx.memory() <= before.0 && p.rx.memory() <= before.1 + 100_000);
}

/// An end that waited to be asked has kept nothing: the report that asks is
/// already enough to protect what it sends next.
#[test]
fn the_report_that_asks_is_enough_to_protect() {
    let mut tx = Tx::new();
    let now = Instant::now();
    let report = Report {
        highest: 10,
        received: 11,
        missing: 11,
        ..Report::default()
    };
    tx.on_report(now, S, &report);
    let msg = tx.wrap(now, S, 11, tcp_packet(1, 500, 0, 0));
    assert!(matches!(msg, Message::FlowIp { .. }), "{msg:?}");
}

/// Whatever a member sends: no panic, and what is kept stays small.
#[test]
fn hostile_input() {
    let mut rng = StdRng::seed_from_u64(9);
    let mut rx = Rx::new();
    let mut now = Instant::now();
    let mut out = Vec::new();
    let mut counter = 1u64 << 33;
    for i in 0..20_000 {
        now += Duration::from_micros(rng.gen_range(0..2000));
        counter = match rng.gen_range(0..100) {
            0 => counter + rng.gen_range(0..10_000),
            1 => counter.saturating_sub(rng.gen_range(0..10_000)),
            _ => counter + rng.gen_range(1..4),
        };
        let span = *[1, 2, 17, 240, 240].choose(&mut rng).unwrap();
        let msg = match rng.gen_range(0..10) {
            0 => Message::Ip(vec![0x45; rng.gen_range(1..100)]),
            1..=4 => Message::FlowIp {
                flow: rng.gen(),
                fseq: rng.gen(),
                packet: vec![0x45; *[1, 40, 1323, 1365].choose(&mut rng).unwrap()],
            },
            _ => {
                let mut set = Set::new(span).unwrap();
                (0..span).for_each(|i| {
                    if rng.gen_bool(0.9) {
                        set.insert(i)
                    }
                });
                Message::Repair {
                    base: (counter as u32).wrapping_sub(match rng.gen_range(0..10) {
                        0 => rng.gen(),
                        _ => span as u32 + rng.gen_range(0..3),
                    }),
                    set,
                    seed: rng.gen(),
                    hold_ms: rng.gen(),
                    symbol: (0..rng.gen_range(6..=MAX_SYMBOL))
                        .map(|_| i as u8 ^ 0x5a)
                        .collect(),
                }
            }
        };
        rx.receive(now, S, counter, msg, &mut out);
        rx.poll(now, ms(50), &mut out);
        out.clear();
        if let Some(b) = &rx.buffers {
            assert!(b.held_bytes <= HELD_BYTES);
            assert!(b.flows.values().all(|o| o.held.len() <= HELD_PER_FLOW));
        }
    }
    // the far ends
    for counter in [u64::MAX - 1, u64::MAX, 0, 1] {
        for session in [S, S + 1] {
            rx.receive(now, session, counter, Message::Ip(vec![1]), &mut out);
            rx.poll(now, ms(50), &mut out);
        }
    }
}

/// Far more held than there is room for, from every flow: gaps are given up
/// to stay within it.
#[test]
fn a_flood_of_held_packets_is_bounded() {
    let mut rx = Rx::new();
    let now = Instant::now();
    let mut out = Vec::new();
    let mut got = 0;
    let n = 20_000;
    for c in 0..n {
        let msg = Message::FlowIp {
            flow: (c % 255) as u8 + 1,
            // the first of each flow, then never the next
            fseq: (c / 255) as u16 * 2,
            packet: vec![0x45; 1300],
        };
        rx.receive(now, S, c, msg, &mut out);
        got += out.len() as u64;
        out.clear();
        assert!(rx.buffers.as_ref().unwrap().held_bytes <= HELD_BYTES);
    }
    assert!(n - got <= (HELD_BYTES / 1300) as u64);
    assert!(kept(&rx) <= 12_000_000, "{}", kept(&rx));
}

/// Bytes the receiver's buffers hold.
fn kept(rx: &Rx) -> usize {
    let Some(b) = &rx.buffers else { return 0 };
    let ring: usize = b.ring.iter().map(|s| s.symbol.capacity()).sum();
    ring + b.ring.capacity() * std::mem::size_of::<Slot>() + b.held_bytes
}

/// A path that drops datagrams with a message longer than `limit`, and a
/// share `loss` of all: how many of 2000 packets of `len` bytes, one every 10
/// ms, arrive after the first five seconds.
fn over_a_size_limit(limit: usize, loss: f64, len: usize) -> usize {
    let mut p = Pair::new(loss);
    let mut rng = StdRng::seed_from_u64(limit as u64);
    let mut got = Vec::new();
    for i in 0..2500u32 {
        p.now += ms(10);
        let mut sent = p.send(tcp_packet(1, len, i, 0));
        // and an acknowledgement, which is short
        sent.extend(p.send(tcp_packet(2, 40, i, 0)));
        for d in &sent {
            if d.1.encode().unwrap().len() <= limit && !rng.gen_bool(loss) {
                p.arrive(d, &mut got);
            }
        }
        if let Some(r) = p.report(&mut got) {
            p.tx.on_report(p.now, S, &r);
        }
        p.tx.poll(p.now);
    }
    got.iter()
        .filter(|g| g.len() == len && seq_of(g) >= 500)
        .count()
}

/// A full packet is 1301 bytes of message as `Ip`: the paths that only just
/// carry that, or a few bytes more, must not lose what is longer for good.
#[test]
fn a_path_that_only_just_carries_full_packets_still_carries_them() {
    for limit in 1301..=1305 {
        for len in [1255, 1300] {
            for loss in [0.0, 0.02] {
                let got = over_a_size_limit(limit, loss, len);
                // (without repairing 98 % would arrive at 2 % loss)
                assert!(
                    got >= 1800,
                    "limit {limit}, {len} bytes, loss {loss}: {got} of 2000"
                );
            }
        }
    }
}

/// What a repair costs at either end, and what a peer's buffers take.
///
/// `cargo test --release --lib repair::tests::cost -- --ignored --nocapture`
#[test]
#[ignore = "a measurement; wants a release build"]
fn cost() {
    use super::solver::{Solver, MAX_ROW_OPS};
    let mut p = Pair::new(0.0);
    for i in 0..4096 {
        p.send(tcp_packet(1, 1300, i, 0));
    }
    let last: Vec<u64> = (p.counter - 240..p.counter).collect();
    let time = |rounds: u32, f: &mut dyn FnMut()| {
        let start = Instant::now();
        (0..rounds).for_each(|_| f());
        start.elapsed() / rounds
    };
    let encode = time(2000, &mut || {
        std::hint::black_box(p.tx.encode(&last));
    });
    crate::outln!("a repair over 240 packets is made in {encode:?}");

    // the receiver: a repair over 240 of which one is lost
    let mut p = Pair::new(0.0);
    let sent: Vec<Datagram> = (0..240)
        .flat_map(|i| p.send(tcp_packet(1, 1300, i, 0)))
        .collect();
    p.tx.pending.push_back((0..240).collect());
    let repair = p.repairs().remove(0);
    let mut spent = Duration::ZERO;
    for _ in 0..500 {
        let mut rx = Rx::new();
        let mut out = Vec::new();
        for d in sent.iter().filter(|d| d.0 != 100) {
            rx.receive(p.now, S, d.0, d.1.clone(), &mut out);
        }
        let msg = repair.1.clone();
        let start = Instant::now();
        rx.receive(p.now, S, repair.0, msg, &mut out);
        spent += start.elapsed();
        assert_eq!(rx.stats().restored, 1);
    }
    crate::outln!("restoring one of 240 takes {:?}", spent / 500);

    // the solver at its limit: all rows but one there, each to be
    // updated, and as many known symbols as the budget then allows. A
    // chain of pairs leaves every row naming the newest unknown.
    let symbol = vec![0x5au8; MAX_SYMBOL];
    let rows = 255;
    let known = vec![(&symbol[..], 0xffu8); MAX_ROW_OPS - rows];
    let mut spent = Duration::ZERO;
    for _ in 0..100 {
        let mut s = Solver::default();
        for i in 0..rows as u64 {
            s.equation(&[(i, 1), (i + 1, 2)], &[], symbol.clone());
        }
        assert_eq!(s.size(), (rows + 1, rows));
        let data = symbol.clone();
        let start = Instant::now();
        let solved = s.equation(&[(rows as u64, 1)], &known, data);
        spent += start.elapsed();
        assert_eq!(solved.len(), rows + 1);
    }
    crate::outln!(
        "a repair at the limit of {MAX_ROW_OPS} row operations takes {:?}",
        spent / 100
    );

    // memory, full buffers
    let mut p = Pair::new(0.0);
    let mut out = Vec::new();
    for i in 0..5000 {
        for d in p.send(tcp_packet(1, 1300, i, 0)) {
            if i != 1000 {
                p.arrive(&d, &mut out);
            }
        }
    }
    let ring = p.tx.ring.as_ref().unwrap();
    let tx: usize = ring.iter().flatten().map(|s| s.symbol.capacity()).sum();
    let tx = tx + ring.len() * std::mem::size_of::<Option<Sent>>();
    crate::outln!(
        "memory per peer, full-size packets: sender {} kB, receiver {} kB (with {} held), \
         at rest {} B + {} B; the solver's rows at most 420 kB, held packets 4 MB",
        tx / 1000,
        kept(&p.rx) / 1000,
        p.rx.buffers.as_ref().map_or(0, |b| b.held_bytes),
        std::mem::size_of::<Tx>(),
        std::mem::size_of::<Rx>(),
    );
}
