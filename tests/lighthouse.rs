//! The lighthouse seen from a hand-driven client: introductions, relaying,
//! handshake limits, revocation.

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use common::*;
use meshd::ca;
use meshd::cert::{Cert, Crl, Kind};
use meshd::hs::LH_HALF_OPEN_PER_SOURCE;
use meshd::limiter::Limit;
use meshd::obfs::{PacketKind, PadPolicy};
use meshd::pad::PadData;
use meshd::session::{generate_static_keypair, Initiator};
use meshd::wire::{Message, Packet, MAX_ENDPOINTS};

const SHORT: Duration = Duration::from_millis(400);

struct Setup {
    tmp: TempDir,
    ca_dir: std::path::PathBuf,
    ca_pub: [u8; 32],
    secret: [u8; 32],
    lh: meshd::lighthouse::LighthouseHandle,
}

fn setup() -> Setup {
    setup_with(true)
}

fn setup_with(allow_loopback: bool) -> Setup {
    setup_full(allow_loopback, None, fast_lh_timing())
}

/// A lighthouse running with `--pad-data pad`.
fn setup_padded(pad: PadData) -> Setup {
    setup_full(true, Some(pad), fast_lh_timing())
}

fn setup_full(
    allow_loopback: bool,
    pad: Option<PadData>,
    timing: meshd::lighthouse::Timing,
) -> Setup {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse_padded(&ca_dir, 0, timing, allow_loopback, pad);
    Setup {
        tmp,
        ca_dir,
        ca_pub,
        secret,
        lh,
    }
}

impl Setup {
    /// Issue a certificate and connect a raw client; consumes the
    /// lighthouse's confirming PING.
    fn client(&self, name: &str) -> (Raw, Cert) {
        let (cert, key) = issue(&self.ca_dir, name, &[], false);
        let mut raw = Raw::connect(
            self.lh.local_addr(),
            &self.secret,
            &cert,
            &key,
            &self.ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake with the lighthouse");
        assert!(
            matches!(raw.recv(WAIT), Some(Message::Ping(_))),
            "session confirmation"
        );
        (raw, cert)
    }
}

fn eps(list: &[&str]) -> Vec<SocketAddrV4> {
    list.iter().map(|s| s.parse().unwrap()).collect()
}

#[test]
fn register_is_answered_with_peers_and_a_pong_and_ping_with_pong() {
    let s = setup();
    let (mut x, cx) = s.client("x");
    let (mut y, cy) = s.client("y");

    // the PONG echoes the PING's nonce
    x.send(&Message::Ping(0x0123_4567_89AB_CDEF));
    assert_eq!(x.recv(WAIT), Some(Message::Pong(0x0123_4567_89AB_CDEF)));
    x.send(&Message::Ping(0));
    assert_eq!(x.recv(WAIT), Some(Message::Pong(0)));

    x.send(&Message::Register {
        epoch: 1,
        endpoints: eps(&[
            "192.168.1.5:4000",
            "0.0.0.0:7",
            "10.0.0.1:0",
            "192.168.1.5:4000",
        ]),
    });
    let replies = x.recv_all(SHORT);
    // one PEER per other node, the mesh-wide pad_data (off here), then the
    // PONG; no CRL yet
    assert_eq!(replies.len(), 3, "{replies:?}");
    match &replies[0] {
        Message::Peer { cert, endpoints } => {
            assert_eq!(Cert::decode(cert).unwrap(), cy);
            // observed address first
            assert_eq!(endpoints.first().unwrap().ip(), &Ipv4Addr::LOCALHOST);
        }
        m => panic!("expected PEER, got {m:?}"),
    }
    assert_eq!(replies[1], Message::PadData(meshd::pad::PadData::Off));
    // the PONG that ends a REGISTER reply answers no PING: nonce 0
    assert_eq!(replies[2], Message::Pong(0));

    // Y hears about X right away when X registers, and again in its own reply
    let pushed = y.recv_all(SHORT);
    let first = pushed
        .iter()
        .find_map(|m| match m {
            Message::Peer { cert, endpoints } => {
                Some((Cert::decode(cert).unwrap(), endpoints.clone()))
            }
            _ => None,
        })
        .expect("Y is told about X");
    assert_eq!(first.0, cx);
    assert_eq!(
        first.1.len(),
        2,
        "observed + the one sane reported endpoint: {:?}",
        first.1
    );
    assert_eq!(first.1[0].port(), x.sock.local_addr().unwrap().port());
    assert_eq!(
        first.1[1],
        "192.168.1.5:4000".parse::<SocketAddrV4>().unwrap()
    );

    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let reply = y.recv_all(SHORT);
    assert!(reply
        .iter()
        .any(|m| matches!(m, Message::Peer { cert, .. } if Cert::decode(cert).unwrap() == cx)));
    assert_eq!(reply.last(), Some(&Message::Pong(0)));
    assert_eq!(s.lh.stats().registers, 2);
}

/// B2: the endpoints the lighthouse passes on are filtered with the
/// production rules; only the test switch lets loopback through.
#[test]
fn register_endpoints_are_filtered_before_they_are_passed_on() {
    let s = setup_with(false);
    let (mut x, _) = s.client("x");
    let (mut y, _) = s.client("y");
    let (mut z, _) = s.client("z");
    let z_ip = z_cert_ip(&s);
    let hostile = [
        "127.0.0.1:9",        // loopback
        "127.7.7.7:9",        // all of 127/8
        "169.254.169.254:80", // link-local (cloud metadata)
        "0.0.0.0:7",          // unspecified
        "0.9.9.9:7",          // 0/8
        "224.0.0.251:5353",   // multicast
        "240.1.2.3:7",        // 240/4
        "255.255.255.255:7",  // broadcast
        "10.77.0.7:7",        // inside the mesh network
        "198.51.100.4:0",     // port 0
    ];
    let mut list = eps(&hostile);
    list.push(SocketAddrV4::new(z_ip, 4000)); // another mesh address
    list.push("198.51.100.77:4000".parse().unwrap());
    x.send(&Message::Register {
        epoch: 1,
        endpoints: list,
    });
    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    z.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let told: Vec<Vec<SocketAddrV4>> = y
        .recv_all(SHORT)
        .into_iter()
        .chain(z.recv_all(SHORT))
        .filter_map(|m| match m {
            Message::Peer { cert, endpoints } => {
                (Cert::decode(&cert).unwrap().name == "x").then_some(endpoints)
            }
            _ => None,
        })
        .collect();
    assert!(!told.is_empty(), "x was introduced");
    for eps in told {
        assert_eq!(
            eps,
            self::eps(&["198.51.100.77:4000"]),
            "observed 127.0.0.1 is refused too, and only the public endpoint stays"
        );
    }
}

fn z_cert_ip(s: &Setup) -> Ipv4Addr {
    let issued = ca::list_issued(&s.ca_dir).unwrap();
    issued.iter().find(|c| c.name == "z").unwrap().ip
}

#[test]
fn register_lists_stay_within_the_wire_limit() {
    let s = setup();
    let (mut x, _) = s.client("x");
    let (mut y, _) = s.client("y");
    let many: Vec<SocketAddrV4> = (1..=MAX_ENDPOINTS as u16)
        .map(|i| SocketAddrV4::new(Ipv4Addr::new(10, 9, 9, 9), 1000 + i))
        .collect();
    x.send(&Message::Register {
        epoch: 1,
        endpoints: many,
    });
    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let msgs = y.recv_all(SHORT);
    let n = msgs
        .iter()
        .filter_map(|m| match m {
            Message::Peer { endpoints, .. } => Some(endpoints.len()),
            _ => None,
        })
        .max()
        .expect("PEER for x");
    assert_eq!(n, MAX_ENDPOINTS);
}

#[test]
fn relay_names_the_authenticated_sender_never_the_payload() {
    let s = setup();
    let (mut x, cx) = s.client("x");
    let (mut y, cy) = s.client("y");
    let (mut z, _cz) = s.client("z");

    // an inner packet that lies about who it is from changes nothing
    let mut inner = vec![0x04u8];
    inner.extend_from_slice(&cy.ip.octets());
    inner.extend_from_slice(&[7; 30]);
    x.send(&Message::Relay {
        ip: cy.ip,
        inner: inner.clone(),
        pad: 0,
    });
    let got = loop {
        match y.recv(WAIT).expect("relayed message") {
            Message::Relay { ip, inner, .. } => break (ip, inner),
            _ => continue, // PEER pushes
        }
    };
    assert_eq!(
        got.0, cx.ip,
        "source is X's address, filled in by the lighthouse"
    );
    assert_eq!(got.1, inner);

    // and the other direction names Y
    y.send(&Message::Relay {
        ip: cx.ip,
        inner: vec![0x01, 1, 2, 3],
        pad: 0,
    });
    let got = loop {
        match x.recv(WAIT).expect("relayed message") {
            Message::Relay { ip, inner, .. } => break (ip, inner),
            _ => continue,
        }
    };
    assert_eq!(got, (cy.ip, vec![0x01, 1, 2, 3]));
    wait_until("counters", WAIT, || {
        let st = s.lh.stats();
        st.relayed == 2 && st.relayed_data == 1 && st.relayed_handshake == 1
    });

    // Z hears none of it
    assert!(z
        .recv_all(SHORT)
        .iter()
        .all(|m| !matches!(m, Message::Relay { .. })));
}

#[test]
fn relay_caps_size_and_refuses_unknown_or_self_destinations() {
    let s = setup();
    let (mut x, cx) = s.client("x");
    let (mut y, cy) = s.client("y");
    y.recv_all(SHORT); // clear pushes

    // The cap is what still fits one 1472-byte datagram once the relayed
    // packet is wrapped in RELAY, sealed and obfuscated (both legs).
    let cap = meshd::lighthouse::MAX_RELAY_INNER;
    assert_eq!(cap, 1398);
    x.send(&Message::Relay {
        ip: cy.ip,
        inner: vec![0x04; cap],
        pad: 0,
    });
    match y.recv(WAIT) {
        Some(Message::Relay { inner, .. }) => assert_eq!(inner.len(), cap),
        m => panic!("{cap} bytes must pass: {m:?}"),
    }
    let dropped = s.lh.stats().relay_dropped;
    // one byte more cannot even be put on the wire: it would not fit a
    // datagram once wrapped (the engine never produces one either)
    let (counter, ciphertext) = x
        .sess
        .seal(
            &Message::Relay {
                ip: cy.ip,
                inner: vec![0x04; cap + 1],
                pad: 0,
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let too_big = Packet::Data {
        receiver_idx: x.remote_idx,
        counter,
        ciphertext,
    }
    .encode()
    .unwrap();
    assert!(seal_as(&x.obfs, PacketKind::Data, &too_big).is_none());
    x.send(&Message::Relay {
        ip: Ipv4Addr::new(10, 77, 0, 200), // nobody
        inner: vec![0x04; 40],
        pad: 0,
    });
    x.send(&Message::Relay {
        ip: cx.ip, // itself
        inner: vec![0x04; 40],
        pad: 0,
    });
    wait_until("two drops", WAIT, || {
        s.lh.stats().relay_dropped == dropped + 2
    });
    assert!(y.recv_all(SHORT).is_empty());
    assert!(x.recv_all(Duration::from_millis(100)).is_empty());
}

#[test]
fn duplicate_hs1_gets_the_identical_hs2_and_one_source_cannot_fill_the_half_open_table() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let mut t = fast_lh_timing();
    t.handshake_per_ip = Limit {
        burst: 1e9,
        per_sec: 1e9,
    };
    let lh = start_lighthouse(&ca_dir, 0, t);

    let sock = Wire::bind(&secret);
    sock.sock
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let kp = generate_static_keypair().unwrap();
    let hs1 = |idx: u32| -> Vec<u8> {
        let mut i = Initiator::new(&kp.private, vec![1]).unwrap();
        Packet::Hs1 {
            init_idx: idx,
            msg: i.write_msg1().unwrap(),
        }
        .encode()
        .unwrap()
    };
    let recv_hs2 = |sock: &Wire| -> Option<Vec<u8>> {
        let (pkt, _) = sock.recv()?;
        assert_eq!(pkt[0], 0x02);
        Some(pkt)
    };

    let first = hs1(1);
    sock.send_to(&first, lh.local_addr());
    let a = recv_hs2(&sock).expect("HS2");
    sock.send_to(&first, lh.local_addr());
    let b = recv_hs2(&sock).expect("HS2 again");
    assert_eq!(a, b, "a repeated HS1 is answered identically");
    // same index, different message: a different handshake
    sock.send_to(&hs1(1), lh.local_addr());
    assert_ne!(recv_hs2(&sock).unwrap(), a);

    // flood: one source address holds at most its share of the half-open
    // table (two entries are taken already; the table as a whole is capped
    // at 256, see the `hs` unit tests). Sent in small batches so the
    // kernel's receive buffers cannot be the limit.
    let mut answered = 0;
    let all: Vec<u32> = (100..400).collect();
    for chunk in all.chunks(20) {
        for i in chunk {
            sock.send_to(&hs1(*i), lh.local_addr());
        }
        while recv_hs2(&sock).is_some() {
            answered += 1;
        }
    }
    assert_eq!(
        answered,
        LH_HALF_OPEN_PER_SOURCE - 2,
        "a source may hold {LH_HALF_OPEN_PER_SOURCE} half-open handshakes"
    );

    // a source at its share is refused even a brand-new handshake
    sock.send_to(&hs1(9000), lh.local_addr());
    assert!(recv_hs2(&sock).is_none());
}

#[test]
fn half_open_handshakes_expire() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let mut t = fast_lh_timing();
    t.half_open_expiry = Duration::from_millis(300);
    let lh = start_lighthouse(&ca_dir, 0, t);
    let sock = Wire::bind(&secret);
    sock.sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let kp = generate_static_keypair().unwrap();
    let mut init = Initiator::new(&kp.private, vec![1]).unwrap();
    let hs1 = Packet::Hs1 {
        init_idx: 1,
        msg: init.write_msg1().unwrap(),
    }
    .encode()
    .unwrap();
    let ask = |sock: &Wire| {
        sock.send_to(&hs1, lh.local_addr());
        sock.recv().unwrap().0
    };
    let first = ask(&sock);
    assert_eq!(ask(&sock), first, "cached while half open");
    std::thread::sleep(Duration::from_millis(500));
    assert_ne!(
        ask(&sock),
        first,
        "after expiry the same HS1 starts a fresh handshake"
    );
}

#[test]
fn handshake_rate_limit_applies_per_source() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let mut t = fast_lh_timing();
    t.handshake_per_ip = Limit {
        burst: 5.0,
        per_sec: 0.01,
    };
    let lh = start_lighthouse(&ca_dir, 0, t);
    let sock = Wire::bind(&secret);
    let kp = generate_static_keypair().unwrap();
    for i in 1..=40u32 {
        let mut init = Initiator::new(&kp.private, vec![1]).unwrap();
        let m = Packet::Hs1 {
            init_idx: i,
            msg: init.write_msg1().unwrap(),
        };
        sock.send_to(&m.encode().unwrap(), lh.local_addr());
    }
    wait_until("limiter to engage", WAIT, || {
        lh.stats().handshakes_limited >= 30
    });
}

#[test]
fn revoked_certificate_is_refused_at_handshake() {
    let s = setup();
    let (cert, key) = issue(&s.ca_dir, "r", &[], false);
    ca::revoke(&s.ca_dir, "r").unwrap();
    wait_until("lighthouse to load the list", WAIT, || {
        s.lh.stats().crl_reloads == 1
    });
    let mut raw = Raw::connect(
        s.lh.local_addr(),
        &s.secret,
        &cert,
        &key,
        &s.ca_pub,
        Kind::Lighthouse,
    )
    .expect("HS1 is answered; the certificate is only seen in HS3");
    raw.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    assert!(raw.recv(SHORT).is_none());
    wait_until("refusal counted", WAIT, || {
        s.lh.stats().handshakes_rejected == 1
    });
    assert_eq!(s.lh.stats().nodes_online, 0);
}

/// Replace the CA directory's CRL file the way an attacker with write access
/// would: a new file, renamed over the old one.
fn replace_crl_file(dir: &std::path::Path, bytes: &[u8]) {
    let tmp = dir.join("crl.attacker");
    std::fs::write(&tmp, bytes).unwrap();
    std::fs::rename(&tmp, dir.join("crl")).unwrap();
}

/// Give the lighthouse several CRL check intervals to look at the file.
fn let_the_lighthouse_look() {
    std::thread::sleep(fast_lh_timing().crl_check * 6);
}

fn refused_at_handshake(s: &Setup, cert: &Cert, key: &[u8; 32], before: u64) {
    let mut raw = Raw::connect(
        s.lh.local_addr(),
        &s.secret,
        cert,
        key,
        &s.ca_pub,
        Kind::Lighthouse,
    )
    .expect("HS1 is answered; the certificate is only seen in HS3");
    raw.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    assert!(raw.recv(SHORT).is_none(), "a revoked node got an answer");
    wait_until("refusal counted", WAIT, || {
        s.lh.stats().handshakes_rejected > before
    });
}

#[test]
fn an_older_crl_file_does_not_bring_a_revoked_node_back() {
    let s = setup();
    let (cert_r, key_r) = issue(&s.ca_dir, "r", &[], false);
    let (cert_q, key_q) = issue(&s.ca_dir, "q", &[], false);
    let v1 = {
        ca::revoke(&s.ca_dir, "r").unwrap();
        std::fs::read(s.ca_dir.join("crl")).unwrap()
    };
    wait_until("v1", WAIT, || s.lh.stats().crl_reloads == 1);
    ca::revoke(&s.ca_dir, "q").unwrap();
    wait_until("v2", WAIT, || s.lh.stats().crl_reloads == 2);

    // roll the file back to the older, validly signed list (which does not
    // contain q)
    replace_crl_file(&s.ca_dir, &v1);
    let_the_lighthouse_look();
    assert_eq!(s.lh.stats().crl_reloads, 2, "the older list was not taken");
    let before = s.lh.stats().handshakes_rejected;
    refused_at_handshake(&s, &cert_q, &key_q, before);
    let before = s.lh.stats().handshakes_rejected;
    refused_at_handshake(&s, &cert_r, &key_r, before);
}

#[test]
fn a_crl_file_that_is_not_signed_by_the_ca_is_ignored() {
    let s = setup();
    let (cert_r, key_r) = issue(&s.ca_dir, "r", &[], false);
    let (cert_ok, key_ok) = issue(&s.ca_dir, "ok", &[], false);
    let crl = ca::revoke(&s.ca_dir, "r").unwrap();
    wait_until("v1", WAIT, || s.lh.stats().crl_reloads == 1);
    let good = std::fs::read(s.ca_dir.join("crl")).unwrap();

    // 1. a much newer list signed by some other key, emptying the revocations
    let rogue = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
    let mut forged = Crl::new(crl.version + 50, vec![]);
    forged.sign(&rogue).unwrap();
    replace_crl_file(&s.ca_dir, &forged.encode().unwrap());
    let_the_lighthouse_look();
    assert_eq!(s.lh.stats().crl_reloads, 1);
    let before = s.lh.stats().handshakes_rejected;
    refused_at_handshake(&s, &cert_r, &key_r, before);

    // 2. the genuine list with its version bumped (signature no longer fits)
    let mut bumped = good.clone();
    bumped[7] = bumped[7].wrapping_add(10);
    replace_crl_file(&s.ca_dir, &bumped);
    let_the_lighthouse_look();
    assert_eq!(s.lh.stats().crl_reloads, 1);

    // 3. garbage
    replace_crl_file(&s.ca_dir, b"not a crl");
    let_the_lighthouse_look();
    assert_eq!(s.lh.stats().crl_reloads, 1);
    let before = s.lh.stats().handshakes_rejected;
    refused_at_handshake(&s, &cert_r, &key_r, before);

    // an innocent node is still served throughout
    let mut raw = Raw::connect(
        s.lh.local_addr(),
        &s.secret,
        &cert_ok,
        &key_ok,
        &s.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    raw.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    assert!(raw.recv(WAIT).is_some());
}

#[test]
fn revoking_pushes_the_list_and_drops_the_node() {
    let s = setup();
    let (mut x, _cx) = s.client("x");
    let (mut y, cy) = s.client("y");
    x.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    x.recv_all(SHORT);
    y.recv_all(SHORT);
    assert_eq!(s.lh.stats().nodes_online, 2);

    let crl = ca::revoke(&s.ca_dir, "y").unwrap();
    // X receives the new list without asking
    let got = loop {
        match x.recv(WAIT).expect("CRL push") {
            Message::Crl(b) => break b,
            _ => continue,
        }
    };
    let decoded = Crl::decode(&got).unwrap();
    decoded.verify(&s.ca_pub).unwrap();
    assert_eq!(decoded, crl);
    assert!(decoded.contains(cy.serial));
    wait_until("Y to be dropped", WAIT, || s.lh.stats().nodes_online == 1);

    // Y's session is gone: it gets no reply any more
    y.send(&Message::Ping(1));
    assert!(y.recv(SHORT).is_none());
    // X's next REGISTER carries the list again and no PEER for Y
    x.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let msgs = x.recv_all(SHORT);
    assert!(
        msgs.iter().any(|m| matches!(m, Message::Crl(_))),
        "{msgs:?}"
    );
    assert!(
        !msgs.iter().any(|m| matches!(m, Message::Peer { .. })),
        "{msgs:?}"
    );
}

#[test]
fn lighthouse_ignores_garbage_and_unknown_sessions() {
    let s = setup();
    let (mut x, _) = s.client("x");
    // wrapped properly in the obfuscation layer, but garbage inside (what a
    // mesh member, or a leaked join string, could send); unwrapped garbage
    // is tests/obfs.rs's business
    let sock = Wire::bind(&s.secret);
    sock.sock
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    for pkt in [
        vec![],
        vec![0x04],
        vec![0xff; 100],
        Packet::Data {
            receiver_idx: 12345,
            counter: 0,
            ciphertext: vec![0; 32],
        }
        .encode()
        .unwrap(),
        Packet::Hs3 {
            resp_idx: 777,
            msg: vec![1; 90],
        }
        .encode()
        .unwrap(),
        Packet::Hs2 {
            resp_idx: 1,
            init_idx: 2,
            msg: vec![1; 90],
        }
        .encode()
        .unwrap(),
        Packet::EnrollIssued { cert: vec![1; 10] }.encode().unwrap(),
    ] {
        // an empty packet cannot be wrapped at all
        if let Some(d) = seal_as(&sock.obfs, kind_of(&pkt), &pkt) {
            send_to(&sock.sock, &d, s.lh.local_addr());
        }
    }
    assert!(sock.recv().is_none(), "no reply to garbage");
    // a session replays nothing: re-sending a captured packet is dropped
    x.send(&Message::Ping(11));
    assert_eq!(x.recv(WAIT), Some(Message::Pong(11)));
    let (counter, ct) = x.sess.seal(&Message::Ping(12).encode().unwrap()).unwrap();
    let wire = Packet::Data {
        receiver_idx: x.remote_idx,
        counter,
        ciphertext: ct,
    }
    .encode()
    .unwrap();
    x.send_packet(&wire);
    assert_eq!(x.recv(WAIT), Some(Message::Pong(12)));
    x.send_packet(&wire);
    assert!(x.recv(SHORT).is_none(), "replayed packet must be ignored");
    let _ = &s.tmp;
}

/// A revocation list too long for one datagram is not sent, and the
/// lighthouse says so in its counters instead of dropping it silently.
#[test]
fn a_crl_too_long_for_one_datagram_is_counted_not_lost_silently() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let n = meshd::cert::MAX_CRL_SERIALS as u64 + 30;
    let mut crl = Crl::new(1, (1..=n).collect());
    crl.sign(&ca::load_ca_key(&ca_dir).unwrap()).unwrap();
    std::fs::write(ca_dir.join("crl"), crl.encode().unwrap()).unwrap();
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let (cert, key) = issue(&ca_dir, "x", &[], false);
    let mut x = Raw::connect(
        lh.local_addr(),
        &secret,
        &cert,
        &key,
        &ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    x.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let msgs = x.recv_all(Duration::from_millis(400));
    assert!(msgs.iter().any(|m| matches!(m, Message::Pong(0))));
    assert!(
        !msgs.iter().any(|m| matches!(m, Message::Crl(_))),
        "an over-long CRL cannot be delivered"
    );
    assert!(lh.stats().oversize >= 1, "{:?}", lh.stats());
}

/// `pad_data` of the lighthouse: from `mesh.toml`, overridden by the flag
/// (`0` included), refused when it is not a setting.
#[test]
fn lighthouse_pad_data_comes_from_mesh_toml_and_the_flag_wins() {
    use meshd::pad::PadData;
    let tmp = TempDir::new();
    let dir = tmp.join("lh");
    ca::init_with(
        &dir,
        "10.77.0.0/24",
        "127.0.0.1:1",
        Some(PadData::Bucket(64)),
    )
    .unwrap();
    let start = |flag: Option<PadData>| {
        let mut o =
            meshd::lighthouse::LighthouseOpts::new(dir.clone(), "127.0.0.1:0".parse().unwrap());
        o.timing = fast_lh_timing();
        o.pad_data = flag;
        meshd::lighthouse::start(o)
    };
    assert_eq!(start(None).unwrap().pad_data(), PadData::Bucket(64));
    assert_eq!(start(Some(PadData::Mtu)).unwrap().pad_data(), PadData::Mtu);
    assert_eq!(
        start(Some(PadData::Off)).unwrap().pad_data(),
        PadData::Off,
        "--pad-data 0 turns the file's setting off"
    );
    // a mesh.toml with something that is not a setting: the lighthouse does
    // not start (it would otherwise run unpadded without saying so)
    let toml = std::fs::read_to_string(dir.join("mesh.toml")).unwrap();
    for bad in ["pad_data = 1", "pad_data = 5000", "pad_data = \"big\""] {
        let text = toml
            .lines()
            .filter(|l| !l.starts_with("pad_data"))
            .chain([bad])
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(dir.join("mesh.toml"), text).unwrap();
        let e = start(None).err().expect("must not start").to_string();
        assert!(
            e.contains("mesh.toml") && e.contains("pad_data"),
            "{bad}: {e}"
        );
    }
}

/// A RELAY whose padding field is wrong (longer than the message, not zero,
/// nothing left for the packet) is dropped without a word and without
/// harm: nothing is relayed, the session still works, and the one with the
/// right padding goes through, the padding repeated on the second leg.
#[test]
fn a_relay_with_malformed_padding_is_dropped_and_a_good_one_is_relayed_with_its_padding() {
    let s = setup();
    let (mut x, _cx) = s.client("x");
    let (mut y, cy) = s.client("y");
    y.recv_all(SHORT);
    x.recv_all(SHORT);
    let send_plain = |x: &mut Raw, plain: &[u8]| {
        let (counter, ct) = x.sess.seal(plain).unwrap();
        let wire = Packet::Data {
            receiver_idx: x.remote_idx,
            counter,
            ciphertext: ct,
        }
        .encode()
        .unwrap();
        x.send_packet(&wire);
    };
    let header = |pad: u16| {
        let mut b = vec![meshd::wire::MSG_RELAY];
        b.extend_from_slice(&cy.ip.octets());
        b.extend_from_slice(&pad.to_be_bytes());
        b
    };
    let relayed_before = s.lh.stats().relayed;
    for (pad, body) in [
        (9u16, vec![4u8, 1, 2]), // longer than the message
        (2, vec![4, 0, 1]),      // padding that is not zero
        (2, vec![0, 0]),         // no packet left
        (u16::MAX, vec![4; 30]), // absurd
    ] {
        let mut plain = header(pad);
        plain.extend_from_slice(&body);
        send_plain(&mut x, &plain);
    }
    assert!(y.recv(SHORT).is_none(), "nothing may be relayed");
    assert_eq!(s.lh.stats().relayed, relayed_before);
    // the session is fine
    x.send(&Message::Ping(5));
    assert_eq!(x.recv(WAIT), Some(Message::Pong(5)));
    // a good one: 40 bytes of padding on the way in and on the way out
    let inner = vec![0x04u8; 50];
    x.send(&Message::Relay {
        ip: cy.ip,
        inner: inner.clone(),
        pad: 40,
    });
    let before = y.capture.borrow().len();
    match y.recv(WAIT) {
        Some(Message::Relay {
            inner: got, pad, ..
        }) => {
            assert_eq!(got, inner);
            assert_eq!(pad, 40, "the lighthouse repeats the sender's padding");
        }
        m => panic!("{m:?}"),
    }
    let leg = y.capture.borrow()[before..]
        .iter()
        .map(Vec::len)
        .max()
        .unwrap();
    // 38 + 13 + 16 + 7 + 50 + 40 (and only that: the lighthouse is not
    // padding)
    assert_eq!(leg, 38 + 13 + 16 + 7 + 50 + 40);
}

// ---------------------------------------------------------------------------
// A padding lighthouse is not an amplifier
// ---------------------------------------------------------------------------

/// What a hostile mesh member (a certificate and the secret, nothing else)
/// gets out of a lighthouse that pads. Every reply is held to the larger of
/// its natural length and the datagram that caused it.
fn assert_no_bigger_than_the_request(what: &str, trigger: usize, got: &[(usize, usize)]) {
    assert!(!got.is_empty(), "{what}: no reply");
    for &(len, natural) in got {
        assert!(
            len <= natural.max(trigger),
            "{what}: a {trigger}-byte request got a {len}-byte reply (natural length {natural})"
        );
    }
}

/// A small PING gets a PONG no larger than the PING, whatever `pad_data` is
/// (it was 76 bytes in, 1404 out with `mtu`).
#[test]
fn a_small_ping_gets_a_pong_no_larger_than_the_ping() {
    for pad in [PadData::Mtu, PadData::Bucket(256), PadData::Bucket(1472)] {
        let s = setup_padded(pad);
        let (mut x, _cx) = s.client("x");
        x.recv_all(SHORT);
        let sent = x.send_unpadded(&Message::Ping(7));
        let got = x.recv_lengths(SHORT);
        assert_eq!(got.len(), 1, "{pad}: {got:?}");
        assert_no_bigger_than_the_request(&format!("PING, pad_data {pad}"), sent, &got);
    }
}

/// A small REGISTER gets replies (PEER, the default, PONG) and pushes to the
/// others that are not padded past it: 75 bytes in, 3 x 1404 out before.
#[test]
fn a_small_register_gets_replies_not_padded_past_it() {
    for pad in [PadData::Mtu, PadData::Bucket(256)] {
        let s = setup_padded(pad);
        let (mut x, _cx) = s.client("x");
        let (mut y, _cy) = s.client("y");
        x.recv_all(SHORT);
        y.recv_all(SHORT);
        let sent = x.send_unpadded(&Message::Register {
            epoch: 1,
            endpoints: eps(&["198.51.100.7:4000"]),
        });
        let got = x.recv_lengths(SHORT);
        assert!(got.len() >= 3, "PEER, PadData and PONG: {got:?}");
        assert_no_bigger_than_the_request(&format!("REGISTER, pad_data {pad}"), sent, &got);
        // the push to the other node (x's endpoints changed) is held to the
        // REGISTER that caused it as well
        let pushed = y.recv_lengths(SHORT);
        assert_no_bigger_than_the_request(&format!("PEER push, pad_data {pad}"), sent, &pushed);
    }
}

/// Nodes that pad their requests as the mesh default says (which every
/// well-behaved node does) keep getting replies of the same size: the cap
/// is only ever the size of what they sent.
#[test]
fn a_padded_request_gets_a_reply_as_padded() {
    let s = setup_padded(PadData::Mtu);
    let (mut x, _cx) = s.client("x");
    x.recv_all(SHORT);
    let size = meshd::pad::relayed_max();
    let sent = x.send_padded(&Message::Ping(1), PadPolicy::To(size as u16));
    assert_eq!(sent, size);
    let got = x.recv_lengths(SHORT);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, size, "{got:?}");
    let sent = x.send_padded(
        &Message::Register {
            epoch: 1,
            endpoints: eps(&["198.51.100.7:4000"]),
        },
        PadPolicy::To(size as u16),
    );
    assert_eq!(sent, size);
    let got = x.recv_lengths(SHORT);
    assert!(got.len() >= 2, "{got:?}");
    assert!(got.iter().all(|&(l, _)| l == size), "{got:?}");

    let s = setup_padded(PadData::Bucket(256));
    let (mut x, _cx) = s.client("x");
    x.recv_all(SHORT);
    x.send_padded(&Message::Ping(1), PadPolicy::Bucket(256));
    let got = x.recv_lengths(SHORT);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0 % 256, 0, "{got:?}");
}

/// A flood of tiny relayed DATA packets cannot be turned into a flood of
/// full-size ones: the padding the lighthouse adds of its own comes out of a
/// per-sender budget (256 KiB burst, 64 KiB/s), and once it is used up the
/// packets are relayed as their sender sent them, none dropped.
#[test]
fn a_flood_of_tiny_relays_gets_padding_only_from_the_budget() {
    let s = setup_padded(PadData::Mtu);
    let (mut x, _cx) = s.client("x");
    let (mut y, cy) = s.client("y");
    x.recv_all(SHORT);
    y.recv_all(SHORT);
    let timing = meshd::lighthouse::Timing::default();
    let (burst, rate) = (
        timing.relay_pad_budget.burst,
        timing.relay_pad_budget.per_sec,
    );
    const N: usize = 600;
    let t0 = std::time::Instant::now();
    let (mut received, mut added, mut full) = (0usize, 0usize, 0usize);
    for chunk in 0..N / 50 {
        for i in 0..50 {
            // the smallest DATA packet there is: a datagram of 75 bytes
            x.send_unpadded(&Message::Relay {
                ip: cy.ip,
                inner: vec![0x04],
                pad: 0,
            });
            let _ = (chunk, i);
        }
        for (len, natural) in y.recv_lengths(Duration::from_millis(100)) {
            received += 1;
            added += len - natural;
            full += usize::from(len > 1000);
        }
    }
    // a stall longer than the reader's wait: the rest is still to come
    let end = std::time::Instant::now() + Duration::from_secs(5);
    while received < N && std::time::Instant::now() < end {
        for (len, natural) in y.recv_lengths(Duration::from_millis(100)) {
            received += 1;
            added += len - natural;
            full += usize::from(len > 1000);
        }
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let st = s.lh.stats();
    println!(
        "{N} tiny relays in {elapsed:.1} s: {added} bytes of lighthouse padding, \
         {full} datagrams over 1000 bytes, {} without it",
        st.pad_budget_exhausted
    );
    assert_eq!(
        st.relayed_data as usize, N,
        "none dropped by the lighthouse"
    );
    assert_eq!(received, N, "all of them were delivered");
    assert!(
        added as f64 <= burst + rate * elapsed + 1500.0,
        "{added} bytes of padding added in {elapsed:.1} s (budget {burst} + {rate}/s)"
    );
    assert!(
        added as f64 >= burst * 0.7,
        "the budget was used at all: {added}"
    );
    assert!(st.pad_budget_exhausted > 0, "{st:?}");
    assert!(full < N, "not every packet was padded to full size");
}

/// Relays are charged to the node that sent them: one node using up its
/// budget leaves another node's untouched.
#[test]
fn the_padding_budget_is_per_sending_node() {
    let s = setup_padded(PadData::Mtu);
    let (mut x, _cx) = s.client("x");
    let (mut y, cy) = s.client("y");
    let (mut z, cz) = s.client("z");
    for r in [&mut x, &mut y, &mut z] {
        r.recv_all(SHORT);
    }
    for _ in 0..8 {
        for _ in 0..50 {
            x.send_unpadded(&Message::Relay {
                ip: cy.ip,
                inner: vec![0x04],
                pad: 0,
            });
        }
        y.recv_lengths(Duration::from_millis(100));
    }
    assert!(
        s.lh.stats().pad_budget_exhausted > 0,
        "x used its budget up"
    );
    // z, never heard from, still gets its packet padded in full
    z.send_unpadded(&Message::Relay {
        ip: cy.ip,
        inner: vec![0x04],
        pad: 0,
    });
    let got = y.recv_lengths(SHORT);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].0, meshd::pad::relayed_max(), "{got:?}");
    let _ = cz;
}

/// A second process with the same identity (`meshd rekey` next to the
/// daemon, a daemon that was restarted) completes a handshake after the
/// first one and then goes away or stays quiet. What the lighthouse sends
/// the node afterwards must go to the session that is still in use, not to
/// the newest handshake: found in a netns run where a node never heard a
/// relayed HS2 after three `meshd rekey` runs on its identity.
#[test]
fn relayed_packets_follow_the_session_the_node_is_still_using() {
    let s = setup();
    let (cert, key) = issue(&s.ca_dir, "x", &[], false);
    let connect = |s: &Setup| {
        let mut raw = Raw::connect(
            s.lh.local_addr(),
            &s.secret,
            &cert,
            &key,
            &s.ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake with the lighthouse");
        assert!(matches!(raw.recv(WAIT), Some(Message::Ping(_))));
        raw
    };
    let mut daemon = connect(&s);
    let (mut y, _cy) = s.client("y");
    // a second process with the same identity, newer than the daemon's session
    let mut other = connect(&s);

    // the daemon speaks (as it does every few seconds): from then on the
    // lighthouse talks to it
    daemon.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let _ = daemon.recv_all(SHORT);
    for round in 0..5u8 {
        y.send(&Message::Relay {
            ip: cert.ip,
            inner: vec![0x01, round, 2, 3],
            pad: 0,
        });
        let got = loop {
            match daemon
                .recv(WAIT)
                .expect("relayed packet reaches the daemon")
            {
                Message::Relay { inner, .. } => break inner,
                _ => continue,
            }
        };
        assert_eq!(got, vec![0x01, round, 2, 3]);
    }

    // and when the other one speaks, it gets them (the latest speaker wins)
    other.send(&Message::Ping(1));
    let _ = other.recv_all(SHORT);
    y.send(&Message::Relay {
        ip: cert.ip,
        inner: vec![0x01, 9, 9, 9],
        pad: 0,
    });
    assert!(other
        .recv_all(SHORT)
        .iter()
        .any(|m| matches!(m, Message::Relay { .. })));
}

/// A packet of an older session that arrives a moment after the newer
/// session's own (the network reordered them) does not take the node back to
/// the older one: relayed packets keep going to the session that spoke last
/// *in time*. What it asks to have relayed is relayed all the same. Once the
/// newer one has been quiet for a while, the older speaker wins again (see
/// the test above).
#[test]
fn a_reordered_packet_of_an_old_session_does_not_move_the_node_back() {
    let s = setup();
    let (cert, key) = issue(&s.ca_dir, "x", &[], false);
    let connect = |s: &Setup| {
        let mut raw = Raw::connect(
            s.lh.local_addr(),
            &s.secret,
            &cert,
            &key,
            &s.ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake with the lighthouse");
        assert!(matches!(raw.recv(WAIT), Some(Message::Ping(_))));
        raw
    };
    let mut old = connect(&s);
    let (mut y, cy) = s.client("y");
    let mut new = connect(&s);
    let relayed = |r: &mut Raw| {
        r.recv_all(SHORT)
            .iter()
            .any(|m| matches!(m, Message::Relay { .. }))
    };

    // the newer session speaks, then a straggler of the older one arrives
    new.send(&Message::Ping(1));
    old.send(&Message::Ping(2));
    let _ = new.recv_all(SHORT);
    let _ = old.recv_all(SHORT);
    y.send(&Message::Relay {
        ip: cert.ip,
        inner: vec![0x01, 1, 2, 3],
        pad: 0,
    });
    assert!(relayed(&mut new), "the newer session keeps the node");
    assert!(!relayed(&mut old), "the straggler took the node back");

    // a straggler's own packet for another node still gets there
    new.send(&Message::Ping(4));
    old.send(&Message::Relay {
        ip: cy.ip,
        inner: vec![0x01, 7, 7, 7],
        pad: 0,
    });
    assert!(
        y.recv_all(SHORT)
            .iter()
            .any(|m| matches!(m, Message::Relay { inner, .. } if inner == &[0x01, 7, 7, 7])),
        "the straggler's relayed packet was lost"
    );

    // later, the older one is the one that speaks: it gets them
    std::thread::sleep(Duration::from_millis(600));
    old.send(&Message::Ping(3));
    let _ = old.recv_all(SHORT);
    y.send(&Message::Relay {
        ip: cert.ip,
        inner: vec![0x01, 4, 5, 6],
        pad: 0,
    });
    assert!(relayed(&mut old));
}

/// Short-lived processes with the node's identity (`meshd rekey` next to the
/// daemon, run a few times in a row) each add a session. They must not push
/// the daemon's own session out while it is still in use: the daemon would be
/// deaf until it noticed the silence, 35 s later.
#[test]
fn a_burst_of_handshakes_with_one_identity_does_not_evict_the_session_in_use() {
    let s = setup();
    let (cert, key) = issue(&s.ca_dir, "x", &[], false);
    let connect = || {
        let mut raw = Raw::connect(
            s.lh.local_addr(),
            &s.secret,
            &cert,
            &key,
            &s.ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake with the lighthouse");
        assert!(matches!(raw.recv(WAIT), Some(Message::Ping(_))));
        raw
    };
    // an earlier run of the daemon, killed: it has sent far more than the
    // new one has yet, and its session is still there
    let mut earlier = connect();
    for n in 100..140 {
        earlier.send(&Message::Ping(n));
    }
    let _ = earlier.recv_all(SHORT);
    // the daemon: a few packets, over a while
    let mut daemon = connect();
    daemon.send(&Message::Ping(10));
    std::thread::sleep(Duration::from_millis(500));
    daemon.send(&Message::Ping(11));
    let _ = daemon.recv_all(SHORT);
    // each of the others says something too, as a rekey process does
    let _others: Vec<Raw> = (0..8)
        .map(|_| {
            let mut r = connect();
            r.send(&Message::Ping(1));
            let _ = r.recv(WAIT);
            r
        })
        .collect();
    let _ = daemon.recv_all(SHORT);
    daemon.send(&Message::Ping(2));
    assert!(
        daemon.recv_all(SHORT).contains(&Message::Pong(2)),
        "the daemon's session was dropped"
    );
}

/// A node that was away long enough to be taken for offline is news when it
/// comes back, at the same address too: a computer that started meanwhile has
/// not been told of it.
#[test]
fn a_node_that_returns_to_its_address_is_told_to_the_others() {
    let s = setup_full(
        true,
        None,
        meshd::lighthouse::Timing {
            peer_fresh: Duration::from_millis(500),
            ..fast_lh_timing()
        },
    );
    let (mut x, cx) = s.client("x");
    let (mut y, _) = s.client("y");
    let register = Message::Register {
        epoch: 1,
        endpoints: vec![],
    };
    let of_x =
        |m: &Message| matches!(m, Message::Peer { cert, .. } if Cert::decode(cert).unwrap() == cx);
    x.send(&register);
    y.send(&register);
    assert!(y.recv_all(SHORT).iter().any(of_x));
    // x is silent, y is not
    for nonce in 0..8 {
        y.send(&Message::Ping(nonce));
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(!y.recv_all(Duration::from_millis(100)).iter().any(of_x));
    x.send(&register);
    assert!(y.recv_all(SHORT).iter().any(of_x), "y is not told");
}

// ---- IPv6 -----------------------------------------------------------

fn eps6(list: &[&str]) -> Vec<std::net::SocketAddrV6> {
    list.iter().map(|s| s.parse().unwrap()).collect()
}

/// The next PEER6 about `about`; other messages are passed over.
fn next_peer6(c: &mut Raw, about: Ipv4Addr) -> Vec<std::net::SocketAddrV6> {
    loop {
        match c.recv(WAIT).expect("a PEER6") {
            Message::Peer6 { ip, endpoints } if ip == about => return endpoints,
            _ => {}
        }
    }
}

/// The PONG to `nonce`: everything sent before the PING has been dealt with.
fn settle(c: &mut Raw, nonce: u64) -> Vec<Message> {
    c.send(&Message::Ping(nonce));
    let mut seen = Vec::new();
    loop {
        match c.recv(WAIT).expect("a PONG") {
            Message::Pong(n) if n == nonce => return seen,
            m => seen.push(m),
        }
    }
}

#[test]
fn ipv6_endpoints_go_to_those_who_sent_their_own() {
    let s = setup();
    let (mut x, cx) = s.client("x");
    let (mut y, _) = s.client("y");
    let (mut old, _) = s.client("old");

    // Over IPv4, so that this runs on a machine without IPv6 too.
    x.send(&Message::Register6(eps6(&[
        "[2001:db8::5]:4000",
        "[fd00::5]:4000",
        "[fe80::5]:4000",
        "[::ffff:192.0.2.1]:4000",
        "[ff02::1]:4000",
        "[2001:db8::5]:0",
    ])));
    let want = eps6(&["[2001:db8::5]:4000", "[fd00::5]:4000"]);
    // Y's own comes after that change was pushed: it is told all the same.
    y.recv_all(Duration::from_millis(1500));
    y.send(&Message::Register6(Vec::new()));
    assert_eq!(next_peer6(&mut y, cx.ip), want);

    // a node that never sent one is told nothing new, in replies and pushes
    old.send(&Message::Register {
        epoch: 1,
        endpoints: eps(&["192.168.1.5:4000"]),
    });
    let mut seen = old.recv_all(Duration::from_millis(1500));
    seen.extend(settle(&mut old, 1));
    assert!(seen
        .iter()
        .any(|m| matches!(m, Message::Peer { cert, .. } if Cert::decode(cert).unwrap() == cx)));
    assert!(
        !seen.iter().any(|m| matches!(m, Message::Peer6 { .. })),
        "{seen:?}"
    );

    // and the addresses of one that has none left go too
    x.send(&Message::Register6(Vec::new()));
    loop {
        if next_peer6(&mut y, cx.ip).is_empty() {
            break;
        }
    }
}

#[test]
fn register6_does_not_move_where_a_node_is_answered() {
    let s = setup();
    let (mut x, _) = s.client("x");
    let (mut y, cy) = s.client("y");

    // the same session, from another socket
    let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    other.set_read_timeout(Some(SHORT)).unwrap();
    let own = std::mem::replace(&mut x.sock, other);
    x.send(&Message::Register6(Vec::new()));
    let other = std::mem::replace(&mut x.sock, own);

    y.send(&Message::Register6(eps6(&["[2001:db8::7]:4000"])));
    assert_eq!(next_peer6(&mut x, cy.ip), eps6(&["[2001:db8::7]:4000"]));
    let mut buf = [0u8; 2048];
    assert!(other.recv_from(&mut buf).is_err(), "answered elsewhere");
}

/// What a REGISTER6 said stays through REGISTERs, which are IPv4's (they come
/// without it over TCP, and first when a node wakes), until enough have come
/// with no REGISTER6 among them. A REGISTER6 alone says nothing about IPv4.
#[test]
fn each_family_stays_known_while_only_the_other_speaks() {
    let timing = meshd::lighthouse::Timing {
        register_per_session: Limit {
            burst: 64.0,
            per_sec: 32.0,
        },
        ..fast_lh_timing()
    };
    let s = setup_full(true, None, timing);
    let (mut x, cx) = s.client("x");
    let (mut y, _) = s.client("y");
    let six = eps6(&["[2001:db8::5]:4000"]);
    let register = |c: &mut Raw, at: &str| {
        c.send(&Message::Register {
            epoch: 1,
            endpoints: eps(&[at]),
        });
    };
    let peer6_of_x = |m: &Message| match m {
        Message::Peer6 { ip, endpoints } if *ip == cx.ip => Some(endpoints.clone()),
        _ => None,
    };

    y.send(&Message::Register6(Vec::new()));
    register(&mut y, "192.168.1.6:4000");
    register(&mut x, "192.168.1.5:4000");
    x.send(&Message::Register6(six.clone()));
    y.recv_all(Duration::from_millis(1500));

    // IPv4 speaks alone: IPv6 stays
    for _ in 0..3 {
        register(&mut x, "192.168.1.5:4000");
    }
    settle(&mut x, 1);
    register(&mut y, "192.168.1.6:4000");
    let told: Vec<_> = settle(&mut y, 2).iter().filter_map(peer6_of_x).collect();
    assert_eq!(told, std::slice::from_ref(&six));

    // IPv6 speaks alone: nothing is pushed about IPv4, not even when the
    // node's address there looks different by now (seen from another socket)
    let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let own = std::mem::replace(&mut x.sock, other);
    x.send(&Message::Ping(3));
    assert!(x.recv(WAIT).is_some());
    let other = std::mem::replace(&mut x.sock, own);
    y.recv_all(Duration::from_millis(1500));
    let before = s.lh.stats().peer_pushes;
    x.send(&Message::Register6(six.clone()));
    assert_eq!(y.recv_all(Duration::from_millis(1500)), []);
    assert_eq!(s.lh.stats().peer_pushes, before);
    drop(other);

    // and IPv6 that stays away while the node goes on registering is dropped
    for _ in 0..6 {
        register(&mut x, "192.168.1.5:4000");
    }
    loop {
        if next_peer6(&mut y, cx.ip).is_empty() {
            break;
        }
    }
}

/// Over IPv6 itself; not run where the machine has none.
#[test]
fn a_node_reaches_the_lighthouse_over_ipv6() {
    if std::net::UdpSocket::bind("[::1]:0").is_err() {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    }
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let mut o = meshd::lighthouse::LighthouseOpts::new(
        ca_dir.clone(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
    );
    o.timing = fast_lh_timing();
    o.allow_loopback_endpoints = true;
    o.listen6 = Some("[::1]:0".parse().unwrap());
    let lh = meshd::lighthouse::start(o).unwrap();
    let connect = |name: &str, at: std::net::SocketAddr| {
        let (cert, key) = issue(&ca_dir, name, &[], false);
        let mut raw = Raw::connect(at, &secret, &cert, &key, &ca_pub, Kind::Lighthouse)
            .expect("handshake with the lighthouse");
        assert!(matches!(raw.recv(WAIT), Some(Message::Ping(_))));
        (raw, cert)
    };
    let (mut six, c6) = connect("six", lh.local_addr6().unwrap());
    let (mut four, c4) = connect("four", lh.local_addr());

    six.send(&Message::Register6(Vec::new()));
    four.send(&Message::Register6(Vec::new()));
    let seen_at = six.sock.local_addr().unwrap();
    let std::net::SocketAddr::V6(seen_at) = seen_at else {
        panic!("{seen_at}")
    };
    loop {
        // the address it was seen at, and nothing else
        if next_peer6(&mut four, c6.ip) == [seen_at] {
            break;
        }
    }

    // relayed between the families, both ways
    for (from, to, who) in [(0, 1, c6.ip), (1, 0, c4.ip)] {
        let ends = [&mut six, &mut four];
        let other = if to == 1 { c4.ip } else { c6.ip };
        ends[from].send(&Message::Relay {
            ip: other,
            inner: vec![0x01, 1, 2, 3],
            pad: 0,
        });
        loop {
            if let Message::Relay { ip, .. } = ends[to].recv(WAIT).expect("relayed") {
                assert_eq!(ip, who);
                break;
            }
        }
    }
}

/// Nothing from type 29 on goes over a session before the node has used it:
/// 0.8 and 0.9 would not take such a session into use.
#[test]
fn a_peer6_waits_for_the_node_to_use_its_new_session() {
    let s = setup();
    let (cert, key) = issue(&s.ca_dir, "x", &[], false);
    let connect = || {
        let at = s.lh.local_addr();
        Raw::connect(at, &s.secret, &cert, &key, &s.ca_pub, Kind::Lighthouse)
            .expect("handshake with the lighthouse")
    };
    let mut old = connect();
    assert!(matches!(old.recv(WAIT), Some(Message::Ping(_))));
    let (mut y, cy) = s.client("y");
    old.send(&Message::Register6(Vec::new()));
    y.send(&Message::Register6(eps6(&["[2001:db8::7]:4000"])));
    assert_eq!(next_peer6(&mut old, cy.ip), eps6(&["[2001:db8::7]:4000"]));

    // a renewal: the lighthouse's first packet, and nothing from x yet
    let mut new = connect();
    assert!(matches!(new.recv(WAIT), Some(Message::Ping(_))));
    y.send(&Message::Register6(eps6(&["[2001:db8::8]:4000"])));
    assert_eq!(next_peer6(&mut old, cy.ip), eps6(&["[2001:db8::8]:4000"]));
    let got = new.recv_all(SHORT);
    assert!(
        !got.iter().any(|m| matches!(m, Message::Peer6 { .. })),
        "{got:?}"
    );
}

/// After a restart every computer behind one address calls at once: thirty
/// are within what one source may send and hold. (It guards against a limit
/// that is too tight, and passes without one too.)
#[test]
fn thirty_computers_behind_one_address_all_start_at_once() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let idents: Vec<_> = (0..30)
        .map(|i| issue(&ca_dir, &format!("n{i}"), &[], false))
        .collect();
    std::thread::scope(|s| {
        for (cert, key) in &idents {
            let (addr, secret, ca_pub) = (lh.local_addr(), &secret, &ca_pub);
            s.spawn(move || {
                Raw::connect(addr, secret, cert, key, ca_pub, Kind::Lighthouse)
                    .expect("a handshake with the lighthouse");
            });
        }
    });
    assert_eq!(lh.stats().handshakes_limited, 0);
}

/// The lighthouse asks the limit before it remembers: what is refused for its source's limit is
/// not remembered, so the same datagram again is limited and no repeat.
#[test]
fn the_lighthouse_asks_the_limit_before_it_remembers() {
    use meshd::obfs::Obfs;
    use std::net::UdpSocket;
    let tmp = TempDir::new();
    let dir = tmp.join("lh");
    init_ca(&dir);
    let mut timing = fast_lh_timing();
    timing.handshake_per_ip = Limit {
        burst: 1.0,
        per_sec: 0.01,
    };
    let lh = start_lighthouse(&dir, 0, timing);
    let obfs = Obfs::new(&secret_of(&dir));
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let hs1 = || {
        let kp = meshd::session::generate_static_keypair().unwrap();
        let mut i = meshd::session::Initiator::new(&kp.private, vec![1]).unwrap();
        let p = Packet::Hs1 {
            init_idx: 7,
            msg: i.write_msg1().unwrap(),
        };
        seal_as(&obfs, PacketKind::Handshake, &p.encode().unwrap()).unwrap()
    };
    send_to(&sock, &hs1(), lh.local_addr());
    let second = hs1();
    send_to(&sock, &second, lh.local_addr());
    send_to(&sock, &second, lh.local_addr());
    wait_until("both are counted", WAIT, || {
        let s = lh.stats();
        s.handshakes_limited + s.obfs_replayed >= 2
    });
    let s = lh.stats();
    assert_eq!((s.handshakes_limited, s.obfs_replayed), (2, 0));
}

/// Two daemons on one state directory would push against each other.
#[test]
fn a_second_lighthouse_on_the_same_directory_does_not_start() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let first = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    let second = meshd::lighthouse::start(meshd::lighthouse::LighthouseOpts {
        timing: fast_lh_timing(),
        allow_loopback_endpoints: true,
        ..meshd::lighthouse::LighthouseOpts::new(ca_dir.clone(), "127.0.0.1:0".parse().unwrap())
    });
    let said = second.err().expect("a second one").to_string();
    assert!(said.contains("another lighthouse is running"), "{said}");
    drop(first);
}

/// Two certificates with one serial and two keys: the lighthouse stays with
/// the one it has, so that the two cannot push each other out.
#[test]
fn a_second_key_with_the_same_serial_does_not_take_over() {
    let mesh = Mesh::new();
    let (cert, key) = issue(&mesh.ca_dir, "b", &[], false);
    let kp = meshd::session::generate_static_keypair().unwrap();
    let mut twin = cert.clone();
    twin.pubkey = kp.public;
    twin.sign(&meshd::ca::load_ca_key(&mesh.ca_dir).unwrap())
        .unwrap();
    let first = mesh.node_with("b", cert, key, &mesh.ca_pub, NodeCfg::default());
    wait_until("b to reach the lighthouse", WAIT, || {
        first.status().lighthouse == meshd::node::LighthouseState::Up
    });
    let second = mesh.node_with("twin", twin, kp.private, &mesh.ca_pub, NodeCfg::default());
    wait_until("the second key to be refused", WAIT, || {
        mesh.lh().stats().handshakes_rejected >= 1
    });
    assert_ne!(second.status().lighthouse, meshd::node::LighthouseState::Up);
    assert_eq!(mesh.lh().stats().nodes_online, 1);
    assert_eq!(first.status().lighthouse, meshd::node::LighthouseState::Up);
}
