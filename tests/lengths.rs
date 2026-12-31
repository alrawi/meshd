//! Datagram lengths: what the sizes on the wire give away. Handshake and
//! enrollment datagrams all draw their length from one common range,
//! steady-state keepalive traffic does not have a length that stands out,
//! and `pad_data` (on nodes, on the lighthouse, as a mesh-wide default, and
//! as constant size) shapes every DATA datagram on every leg, relayed ones
//! included. The taps below only see bytes: they never hold the mesh secret.

mod common;

use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use common::*;
use meshd::ca::{self, ApproveOpts};
use meshd::cert::Kind;
use meshd::limiter::Limit;
use meshd::node::{LighthouseState, Timing};
use meshd::obfs::{Obfs, HANDSHAKE_FLOOR, HANDSHAKE_PAD_MAX, MAX_DATAGRAM};
use meshd::pad::{direct_max, relayed_max, PadData};
use meshd::session::generate_static_keypair;
use meshd::wire::{Message, Packet, PKT_ENROLL_ISSUED, PKT_ENROLL_PENDING, PKT_ENROLL_TAKEN};

const LO: usize = HANDSHAKE_FLOOR;
const HI: usize = HANDSHAKE_FLOOR + HANDSHAKE_PAD_MAX as usize;

fn unlimited() -> Limit {
    Limit {
        burst: 1e9,
        per_sec: 1e9,
    }
}

/// Every limit a few hundred handshakes in a row would otherwise hit.
fn lh_timing() -> meshd::lighthouse::Timing {
    let mut t = fast_lh_timing();
    t.handshake_per_ip = unlimited();
    t.relay_handshake_per_node = unlimited();
    t.enroll_per_ip = unlimited();
    t.enroll_global = unlimited();
    t.register_per_session = unlimited();
    t
}

fn assert_spans_the_common_range(name: &str, lens: &[usize]) {
    assert!(lens.len() >= 300, "{name}: {} samples", lens.len());
    let (min, max) = (*lens.iter().min().unwrap(), *lens.iter().max().unwrap());
    assert!(
        min >= LO && max <= HI,
        "{name}: lengths {min}..={max} leave the common range {LO}..={HI}"
    );
    // 300 samples of a uniform draw reach within 10 bytes of both ends
    // (the chance of missing is about 1 in 100,000)
    assert!(
        min <= LO + 10 && max >= HI - 10,
        "{name}: lengths {min}..={max} do not span the common range {LO}..={HI}"
    );
}

/// HS1, HS2, HS3, the enrollment request and its three replies, and a
/// handshake relayed through the lighthouse on both of its legs, all have
/// one and the same length distribution: a minimum length no longer tells
/// the types apart.
#[test]
fn handshake_and_enrollment_datagrams_share_one_length_range() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, lh_timing());
    let (cert, key) = issue(&ca_dir, "stat", &[], false);
    let mut classes: BTreeMap<&str, Vec<usize>> = BTreeMap::new();

    // HS1 / HS2 / HS3 straight to the lighthouse. A datagram can be lost, or
    // a runner stall past the read timeout: as a node would, try again, on a
    // timeout only, and so few times in all that a lighthouse which drops
    // handshakes with any regularity still fails
    let mut unanswered = 0;
    for n in 0..320 {
        let raw = loop {
            match Raw::try_connect(
                lh.local_addr(),
                &secret,
                &cert,
                &key,
                &ca_pub,
                Kind::Lighthouse,
            ) {
                Ok(raw) => break raw,
                Err(ConnectError::NoReply) if unanswered < 3 => {
                    unanswered += 1;
                    eprintln!("handshake {n}: no reply, retry {unanswered} of 3");
                }
                Err(e) => panic!("handshake {n}: {e:?} ({unanswered} retries before)"),
            }
        };
        let cap = raw.capture.borrow();
        classes.entry("hs1").or_default().push(cap[0].len());
        classes.entry("hs2").or_default().push(cap[1].len());
        classes.entry("hs3").or_default().push(cap[2].len());
    }

    // enrollment: the request, then Pending, Taken and Issued
    let obfs = Obfs::new(&secret);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let kp = generate_static_keypair().unwrap();
    let other = generate_static_keypair().unwrap();
    let ask = |name: &str, pubkey: [u8; 32], classes: &mut BTreeMap<&str, Vec<usize>>| {
        let req = Packet::EnrollRequest {
            pubkey,
            name: name.into(),
        }
        .encode()
        .unwrap();
        let d = seal_as(&obfs, kind_of(&req), &req).unwrap();
        classes.entry("enroll request").or_default().push(d.len());
        send_to(&sock, &d, lh.local_addr());
        let mut buf = [0u8; 4096];
        let n = sock.recv(&mut buf).expect("an enrollment reply");
        let reply = obfs.open(&buf[..n]).expect("a valid reply").packet;
        let class = match reply[0] {
            PKT_ENROLL_PENDING => "enroll pending",
            PKT_ENROLL_TAKEN => "enroll taken",
            PKT_ENROLL_ISSUED => "enroll issued",
            t => panic!("unexpected reply {t:#x}"),
        };
        classes.entry(class).or_default().push(n);
    };
    for _ in 0..320 {
        ask("laptop", kp.public, &mut classes);
    }
    for _ in 0..320 {
        ask("laptop", other.public, &mut classes); // the name is taken
    }
    ca::approve(&ca_dir, "laptop", ApproveOpts::default()).unwrap();
    for _ in 0..320 {
        ask("laptop", kp.public, &mut classes); // issued
    }

    // a handshake relayed from x to y: the leg to the lighthouse and the
    // leg from it
    let mut x = Raw::connect(
        lh.local_addr(),
        &secret,
        &cert,
        &key,
        &ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    let (ycert, ykey) = issue(&ca_dir, "why", &[], false);
    let mut y = Raw::connect(
        lh.local_addr(),
        &secret,
        &ycert,
        &ykey,
        &ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    // consume the lighthouse's confirming PINGs
    x.recv_all(Duration::from_millis(300));
    y.recv_all(Duration::from_millis(300));
    x.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    y.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    x.recv_all(Duration::from_millis(300));
    y.recv_all(Duration::from_millis(300));
    let before_x = x.capture.borrow().len();
    let before_y = y.capture.borrow().len();
    let mut got = 0;
    for _ in 0..320 {
        x.send(&Message::Relay {
            ip: ycert.ip,
            inner: vec![0x01, 1, 2, 3, 4], // looks like a handshake packet
            pad: 0,
        });
        // read as we go: the socket buffer would not hold them all
        while let Some(m) = y.recv(Duration::from_millis(20)) {
            if matches!(m, Message::Relay { .. }) {
                got += 1;
                break;
            }
        }
    }
    // one that came after its turn is still on its way, or in the socket
    let end = Instant::now() + Duration::from_secs(5);
    while got < 320 && Instant::now() < end {
        if let Some(Message::Relay { .. }) = y.recv(Duration::from_millis(100)) {
            got += 1;
        }
    }
    assert_eq!(got, 320, "relayed handshakes that arrived");
    let leg_in: Vec<usize> = x.capture.borrow()[before_x..]
        .iter()
        .map(Vec::len)
        .collect();
    let leg_out: Vec<usize> = y.capture.borrow()[before_y..]
        .iter()
        .filter(|d| d.len() >= LO) // not a PEER push or a PONG
        .map(Vec::len)
        .collect();
    classes.insert("relayed, to the lighthouse", leg_in);
    classes.insert("relayed, from the lighthouse", leg_out);

    for (name, lens) in &classes {
        println!(
            "{name:<30} n {:<4} min {} max {}",
            lens.len(),
            lens.iter().min().unwrap(),
            lens.iter().max().unwrap()
        );
        assert_spans_the_common_range(name, lens);
    }
    assert_eq!(classes.len(), 9, "{:?}", classes.keys().collect::<Vec<_>>());
}

fn count_by_length(lens: &[usize]) -> BTreeMap<usize, usize> {
    let mut m = BTreeMap::new();
    for l in lens {
        *m.entry(*l).or_insert(0) += 1;
    }
    m
}

fn assert_no_dominant_length(what: &str, lens: &[usize]) {
    let counts = count_by_length(lens);
    let (len, n) = counts.iter().max_by_key(|(_, n)| **n).unwrap();
    let share = *n as f64 / lens.len() as f64;
    println!(
        "{what}: {} datagrams, {} distinct lengths, most common {len} bytes = {:.1}%",
        lens.len(),
        counts.len(),
        share * 100.0
    );
    assert!(
        share <= 0.05,
        "{what}: {len} bytes is {:.1}% of {} datagrams",
        share * 100.0,
        lens.len()
    );
    assert!(counts.len() >= 40, "{what}: only {} lengths", counts.len());
}

/// Steady-state traffic at a high rate: a real node and the lighthouse (every
/// datagram seen by a byte-only tap), and a real node and a peer that talk
/// directly (every datagram seen from the peer's socket). 2000+ datagrams in
/// all; none of the sizes is more than 5% of the traffic.
#[test]
fn keepalive_lengths_do_not_form_a_small_alphabet() {
    let fast = || Timing {
        register_interval: Duration::from_millis(6),
        ping_interval: Duration::from_millis(6),
        ..fast_timing()
    };
    let mesh = Mesh::with_lighthouse_timing(lh_timing());

    // (1) a node and the lighthouse, through the tap
    let tap = Tap::start(mesh.lh_addr);
    let a = mesh.node(
        "a",
        NodeCfg {
            lighthouse_host: Some(tap.addr.to_string()),
            timing: Some(fast()),
            ..NodeCfg::default()
        },
    );
    wait_until("a to reach the lighthouse", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    let end = Instant::now() + Duration::from_secs(60);
    while tap.up().len() + tap.down().len() < 1200 && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(100));
    }
    drop(a);
    // skip the handshake at the start (three datagrams each way at most)
    let (up, down) = (tap.up(), tap.down());
    let lh_lens: Vec<usize> = up[4..]
        .iter()
        .chain(down[4..].iter())
        .map(Vec::len)
        .collect();
    assert!(lh_lens.len() >= 1000, "{} datagrams", lh_lens.len());

    // (2) a node and a peer, directly: the peer's socket sees both directions
    let e = mesh.node(
        "e",
        NodeCfg {
            timing: Some(fast()),
            ..NodeCfg::default()
        },
    );
    mesh.wait_peers(&[&e]);
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let mut xe = Raw::connect(
        e.addr(),
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("handshake with e");
    let SocketAddr::V4(r) = xe.sock.local_addr().unwrap() else {
        unreachable!()
    };
    let mut xl = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .expect("handshake with the lighthouse");
    xl.send(&Message::Register {
        epoch: 1,
        endpoints: vec![r],
    });
    let end = Instant::now() + Duration::from_secs(60);
    let mut n = 0u64;
    while xe.capture.borrow().len() < 1200 && Instant::now() < end {
        if let Some(Message::Ping(p)) = xe.recv(Duration::from_millis(20)) {
            xe.send(&Message::Pong(p));
        }
        // the peer pings too, as a real node does
        n += 1;
        if n.is_multiple_of(3) {
            xe.send(&Message::Ping(n));
        }
    }
    let node_lens: Vec<usize> = xe.capture.borrow()[4..].iter().map(Vec::len).collect();
    drop(e);
    assert!(node_lens.len() >= 1000, "{} datagrams", node_lens.len());

    assert!(lh_lens.len() + node_lens.len() >= 2000);
    assert_no_dominant_length("node <-> lighthouse", &lh_lens);
    assert_no_dominant_length("node <-> peer", &node_lens);
    let all: Vec<usize> = lh_lens.iter().chain(node_lens.iter()).copied().collect();
    assert_no_dominant_length("all keepalive traffic", &all);
}

// ---------------------------------------------------------------------------
// pad_data
// ---------------------------------------------------------------------------

/// What the two taps saw in the steady state of [`relayed_mesh`].
struct Capture {
    /// Nodes to the lighthouse.
    up: Vec<usize>,
    /// The lighthouse to the nodes.
    down: Vec<usize>,
    /// The lighthouse's counters at the end.
    stats: meshd::lighthouse::Stats,
}

fn lens(d: &[Vec<u8>]) -> Vec<usize> {
    d.iter().map(Vec::len).collect()
}

/// Wait until nothing arrives for a moment, so that late datagrams of what
/// came before are not mistaken for what comes next.
fn drain(os: &meshd::device::MemOs) {
    while os.recv_timeout(Duration::from_millis(300)).is_some() {}
}

/// Send `sizes` (IP packet lengths) both ways between two nodes and check
/// that every packet arrives byte for byte.
fn exchange(a: &TestNode, b: &TestNode, sizes: &[usize]) {
    for (i, &n) in sizes.iter().enumerate() {
        let p = sized_packet(a.ip(), b.ip(), n, 1000 + i as u32);
        a.os.inject(&p);
        expect_next(&b.os, &p);
        let q = sized_packet(b.ip(), a.ip(), n, 5000 + i as u32);
        b.os.inject(&q);
        expect_next(&a.os, &q);
    }
}

/// Two relay-only nodes behind a tap in front of the lighthouse (so every
/// datagram between them and the lighthouse, both legs, is seen as bytes).
/// Once the relayed session is up and quiet, `traffic` runs and the
/// datagrams of that stretch are returned: after the handshakes, all of
/// them carry DATA. `pads` are the nodes' own `pad_data`, `lh` the
/// lighthouse's.
fn relayed_mesh(
    lh: Option<PadData>,
    pads: [Option<PadData>; 2],
    keepalive: Option<Duration>,
    traffic: impl FnOnce(&TestNode, &TestNode),
) -> Capture {
    let mesh = Mesh::with_lighthouse_pad(lh_timing(), lh);
    let tap = Tap::start(mesh.lh_addr);
    let fast = || Timing {
        register_interval: keepalive.unwrap_or(Duration::from_millis(150)),
        ping_interval: keepalive.unwrap_or(Duration::from_millis(100)),
        ..fast_timing()
    };
    let cfg = |pad| NodeCfg {
        lighthouse_host: Some(tap.addr.to_string()),
        relay_only: true,
        pad_data: pad,
        timing: Some(fast()),
        ..NodeCfg::default()
    };
    let a = mesh.node("a", cfg(pads[0]));
    let b = mesh.node("b", cfg(pads[1]));
    mesh.wait_peers(&[&a, &b]);
    // the first packet brings up the relayed session (relayed handshake)
    deliver_eventually(&a.os, &b.os, &sized_packet(a.ip(), b.ip(), 60, 1), WAIT);
    drain(&b.os);
    deliver_eventually(&b.os, &a.os, &sized_packet(b.ip(), a.ip(), 60, 2), WAIT);
    drain(&a.os);
    wait_until("a relayed path", WAIT, || {
        a.peer_path("b") == Some(meshd::node::PathState::Relayed)
            && b.peer_path("a") == Some(meshd::node::PathState::Relayed)
    });
    // the lighthouse's default reaches nodes with the next REGISTER reply
    std::thread::sleep(Duration::from_millis(800));
    let (up0, down0) = (tap.up().len(), tap.down().len());
    traffic(&a, &b);
    std::thread::sleep(Duration::from_millis(500));
    drop((a, b));
    let (up, down) = (tap.up(), tap.down());
    Capture {
        up: lens(&up[up0..]),
        down: lens(&down[down0..]),
        stats: mesh.lh().stats(),
    }
}

fn multiples_of(n: usize, l: &[usize]) -> bool {
    l.iter().all(|x| x % n == 0)
}

/// With `pad_data = 256` on the lighthouse and nodes at their default (so the
/// mesh-wide default applies), every DATA datagram on both legs is a
/// multiple of 256: the node to the lighthouse (keepalives, REGISTERs and
/// the relayed packets) and the lighthouse to the node (its own messages
/// and the relayed packets, the keepalives among them). The payloads arrive
/// byte for byte.
#[test]
fn lighthouse_pad_data_256_reaches_both_legs_with_nodes_at_default() {
    let cap = relayed_mesh(Some(PadData::Bucket(256)), [None, None], None, |a, b| {
        // IP packets up to 1100 bytes: the largest relayed datagram is
        // then 1204, under the last multiple (1280)
        exchange(a, b, &[24, 44, 100, 255, 256, 500, 700, 1000, 1100]);
        std::thread::sleep(Duration::from_millis(600));
    });
    println!(
        "up {:?}\ndown {:?}",
        count_by_length(&cap.up),
        count_by_length(&cap.down)
    );
    assert!(cap.up.len() >= 40, "{} datagrams up", cap.up.len());
    assert!(cap.down.len() >= 40, "{} datagrams down", cap.down.len());
    assert!(
        multiples_of(256, &cap.up),
        "up: {:?}",
        count_by_length(&cap.up)
    );
    assert!(
        multiples_of(256, &cap.down),
        "down: {:?}",
        count_by_length(&cap.down)
    );
}

/// Packets too big for the last multiple go to the cap, and no further.
#[test]
fn padding_never_passes_the_1472_byte_cap_end_to_end() {
    let cap = relayed_mesh(Some(PadData::Bucket(256)), [None, None], None, |a, b| {
        // 1368 is the largest IP packet the engine carries; relayed it
        // fills a datagram exactly
        exchange(a, b, &[1176, 1177, 1300, 1368]);
    });
    let big: Vec<usize> = cap
        .up
        .iter()
        .chain(&cap.down)
        .copied()
        .filter(|l| *l > 1280)
        .collect();
    assert!(big.len() >= 8, "{big:?}");
    assert!(big.iter().all(|l| *l == MAX_DATAGRAM), "{big:?}");
    assert!(cap.up.iter().chain(&cap.down).all(|l| *l <= MAX_DATAGRAM));
    assert!(cap
        .up
        .iter()
        .chain(&cap.down)
        .all(|l| l % 256 == 0 || *l == MAX_DATAGRAM));
}

/// `pad_data = "mtu"` on the lighthouse (nodes at default): every DATA
/// datagram on the link between a node and the lighthouse has exactly one
/// length, in both directions: the relayed packets and the control messages
/// alike.
#[test]
fn constant_size_mode_gives_each_leg_one_length() {
    let cap = relayed_mesh(Some(PadData::Mtu), [None, None], None, |a, b| {
        exchange(a, b, &[24, 44, 100, 576, 1000, 1228, 1299, 1300]);
        std::thread::sleep(Duration::from_millis(600));
    });
    println!(
        "up {:?}\ndown {:?}",
        count_by_length(&cap.up),
        count_by_length(&cap.down)
    );
    assert!(cap.up.len() >= 40 && cap.down.len() >= 40);
    let want = relayed_max();
    assert_eq!(want, 1404);
    assert_eq!(
        count_by_length(&cap.up).into_iter().collect::<Vec<_>>(),
        vec![(want, cap.up.len())]
    );
    assert_eq!(
        count_by_length(&cap.down).into_iter().collect::<Vec<_>>(),
        vec![(want, cap.down.len())]
    );
}

/// A relay-only node that does not pad itself (an explicit `0`) still gets
/// the lighthouse's padding for normal traffic: the budget for the
/// lighthouse's own padding is far above what ordinary use needs, so every
/// relayed packet comes out at the constant size on the second leg (and,
/// with buckets, a whole bucket) and nothing is left unpadded for want of
/// budget. The nodes' own control traffic is unpadded and so are the
/// lighthouse's answers to it (a small request gets a small reply).
#[test]
fn nodes_that_do_not_pad_still_get_the_lighthouses_padding_on_relayed_traffic() {
    let sizes = [24usize, 44, 100, 576, 1000, 1228, 1299, 1300];
    let cap = relayed_mesh(
        Some(PadData::Mtu),
        [Some(PadData::Off), Some(PadData::Off)],
        None,
        |a, b| {
            exchange(a, b, &sizes);
            std::thread::sleep(Duration::from_millis(600));
        },
    );
    let want = relayed_max();
    let full = cap.down.iter().filter(|l| **l == want).count();
    println!(
        "down {:?}, up {:?}",
        count_by_length(&cap.down),
        count_by_length(&cap.up)
    );
    assert!(
        full >= 2 * sizes.len(),
        "{full} constant-size datagrams towards the nodes for {} relayed packets",
        2 * sizes.len()
    );
    assert_eq!(cap.stats.pad_budget_exhausted, 0, "{:?}", cap.stats);
    // the same with buckets: every relayed packet is a whole bucket
    let cap = relayed_mesh(
        Some(PadData::Bucket(256)),
        [Some(PadData::Off), Some(PadData::Off)],
        None,
        |a, b| {
            exchange(a, b, &sizes);
            std::thread::sleep(Duration::from_millis(600));
        },
    );
    let whole = cap.down.iter().filter(|l| **l % 256 == 0).count();
    assert!(whole >= 2 * sizes.len(), "{:?}", count_by_length(&cap.down));
    assert_eq!(cap.stats.pad_budget_exhausted, 0, "{:?}", cap.stats);
}

/// A sender's setting and the lighthouse's combine on the relayed leg, and
/// payloads arrive byte for byte whichever they are.
#[test]
fn relayed_payloads_arrive_unchanged_in_every_mode_and_mix() {
    use PadData::{Bucket, Mtu, Off};
    let sizes = [24usize, 25, 44, 100, 1000, 1228, 1299, 1300, 1301, 1368];
    for (lh, a, b) in [
        (None, None, None),
        (Some(Bucket(256)), None, None),
        (Some(Mtu), None, None),
        (None, Some(Mtu), Some(Bucket(100))),
        (Some(Bucket(1000)), Some(Mtu), Some(Off)),
        (Some(Bucket(2)), Some(Bucket(1472)), Some(Bucket(736))),
        (Some(Mtu), Some(Off), Some(Mtu)),
    ] {
        let cap = relayed_mesh(lh, [a, b], None, |x, y| exchange(x, y, &sizes));
        println!(
            "lighthouse {lh:?} a {a:?} b {b:?}: {} up, {} down, max {}",
            cap.up.len(),
            cap.down.len(),
            cap.up.iter().chain(&cap.down).max().unwrap()
        );
        assert!(cap.up.iter().chain(&cap.down).all(|l| *l <= MAX_DATAGRAM));
        // The lighthouse answers a request no larger than it was, so what it
        // sends to a node that does not pad is not padded either (the
        // relayed packets are, from the budget: see the next test).
        let unpadded_node = a == Some(Off) || b == Some(Off);
        if let (Some(Bucket(n)), false) = (lh, unpadded_node) {
            // everything the lighthouse sends is at least a bucket
            let n = usize::from(n);
            assert!(
                cap.down.iter().all(|l| l % n == 0 || *l == MAX_DATAGRAM),
                "lighthouse {n}: {:?}",
                count_by_length(&cap.down)
            );
        }
        if lh == Some(Mtu) && !unpadded_node {
            assert!(
                cap.down.iter().all(|l| *l >= relayed_max()),
                "{:?}",
                count_by_length(&cap.down)
            );
        }
    }
}

/// The lighthouse's mesh-wide default reaches a node that sets nothing, a
/// node's own setting wins (`0` included), and `status` says which.
#[test]
fn the_mesh_wide_default_is_used_unless_the_node_sets_its_own() {
    use meshd::pad::PadSource;
    let mesh = Mesh::with_lighthouse_pad(lh_timing(), Some(PadData::Bucket(256)));
    let d = mesh.node("d", NodeCfg::default());
    let z = mesh.node(
        "z",
        NodeCfg {
            pad_data: Some(PadData::Off),
            ..NodeCfg::default()
        },
    );
    let y = mesh.node(
        "y",
        NodeCfg {
            pad_data: Some(PadData::Mtu),
            ..NodeCfg::default()
        },
    );
    wait_until("the default to reach d", WAIT, || {
        d.status().pad_source == PadSource::Lighthouse
    });
    let st = d.status();
    assert_eq!(
        (st.pad_data, st.pad_source),
        (PadData::Bucket(256), PadSource::Lighthouse)
    );
    assert!(
        st.render().contains("pad_data: 256 (source: lighthouse)"),
        "{}",
        st.render()
    );
    // the others heard it too (they are connected) and kept their own
    wait_until("z and y to reach the lighthouse", WAIT, || {
        z.status().lighthouse == LighthouseState::Up && y.status().lighthouse == LighthouseState::Up
    });
    std::thread::sleep(Duration::from_millis(500));
    let st = z.status();
    assert_eq!(
        (st.pad_data, st.pad_source),
        (PadData::Off, PadSource::Config)
    );
    assert!(
        st.render().contains("pad_data: off (source: config)"),
        "{}",
        st.render()
    );
    let st = y.status();
    assert_eq!(
        (st.pad_data, st.pad_source),
        (PadData::Mtu, PadSource::Config)
    );
    assert!(
        st.render().contains("pad_data: mtu (source: config)"),
        "{}",
        st.render()
    );
    // and a mesh with no default: off, from nowhere
    let plain = Mesh::new();
    let n = plain.node("n", NodeCfg::default());
    wait_until("n to reach the lighthouse", WAIT, || {
        n.status().lighthouse == LighthouseState::Up
    });
    std::thread::sleep(Duration::from_millis(500));
    let st = n.status();
    assert_eq!((st.pad_data, st.pad_source), (PadData::Off, PadSource::Off));
    assert!(
        st.render().contains("pad_data: off (source: off)"),
        "{}",
        st.render()
    );
}

/// One node behind a tap: the datagrams between it and the lighthouse once
/// both are settled.
fn solo(lh: Option<PadData>, pad: Option<PadData>) -> Capture {
    let mesh = Mesh::with_lighthouse_pad(lh_timing(), lh);
    let tap = Tap::start(mesh.lh_addr);
    let n = mesh.node(
        "n",
        NodeCfg {
            lighthouse_host: Some(tap.addr.to_string()),
            pad_data: pad,
            timing: Some(Timing {
                register_interval: Duration::from_millis(15),
                ..fast_timing()
            }),
            ..NodeCfg::default()
        },
    );
    wait_until("n to reach the lighthouse", WAIT, || {
        n.status().lighthouse == LighthouseState::Up
    });
    if lh.is_some() && pad.is_none() {
        wait_until("the default to arrive", WAIT, || {
            n.status().pad_source == meshd::pad::PadSource::Lighthouse
        });
    }
    std::thread::sleep(Duration::from_millis(400));
    let (up0, down0) = (tap.up().len(), tap.down().len());
    let end = Instant::now() + Duration::from_secs(30);
    while (tap.up().len() - up0 < 80 || tap.down().len() - down0 < 80) && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(n);
    let (up, down) = (tap.up(), tap.down());
    Capture {
        up: lens(&up[up0..]),
        down: lens(&down[down0..]),
        stats: mesh.lh().stats(),
    }
}

/// A local `pad_data = 0` overrides the mesh-wide default for what the node
/// sends; the lighthouse pads what it sends as the mesh-wide default says, but
/// never a reply past the request that caused it.
#[test]
fn a_local_zero_overrides_the_mesh_default_on_the_wire() {
    let inherited = solo(Some(PadData::Bucket(256)), None);
    assert!(inherited.up.len() >= 80 && inherited.down.len() >= 80);
    assert!(
        multiples_of(256, &inherited.up),
        "{:?}",
        count_by_length(&inherited.up)
    );
    assert!(multiples_of(256, &inherited.down));

    let zero = solo(Some(PadData::Bucket(256)), Some(PadData::Off));
    assert!(zero.up.len() >= 80 && zero.down.len() >= 80);
    // the node's REGISTERs and PINGs carry up to 63 random bytes, no more
    let off_bucket = zero.up.iter().filter(|l| *l % 256 != 0).count();
    assert!(
        off_bucket * 10 >= zero.up.len() * 9,
        "{off_bucket} of {} datagrams up are not buckets: {:?}",
        zero.up.len(),
        count_by_length(&zero.up)
    );
    assert!(
        zero.up.iter().all(|l| *l < 256),
        "{:?}",
        count_by_length(&zero.up)
    );
    // and the lighthouse answers a small request with a small reply: it
    // never pads one past the datagram that asked
    assert!(
        zero.down.iter().all(|l| *l < 256),
        "{:?}",
        count_by_length(&zero.down)
    );

    // constant size as the mesh default
    let mtu = solo(Some(PadData::Mtu), None);
    assert!(mtu.up.iter().chain(&mtu.down).all(|l| *l == relayed_max()));
    // a node that asks for it with the lighthouse at default: its own leg
    let own = solo(None, Some(PadData::Mtu));
    assert!(
        own.up.iter().all(|l| *l == relayed_max()),
        "{:?}",
        count_by_length(&own.up)
    );
    assert!(own.down.iter().any(|l| *l != relayed_max()));
}

/// Without any padding setting, the keepalives a lighthouse relays have no
/// length that stands out on the leg to the destination (a PING and a PONG
/// inside a relayed session used to be one fixed size there).
#[test]
fn relayed_keepalives_are_not_a_fixed_size_on_the_lighthouse_leg() {
    let cap = relayed_mesh(
        None,
        [None, None],
        Some(Duration::from_millis(5)),
        |_, _| {
            std::thread::sleep(Duration::from_secs(6));
        },
    );
    println!("down: {} datagrams", cap.down.len());
    // a slow CI runner sends fewer keepalives per second; 300 is still
    // plenty for a 5% judgement
    assert!(cap.down.len() >= 300, "{} datagrams down", cap.down.len());
    assert_no_dominant_length("lighthouse to node, relayed keepalives", &cap.down);
    assert_no_dominant_length("node to lighthouse, relayed keepalives", &cap.up);
}

/// Direct to a peer: `mtu` puts every datagram the node sends (IP packets
/// and keepalives) at one length, a bucket size rounds them, and the
/// payloads arrive unchanged.
#[test]
fn a_node_pads_what_it_sends_straight_to_a_peer() {
    for pad in [PadData::Mtu, PadData::Bucket(100)] {
        let mesh = Mesh::with_lighthouse_timing(lh_timing());
        let e = mesh.node(
            "e",
            NodeCfg {
                pad_data: Some(pad),
                timing: Some(Timing {
                    ping_interval: Duration::from_millis(10),
                    ..fast_timing()
                }),
                ..NodeCfg::default()
            },
        );
        mesh.wait_peers(&[&e]);
        let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
        let mut xe = Raw::connect(
            e.addr(),
            &mesh.secret,
            &xcert,
            &xkey,
            &mesh.ca_pub,
            Kind::Node,
        )
        .expect("handshake with e");
        let SocketAddr::V4(r) = xe.sock.local_addr().unwrap() else {
            unreachable!()
        };
        let mut xl = Raw::connect(
            mesh.lh_addr,
            &mesh.secret,
            &xcert,
            &xkey,
            &mesh.ca_pub,
            Kind::Lighthouse,
        )
        .expect("handshake with the lighthouse");
        xl.send(&Message::Register {
            epoch: 1,
            endpoints: vec![r],
        });
        let mut delivered = 0;
        let sizes = [24usize, 100, 700, 1100, 1300];
        let mut next = 0;
        let end = Instant::now() + Duration::from_secs(30);
        let mut want = sized_packet(e.ip(), xcert.ip, sizes[0], 1);
        e.os.inject(&want);
        let mut last_inject = Instant::now();
        while delivered < sizes.len() && Instant::now() < end {
            match xe.recv(Duration::from_millis(20)) {
                Some(Message::Ping(p)) => xe.send(&Message::Pong(p)),
                Some(Message::Ip(got)) => {
                    assert_eq!(got, want, "payload changed in transit");
                    delivered += 1;
                    next += 1;
                    if next < sizes.len() {
                        want = sized_packet(e.ip(), xcert.ip, sizes[next], 1 + next as u32);
                        e.os.inject(&want);
                        last_inject = Instant::now();
                    }
                }
                _ => {}
            }
            if delivered == next && Instant::now() - last_inject > Duration::from_secs(1) {
                e.os.inject(&want); // the path was not up yet
                last_inject = Instant::now();
            }
        }
        assert_eq!(delivered, sizes.len(), "packets delivered with {pad:?}");
        // what the node sent: DATA addressed to our index
        let from_node: Vec<usize> = xe
            .capture
            .borrow()
            .iter()
            .filter(|d| {
                xe.obfs.open(d).is_some_and(|o| {
                    matches!(
                        Packet::decode(&o.packet),
                        Ok(Packet::Data { receiver_idx, .. }) if receiver_idx == xe.local_idx
                    )
                })
            })
            .map(Vec::len)
            .collect();
        assert!(
            from_node.len() >= sizes.len(),
            "{} datagrams",
            from_node.len()
        );
        match pad {
            PadData::Mtu => assert!(
                from_node.iter().all(|l| *l == direct_max()),
                "{:?}",
                count_by_length(&from_node)
            ),
            PadData::Bucket(n) => assert!(
                from_node
                    .iter()
                    .all(|l| l % usize::from(n) == 0 || *l == MAX_DATAGRAM),
                "{:?}",
                count_by_length(&from_node)
            ),
            PadData::Off => unreachable!(),
        }
    }
}
