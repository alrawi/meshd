//! The test vectors of docs/PROTOCOL.md: `tests/vectors/protocol.toml`, made
//! from the code with fixed keys, secrets, nonces and times.
//!
//! * `the_vectors_are_what_the_code_makes`: the file is what comes out now.
//!   After a change of the format on purpose, write it again with
//!   `MESHD_WRITE_VECTORS=1 cargo test --test vectors`.
//! * `the_code_reads_the_vectors`: the decoders take every byte of it.
//! * `what_the_code_makes_with_its_own_randomness_is_built_the_same`: where
//!   the program draws a nonce or a salt itself, its output is rebuilt here
//!   from that draw and compared.
//! * `tests/vectors.py` reads the same file with nothing but Python's standard
//!   library.

use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4, SocketAddrV6};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use blake2::digest::{KeyInit, Mac};
use boring::symm::{decrypt_aead, encrypt_aead, Cipher};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use ed25519_dalek::SigningKey;
use meshd::cert::{verification_code, Cert, Crl, Kind};
use meshd::obfs::Addressee;
use meshd::obfs::{Obfs, PacketKind, PadPolicy};
use meshd::pad::PadData;
use meshd::repair::Rx;
use meshd::routing::{mesh6_addr, mesh6_prefix};
use meshd::secrets::SecretSet;
use meshd::session::{Initiator, Responder, Session, TrustAnchor};
use meshd::stream::{Dir, FrameReader, FrameWriter, LenMask};
use meshd::wire::{
    list_digest, Have, Message, Packet, Report, SecretBytes, Set, CAPS_IPV6, CAPS_IPV6_EXIT,
};

const SECRET: [u8; 32] = [0x11; 32];
const OLD_SECRET: [u8; 32] = [0x12; 32];
const CA_SEED: [u8; 32] = [0x21; 32];
const LH_KEY: [u8; 32] = [0x31; 32];
const ALPHA_KEY: [u8; 32] = [0x32; 32];
const BETA_KEY: [u8; 32] = [0x33; 32];
const E_INIT: [u8; 32] = [0x41; 32];
const E_RESP: [u8; 32] = [0x42; 32];
/// Unix time of the datagrams and of every check.
const TS: u32 = 1_800_000_000;
const NOT_BEFORE: u64 = 1_700_000_000;
/// (2100: the released programs can be tried against these files for long)
const NOT_AFTER: u64 = 4_102_444_800;
const INIT_IDX: u32 = 0x0102_0304;
const RESP_IDX: u32 = 0x0a0b_0c0d;
const PASSWORD: &str = "test vectors only";
/// What a later version might add to a message.
const AFTER_THE_FIELDS: [u8; 3] = [0xff, 0x00, 0x07];
const NOISE: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const WEB: &str = "mesh.example.com/AAAAAAAAAAAAAAAAAAAAAAAA";

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/protocol.toml")
}

fn x25519_public(private: &[u8; 32]) -> [u8; 32] {
    meshd::config::public_from_private(private).unwrap()
}

fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut m = <blake2::Blake2sMac256 as KeyInit>::new(key.into());
    Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

fn xchacha(key: &[u8; 32], nonce: &[u8; 24], data: &mut [u8]) {
    chacha20::XChaCha20::new(key.into(), nonce.into()).apply_keystream(data);
}

/// A datagram as section 2 says, with the nonce given.
fn datagram(secret: &[u8; 32], nonce: [u8; 24], ts: u32, packet: &[u8], pad: usize) -> Vec<u8> {
    let mut inner = ts.to_be_bytes().to_vec();
    inner.extend((packet.len() as u16).to_be_bytes());
    inner.extend(packet);
    inner.extend(vec![0; pad]);
    xchacha(&mac(secret, b"meshd-obfs-v4 k_mask"), &nonce, &mut inner);
    let mut out = nonce.to_vec();
    out.extend(inner);
    let tag = mac(&mac(secret, b"meshd-obfs-v4 k_tag"), &out);
    out.extend(&tag[..8]);
    out
}

// ----- certificates -----

fn ca() -> SigningKey {
    SigningKey::from_bytes(&CA_SEED)
}

fn ca_pub() -> [u8; 32] {
    ca().verifying_key().to_bytes()
}

#[allow(clippy::too_many_arguments)]
fn cert(
    kind: Kind,
    serial: u64,
    name: &str,
    host: u8,
    key: &[u8; 32],
    exit: bool,
    routes: &[(Ipv4Addr, u8)],
) -> Cert {
    let mut c = Cert {
        version: 1,
        kind,
        serial,
        name: name.to_owned(),
        ip: Ipv4Addr::new(10, 77, 0, host),
        prefix: 24,
        pubkey: x25519_public(key),
        exit,
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        routes: routes.to_vec(),
        signature: [0; 64],
    };
    c.sign(&ca()).unwrap();
    c
}

fn lh_cert() -> Cert {
    cert(Kind::Lighthouse, 1, "lighthouse", 1, &LH_KEY, false, &[])
}

fn alpha_cert() -> Cert {
    let routes = [(Ipv4Addr::new(192, 168, 50, 0), 24)];
    cert(Kind::Node, 2, "alpha", 2, &ALPHA_KEY, true, &routes)
}

fn beta_cert() -> Cert {
    cert(Kind::Node, 3, "beta", 3, &BETA_KEY, false, &[])
}

/// Revoked: the serial on the list.
fn old_cert() -> Cert {
    cert(Kind::Node, 4, "old", 4, &[0x34; 32], false, &[])
}

fn crl() -> Crl {
    let mut c = Crl {
        version: 1,
        serials: vec![4],
        signature: [0; 64],
    };
    c.sign(&ca()).unwrap();
    c
}

// ----- the handshake, with fixed ephemeral keys -----

struct Handshake {
    msg: [Vec<u8>; 3],
    /// Transport of the initiator (alpha) and of the responder.
    init: snow::StatelessTransportState,
    resp: snow::StatelessTransportState,
}

fn noise<'a>(private: &'a [u8; 32], ephemeral: Option<&'a [u8; 32]>) -> snow::Builder<'a> {
    let b = snow::Builder::new(NOISE.parse().unwrap())
        .local_private_key(private)
        .prologue(b"meshd-v4");
    match ephemeral {
        Some(e) => b.fixed_ephemeral_key_for_testing_only(e),
        None => b,
    }
}

fn step(from: &mut snow::HandshakeState, to: &mut snow::HandshakeState, payload: &[u8]) -> Vec<u8> {
    let mut msg = vec![0; 2000];
    let n = from.write_message(payload, &mut msg).unwrap();
    msg.truncate(n);
    let mut got = vec![0; 2000];
    let m = to.read_message(&msg, &mut got).unwrap();
    assert_eq!(&got[..m], payload);
    msg
}

fn handshake() -> Handshake {
    let mut i = noise(&ALPHA_KEY, Some(&E_INIT)).build_initiator().unwrap();
    let mut r = noise(&LH_KEY, Some(&E_RESP)).build_responder().unwrap();
    let m1 = step(&mut i, &mut r, &[]);
    let m2 = step(&mut r, &mut i, &lh_cert().encode().unwrap());
    let m3 = step(&mut i, &mut r, &alpha_cert().encode().unwrap());
    Handshake {
        msg: [m1, m2, m3],
        init: i.into_stateless_transport_mode().unwrap(),
        resp: r.into_stateless_transport_mode().unwrap(),
    }
}

fn data_packet(t: &snow::StatelessTransportState, to: u32, counter: u64, plain: &[u8]) -> Vec<u8> {
    let mut ct = vec![0; plain.len() + 16];
    let n = t.write_message(counter, plain, &mut ct).unwrap();
    ct.truncate(n);
    Packet::Data {
        receiver_idx: to,
        counter,
        ciphertext: ct,
    }
    .encode()
    .unwrap()
}

// ----- messages -----

fn v4(s: &str) -> SocketAddrV4 {
    s.parse().unwrap()
}

fn v6(s: &str) -> SocketAddrV6 {
    s.parse().unwrap()
}

fn node_endpoints() -> Vec<SocketAddrV4> {
    vec![v4("198.51.100.7:40000"), v4("192.168.50.20:40000")]
}

fn alpha_endpoints() -> Vec<SocketAddrV4> {
    vec![v4("203.0.113.20:51000")]
}

/// Of two nodes, handed over with the higher mesh IP first: the digest takes
/// them in rising order.
fn digest() -> [u8; 16] {
    list_digest(vec![
        (
            beta_cert().ip,
            beta_cert().encode().unwrap(),
            node_endpoints(),
        ),
        (
            alpha_cert().ip,
            alpha_cert().encode().unwrap(),
            alpha_endpoints(),
        ),
    ])
}

fn mesh_ip(host: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 77, 0, host)
}

/// An IPv4 packet with a UDP header: 10.77.0.2 to 10.77.0.3.
fn ip_packet(data: &[u8]) -> Vec<u8> {
    let total = 28 + data.len();
    let mut p = vec![0x45, 0, 0, total as u8, 0, 0, 0, 0, 64, 17, 0, 0];
    p.extend([10, 77, 0, 2, 10, 77, 0, 3]);
    p.extend([0x13, 0x88, 0x13, 0x89, 0, (8 + data.len()) as u8, 0, 0]);
    p.extend(data);
    p
}

/// GF(2^8), polynomial 0x11d.
fn gf_mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut r) = (u16::from(a), b, 0u16);
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= 0x11d;
        }
        b >>= 1;
    }
    r as u8
}

fn coefficient(seed: u16, counter: u64) -> u8 {
    let mut x =
        u32::from(seed).wrapping_mul(2_654_435_761) ^ (counter as u32).wrapping_mul(2_246_822_519);
    x ^= x >> 15;
    x = x.wrapping_mul(2_654_435_761);
    x ^= x >> 13;
    (x % 255) as u8 + 1
}

const REPAIR_SEED: u16 = 7;
/// The counters of the two packets the repair covers, and its own.
const REPAIR_OVER: [u64; 2] = [100, 101];
const REPAIR_AT: u64 = 102;

fn repair_packets() -> [Vec<u8>; 2] {
    [ip_packet(b"first"), ip_packet(b"the second one")]
}

/// The same two packets, with another datagram (101) between them that the
/// repair leaves out.
const BITMAP_OVER: [u64; 2] = [100, 102];
const BITMAP_AT: u64 = 103;

fn bitmap_repair() -> Message {
    let mut set = Set::new(3).unwrap();
    set.insert(0);
    set.insert(2);
    Message::Repair {
        base: BITMAP_OVER[0] as u32,
        set,
        seed: REPAIR_SEED,
        hold_ms: 300,
        symbol: repair_symbol(BITMAP_OVER),
    }
}

fn repair_symbol(over: [u64; 2]) -> Vec<u8> {
    let mut sum = Vec::new();
    for (fseq, (counter, packet)) in over.iter().zip(repair_packets()).enumerate() {
        let mut s = (packet.len() as u16).to_be_bytes().to_vec();
        s.push(1); // flow
        s.extend((fseq as u16).to_be_bytes());
        s.extend(packet);
        sum.resize(sum.len().max(s.len()), 0);
        let k = coefficient(REPAIR_SEED, *counter);
        for (d, b) in sum.iter_mut().zip(s) {
            *d ^= gf_mul(k, b);
        }
    }
    sum
}

/// One of every message, with who sends it (`true`: the initiator of the
/// handshake, the node) and the counter of its DATA packet.
fn messages() -> Vec<(bool, u64, Message)> {
    let mut set = Set::new(2).unwrap();
    set.insert(0);
    set.insert(1);
    let inner = Packet::Hs1 {
        init_idx: 5,
        msg: vec![0x55; 32],
    }
    .encode()
    .unwrap();
    let have = Have {
        epoch: 2,
        crl: 1,
        nodes: digest(),
    };
    let node = true;
    let lh = false;
    let mut v = vec![
        (lh, Message::Ping(0x1122_3344_5566_7788)),
        (node, Message::Pong(0x1122_3344_5566_7788)),
        (node, Message::Ip(ip_packet(b"hello"))),
        (
            node,
            Message::Register {
                epoch: 2,
                endpoints: node_endpoints(),
            },
        ),
        (
            lh,
            Message::Peer {
                endpoints: node_endpoints(),
                cert: beta_cert().encode().unwrap(),
            },
        ),
        (
            node,
            Message::Relay {
                ip: mesh_ip(3),
                inner: inner.clone(),
                pad: 4,
            },
        ),
        (lh, Message::Crl(crl().encode().unwrap())),
        (lh, Message::PadData(PadData::Bucket(256))),
        (
            lh,
            Message::Secret {
                epoch: 2,
                current: SecretBytes(SECRET),
                previous_not_after: 1_800_600_000,
            },
        ),
        (lh, Message::Web(WEB.to_owned())),
        (node, Message::WebAck(WEB.to_owned())),
        (
            node,
            Message::Rest {
                nonce: 9,
                answers: 0,
                ring_in: 270,
                have,
            },
        ),
        (lh, Message::RestAck(9)),
        (lh, Message::Ring(9)),
        (
            node,
            Message::RestProbe {
                nonce: 10,
                ring_in: 390,
            },
        ),
        (lh, Message::ProbeRing(10)),
        (lh, Message::PeerList(vec![mesh_ip(2), mesh_ip(3)])),
        (
            lh,
            Message::ProbeWait {
                nonce: 10,
                ask_in: 300,
                about: 3600,
            },
        ),
        (node, Message::ProbeDone),
        (
            node,
            Message::FlowIp {
                flow: 1,
                fseq: 0,
                packet: repair_packets()[0].clone(),
            },
        ),
        (
            node,
            Message::Repair {
                base: REPAIR_OVER[0] as u32,
                set,
                seed: REPAIR_SEED,
                hold_ms: 300,
                symbol: repair_symbol(REPAIR_OVER),
            },
        ),
        (
            node,
            Message::Report(Report {
                highest: 110,
                received: 108,
                silent: 0,
                age_ms: 12,
                missing: 101,
                bitmap: vec![0xfd, 0x01],
            }),
        ),
        (
            node,
            Message::Register6(vec![v6("[2001:db8::7]:40000"), v6("[fd00::7]:40000")]),
        ),
        (
            lh,
            Message::Peer6 {
                ip: mesh_ip(3),
                endpoints: vec![v6("[2001:db8::9]:40000")],
            },
        ),
        (node, Message::Caps(CAPS_IPV6 | CAPS_IPV6_EXIT)),
    ];
    let mut counters = [0u64; 2];
    v.drain(..)
        .map(|(from, m)| {
            let c = &mut counters[usize::from(from)];
            let n = *c;
            *c += 1;
            (from, n, m)
        })
        .collect()
}

fn list<T: std::fmt::Display>(v: &[T]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// What a decoded message says, in one line that another reader can make too.
fn fields(m: &Message) -> String {
    match m {
        Message::Ping(n) => format!("PING nonce={n}"),
        Message::Pong(n) => format!("PONG nonce={n}"),
        Message::Ip(p) => format!("IP packet={}", hex(p)),
        Message::Caps(flags) => format!("CAPS flags={flags}"),
        Message::Register { epoch, endpoints } => {
            format!("REGISTER epoch={epoch} endpoints={}", list(endpoints))
        }
        Message::Register6(e) => format!("REGISTER6 endpoints={}", list(e)),
        Message::Peer { endpoints, cert } => {
            format!("PEER endpoints={} cert={}", list(endpoints), hex(cert))
        }
        Message::Peer6 { ip, endpoints } => {
            format!("PEER6 ip={ip} endpoints={}", list(endpoints))
        }
        Message::Relay { ip, inner, pad } => {
            format!("RELAY ip={ip} pad={pad} inner={}", hex(inner))
        }
        Message::Crl(b) => format!("CRL list={}", hex(b)),
        Message::PadData(p) => format!("PAD_DATA value={}", p.to_wire()),
        Message::Secret {
            epoch,
            current,
            previous_not_after,
        } => format!(
            "SECRET epoch={epoch} secret={} previous_not_after={previous_not_after}",
            hex(&current.0)
        ),
        Message::Web(a) => format!("WEB address={a}"),
        Message::WebAck(a) => format!("WEB_ACK address={a}"),
        Message::Rest {
            nonce,
            answers,
            ring_in,
            have,
        } => format!(
            "REST nonce={nonce} answers={answers} ring_in={ring_in} epoch={} crl={} nodes={}",
            have.epoch,
            have.crl,
            hex(&have.nodes)
        ),
        Message::RestAck(n) => format!("REST_ACK nonce={n}"),
        Message::Ring(n) => format!("RING nonce={n}"),
        Message::RestProbe { nonce, ring_in } => {
            format!("REST_PROBE nonce={nonce} ring_in={ring_in}")
        }
        Message::ProbeRing(n) => format!("PROBE_RING nonce={n}"),
        Message::PeerList(v) => format!("PEER_LIST ips={}", list(v)),
        Message::ProbeWait {
            nonce,
            ask_in,
            about,
        } => format!("PROBE_WAIT nonce={nonce} ask_in={ask_in} about={about}"),
        Message::ProbeDone => "PROBE_DONE".to_owned(),
        Message::FlowIp { flow, fseq, packet } => {
            format!("FLOW_IP flow={flow} fseq={fseq} packet={}", hex(packet))
        }
        Message::Repair {
            base,
            set,
            seed,
            hold_ms,
            symbol,
        } => {
            let members: Vec<usize> = set.iter().collect();
            format!(
                "REPAIR base={base} span={} members={} seed={seed} hold_ms={hold_ms} symbol={}",
                set.span(),
                list(&members),
                hex(symbol)
            )
        }
        Message::Report(r) => format!(
            "REPORT highest={} received={} silent={} age_ms={} missing={} bitmap={}",
            r.highest,
            r.received,
            r.silent,
            r.age_ms,
            r.missing,
            hex(&r.bitmap)
        ),
    }
}

// ----- files and strings -----

fn joins() -> [(&'static str, String); 4] {
    [
        (
            "plain",
            meshd::ca::make_join_string("mesh.example.com:51820", &ca_pub(), &SECRET),
        ),
        (
            "epoch_tcp",
            meshd::ca::make_join_string_tcp(
                "203.0.113.5:51820",
                &ca_pub(),
                &SECRET,
                2,
                Some("8443"),
            ),
        ),
        (
            "web",
            format!(
                "{}?tcp=8443&web={WEB}",
                meshd::ca::make_join_string_at("mesh.example.com:51820", &ca_pub(), &SECRET, 3)
            ),
        ),
        // (last: 0.8 and 0.9 refuse it, and formats.sh takes the first)
        (
            "ipv6",
            meshd::ca::make_join_string("[2001:db8::1]:51820", &ca_pub(), &SECRET),
        ),
    ]
}

fn mesh_secrets() -> String {
    SecretSet::from_parts(2, SECRET, Some((OLD_SECRET, 1_800_600_000)))
        .unwrap()
        .to_toml()
}

fn key_file(key: &[u8; 32]) -> Vec<u8> {
    format!("{}\n", STANDARD.encode(key)).into_bytes()
}

/// The state directory inside the backup: name (a directory ends in `/`),
/// mode, contents.
fn lighthouse_files() -> Vec<(&'static str, u16, Vec<u8>)> {
    let mesh = "network = \"10.77.0.0/24\"\nendpoint = \"mesh.example.com:51820\"\n";
    let secrets = SecretSet::from_parts(1, SECRET, None).unwrap().to_toml();
    vec![
        ("ca.key", 0o600, key_file(&CA_SEED)),
        ("ca.pub", 0o644, key_file(&ca_pub())),
        ("crl", 0o644, crl().encode().unwrap()),
        ("crl.version", 0o644, b"1\n".to_vec()),
        ("expired/", 0o755, Vec::new()),
        ("issued/", 0o755, Vec::new()),
        ("issued/alpha.cert", 0o644, alpha_cert().encode().unwrap()),
        ("lighthouse.cert", 0o644, lh_cert().encode().unwrap()),
        ("lighthouse.key", 0o600, key_file(&LH_KEY)),
        ("mesh.toml", 0o644, mesh.as_bytes().to_vec()),
        ("pending/", 0o755, Vec::new()),
        ("revoked/", 0o755, Vec::new()),
        ("revoked/old.4.cert", 0o644, old_cert().encode().unwrap()),
        ("secrets/", 0o700, Vec::new()),
        ("secrets/mesh.secrets", 0o600, secrets.into_bytes()),
    ]
}

const BACKUP_LOG_N: u8 = 10;

fn backup_key(salt: &[u8], log_n: u8, r: u8, p: u8) -> [u8; 32] {
    let mut key = [0; 32];
    boring::pkcs5::scrypt(
        PASSWORD.as_bytes(),
        salt,
        1 << log_n,
        u64::from(r),
        u64::from(p),
        256 << 20,
        &mut key,
    )
    .unwrap();
    key
}

fn backup_plain() -> Vec<u8> {
    let mut out = u64::from(TS).to_be_bytes().to_vec();
    for (name, mode, data) in lighthouse_files() {
        out.push(name.len() as u8);
        out.extend(name.as_bytes());
        out.extend(mode.to_be_bytes());
        out.extend((data.len() as u32).to_be_bytes());
        out.extend(data);
    }
    out
}

fn backup_file(plain: &[u8], salt: [u8; 16], nonce: [u8; 12], log_n: u8) -> Vec<u8> {
    let mut out = b"meshdbak".to_vec();
    out.extend([1, log_n, 8, 1]);
    out.extend(salt);
    out.extend(nonce);
    let key = backup_key(&salt, log_n, 8, 1);
    let mut tag = [0; 16];
    let sealed = encrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&nonce),
        &out,
        plain,
        &mut tag,
    )
    .unwrap();
    out.extend(sealed);
    out.extend(tag);
    out
}

fn upgrade_from_the_web_server() -> String {
    format!(
        "GET /{} HTTP/1.1\r\nHost: mesh.example.com\r\nUpgrade: websocket\r\n\
         Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         X-Forwarded-For: 198.51.100.7\r\n\r\n",
        "A".repeat(24)
    )
}

// ----- what must be refused, one for each layer -----

/// A certificate or list with its signature made again over `body`.
fn signed(domain: &str, mut body: Vec<u8>) -> Vec<u8> {
    let message = [domain.as_bytes(), &body].concat();
    body.extend(ed25519_dalek::Signer::sign(&ca(), &message).to_bytes());
    body
}

fn refused() -> [(&'static str, Vec<u8>); 6] {
    // a datagram with the last bit of its tag flipped
    let hs1 = unhex(&hex(&Packet::Hs1 {
        init_idx: INIT_IDX,
        msg: handshake().msg[0].clone(),
    }
    .encode()
    .unwrap()));
    let mut tag = datagram(&SECRET, [0x51; 24], TS, &hs1, 501 - 38 - hs1.len());
    *tag.last_mut().unwrap() ^= 1;
    // an HS1 whose Noise message has a payload of one byte
    let mut payload = hs1.clone();
    payload.push(b'x');
    // alpha's certificate with the flag 2 set, properly signed
    let mut cert = alpha_cert().encode().unwrap();
    cert.truncate(cert.len() - 64);
    cert[11 + "alpha".len() + 37] |= 2;
    // a signed revocation list: version 2, serials 4 and 3 in that order
    let mut crl = 2u64.to_be_bytes().to_vec();
    crl.extend(2u32.to_be_bytes());
    crl.extend(4u64.to_be_bytes());
    crl.extend(3u64.to_be_bytes());
    // RELAY to 10.77.0.3, two bytes of padding, the second not zero
    let relay = vec![12, 10, 77, 0, 3, 0, 2, 0x04, 0x00, 0x01];
    // REPORT with highest = 110 and missing = 110, so no bit can follow
    let mut report = vec![28];
    for field in [110u64, 110, 0] {
        report.extend(field.to_be_bytes());
    }
    report.extend(0u16.to_be_bytes());
    report.extend(110u64.to_be_bytes());
    report.push(1);
    [
        ("datagram_tag", tag),
        ("hs1_payload", payload),
        ("certificate_flag", signed("meshd-cert-v1", cert)),
        ("revocation_list_order", signed("meshd-crl-v1", crl)),
        ("relay_padding", relay),
        ("report_bitmap", report),
    ]
}

// ----- the file -----

/// The vector file: `[section]` and `key = "text"` lines only. Byte strings
/// are in hex.
#[derive(Default)]
struct Out(String);

impl Out {
    fn section(&mut self, name: &str) {
        self.0 += &format!("\n[{name}]\n");
    }
    fn text(&mut self, key: &str, value: &str) {
        let v = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\r', "\\r")
            .replace('\n', "\\n");
        self.0 += &format!("{key} = \"{v}\"\n");
    }
    fn bytes(&mut self, key: &str, value: &[u8]) {
        self.text(key, &hex(value));
    }
}

fn build() -> String {
    let mut o = Out(
        "# Test vectors of docs/PROTOCOL.md. Written by tests/vectors.rs; do not edit.\n\
         # Byte strings are in hex. All keys here are for tests only.\n"
            .to_owned(),
    );
    let ts = u64::from(TS);

    o.section("keys");
    o.bytes("mesh_secret", &SECRET);
    o.bytes("ca_seed", &CA_SEED);
    o.bytes("ca_public", &ca_pub());
    for (name, key) in [
        ("lighthouse", &LH_KEY),
        ("alpha", &ALPHA_KEY),
        ("beta", &BETA_KEY),
        ("ephemeral_initiator", &E_INIT),
        ("ephemeral_responder", &E_RESP),
    ] {
        o.bytes(&format!("{name}_private"), key);
        o.bytes(&format!("{name}_public"), &x25519_public(key));
    }
    o.text("time", &ts.to_string());

    o.section("certificates");
    o.bytes("lighthouse", &lh_cert().encode().unwrap());
    o.bytes("alpha", &alpha_cert().encode().unwrap());
    o.bytes("beta", &beta_cert().encode().unwrap());
    o.bytes("revoked", &old_cert().encode().unwrap());
    o.bytes("revocation_list", &crl().encode().unwrap());
    o.text(
        "alpha_code",
        &verification_code("alpha", &x25519_public(&ALPHA_KEY)),
    );

    let hs = handshake();
    let hs1 = Packet::Hs1 {
        init_idx: INIT_IDX,
        msg: hs.msg[0].clone(),
    }
    .encode()
    .unwrap();
    let hs2 = Packet::Hs2 {
        resp_idx: RESP_IDX,
        init_idx: INIT_IDX,
        msg: hs.msg[1].clone(),
    }
    .encode()
    .unwrap();
    let hs3 = Packet::Hs3 {
        resp_idx: RESP_IDX,
        msg: hs.msg[2].clone(),
    }
    .encode()
    .unwrap();

    o.section("datagram");
    o.bytes("k_mask", &mac(&SECRET, b"meshd-obfs-v4 k_mask"));
    o.bytes("k_tag", &mac(&SECRET, b"meshd-obfs-v4 k_tag"));
    o.bytes("k_stream", &mac(&SECRET, b"meshd-obfs-v4 k_stream"));
    let pad = 501 - 38 - hs1.len();
    o.bytes("nonce", &[0x51; 24]);
    o.bytes("packet", &hs1);
    o.text("padding", &pad.to_string());
    o.bytes("datagram", &datagram(&SECRET, [0x51; 24], TS, &hs1, pad));
    // the same HS1, saying whom it is for
    let k_for = mac(&SECRET, b"meshd-obfs-v4 k_for");
    o.bytes("k_for", &k_for);
    for (name, nonce, who) in [
        ("lighthouse", [0x52; 24], &b"lighthouse"[..]),
        ("alpha", [0x53; 24], &[10, 77, 0, 2]),
    ] {
        let mark = mac(&k_for, who)[..8].to_vec();
        let mut d = datagram(&SECRET, nonce, TS, &hs1, pad);
        let at = 24 + 6 + hs1.len();
        let mut inner = d[24..d.len() - 8].to_vec();
        let k_mask = mac(&SECRET, b"meshd-obfs-v4 k_mask");
        xchacha(&k_mask, &nonce, &mut inner);
        inner[at - 24..at - 16].copy_from_slice(&mark);
        xchacha(&k_mask, &nonce, &mut inner);
        d.truncate(24);
        d.extend(inner);
        let tag = mac(&mac(&SECRET, b"meshd-obfs-v4 k_tag"), &d);
        d.extend(&tag[..8]);
        o.bytes(&format!("mark_{name}"), &mark);
        o.bytes(&format!("datagram_for_{name}"), &d);
    }

    o.section("handshake");
    o.bytes("hs1", &hs1);
    o.bytes("hs2", &hs2);
    o.bytes("hs3", &hs3);

    o.section("enrollment");
    let enroll = [
        (
            "request",
            Packet::EnrollRequest {
                pubkey: x25519_public(&ALPHA_KEY),
                name: "alpha".to_owned(),
            },
        ),
        ("pending", Packet::EnrollPending),
        (
            "issued",
            Packet::EnrollIssued {
                cert: alpha_cert().encode().unwrap(),
            },
        ),
        ("taken", Packet::EnrollTaken),
    ];
    for (name, p) in enroll {
        o.bytes(name, &p.encode().unwrap());
    }
    o.bytes("cover_frame", &[0xfe]);

    for (from_node, counter, m) in messages() {
        let plain = m.encode().unwrap();
        let (t, to) = if from_node {
            (&hs.init, RESP_IDX)
        } else {
            (&hs.resp, INIT_IDX)
        };
        let line = fields(&m);
        o.section(&format!("message_{}", plain[0]));
        o.text("from", if from_node { "initiator" } else { "responder" });
        o.text("counter", &counter.to_string());
        o.text("fields", &line);
        o.bytes("plain", &plain);
        o.bytes("data_packet", &data_packet(t, to, counter, &plain));
    }

    // From 29 on a message may get longer: what follows the known fields is
    // ignored (section 16).
    for (_, _, m) in messages() {
        let grows = matches!(
            m,
            Message::Register6(_) | Message::Peer6 { .. } | Message::Caps(_)
        );
        if grows {
            let mut plain = m.encode().unwrap();
            o.section(&format!("longer_{}", plain[0]));
            plain.extend(AFTER_THE_FIELDS);
            o.text("fields", &fields(&m));
            o.bytes("plain", &plain);
        }
    }

    // The IPv6 mesh address follows from the CA's key and the IPv4 one.
    o.section("ipv6_address");
    o.text("mesh_ip", &mesh_ip(2).to_string());
    let address = mesh6_addr(mesh6_prefix(&ca_pub()), mesh_ip(2));
    o.text("address", &address.to_string());

    o.section("repair");
    let [first, second] = repair_packets();
    o.bytes("packet_at_100", &first);
    o.bytes("packet_at_101", &second);
    o.text("seed", &REPAIR_SEED.to_string());
    o.bytes(
        "coefficients",
        &REPAIR_OVER.map(|c| coefficient(REPAIR_SEED, c)),
    );
    o.bytes("symbol", &repair_symbol(REPAIR_OVER));
    o.text("sent_at_counter", &REPAIR_AT.to_string());

    o.section("repair_bitmap");
    let m = bitmap_repair();
    o.text("fields", &fields(&m));
    o.bytes("plain", &m.encode().unwrap());
    o.bytes(
        "coefficients",
        &BITMAP_OVER.map(|c| coefficient(REPAIR_SEED, c)),
    );
    o.text("sent_at_counter", &BITMAP_AT.to_string());

    o.section("node_list");
    o.text("endpoints", &list(&node_endpoints()));
    o.bytes("cert", &beta_cert().encode().unwrap());
    o.text("mesh_ip", &beta_cert().ip.to_string());
    o.text("second_endpoints", &list(&alpha_endpoints()));
    o.bytes("second_cert", &alpha_cert().encode().unwrap());
    o.text("second_mesh_ip", &alpha_cert().ip.to_string());
    o.bytes("digest", &digest());

    o.section("refused");
    for (name, bytes) in refused() {
        o.bytes(name, &bytes);
    }

    o.section("tcp");
    let obfs = Obfs::new(&SECRET);
    for (name, dir, nonce) in [
        ("client", Dir::ClientToServer, [0x61; 24]),
        ("server", Dir::ServerToClient, [0x62; 24]),
    ] {
        let mask = LenMask::new(&obfs.newest_stream_key(), dir, &nonce);
        let mut writer = FrameWriter::new(mask);
        let mut stream = nonce.to_vec();
        for (n, packet) in [hs1.as_slice(), &[0xfe]].into_iter().enumerate() {
            let d = datagram(&SECRET, [0x70 + n as u8; 24], TS, packet, 20);
            writer.encode(&d, &mut stream).unwrap();
            o.bytes(&format!("{name}_datagram_{n}"), &d);
        }
        o.bytes(&format!("{name}_stream"), &stream);
    }

    o.section("https");
    let request = upgrade_from_the_web_server();
    o.text("path", &format!("/{}", "A".repeat(24)));
    o.text("request", &request);
    // the same from a visitor on IPv6
    o.text(
        "request_ipv6",
        &request.replace("198.51.100.7", "2001:db8::7"),
    );
    o.text(
        "response",
        &meshd::web::switching_protocols("dGhlIHNhbXBsZSBub25jZQ=="),
    );

    o.section("join_strings");
    for (name, s) in joins() {
        o.text(name, &s);
    }

    o.section("mesh_secrets");
    o.bytes("current", &SECRET);
    o.bytes("previous", &OLD_SECRET);
    o.text("file", &mesh_secrets());

    o.section("backup");
    let plain = backup_plain();
    o.text("password", PASSWORD);
    o.bytes("salt", &[0x81; 16]);
    o.bytes("nonce", &[0x82; 12]);
    o.bytes("plain", &plain);
    o.bytes(
        "file",
        &backup_file(&plain, [0x81; 16], [0x82; 12], BACKUP_LOG_N),
    );

    o.0
}

#[test]
fn the_vectors_are_what_the_code_makes() {
    let now = build();
    if std::env::var_os("MESHD_WRITE_VECTORS").is_some() {
        fs::create_dir_all(path().parent().unwrap()).unwrap();
        fs::write(path(), &now).unwrap();
    }
    let kept = fs::read_to_string(path()).expect("tests/vectors/protocol.toml");
    for (n, (a, b)) in kept.lines().zip(now.lines()).enumerate() {
        assert_eq!(a, b, "line {} differs", n + 1);
    }
    assert_eq!(kept, now);
}

fn session_vectors() -> toml::Table {
    // (while the file is being written, the other test may not be done)
    let text = match std::env::var_os("MESHD_WRITE_VECTORS") {
        Some(_) => build(),
        None => fs::read_to_string(path()).unwrap(),
    };
    toml::from_str(&text).unwrap()
}

#[test]
fn the_code_reads_the_vectors() {
    let v = session_vectors();
    let text = |s: &str, k: &str| v[s][k].as_str().unwrap().to_owned();
    let bytes = |s: &str, k: &str| unhex(&text(s, k));
    let now = u64::from(TS);
    let ca_pub: [u8; 32] = bytes("keys", "ca_public").try_into().unwrap();

    // certificates and the list
    let list_ = Crl::decode(&bytes("certificates", "revocation_list")).unwrap();
    list_.verify(&ca_pub).unwrap();
    for name in ["lighthouse", "alpha", "beta"] {
        let c = Cert::decode(&bytes("certificates", name)).unwrap();
        c.verify(&ca_pub, now, Some(&list_)).unwrap();
        assert_eq!(c.name, name);
    }
    let revoked = Cert::decode(&bytes("certificates", "revoked")).unwrap();
    assert!(revoked.verify(&ca_pub, now, Some(&list_)).is_err());
    revoked.verify(&ca_pub, now, None).unwrap();

    // the datagram
    let obfs = Obfs::new(&SECRET);
    let opened = obfs.open_at(&bytes("datagram", "datagram"), now).unwrap();
    assert_eq!(opened.packet, bytes("datagram", "packet"));
    assert_eq!(opened.ts, TS);
    let studio = Addressee::Node(Ipv4Addr::new(10, 77, 0, 2));
    for (name, to) in [("lighthouse", Addressee::Lighthouse), ("alpha", studio)] {
        let d = bytes("datagram", &format!("datagram_for_{name}"));
        for me in [Addressee::Lighthouse, studio] {
            let obfs = Obfs::new(&SECRET);
            obfs.set_me(me);
            let opened = obfs.open_at(&d, now);
            assert_eq!(opened.is_ok(), me == to, "for {name}, at {me:?}");
        }
    }

    // the handshake: what the responder can read without the ephemeral
    let Packet::Hs1 { msg, .. } = Packet::decode(&bytes("handshake", "hs1")).unwrap() else {
        panic!("not an HS1");
    };
    let cert = bytes("certificates", "lighthouse");
    Responder::new(&LH_KEY, cert)
        .unwrap()
        .read_msg1(&msg)
        .unwrap();
    for k in ["hs2", "hs3"] {
        Packet::decode(&bytes("handshake", k)).unwrap();
    }
    for k in ["request", "pending", "issued", "taken"] {
        Packet::decode(&bytes("enrollment", k)).unwrap();
    }
    assert!(Packet::decode(&bytes("enrollment", "cover_frame")).is_err());

    // every message
    let mut seen = Vec::new();
    for (name, table) in &v {
        let Some(number) = name.strip_prefix("message_") else {
            continue;
        };
        let plain = unhex(table["plain"].as_str().unwrap());
        let m = Message::decode(&plain).unwrap();
        assert_eq!(fields(&m), table["fields"].as_str().unwrap());
        assert_eq!(m.encode().unwrap(), plain);
        Packet::decode(&unhex(table["data_packet"].as_str().unwrap())).unwrap();
        seen.push(number.parse::<u8>().unwrap());
    }
    seen.sort_unstable();
    let all: Vec<u8> = [0, 1, 2].into_iter().chain(10..=31).collect();
    assert_eq!(seen, all);

    // longer than the fields known here: taken, the rest ignored
    for number in [29, 30, 31] {
        let longer = bytes(&format!("longer_{number}"), "plain");
        let m = Message::decode(&longer).unwrap();
        assert_eq!(fields(&m), text(&format!("longer_{number}"), "fields"));
        let short = bytes(&format!("message_{number}"), "plain");
        assert_eq!(m.encode().unwrap(), short);
        assert_eq!(longer, [&short[..], &AFTER_THE_FIELDS].concat());
    }

    // repair: the second packet is lost, and the vector repair restores it
    let mut rx = Rx::new();
    let mut got = Vec::new();
    let t = Instant::now();
    for (number, counter) in [("message_26", REPAIR_OVER[0]), ("message_27", REPAIR_AT)] {
        let m = Message::decode(&bytes(number, "plain")).unwrap();
        rx.receive(t, 1, counter, m, &mut got);
    }
    assert_eq!(
        got,
        [
            bytes("repair", "packet_at_100"),
            bytes("repair", "packet_at_101")
        ]
    );

    // the REPAIR that names two of three
    let mut rx = Rx::new();
    let mut got = Vec::new();
    for (section, counter) in [("message_26", BITMAP_OVER[0]), ("repair_bitmap", BITMAP_AT)] {
        let m = Message::decode(&bytes(section, "plain")).unwrap();
        if section == "repair_bitmap" {
            assert_eq!(fields(&m), text(section, "fields"));
        }
        rx.receive(t, 1, counter, m, &mut got);
    }
    assert_eq!(
        got,
        [
            bytes("repair", "packet_at_100"),
            bytes("repair", "packet_at_101")
        ]
    );

    // the node list, whichever way round it is handed over
    let node = |cert: &str, ip: &str, endpoints: &str| {
        (
            text("node_list", ip).parse().unwrap(),
            bytes("node_list", cert),
            text("node_list", endpoints).split(',').map(v4).collect(),
        )
    };
    let nodes = vec![
        node("cert", "mesh_ip", "endpoints"),
        node("second_cert", "second_mesh_ip", "second_endpoints"),
    ];
    let mut reversed = nodes.clone();
    reversed.reverse();
    for nodes in [nodes, reversed] {
        assert_eq!(list_digest(nodes)[..], bytes("node_list", "digest"));
    }

    // what is refused; each beside the same thing put right
    let bad = |name: &str| bytes("refused", name);
    let mut fixed = bad("datagram_tag");
    // (its own: the datagram put right has been opened above, once is all)
    let fresh = Obfs::new(&SECRET);
    assert!(fresh.open_at(&fixed, now).is_err());
    *fixed.last_mut().unwrap() ^= 1;
    fresh.open_at(&fixed, now).unwrap();

    let Packet::Hs1 { msg, .. } = Packet::decode(&bad("hs1_payload")).unwrap() else {
        panic!("not an HS1");
    };
    let read = |msg: &[u8]| {
        Responder::new(&LH_KEY, bytes("certificates", "lighthouse"))
            .unwrap()
            .read_msg1(msg)
            .map_err(|e| e.to_string())
    };
    assert!(read(&msg).unwrap_err().contains("no payload"));
    read(&msg[..msg.len() - 1]).unwrap();

    let flagged = Cert::decode(&bad("certificate_flag"));
    let err = flagged.map(|_| ()).unwrap_err().to_string();
    assert!(err.contains("flag"), "{err}");

    let err = Crl::decode(&bad("revocation_list_order"))
        .map(|_| ())
        .unwrap_err();
    assert!(err.to_string().contains("ascending"), "{err}");

    let mut fixed = bad("relay_padding");
    assert!(Message::decode(&fixed).is_err());
    *fixed.last_mut().unwrap() = 0;
    Message::decode(&fixed).unwrap();

    let mut fixed = bad("report_bitmap");
    assert!(Message::decode(&fixed).is_err());
    fixed.pop();
    Message::decode(&fixed).unwrap();

    // the TCP stream
    for (name, dir) in [
        ("client", Dir::ClientToServer),
        ("server", Dir::ServerToClient),
    ] {
        let stream = bytes("tcp", &format!("{name}_stream"));
        let nonce: [u8; 24] = stream[..24].try_into().unwrap();
        let mut r = FrameReader::new(LenMask::new(&obfs.newest_stream_key(), dir, &nonce));
        r.push(&stream[24..]);
        for n in 0..2 {
            let d = r.next_frame().unwrap().unwrap();
            assert_eq!(d, bytes("tcp", &format!("{name}_datagram_{n}")));
        }
        r.finish().unwrap();
    }

    // HTTPS
    let request = text("https", "request");
    let head = meshd::web::parse_request(request.as_bytes(), &[text("https", "path")]).unwrap();
    meshd::webtls::check_upgrade(text("https", "response").as_bytes(), &head.key).unwrap();
    assert_eq!(head.client.to_string(), "198.51.100.7");
    let request = text("https", "request_ipv6");
    let head = meshd::web::parse_request(request.as_bytes(), &[text("https", "path")]).unwrap();
    assert_eq!(head.client.to_string(), "2001:db8::7");

    // join strings
    for (name, address, epoch) in [
        ("ipv6", "[2001:db8::1]:51820", 1),
        ("plain", "mesh.example.com:51820", 1),
        ("epoch_tcp", "203.0.113.5:51820", 2),
        ("web", "mesh.example.com:51820", 3),
    ] {
        let j = meshd::ca::parse_join_string(&text("join_strings", name)).unwrap();
        assert_eq!(
            (j.endpoint.to_string(), j.ca_pub, j.secret, j.epoch),
            (address.to_owned(), ca_pub, SECRET, epoch)
        );
    }

    // mesh.secrets
    let s = SecretSet::from_toml(&text("mesh_secrets", "file")).unwrap();
    assert_eq!((s.epoch(), s.current()), (2, &SECRET));
    assert_eq!(s.previous_not_after(), Some(1_800_600_000));

    // the backup
    let dir = scratch("read");
    let file = dir.join("backup");
    fs::write(&file, bytes("backup", "file")).unwrap();
    let restored = meshd::backup::restore(&dir.join("lh"), &file, PASSWORD).unwrap();
    assert_eq!(restored.created, now);
    for (name, mode, data) in lighthouse_files() {
        let got = fs::metadata(dir.join("lh").join(name)).unwrap();
        assert_eq!(got.permissions().mode() & 0o777, u32::from(mode), "{name}");
        // (the list's floor is raised by a restore)
        if !name.ends_with('/') && name != "crl.version" {
            assert_eq!(fs::read(dir.join("lh").join(name)).unwrap(), data, "{name}");
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}

fn scratch(what: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("meshd-vectors-{what}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn exchange(a: &mut Session, b: &snow::StatelessTransportState) {
    let (counter, ct) = a.seal(b"to the other").unwrap();
    let mut out = [0; 64];
    let n = b.read_message(counter, &ct, &mut out).unwrap();
    assert_eq!(&out[..n], b"to the other");
    let mut ct = [0; 64];
    let n = b.write_message(5, b"and back", &mut ct).unwrap();
    assert_eq!(a.open(5, &ct[..n]).unwrap(), b"and back");
}

#[test]
fn what_the_code_makes_with_its_own_randomness_is_built_the_same() {
    // the datagram, under the nonce the program drew
    let packet = vec![7; 100];
    let d = Obfs::new(&SECRET)
        .seal(PacketKind::Control, &packet, PadPolicy::Random(63))
        .unwrap();
    let nonce: [u8; 24] = d[..24].try_into().unwrap();
    let opened = Obfs::new(&SECRET)
        .open_at(&d, meshd::cert::now_unix())
        .unwrap();
    assert_eq!(
        datagram(&SECRET, nonce, opened.ts, &packet, d.len() - 38 - 100),
        d
    );

    // the handshake: the program against the Noise of the vectors, both ways
    let ca_pub = ca_pub();
    let anchor = TrustAnchor {
        ca_pub: &ca_pub,
        crl: None,
        now: u64::from(TS),
    };
    let lh = lh_cert().encode().unwrap();
    let alpha = alpha_cert().encode().unwrap();
    let mut buf = vec![0; 2000];
    let mut payload = vec![0; 2000];

    let mut i = Initiator::new(&ALPHA_KEY, alpha.clone()).unwrap();
    let mut r = noise(&LH_KEY, Some(&E_RESP)).build_responder().unwrap();
    let m1 = i.write_msg1().unwrap();
    assert_eq!(r.read_message(&m1, &mut payload).unwrap(), 0);
    let n = r.write_message(&lh, &mut buf).unwrap();
    let accepted = i
        .read_msg2(&buf[..n], &anchor, |_| Ok(()))
        .map_err(|_| "msg2")
        .unwrap();
    let (m3, mut session, _) = accepted.write_msg3().unwrap();
    let n = r.read_message(&m3, &mut payload).unwrap();
    assert_eq!(&payload[..n], alpha);
    exchange(&mut session, &r.into_stateless_transport_mode().unwrap());

    let mut p = Responder::new(&LH_KEY, lh.clone()).unwrap();
    let mut i = noise(&ALPHA_KEY, Some(&E_INIT)).build_initiator().unwrap();
    let n = i.write_message(&[], &mut buf).unwrap();
    p.read_msg1(&buf[..n]).unwrap();
    let m2 = p.write_msg2().unwrap();
    let n = i.read_message(&m2, &mut payload).unwrap();
    assert_eq!(&payload[..n], lh);
    let n = i.write_message(&alpha, &mut buf).unwrap();
    let (mut session, _) = p
        .read_msg3(&buf[..n], &anchor, |_| Ok(()))
        .map_err(|_| "msg3")
        .unwrap();
    exchange(&mut session, &i.into_stateless_transport_mode().unwrap());

    // a backup, under the salt and nonce the program drew
    let dir = scratch("write");
    let file = dir.join("backup");
    fs::write(&file, backup_file(&backup_plain(), [1; 16], [2; 12], 10)).unwrap();
    meshd::backup::restore(&dir.join("lh"), &file, PASSWORD).unwrap();
    let again = dir.join("again");
    meshd::backup::backup(&dir.join("lh"), &again, PASSWORD).unwrap();
    let made = fs::read(&again).unwrap();
    assert_eq!(&made[..12], b"meshdbak\x01\x11\x08\x01");
    let salt: [u8; 16] = made[12..28].try_into().unwrap();
    let nonce: [u8; 12] = made[28..40].try_into().unwrap();
    let key = backup_key(&salt, 17, 8, 1);
    let (body, tag) = made[40..].split_at(made.len() - 56);
    let plain = decrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&nonce),
        &made[..40],
        body,
        tag,
    )
    .unwrap();
    assert_eq!(backup_file(&plain, salt, nonce, 17), made);
    // the same files, in the same form
    for (name, _, data) in lighthouse_files() {
        if !name.ends_with('/') && name != "crl.version" {
            let mut entry = vec![name.len() as u8];
            entry.extend(name.as_bytes());
            assert!(
                plain.windows(entry.len()).any(|w| w == entry),
                "{name} is not in the backup"
            );
            assert!(plain.windows(data.len()).any(|w| w == data), "{name}");
        }
    }
    fs::remove_dir_all(&dir).unwrap();
}
