//! The HTTPS fallback's TLS client against a real TLS server (BoringSSL's, in this
//! process): what it verifies, what it decompresses and what its ClientHello says.

use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor, SslMethod};
use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use boring::x509::{X509NameBuilder, X509};
use meshd::webtls::{Connector, Error};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

const DOMAIN: &str = "mesh.example.org";

struct Ca {
    cert: X509,
    key: PKey<Private>,
}

fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn certificate(cn: &str, key: &PKey<Private>, issuer: Option<&Ca>) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    b.set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(issuer.map_or(&*name, |ca| ca.cert.subject_name()))
        .unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    b.set_pubkey(key).unwrap();
    match issuer {
        None => {
            b.append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            b.append_extension(&KeyUsage::new().critical().key_cert_sign().build().unwrap())
                .unwrap();
        }
        Some(ca) => {
            let san = SubjectAlternativeName::new()
                .dns(cn)
                .build(&b.x509v3_context(Some(&ca.cert), None))
                .unwrap();
            b.append_extension(&san).unwrap();
        }
    }
    b.sign(issuer.map_or(key, |ca| &ca.key), MessageDigest::sha256())
        .unwrap();
    b.build()
}

fn new_ca() -> Ca {
    let key = new_key();
    let cert = certificate("meshd test root", &key, None);
    Ca { cert, key }
}

/// How the test server compresses its certificate chain.
#[derive(Clone, Copy)]
enum Compression {
    None,
    Brotli,
    Garbage,
    /// A valid brotli stream that unpacks to far more than any certificate chain.
    Bomb,
}

struct Compressor {
    kind: Compression,
    used: Arc<AtomicUsize>,
}

impl CertificateCompressor for Compressor {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = false;

    fn compress<W: Write>(&self, input: &[u8], output: &mut W) -> std::io::Result<()> {
        self.used.fetch_add(1, Ordering::SeqCst);
        let bomb = vec![0u8; 8 << 20];
        let input = match self.kind {
            Compression::Garbage => return output.write_all(&[0xff; 64]),
            Compression::Bomb => &bomb[..],
            _ => input,
        };
        let mut w = brotli::CompressorWriter::new(output, 4096, 5, 22);
        w.write_all(input)?;
        w.flush()
    }
}

/// The SNI and the ALPN protocol a server saw.
type Seen = mpsc::Receiver<(String, Vec<u8>)>;

/// A TLS server for one connection that echoes what it is sent. Also reports the SNI and
/// ALPN it saw.
fn server(ca: &Ca, name: &str, compression: Compression) -> (SocketAddr, Arc<AtomicUsize>, Seen) {
    let key = new_key();
    let leaf = certificate(name, &key, Some(ca));
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    b.set_private_key(&key).unwrap();
    b.set_certificate(&leaf).unwrap();
    let used = Arc::new(AtomicUsize::new(0));
    if !matches!(compression, Compression::None) {
        b.add_certificate_compression_algorithm(Compressor {
            kind: compression,
            used: used.clone(),
        })
        .unwrap();
    }
    b.set_alpn_select_callback(|_, offered| {
        boring::ssl::select_next_proto(b"\x08http/1.1", offered)
            .ok_or(boring::ssl::AlpnError::NOACK)
    });
    let acceptor = b.build();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let (s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let Ok(mut t) = acceptor.accept(s) else {
            return;
        };
        let sni = t
            .ssl()
            .servername(boring::ssl::NameType::HOST_NAME)
            .unwrap_or("")
            .to_string();
        let alpn = t.ssl().selected_alpn_protocol().unwrap_or(b"").to_vec();
        let _ = tx.send((sni, alpn));
        let mut buf = [0u8; 4096];
        while let Ok(n) = t.read(&mut buf) {
            if n == 0 || t.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    });
    (addr, used, rx)
}

fn dial(addr: SocketAddr) -> TcpStream {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    s
}

fn trusting(ca: &Ca) -> Connector {
    Connector::with_roots(&[&ca.cert.to_der().unwrap()]).unwrap()
}

fn echo(t: &mut (impl Read + Write)) {
    t.write_all(b"ping").unwrap();
    let mut got = [0u8; 4];
    t.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"ping");
}

#[test]
fn a_trusted_certificate_for_the_name_is_accepted_and_bytes_pass() {
    let ca = new_ca();
    let (addr, _, seen) = server(&ca, DOMAIN, Compression::None);
    let mut t = trusting(&ca).connect(DOMAIN, dial(addr)).unwrap();
    echo(&mut t);
    assert_eq!(
        seen.recv().unwrap(),
        (DOMAIN.to_string(), b"http/1.1".to_vec())
    );
}

#[test]
fn a_certificate_from_an_unknown_issuer_is_refused() {
    let (addr, _, _) = server(&new_ca(), DOMAIN, Compression::None);
    let other = new_ca();
    let e = trusting(&other).connect(DOMAIN, dial(addr)).unwrap_err();
    assert!(matches!(e, Error::Certificate(_)), "{e:?}");
}

#[test]
fn the_web_roots_do_not_include_a_private_issuer() {
    let ca = new_ca();
    let (addr, _, _) = server(&ca, DOMAIN, Compression::None);
    let e = Connector::web()
        .unwrap()
        .connect(DOMAIN, dial(addr))
        .unwrap_err();
    assert!(matches!(e, Error::Certificate(_)), "{e:?}");
}

#[test]
fn a_trusted_certificate_for_another_name_is_refused() {
    let ca = new_ca();
    let (addr, _, _) = server(&ca, "other.example.org", Compression::None);
    let e = trusting(&ca).connect(DOMAIN, dial(addr)).unwrap_err();
    assert!(matches!(e, Error::Certificate(_)), "{e:?}");
}

#[test]
fn a_brotli_compressed_certificate_is_decompressed_and_verified() {
    let ca = new_ca();
    let (addr, used, _) = server(&ca, DOMAIN, Compression::Brotli);
    let mut t = trusting(&ca).connect(DOMAIN, dial(addr)).unwrap();
    echo(&mut t);
    assert_eq!(
        used.load(Ordering::SeqCst),
        1,
        "the server did not compress"
    );
}

#[test]
fn a_certificate_that_does_not_decompress_fails_the_handshake() {
    for kind in [Compression::Garbage, Compression::Bomb] {
        let ca = new_ca();
        let (addr, used, _) = server(&ca, DOMAIN, kind);
        let e = trusting(&ca).connect(DOMAIN, dial(addr)).unwrap_err();
        assert!(matches!(e, Error::Handshake(_)), "{e:?}");
        assert_eq!(used.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn a_server_that_is_not_tls_fails_the_handshake() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        let _ = s.read(&mut [0u8; 4096]);
    });
    let e = Connector::web()
        .unwrap()
        .connect(DOMAIN, dial(addr))
        .unwrap_err();
    assert!(matches!(e, Error::Handshake(_)), "{e:?}");
}

/// The extensions of the ClientHello a connector sends, in wire order.
fn client_hello(connector: &Connector) -> Vec<(u16, Vec<u8>)> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut head = [0u8; 5];
        s.read_exact(&mut head).unwrap();
        let mut body = vec![0u8; u16::from_be_bytes([head[3], head[4]]) as usize];
        s.read_exact(&mut body).unwrap();
        body
    });
    let _ = connector.connect(DOMAIN, dial(addr));
    let b = t.join().unwrap();
    let be = |i: usize| u16::from_be_bytes([b[i], b[i + 1]]) as usize;
    let mut p = 4 + 2 + 32; // handshake header, version, random
    p += 1 + b[p] as usize; // session id
    p += 2 + be(p); // cipher suites
    p += 1 + b[p] as usize; // compression methods
    let end = p + 2 + be(p);
    p += 2;
    let mut out = Vec::new();
    while p < end {
        let (kind, len) = (be(p) as u16, be(p + 2));
        out.push((kind, b[p + 4..p + 4 + len].to_vec()));
        p += 4 + len;
    }
    out
}

fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

#[test]
fn the_client_hello_has_chromes_extensions() {
    let hello = client_hello(&Connector::web().unwrap());
    let mut kinds: Vec<u16> = hello
        .iter()
        .map(|e| e.0)
        .filter(|k| !is_grease(*k))
        .collect();
    kinds.sort_unstable();
    // server_name, status_request, supported_groups, ec_point_formats,
    // signature_algorithms, ALPN, SCT, extended_master_secret, compress_certificate,
    // session_ticket, supported_versions, psk_key_exchange_modes, server_padding,
    // key_share, trust_anchors, encrypted_client_hello (GREASE), renegotiation_info
    assert_eq!(
        kinds,
        [0, 5, 10, 11, 13, 16, 18, 23, 27, 35, 43, 45, 51, 0x12e0, 0xca34, 0xfe0d, 0xff01]
    );
    assert_eq!(hello.iter().filter(|e| is_grease(e.0)).count(), 2);
    let value = |k: u16| &hello.iter().find(|e| e.0 == k).unwrap().1;
    assert_eq!(value(16), b"\x00\x09\x08http/1.1");
    assert_eq!(
        value(27),
        &[2, 0, 2],
        "certificate compression: brotli only"
    );
    assert_eq!(value(0x12e0), &[0, 0]);
    // 184 bytes of trust anchor IDs, as Chrome 158 sends them
    assert_eq!(value(0xca34).len(), 186);
}

#[test]
fn the_extension_order_changes_from_connection_to_connection() {
    let c = Connector::web().unwrap();
    let order = || -> Vec<u16> {
        client_hello(&c)
            .iter()
            .map(|e| e.0)
            .filter(|k| !is_grease(*k))
            .collect()
    };
    let first = order();
    assert!((0..4).any(|_| order() != first));
}
