//! The TLS client of the HTTPS fallback: the handshake Chrome makes when it opens a
//! WebSocket, with the server's certificate and name verified against the web's root
//! certificates, which are built in.
//!
//! The ClientHello is right for one version of Chrome ([`CHROME_VERSION`]) and ages with
//! it; CI compares it with the current Chrome's. TLS is the disguise here, not the
//! security: what travels inside is sealed by meshd itself.

use std::io::{self, Read, Write};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;

use crate::web::{accept_key, WebAddr};

use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, HandshakeError, SslConnector,
    SslMethod, SslSignatureAlgorithm, SslVersion,
};
use boring::x509::store::X509StoreBuilder;
use boring::x509::verify::X509CheckFlags;
use boring::x509::{X509VerifyError, X509};

/// The Chrome whose handshake this is.
pub const CHROME_VERSION: u32 = 159;

/// Chrome's cipher suites for TLS 1.2, in its order (those of TLS 1.3 are BoringSSL's).
const CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:\
AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

const GROUPS: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// Signature algorithms, in Chrome's order.
const SIGNATURES: [SslSignatureAlgorithm; 11] = [
    SslSignatureAlgorithm::ML_DSA_44,
    SslSignatureAlgorithm::ML_DSA_65,
    SslSignatureAlgorithm::ML_DSA_87,
    SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
    SslSignatureAlgorithm::RSA_PKCS1_SHA256,
    SslSignatureAlgorithm::ECDSA_SECP384R1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA384,
    SslSignatureAlgorithm::RSA_PKCS1_SHA384,
    SslSignatureAlgorithm::RSA_PSS_RSAE_SHA512,
    SslSignatureAlgorithm::RSA_PKCS1_SHA512,
];

/// The trust anchor IDs Chrome asks for, each with its length in front.
#[rustfmt::skip]
const TRUST_ANCHORS: &[u8] = &[
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x01,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x06,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x0d,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x0e,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x0f,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x12,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x13,
    0x05, 0x82, 0xdf, 0x13, 0x02, 0x14,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12,
    0x08, 0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13,
    0x04, 0xd6, 0x79, 0x09, 0x01,
    0x04, 0xd6, 0x79, 0x09, 0x04,
    0x04, 0xd6, 0x79, 0x09, 0x05,
    0x04, 0xd6, 0x79, 0x09, 0x06,
    0x04, 0xd6, 0x79, 0x09, 0x07,
    0x04, 0xd6, 0x79, 0x09, 0x08,
    0x04, 0xd6, 0x79, 0x09, 0x0a,
    0x04, 0xd6, 0x79, 0x09, 0x0b,
    0x04, 0xd6, 0x79, 0x09, 0x0c,
    0x04, 0xd6, 0x79, 0x09, 0x0d,
    0x04, 0xd6, 0x79, 0x09, 0x0f,
];

/// More than any certificate chain: what a compressed one may unpack to.
const MAX_CERTIFICATES: usize = 128 * 1024;

/// Why a TLS connection was not made.
#[derive(Debug)]
pub enum Error {
    /// The TLS library could not be set up.
    Setup(String),
    /// The server's certificate is not one a browser would accept for the name.
    Certificate(String),
    /// Anything else that ended the handshake, the socket's errors and timeouts included.
    Handshake(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Setup(e) => write!(f, "cannot set up TLS: {e}"),
            Error::Certificate(e) => write!(f, "the server's certificate was refused: {e}"),
            Error::Handshake(e) => write!(f, "TLS handshake failed: {e}"),
        }
    }
}

impl std::error::Error for Error {}

pub type TlsStream<S> = boring::ssl::SslStream<S>;

fn setup(e: boring::error::ErrorStack) -> Error {
    Error::Setup(e.to_string())
}

/// Unpacks a certificate chain compressed with brotli, the one algorithm Chrome offers.
struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let unpacked = brotli_decompressor::Decompressor::new(input, 4096);
        let mut limited = unpacked.take(MAX_CERTIFICATES as u64 + 1);
        if io::copy(&mut limited, output)? > MAX_CERTIFICATES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "certificate chain too large",
            ));
        }
        Ok(())
    }
}

/// For the end-to-end tests, which run their own web server: trust this root
/// certificate (PEM) instead of the web's. Only debug builds can; a release
/// binary has no way to trust anything but the built-in roots.
pub fn set_test_root(pem: &[u8]) -> Result<(), Error> {
    #[cfg(debug_assertions)]
    {
        let der = X509::from_pem(pem)
            .and_then(|c| c.to_der())
            .map_err(setup)?;
        let _ = TEST_ROOT.set(der);
        Ok(())
    }
    #[cfg(not(debug_assertions))]
    {
        let _ = pem;
        Err(Error::Setup(
            "only a debug build can trust a test certificate".into(),
        ))
    }
}

#[cfg(debug_assertions)]
static TEST_ROOT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

/// Makes TLS connections the way Chrome does. Cheap to use again, costly to make.
pub struct Connector(SslConnector);

impl Connector {
    /// Trusts the web's root certificates (the built-in set), and nothing else.
    pub fn web() -> Result<Connector, Error> {
        #[cfg(debug_assertions)]
        if let Some(der) = TEST_ROOT.get() {
            return Connector::with_roots(&[der]);
        }
        let roots: Vec<&[u8]> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|c| c.as_ref())
            .collect();
        Connector::with_roots(&roots)
    }

    /// Trusts these root certificates (DER) instead of the web's.
    pub fn with_roots(roots: &[&[u8]]) -> Result<Connector, Error> {
        let mut store = X509StoreBuilder::new().map_err(setup)?;
        for der in roots {
            let cert = X509::from_der(der).map_err(setup)?;
            store.add_cert(&cert).map_err(setup)?;
        }
        let mut b = SslConnector::builder(SslMethod::tls()).map_err(setup)?;
        // Replaces the store the builder filled from the machine (or SSL_CERT_FILE).
        b.set_cert_store_builder(store);
        b.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(setup)?;
        b.set_grease_enabled(true);
        b.set_permute_extensions(true);
        b.set_cipher_list(CIPHERS).map_err(setup)?;
        b.set_curves_list(GROUPS).map_err(setup)?;
        b.set_verify_algorithm_prefs(&SIGNATURES).map_err(setup)?;
        b.enable_ocsp_stapling();
        b.enable_signed_cert_timestamps();
        b.set_alpn_protos(b"\x08http/1.1").map_err(setup)?;
        b.add_certificate_compression_algorithm(Brotli)
            .map_err(setup)?;
        b.set_requested_trust_anchors_bytes(TRUST_ANCHORS)
            .map_err(setup)?;
        Ok(Connector(b.build()))
    }

    /// Runs the handshake on `stream` for `domain`, which is sent as SNI and which the
    /// certificate must name. The caller bounds the time, with the stream's timeouts.
    pub fn connect<S: Read + Write>(&self, domain: &str, stream: S) -> Result<TlsStream<S>, Error> {
        let mut config = self.0.configure().map_err(setup)?;
        config.set_enable_ech_grease(true);
        // the library's own check of the name would also accept it from the
        // certificate's common name, which Chrome does not: set it here
        config.set_verify_hostname(false);
        let param = config.param_mut();
        param.set_hostflags(
            X509CheckFlags::NO_PARTIAL_WILDCARDS | X509CheckFlags::NEVER_CHECK_SUBJECT,
        );
        param.set_host(domain).map_err(setup)?;
        config.connect(domain, stream).map_err(|e| match e {
            HandshakeError::SetupFailure(e) => setup(e),
            HandshakeError::Failure(mid) | HandshakeError::WouldBlock(mid) => {
                match mid.ssl().verify_result() {
                    Err(v) if v != X509VerifyError::INVALID_CALL => {
                        Error::Certificate(v.error_string().to_string())
                    }
                    _ => Error::Handshake(mid.error().to_string()),
                }
            }
        })
    }
}

/// The `User-Agent` of the Chrome whose ClientHello is sent: the reduced form
/// Chrome sends, which names the system and the major version only.
pub fn user_agent() -> String {
    let system = if cfg!(target_os = "macos") {
        "Macintosh; Intel Mac OS X 10_15_7"
    } else {
        "X11; Linux x86_64"
    };
    format!(
        "Mozilla/5.0 ({system}) AppleWebKit/537.36 (KHTML, like Gecko) \
         Chrome/{CHROME_VERSION}.0.0.0 Safari/537.36"
    )
}

/// The request that opens a WebSocket on `addr`, with Chrome's headers in
/// Chrome's order, as if a page of the site opened it.
pub fn upgrade_request(addr: &WebAddr, key: &str) -> String {
    let (host, path, agent) = (addr.authority(), &addr.path, user_agent());
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Pragma: no-cache\r\n\
         Cache-Control: no-cache\r\n\
         User-Agent: {agent}\r\n\
         Upgrade: websocket\r\n\
         Origin: https://{host}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Accept-Encoding: gzip, deflate, br, zstd\r\n\
         Accept-Language: en-US,en;q=0.9\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n\r\n"
    )
}

/// A new `Sec-WebSocket-Key`.
pub fn new_websocket_key() -> String {
    let mut bits = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bits);
    STANDARD.encode(bits)
}

/// Whether the response head `head` accepts the upgrade asked for with `key`.
/// The error says what the server answered instead.
pub fn check_upgrade(head: &[u8], key: &str) -> Result<(), String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or_default();
    if status != "HTTP/1.1 101" && !status.starts_with("HTTP/1.1 101 ") {
        let shown: String = status
            .chars()
            .filter(|c| !c.is_control())
            .take(60)
            .collect();
        return Err(format!(
            "the server did not upgrade the connection (it answered {shown:?}): the path is \
             not, or no longer, the lighthouse's"
        ));
    }
    let want = accept_key(key);
    let accepted = lines
        .filter_map(|l| l.split_once(':'))
        .any(|(n, v)| n.eq_ignore_ascii_case("sec-websocket-accept") && v.trim() == want);
    if accepted {
        Ok(())
    } else {
        Err("the server's upgrade does not answer our request".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_upgrade_request_is_chromes() {
        let addr = WebAddr::parse("example.org/AAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let key = new_websocket_key();
        let request = upgrade_request(&addr, &key);
        let names: Vec<&str> = request
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':').map(|(n, _)| n))
            .collect();
        assert_eq!(
            names,
            [
                "Host",
                "Connection",
                "Pragma",
                "Cache-Control",
                "User-Agent",
                "Upgrade",
                "Origin",
                "Sec-WebSocket-Version",
                "Accept-Encoding",
                "Accept-Language",
                "Sec-WebSocket-Key",
                "Sec-WebSocket-Extensions",
            ]
        );
        assert!(request.contains(&format!("Chrome/{CHROME_VERSION}.0.0.0 Safari")));
        assert!(request.ends_with("\r\n\r\n"));
        // the lighthouse's side takes it, once the web server has added its line
        let forwarded = request.replace("\r\n\r\n", "\r\nX-Forwarded-For: 192.0.2.1\r\n\r\n");
        let head =
            crate::web::parse_request(forwarded.as_bytes(), std::slice::from_ref(&addr.path))
                .unwrap();
        assert_eq!(head.key, key);
        let answer = crate::web::switching_protocols(&key);
        check_upgrade(answer.as_bytes(), &key).unwrap();
        assert!(check_upgrade(answer.as_bytes(), &new_websocket_key()).is_err());
        let e = check_upgrade(crate::web::NOT_FOUND, &key).unwrap_err();
        assert!(e.contains("404"), "{e}");
    }

    fn pack(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
        w.write_all(data).unwrap();
        w.flush().unwrap();
        drop(w);
        out
    }

    #[test]
    fn decompression_stops_at_the_limit() {
        let mut out = Vec::new();
        let full = vec![7u8; MAX_CERTIFICATES];
        Brotli.decompress(&pack(&full), &mut out).unwrap();
        assert_eq!(out, full);

        let mut out = Vec::new();
        let bomb = pack(&vec![0u8; 8 << 20]);
        assert!(Brotli.decompress(&bomb, &mut out).is_err());
        assert!(out.len() <= MAX_CERTIFICATES + 1, "{}", out.len());
    }
}
