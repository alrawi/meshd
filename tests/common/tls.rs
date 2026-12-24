//! A certificate authority made up on the spot, for TLS test servers.

use boring::asn1::Asn1Time;
use boring::bn::{BigNum, MsbOption};
use boring::ec::{EcGroup, EcKey};
use boring::hash::MessageDigest;
use boring::nid::Nid;
use boring::pkey::{PKey, Private};
use boring::x509::extension::{BasicConstraints, KeyUsage, SubjectAlternativeName};
use boring::x509::{X509NameBuilder, X509};

pub struct Ca {
    pub cert: X509,
    pub key: PKey<Private>,
}

pub fn new_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

pub fn certificate(cn: &str, key: &PKey<Private>, issuer: Option<&Ca>) -> X509 {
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

pub fn new_ca() -> Ca {
    let key = new_key();
    let cert = certificate("meshd test root", &key, None);
    Ca { cert, key }
}

/// A server certificate with something wrong with it: valid from `before`
/// to `after` seconds from now, and with or without a subjectAltName.
#[allow(dead_code)]
pub fn odd_leaf(
    cn: &str,
    key: &PKey<Private>,
    ca: &Ca,
    before: i64,
    after: i64,
    san: bool,
) -> X509 {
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
    b.set_issuer_name(ca.cert.subject_name()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    b.set_not_before(&Asn1Time::from_unix(now + before).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::from_unix(now + after).unwrap())
        .unwrap();
    b.set_pubkey(key).unwrap();
    if san {
        let e = SubjectAlternativeName::new()
            .dns(cn)
            .build(&b.x509v3_context(Some(&ca.cert), None))
            .unwrap();
        b.append_extension(&e).unwrap();
    }
    b.sign(&ca.key, MessageDigest::sha256()).unwrap();
    b.build()
}
