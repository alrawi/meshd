//! File-backed certificate authority living on the lighthouse host.
//!
//! Layout of the state directory:
//!
//! ```text
//! ca.key  ca.pub  lighthouse.key  lighthouse.cert  mesh.toml  crl
//! pending/<name>.req   issued/<name>.cert   revoked/<name>.<serial>.cert
//! ```
//!
//! Every function takes the state directory explicitly. All writes are
//! atomic; private keys are created with mode 0600 from the start.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::cert::{
    format_cidr, net_contains, nets_overlap, now_unix, parse_cidr, validate_name,
    verification_code, Cert, Crl, Kind, CERT_VERSION, MAX_ROUTES,
};
use crate::error::{Error, Result};
use crate::fsutil::{atomic_write, ensure_dir, write_new, MODE_PRIVATE, MODE_PUBLIC};
use crate::session::generate_static_keypair;

pub const DEFAULT_DIR: &str = "/var/lib/meshd";
pub const MAX_PENDING: usize = 64;
pub const DEFAULT_DAYS: u64 = 730;
pub const MAX_DAYS: u64 = 3650;
/// Reserved certificate name of the lighthouse itself.
pub const LIGHTHOUSE_NAME: &str = "lighthouse";
/// `not_before` is set this far in the past to tolerate clock skew.
const BACKDATE_SECS: u64 = 300;
const SECS_PER_DAY: u64 = 86_400;

fn p(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

fn req_path(dir: &Path, name: &str) -> PathBuf {
    dir.join("pending").join(format!("{name}.req"))
}

fn issued_path(dir: &Path, name: &str) -> PathBuf {
    dir.join("issued").join(format!("{name}.cert"))
}

fn is_exists(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::AlreadyExists
}

fn is_missing(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound
}

// ---------- mesh.toml and join strings ----------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshConfig {
    pub network: String,
    pub endpoint: String,
}

impl MeshConfig {
    pub fn net(&self) -> Result<(Ipv4Addr, u8)> {
        parse_cidr(&self.network)
    }
}

pub fn load_mesh(dir: &Path) -> Result<MeshConfig> {
    let s = fs::read_to_string(p(dir, "mesh.toml"))?;
    toml::from_str(&s).map_err(|e| Error::state(format!("bad mesh.toml: {e}")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinInfo {
    pub endpoint: String,
    pub ca_pub: [u8; 32],
}

fn validate_endpoint(ep: &str) -> Result<()> {
    let (host, port) = ep
        .rsplit_once(':')
        .ok_or_else(|| Error::invalid("endpoint must look like host:port"))?;
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !host_ok {
        return Err(Error::invalid("endpoint host has invalid characters"));
    }
    match port.parse::<u16>() {
        Ok(n) if n != 0 => Ok(()),
        _ => Err(Error::invalid("endpoint port must be 1-65535")),
    }
}

pub fn make_join_string(endpoint: &str, ca_pub: &[u8; 32]) -> String {
    format!("meshd://{endpoint}/{}", URL_SAFE_NO_PAD.encode(ca_pub))
}

/// Parse `meshd://host:port/<base64url CA public key>`.
pub fn parse_join_string(s: &str) -> Result<JoinInfo> {
    let rest = s
        .strip_prefix("meshd://")
        .ok_or_else(|| Error::invalid("join string must start with meshd://"))?;
    let (endpoint, key) = rest
        .split_once('/')
        .ok_or_else(|| Error::invalid("join string is missing the CA key"))?;
    validate_endpoint(endpoint)?;
    let raw = URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| Error::invalid("CA key in join string is not valid base64url"))?;
    let ca_pub: [u8; 32] = raw
        .try_into()
        .map_err(|_| Error::invalid("CA key in join string has the wrong length"))?;
    Ok(JoinInfo {
        endpoint: endpoint.to_owned(),
        ca_pub,
    })
}

// ---------- key files ----------

fn read_key32(path: &Path) -> Result<[u8; 32]> {
    let s = fs::read_to_string(path)?;
    let raw = STANDARD
        .decode(s.trim())
        .map_err(|_| Error::state(format!("{} is not valid base64", path.display())))?;
    raw.try_into()
        .map_err(|_| Error::state(format!("{} has the wrong length", path.display())))
}

fn key_text(key: &[u8; 32]) -> Vec<u8> {
    format!("{}\n", STANDARD.encode(key)).into_bytes()
}

/// Load the CA signing key (only `approve` and `revoke` need this).
pub fn load_ca_key(dir: &Path) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&read_key32(&p(dir, "ca.key"))?))
}

pub fn load_ca_pub(dir: &Path) -> Result<[u8; 32]> {
    read_key32(&p(dir, "ca.pub"))
}

pub fn load_lighthouse_cert(dir: &Path) -> Result<Cert> {
    Cert::decode(&fs::read(p(dir, "lighthouse.cert"))?)
}

// ---------- init ----------

/// Create a new CA in `dir`. Returns the join string. Refuses to touch an
/// existing CA.
pub fn init(dir: &Path, network_cidr: &str, endpoint: &str) -> Result<String> {
    let (net, prefix) = parse_cidr(network_cidr)?;
    if !(8..=30).contains(&prefix) {
        return Err(Error::invalid("network prefix must be between /8 and /30"));
    }
    validate_endpoint(endpoint)?;
    let lh_ip = Ipv4Addr::from(u32::from(net) + 1);

    ensure_dir(dir)?;
    let seed = SigningKey::generate(&mut OsRng);
    // The first write doubles as the "already initialised?" check.
    match write_new(&p(dir, "ca.key"), &key_text(&seed.to_bytes()), MODE_PRIVATE) {
        Ok(()) => {}
        Err(e) if is_exists(&e) => {
            return Err(Error::state(format!(
                "a CA already exists in {}; refusing to overwrite",
                dir.display()
            )))
        }
        Err(e) => return Err(e.into()),
    }
    for sub in ["pending", "issued", "revoked"] {
        ensure_dir(&dir.join(sub))?;
    }
    let ca_pub = seed.verifying_key().to_bytes();
    atomic_write(&p(dir, "ca.pub"), &key_text(&ca_pub), MODE_PUBLIC)?;

    let kp = generate_static_keypair()?;
    atomic_write(
        &p(dir, "lighthouse.key"),
        &key_text(&kp.private),
        MODE_PRIVATE,
    )?;
    let now = now_unix();
    let mut cert = Cert {
        version: CERT_VERSION,
        kind: Kind::Lighthouse,
        serial: 1,
        name: LIGHTHOUSE_NAME.into(),
        ip: lh_ip,
        prefix,
        pubkey: kp.public,
        exit: false,
        not_before: now.saturating_sub(BACKDATE_SECS),
        not_after: now.saturating_add(MAX_DAYS * SECS_PER_DAY),
        routes: vec![],
        signature: [0; 64],
    };
    cert.sign(&seed)?;
    atomic_write(&p(dir, "lighthouse.cert"), &cert.encode()?, MODE_PUBLIC)?;

    let cfg = MeshConfig {
        network: format_cidr(net, prefix),
        endpoint: endpoint.to_owned(),
    };
    let text = toml::to_string(&cfg).map_err(|e| Error::state(e.to_string()))?;
    atomic_write(&p(dir, "mesh.toml"), text.as_bytes(), MODE_PUBLIC)?;
    Ok(make_join_string(endpoint, &ca_pub))
}

// ---------- pending requests ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRequest {
    pub name: String,
    pub pubkey: [u8; 32],
    pub source: String,
    pub requested_at: u64,
}

impl PendingRequest {
    pub fn code(&self) -> String {
        verification_code(&self.name, &self.pubkey)
    }
}

#[derive(Serialize, Deserialize)]
struct PendingFile {
    pubkey: String,
    source: String,
    requested_at: u64,
}

fn read_pending(dir: &Path, name: &str) -> Result<Option<PendingRequest>> {
    let s = match fs::read_to_string(req_path(dir, name)) {
        Ok(s) => s,
        Err(e) if is_missing(&e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let f: PendingFile = toml::from_str(&s)
        .map_err(|e| Error::state(format!("bad pending file for {name}: {e}")))?;
    let raw = STANDARD
        .decode(&f.pubkey)
        .map_err(|_| Error::state(format!("bad key in pending file for {name}")))?;
    let pubkey: [u8; 32] = raw
        .try_into()
        .map_err(|_| Error::state(format!("bad key length in pending file for {name}")))?;
    Ok(Some(PendingRequest {
        name: name.to_owned(),
        pubkey,
        source: f.source,
        requested_at: f.requested_at,
    }))
}

/// Outcome of an enrollment request, mirroring wire answers 0x11/0x12/0x13.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollStatus {
    Pending,
    Issued(Cert),
    NameTaken,
}

fn check_enroll_name(name: &str) -> Result<()> {
    validate_name(name)?;
    if name == LIGHTHOUSE_NAME {
        return Err(Error::invalid("the name \"lighthouse\" is reserved"));
    }
    Ok(())
}

fn pending_names(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    let rd = match fs::read_dir(dir.join("pending")) {
        Ok(rd) => rd,
        Err(e) if is_missing(&e) => return Ok(names),
        Err(e) => return Err(e.into()),
    };
    for entry in rd {
        let fname = entry?.file_name().to_string_lossy().into_owned();
        if let Some(stem) = fname.strip_suffix(".req") {
            if validate_name(stem).is_ok() {
                names.push(stem.to_owned());
            }
        }
    }
    names.sort();
    Ok(names)
}

/// Record an enrollment request. The first request for a name wins; later
/// requests with the same key are idempotent, with another key `NameTaken`.
pub fn write_pending(
    dir: &Path,
    name: &str,
    pubkey: &[u8; 32],
    source: SocketAddr,
) -> Result<EnrollStatus> {
    check_enroll_name(name)?;
    for _ in 0..2 {
        if let Some(cert) = lookup_issued(dir, name)? {
            return Ok(if &cert.pubkey == pubkey {
                EnrollStatus::Issued(cert)
            } else {
                EnrollStatus::NameTaken
            });
        }
        if let Some(existing) = read_pending(dir, name)? {
            return Ok(if &existing.pubkey == pubkey {
                EnrollStatus::Pending
            } else {
                EnrollStatus::NameTaken
            });
        }
        if pending_names(dir)?.len() >= MAX_PENDING {
            return Err(Error::state("too many pending requests"));
        }
        let f = PendingFile {
            pubkey: STANDARD.encode(pubkey),
            source: source.to_string(),
            requested_at: now_unix(),
        };
        let text = toml::to_string(&f).map_err(|e| Error::state(e.to_string()))?;
        ensure_dir(&dir.join("pending"))?;
        match write_new(&req_path(dir, name), text.as_bytes(), MODE_PUBLIC) {
            Ok(()) => return Ok(EnrollStatus::Pending),
            // lost a race with another request: re-evaluate
            Err(e) if is_exists(&e) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::state("could not record request"))
}

/// Pending requests, oldest first.
pub fn list_pending(dir: &Path) -> Result<Vec<PendingRequest>> {
    let mut v = Vec::new();
    for name in pending_names(dir)? {
        if let Some(r) = read_pending(dir, &name)? {
            v.push(r);
        }
    }
    v.sort_by(|a, b| (a.requested_at, &a.name).cmp(&(b.requested_at, &b.name)));
    Ok(v)
}

pub fn deny(dir: &Path, name: &str) -> Result<()> {
    validate_name(name)?;
    match fs::remove_file(req_path(dir, name)) {
        Ok(()) => Ok(()),
        Err(e) if is_missing(&e) => Err(Error::state(format!("no pending request for {name:?}"))),
        Err(e) => Err(e.into()),
    }
}

// ---------- issued / revoked ----------

fn read_certs(path: &Path) -> Result<Vec<Cert>> {
    let mut v = Vec::new();
    let rd = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(e) if is_missing(&e) => return Ok(v),
        Err(e) => return Err(e.into()),
    };
    for entry in rd {
        let entry = entry?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || !fname.ends_with(".cert") {
            continue;
        }
        v.push(Cert::decode(&fs::read(entry.path())?)?);
    }
    v.sort_by(|a, b| (&a.name, a.serial).cmp(&(&b.name, b.serial)));
    Ok(v)
}

pub fn list_issued(dir: &Path) -> Result<Vec<Cert>> {
    read_certs(&dir.join("issued"))
}

pub fn list_revoked(dir: &Path) -> Result<Vec<Cert>> {
    read_certs(&dir.join("revoked"))
}

pub fn lookup_issued(dir: &Path, name: &str) -> Result<Option<Cert>> {
    validate_name(name)?;
    match fs::read(issued_path(dir, name)) {
        Ok(b) => Ok(Some(Cert::decode(&b)?)),
        Err(e) if is_missing(&e) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The current revocation list, verified against `ca.pub`; `None` if no
/// certificate has ever been revoked.
pub fn load_crl(dir: &Path) -> Result<Option<Crl>> {
    let b = match fs::read(p(dir, "crl")) {
        Ok(b) => b,
        Err(e) if is_missing(&e) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let crl = Crl::decode(&b)?;
    crl.verify(&load_ca_pub(dir)?)?;
    Ok(Some(crl))
}

fn next_serial(dir: &Path) -> Result<u64> {
    let mut max = load_lighthouse_cert(dir)?.serial;
    for c in list_issued(dir)?.iter().chain(list_revoked(dir)?.iter()) {
        max = max.max(c.serial);
    }
    if let Some(crl) = load_crl(dir)? {
        max = max.max(crl.serials.iter().copied().max().unwrap_or(0));
    }
    max.checked_add(1)
        .ok_or_else(|| Error::state("certificate serial space exhausted"))
}

// ---------- approve ----------

#[derive(Clone, Debug)]
pub struct ApproveOpts {
    pub ip: Option<Ipv4Addr>,
    pub routes: Vec<(Ipv4Addr, u8)>,
    pub exit: bool,
    pub days: u64,
}

impl Default for ApproveOpts {
    fn default() -> Self {
        ApproveOpts {
            ip: None,
            routes: vec![],
            exit: false,
            days: DEFAULT_DAYS,
        }
    }
}

fn check_ip(
    ip: Ipv4Addr,
    net: Ipv4Addr,
    prefix: u8,
    lh: Ipv4Addr,
    used: &HashSet<Ipv4Addr>,
) -> Result<()> {
    if !net_contains(net, prefix, ip) {
        return Err(Error::invalid(format!(
            "{ip} is outside the mesh network {}",
            format_cidr(net, prefix)
        )));
    }
    let base = u32::from(net);
    let bcast = base | !(u32::MAX << (32 - u32::from(prefix)));
    if u32::from(ip) == base || u32::from(ip) == bcast {
        return Err(Error::invalid(format!(
            "{ip} is the network or broadcast address"
        )));
    }
    if ip == lh {
        return Err(Error::invalid(format!("{ip} belongs to the lighthouse")));
    }
    if used.contains(&ip) {
        return Err(Error::state(format!("{ip} is already issued to a node")));
    }
    Ok(())
}

fn allocate_ip(net: Ipv4Addr, prefix: u8, used: &HashSet<Ipv4Addr>) -> Result<Ipv4Addr> {
    let base = u32::from(net);
    let bcast = base | !(u32::MAX << (32 - u32::from(prefix)));
    (base + 1..bcast)
        .map(Ipv4Addr::from)
        .find(|ip| !used.contains(ip))
        .ok_or_else(|| Error::state("no free addresses left in the mesh network"))
}

/// Approve a pending request and issue its certificate.
pub fn approve(dir: &Path, name: &str, opts: ApproveOpts) -> Result<Cert> {
    approve_at(dir, name, opts, now_unix())
}

/// Like [`approve`] with an explicit clock (used by tests).
pub fn approve_at(dir: &Path, name: &str, opts: ApproveOpts, now: u64) -> Result<Cert> {
    check_enroll_name(name)?;
    if opts.days == 0 || opts.days > MAX_DAYS {
        return Err(Error::invalid(format!(
            "days must be between 1 and {MAX_DAYS}"
        )));
    }
    if opts.routes.len() > MAX_ROUTES {
        return Err(Error::invalid(format!("at most {MAX_ROUTES} routes")));
    }
    let cfg = load_mesh(dir)?;
    let (net, prefix) = cfg.net()?;
    if !(8..=30).contains(&prefix) {
        return Err(Error::state("mesh.toml has an unsupported network prefix"));
    }
    for &(rip, rp) in &opts.routes {
        if parse_cidr(&format_cidr(rip, rp)).is_err() {
            return Err(Error::invalid(format!(
                "bad route {}",
                format_cidr(rip, rp)
            )));
        }
        if nets_overlap(rip, rp, net, prefix) {
            return Err(Error::invalid(format!(
                "route {} overlaps the mesh network {}",
                format_cidr(rip, rp),
                format_cidr(net, prefix)
            )));
        }
    }
    let req = read_pending(dir, name)?
        .ok_or_else(|| Error::state(format!("no pending request for {name:?}")))?;
    if lookup_issued(dir, name)?.is_some() {
        return Err(Error::state(format!(
            "a certificate for {name:?} is already issued; revoke it first"
        )));
    }
    let lh = load_lighthouse_cert(dir)?;
    let issued = list_issued(dir)?;
    let used: HashSet<Ipv4Addr> = issued.iter().map(|c| c.ip).collect();
    let ip = match opts.ip {
        Some(ip) => {
            check_ip(ip, net, prefix, lh.ip, &used)?;
            ip
        }
        None => {
            let mut taken = used;
            taken.insert(lh.ip);
            allocate_ip(net, prefix, &taken)?
        }
    };
    let serial = next_serial(dir)?;
    let key = load_ca_key(dir)?;
    let mut cert = Cert {
        version: CERT_VERSION,
        kind: Kind::Node,
        serial,
        name: name.to_owned(),
        ip,
        prefix,
        pubkey: req.pubkey,
        exit: opts.exit,
        not_before: now.saturating_sub(BACKDATE_SECS),
        not_after: now.saturating_add(opts.days * SECS_PER_DAY),
        routes: opts.routes,
        signature: [0; 64],
    };
    cert.sign(&key)?;
    match write_new(&issued_path(dir, name), &cert.encode()?, MODE_PUBLIC) {
        Ok(()) => {}
        Err(e) if is_exists(&e) => {
            return Err(Error::state(format!(
                "a certificate for {name:?} is already issued"
            )))
        }
        Err(e) => return Err(e.into()),
    }
    match fs::remove_file(req_path(dir, name)) {
        Ok(()) => {}
        Err(e) if is_missing(&e) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(cert)
}

// ---------- revoke ----------

/// Revoke the certificate issued to `name` and publish a new signed CRL.
pub fn revoke(dir: &Path, name: &str) -> Result<Crl> {
    validate_name(name)?;
    let cert = lookup_issued(dir, name)?
        .ok_or_else(|| Error::state(format!("no issued certificate for {name:?}")))?;
    let key = load_ca_key(dir)?;
    let mut crl = load_crl(dir)?.unwrap_or_else(|| Crl::new(0, vec![]));
    if !crl.contains(cert.serial) {
        crl.serials.push(cert.serial);
        crl.serials.sort_unstable();
        crl.version = crl
            .version
            .checked_add(1)
            .ok_or_else(|| Error::state("CRL version exhausted"))?;
        crl.sign(&key)?;
        // CRL first: if we crash before the move, a re-run finishes the job.
        atomic_write(&p(dir, "crl"), &crl.encode()?, MODE_PUBLIC)?;
    }
    ensure_dir(&dir.join("revoked"))?;
    let dest = dir
        .join("revoked")
        .join(format!("{name}.{}.cert", cert.serial));
    fs::rename(issued_path(dir, name), dest)?;
    Ok(crl)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-test-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn src() -> SocketAddr {
        "203.0.113.9:5555".parse().unwrap()
    }

    fn setup() -> (PathBuf, String) {
        let d = tmp();
        let js = init(&d, "10.77.0.0/24", "vps.example.com:4242").unwrap();
        (d, js)
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn enroll(d: &Path, name: &str, seed: u8) -> [u8; 32] {
        let key = [seed; 32];
        assert_eq!(
            write_pending(d, name, &key, src()).unwrap(),
            EnrollStatus::Pending
        );
        key
    }

    #[test]
    fn init_creates_expected_files() {
        let (d, js) = setup();
        for f in [
            "ca.key",
            "ca.pub",
            "lighthouse.key",
            "lighthouse.cert",
            "mesh.toml",
        ] {
            assert!(d.join(f).is_file(), "{f}");
        }
        for sub in ["pending", "issued", "revoked"] {
            assert!(d.join(sub).is_dir());
        }
        assert_eq!(mode(&d.join("ca.key")), 0o600);
        assert_eq!(mode(&d.join("lighthouse.key")), 0o600);
        let info = parse_join_string(&js).unwrap();
        assert_eq!(info.endpoint, "vps.example.com:4242");
        assert_eq!(info.ca_pub, load_ca_pub(&d).unwrap());
        let lh = load_lighthouse_cert(&d).unwrap();
        assert_eq!(lh.kind, Kind::Lighthouse);
        assert_eq!(lh.ip, Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(lh.serial, 1);
        lh.verify(&info.ca_pub, now_unix(), None).unwrap();
        assert!(lh.not_after - lh.not_before > 3649 * SECS_PER_DAY);
        let cfg = load_mesh(&d).unwrap();
        assert_eq!(cfg.network, "10.77.0.0/24");
        // no stray temp files
        for entry in fs::read_dir(&d).unwrap() {
            let n = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!n.contains(".tmp"), "{n}");
        }
    }

    #[test]
    fn init_refuses_overwrite_and_bad_input() {
        let (d, _) = setup();
        let before = fs::read(d.join("ca.key")).unwrap();
        assert!(init(&d, "10.77.0.0/24", "vps.example.com:4242").is_err());
        assert_eq!(fs::read(d.join("ca.key")).unwrap(), before);
        let d2 = tmp();
        assert!(init(&d2, "10.77.0.1/24", "h:1").is_err());
        assert!(init(&d2, "10.77.0.0/31", "h:1").is_err());
        assert!(init(&d2, "10.77.0.0/24", "nohostport").is_err());
        assert!(init(&d2, "10.77.0.0/24", "h:0").is_err());
        assert!(init(&d2, "10.77.0.0/24", "h/x:5").is_err());
        assert!(!d2.join("ca.key").exists());
    }

    #[test]
    fn join_string_parsing() {
        let key = [7u8; 32];
        let s = make_join_string("1.2.3.4:99", &key);
        assert_eq!(
            parse_join_string(&s).unwrap(),
            JoinInfo {
                endpoint: "1.2.3.4:99".into(),
                ca_pub: key
            }
        );
        for bad in [
            "",
            "http://x:1/AAAA",
            "meshd://x:1",
            "meshd://x/AAAA",
            "meshd://x:1/AAAA",
            "meshd://x:1/!!!",
            "meshd://:1/AAAA",
        ] {
            assert!(parse_join_string(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn full_flow_pending_approve_list_revoke() {
        let (d, js) = setup();
        let ca_pub = parse_join_string(&js).unwrap().ca_pub;
        let key = enroll(&d, "studio", 1);
        let pend = list_pending(&d).unwrap();
        assert_eq!(pend.len(), 1);
        assert_eq!(pend[0].name, "studio");
        assert_eq!(pend[0].pubkey, key);
        assert_eq!(pend[0].source, "203.0.113.9:5555");
        assert_eq!(pend[0].code(), verification_code("studio", &key));

        let c = approve(
            &d,
            "studio",
            ApproveOpts {
                exit: true,
                routes: vec![(Ipv4Addr::new(192, 168, 1, 0), 24)],
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(c.serial, 2);
        assert_eq!(c.ip, Ipv4Addr::new(10, 77, 0, 2));
        assert!(c.exit);
        assert_eq!(c.prefix, 24);
        assert_eq!(c.pubkey, key);
        c.verify(&ca_pub, now_unix(), None).unwrap();
        assert!(list_pending(&d).unwrap().is_empty());
        let listed = list_issued(&d).unwrap();
        assert_eq!(listed, vec![c.clone()]);
        assert_eq!(lookup_issued(&d, "studio").unwrap(), Some(c.clone()));
        assert!(lookup_issued(&d, "nobody").unwrap().is_none());
        assert!(load_crl(&d).unwrap().is_none());

        // enrollment status now reports Issued for same key, NameTaken otherwise
        assert_eq!(
            write_pending(&d, "studio", &key, src()).unwrap(),
            EnrollStatus::Issued(c.clone())
        );
        assert_eq!(
            write_pending(&d, "studio", &[9; 32], src()).unwrap(),
            EnrollStatus::NameTaken
        );

        let crl = revoke(&d, "studio").unwrap();
        assert_eq!(crl.version, 1);
        assert!(crl.contains(c.serial));
        let loaded = load_crl(&d).unwrap().unwrap();
        assert_eq!(loaded, crl);
        loaded.verify(&ca_pub).unwrap();
        assert!(matches!(
            c.verify(&ca_pub, now_unix(), Some(&loaded)),
            Err(Error::Revoked)
        ));
        assert!(list_issued(&d).unwrap().is_empty());
        let revoked = list_revoked(&d).unwrap();
        assert_eq!(revoked, vec![c.clone()]);
        assert!(revoke(&d, "studio").is_err());

        // name can be re-enrolled; serials never repeat
        enroll(&d, "studio", 2);
        let c2 = approve(&d, "studio", ApproveOpts::default()).unwrap();
        assert_eq!(c2.serial, 3);
        assert_eq!(c2.ip, Ipv4Addr::new(10, 77, 0, 2));
        let crl2 = revoke(&d, "studio").unwrap();
        assert_eq!(crl2.version, 2);
        assert_eq!(crl2.serials, vec![2, 3]);
        assert_eq!(list_revoked(&d).unwrap().len(), 2);
    }

    #[test]
    fn ip_allocation_and_refusals() {
        let (d, _) = setup();
        for (i, n) in ["a", "b", "c"].iter().enumerate() {
            enroll(&d, n, i as u8 + 1);
        }
        let a = approve(&d, "a", ApproveOpts::default()).unwrap();
        let b = approve(
            &d,
            "b",
            ApproveOpts {
                ip: Some(Ipv4Addr::new(10, 77, 0, 3)),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(a.ip, Ipv4Addr::new(10, 77, 0, 2));
        assert_eq!(b.ip, Ipv4Addr::new(10, 77, 0, 3));
        enroll(&d, "d", 4);
        let c = approve(&d, "c", ApproveOpts::default()).unwrap();
        assert_eq!(c.ip, Ipv4Addr::new(10, 77, 0, 4), "lowest free address");

        let try_ip = |ip: [u8; 4]| {
            approve(
                &d,
                "d",
                ApproveOpts {
                    ip: Some(Ipv4Addr::from(ip)),
                    ..Default::default()
                },
            )
        };
        assert!(try_ip([10, 77, 1, 5]).is_err(), "outside network");
        assert!(try_ip([10, 77, 0, 0]).is_err(), "network address");
        assert!(try_ip([10, 77, 0, 255]).is_err(), "broadcast");
        assert!(try_ip([10, 77, 0, 1]).is_err(), "lighthouse");
        assert!(try_ip([10, 77, 0, 3]).is_err(), "already issued");
        assert_eq!(list_pending(&d).unwrap().len(), 1, "d still pending");
        assert!(try_ip([10, 77, 0, 77]).is_ok());
    }

    #[test]
    fn allocation_exhaustion() {
        let d = tmp();
        init(&d, "10.9.9.0/30", "h:1").unwrap();
        enroll(&d, "a", 1);
        enroll(&d, "b", 2);
        assert_eq!(
            approve(&d, "a", ApproveOpts::default()).unwrap().ip,
            Ipv4Addr::new(10, 9, 9, 2)
        );
        assert!(approve(&d, "b", ApproveOpts::default()).is_err());
    }

    #[test]
    fn duplicate_names_and_pending_rules() {
        let (d, _) = setup();
        enroll(&d, "studio", 1);
        // idempotent for same key, taken for another
        assert_eq!(
            write_pending(&d, "studio", &[1; 32], src()).unwrap(),
            EnrollStatus::Pending
        );
        assert_eq!(
            write_pending(&d, "studio", &[2; 32], src()).unwrap(),
            EnrollStatus::NameTaken
        );
        assert_eq!(list_pending(&d).unwrap().len(), 1);
        approve(&d, "studio", ApproveOpts::default()).unwrap();
        // approving again: nothing pending any more
        assert!(approve(&d, "studio", ApproveOpts::default()).is_err());
        // even if forced to be pending again, issued name blocks approval
        fs::write(
            d.join("pending/studio.req"),
            format!(
                "pubkey = \"{}\"\nsource = \"x\"\nrequested_at = 1\n",
                STANDARD.encode([5u8; 32])
            ),
        )
        .unwrap();
        assert!(matches!(
            approve(&d, "studio", ApproveOpts::default()),
            Err(Error::State(_))
        ));
        // invalid and reserved names
        for bad in [
            "",
            "Studio",
            "a b",
            "../x",
            "x/y",
            "lighthouse",
            &"a".repeat(33),
        ] {
            assert!(write_pending(&d, bad, &[1; 32], src()).is_err(), "{bad}");
            assert!(approve(&d, bad, ApproveOpts::default()).is_err(), "{bad}");
            assert!(deny(&d, bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pending_cap_and_deny() {
        let (d, _) = setup();
        for i in 0..MAX_PENDING {
            enroll(&d, &format!("n{i}"), i as u8);
        }
        assert!(write_pending(&d, "overflow", &[1; 32], src()).is_err());
        // existing names still answered at the cap
        assert_eq!(
            write_pending(&d, "n0", &[0; 32], src()).unwrap(),
            EnrollStatus::Pending
        );
        deny(&d, "n3").unwrap();
        assert!(deny(&d, "n3").is_err());
        assert_eq!(list_pending(&d).unwrap().len(), MAX_PENDING - 1);
        assert!(write_pending(&d, "overflow", &[1; 32], src()).is_ok());
    }

    #[test]
    fn approve_option_validation() {
        let (d, _) = setup();
        enroll(&d, "x", 1);
        let with = |o: ApproveOpts| approve(&d, "x", o);
        assert!(with(ApproveOpts {
            days: 0,
            ..Default::default()
        })
        .is_err());
        assert!(with(ApproveOpts {
            days: MAX_DAYS + 1,
            ..Default::default()
        })
        .is_err());
        // route overlapping the mesh network is refused
        assert!(with(ApproveOpts {
            routes: vec![(Ipv4Addr::new(10, 0, 0, 0), 8)],
            ..Default::default()
        })
        .is_err());
        assert!(with(ApproveOpts {
            routes: vec![(Ipv4Addr::new(10, 77, 0, 128), 25)],
            ..Default::default()
        })
        .is_err());
        // host bits / bad prefix
        assert!(with(ApproveOpts {
            routes: vec![(Ipv4Addr::new(192, 168, 1, 1), 24)],
            ..Default::default()
        })
        .is_err());
        assert!(with(ApproveOpts {
            routes: vec![(Ipv4Addr::new(192, 168, 1, 0), 33)],
            ..Default::default()
        })
        .is_err());
        assert!(with(ApproveOpts {
            routes: vec![(Ipv4Addr::new(192, 168, 0, 0), 24); 33],
            ..Default::default()
        })
        .is_err());
        assert_eq!(list_pending(&d).unwrap().len(), 1);
        let c = with(ApproveOpts {
            days: 10,
            ..Default::default()
        })
        .unwrap();
        let span = c.not_after - c.not_before;
        assert_eq!(span, 10 * SECS_PER_DAY + BACKDATE_SECS);
    }

    #[test]
    fn key_and_state_file_modes() {
        let (d, _) = setup();
        enroll(&d, "x", 1);
        approve(&d, "x", ApproveOpts::default()).unwrap();
        revoke(&d, "x").unwrap();
        assert_eq!(mode(&d.join("ca.key")), 0o600);
        assert_eq!(mode(&d.join("lighthouse.key")), 0o600);
        assert_eq!(mode(&d.join("ca.pub")), 0o644);
        assert!(mode(&d.join("crl")) & 0o002 == 0);
    }

    #[test]
    fn tampered_crl_is_rejected_on_load() {
        let (d, _) = setup();
        enroll(&d, "x", 1);
        approve(&d, "x", ApproveOpts::default()).unwrap();
        revoke(&d, "x").unwrap();
        let mut b = fs::read(d.join("crl")).unwrap();
        b[7] ^= 1;
        fs::write(d.join("crl"), b).unwrap();
        assert!(load_crl(&d).is_err());
    }
}
