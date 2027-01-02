//! File-backed certificate authority living on the lighthouse host.
//!
//! Layout of the state directory:
//!
//! ```text
//! ca.key  ca.pub  lighthouse.key  lighthouse.cert  mesh.toml  crl  crl.version  ca.lock
//! secrets/mesh.secrets
//! pending/<name>.req   issued/<name>.cert
//! revoked/<name>.<serial>.cert   expired/<name>.<serial>.cert
//! superseded/<name>.<serial>.cert    pending/<name>.renew
//! ```
//!
//! Every function takes the state directory explicitly. All writes are
//! atomic and fsynced (file and parent directory); private keys are created
//! with mode 0600 from the start.
//!
//! # Concurrency
//!
//! Every operation that mutates CA state (`init`, `write_pending`, `deny`,
//! `approve`, `revoke`, `renew`) holds an exclusive lock on `<dir>/ca.lock` for its
//! whole duration, so concurrent processes or threads cannot hand out the
//! same serial or IP, or lose each other's revocations. Read-only functions
//! take no lock.
//!
//! # Serials, expiry and revocation
//!
//! A serial is never reused: the next one is above every serial found in
//! `issued/`, `revoked/`, `expired/`, `superseded/`, the lighthouse
//! certificate and the CRL.
//! A certificate past `not_after` counts as absent for enrollment and
//! `approve`; re-approving moves it to `expired/` (it is *not* put on the
//! CRL; it cannot validate anyway). Revoking unions the old CRL with every
//! serial in `revoked/`, and the CRL version never goes backwards because a
//! floor is kept in `crl.version`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};

use crate::cert::{
    check_pubkey, format_cidr, format_date, net_contains, nets_overlap, normalize_code, now_unix,
    parse_cidr, validate_name, verification_code, Cert, Crl, Kind, BACKDATE_SECS, CERT_VERSION,
    MAX_CRL_SERIALS, MAX_ROUTES,
};
use crate::error::{Error, Result};
use crate::fsutil::{
    atomic_replace, atomic_write, ensure_dir, lock_exclusive_within, read_small, remove_durable,
    rename_durable, sync_dir, write_new, FileLock, MODE_PRIVATE, MODE_PUBLIC,
};
use crate::pad::PadData;
use crate::secrets::{self, SecretSet};
use crate::session::generate_static_keypair;
use crate::web::{self, WebConfig};

pub const DEFAULT_DIR: &str = "/var/lib/meshd";
pub const MAX_PENDING: usize = 64;
pub const DEFAULT_DAYS: u64 = 730;
pub const MAX_DAYS: u64 = 3650;
/// Reserved certificate name of the lighthouse itself.
pub const LIGHTHOUSE_NAME: &str = "lighthouse";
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
    /// `pad_data` of the lighthouse, and the mesh-wide default it advertises
    /// to nodes that do not set their own (see DESIGN.md, "Padding and
    /// overhead"). Absent: off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pad_data: Option<PadData>,
    /// TCP addresses (`ADDR:PORT`) the lighthouse listens on for the TCP
    /// fallback unless `lighthouse run --listen-tcp` says otherwise. Absent:
    /// no TCP.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_tcp: Vec<String>,
    /// The TCP port nodes should use, if it is not the port of the first
    /// `listen_tcp` entry (a firewall or port mapping in between). It is
    /// what the join string carries (`?tcp=PORT`). On its own (no
    /// `listen_tcp`) it also says where the lighthouse listens:
    /// `0.0.0.0:<port>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_port: Option<u16>,
    /// The HTTPS fallback behind a web server (DESIGN.md, "HTTPS fallback").
    /// Last in the file: it is a table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<WebConfig>,
}

impl MeshConfig {
    /// The TCP port the join string advertises: `tcp_port`, else the port of
    /// the first `listen_tcp`. `None`: TCP is not enabled in this file.
    pub fn advertised_tcp(&self) -> Option<u16> {
        self.tcp_port.or_else(|| {
            self.listen_tcp
                .first()
                .and_then(|a| a.parse::<SocketAddrV4>().ok())
                .map(|a| a.port())
        })
    }

    /// Where `lighthouse run` listens for TCP when `--listen-tcp` is not
    /// given: the `listen_tcp` entries, else, when only `tcp_port` is set
    /// (the file says TCP is offered), `0.0.0.0:<tcp_port>`; nothing when
    /// the file does not offer TCP at all. What the join string advertises
    /// and what the daemon listens on are then the same thing by default.
    pub fn listen_tcp_default(&self) -> Result<Vec<SocketAddrV4>> {
        let listed = self.listen_tcp_addrs()?;
        if !listed.is_empty() {
            return Ok(listed);
        }
        Ok(self
            .tcp_port
            .map(|p| vec![SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, p)])
            .unwrap_or_default())
    }

    /// `listen_tcp` as addresses.
    pub fn listen_tcp_addrs(&self) -> Result<Vec<SocketAddrV4>> {
        self.listen_tcp
            .iter()
            .map(|a| {
                a.parse::<SocketAddrV4>().map_err(|_| {
                    Error::state(format!(
                        "mesh.toml: listen_tcp entry {a:?} is not ADDR:PORT (for example \
                         \"0.0.0.0:443\")"
                    ))
                })
            })
            .collect()
    }

    pub fn net(&self) -> Result<(Ipv4Addr, u8)> {
        parse_cidr(&self.network)
    }
}

/// The newest layout of the lighthouse directory that this program knows.
const DIR_FORMAT: u64 = 1;
/// One integer: the layout of the directory. Absent means 1, and nothing
/// writes it yet; a release whose directory an older one would harm does.
pub(crate) const FORMAT_FILE: &str = "format";

/// What the [`FORMAT_FILE`] holds, if this program may use such a directory.
/// `place` is where the file was found, for the message.
pub(crate) fn check_format_text(text: &[u8], place: &str) -> Result<()> {
    let text = String::from_utf8_lossy(text);
    let text = text.trim();
    let why = if text.is_empty() {
        "it is empty".to_owned()
    } else if text.bytes().all(|b| b.is_ascii_digit()) {
        if text.parse::<u64>().is_ok_and(|n| n <= DIR_FORMAT) {
            return Ok(());
        }
        let shown: String = text.chars().take(20).collect();
        return Err(Error::DirFormat(format!(
            "this directory was written by a newer meshd (format {shown}); use that release or \
             a newer one"
        )));
    } else {
        // (whatever the file holds goes to a terminal)
        let shown: String = text
            .chars()
            .take(20)
            .flat_map(char::escape_default)
            .collect();
        format!("it holds \"{shown}\"")
    };
    Err(Error::DirFormat(format!(
        "the file `{FORMAT_FILE}` in {place} cannot be read: {why}; it should hold a number or \
         not be there"
    )))
}

/// Refuse a lighthouse directory that a newer program has marked as its own.
/// Everything that opens the directory comes through here before it writes,
/// whoever takes the lock comes through again once it has it, and the running
/// lighthouse looks again and again.
pub(crate) fn check_format(dir: &Path) -> Result<()> {
    let path = p(dir, FORMAT_FILE);
    match fs::read(&path) {
        Ok(text) => check_format_text(&text, &dir.display().to_string()),
        Err(e) if is_missing(&e) => Ok(()),
        Err(e) => Err(io_ctx(&path, e)),
    }
}

pub fn load_mesh(dir: &Path) -> Result<MeshConfig> {
    check_format(dir)?;
    let s = fs::read_to_string(p(dir, "mesh.toml"))?;
    toml::from_str(&s).map_err(|e| Error::state(format!("bad mesh.toml: {e}")))
}

#[derive(Clone, PartialEq, Eq)]
pub struct JoinInfo {
    pub endpoint: String,
    /// Where the lighthouse listens for the TCP fallback if the string says
    /// (`?tcp=PORT` or `?tcp=host:port`): a port, or `host:port`. `None`:
    /// port 443 on the host of `endpoint`.
    pub tcp: Option<String>,
    /// The HTTPS fallback (`?web=DOMAIN/PATH`, after any `tcp=` with `&`).
    /// meshd older than 0.7.0 refuses a string with it.
    pub web: Option<String>,
    pub ca_pub: [u8; 32],
    /// The mesh secret of the obfuscation layer (see `obfs`). Whoever holds
    /// the join string holds it.
    pub secret: [u8; 32],
    /// Its epoch: 1 for the secret `init` made (and for a join string
    /// without one), one more per rotation. Local knowledge, never sent.
    pub epoch: u32,
}

impl std::fmt::Debug for JoinInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinInfo")
            .field("endpoint", &self.endpoint)
            .field("tcp", &self.tcp)
            .field("web", &self.web.as_ref().map(|_| "<redacted>"))
            .field("ca_pub", &self.ca_pub)
            .field("secret", &"<redacted>")
            .field("epoch", &self.epoch)
            .finish()
    }
}

pub(crate) fn validate_endpoint(ep: &str) -> Result<()> {
    let (host, port) = ep
        .rsplit_once(':')
        .ok_or_else(|| Error::invalid("endpoint must look like host:port"))?;
    // a name, an IPv4 address, or an IPv6 address in brackets (no zone)
    let bracketed = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
    let host_ok = match bracketed {
        Some(ip) => ip.parse::<std::net::Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        }
    };
    if !host_ok {
        return Err(Error::invalid("endpoint host has invalid characters"));
    }
    match port.parse::<u16>() {
        Ok(n) if n != 0 => Ok(()),
        _ => Err(Error::invalid("endpoint port must be 1-65535")),
    }
}

/// `meshd://host:port/<base64url CA public key>/<base64url mesh secret>`, for
/// a mesh at epoch 1. The string is a secret: see DESIGN.md, "Obfuscation".
pub fn make_join_string(endpoint: &str, ca_pub: &[u8; 32], secret: &[u8; 32]) -> String {
    make_join_string_at(endpoint, ca_pub, secret, 1)
}

/// The join string of a mesh at `epoch`: the form above, with `/<epoch>`
/// appended from epoch 2 on (a string without one is epoch 1, so every
/// join string of meshd 0.2 stays valid). The epoch is what lets a node
/// tell a newer string from an older one (`meshd rekey`); it is not part of
/// the secret and not on the wire.
pub fn make_join_string_at(
    endpoint: &str,
    ca_pub: &[u8; 32],
    secret: &[u8; 32],
    epoch: u32,
) -> String {
    make_join_string_tcp(endpoint, ca_pub, secret, epoch, None)
}

/// [`make_join_string_at`] with the lighthouse's TCP fallback endpoint:
/// `?tcp=PORT` (the port on the host of `endpoint`) or `?tcp=host:port`,
/// after the last part. A string without it means port 443 on the same
/// host. (A 0.3 node cannot read a string with the suffix, and says so; one
/// without it is unchanged.)
pub fn make_join_string_tcp(
    endpoint: &str,
    ca_pub: &[u8; 32],
    secret: &[u8; 32],
    epoch: u32,
    tcp: Option<&str>,
) -> String {
    let mut s = format!(
        "meshd://{endpoint}/{}/{}",
        URL_SAFE_NO_PAD.encode(ca_pub),
        URL_SAFE_NO_PAD.encode(secret)
    );
    if epoch > 1 {
        s.push_str(&format!("/{epoch}"));
    }
    if let Some(t) = tcp {
        s.push_str(&format!("?tcp={t}"));
    }
    s
}

/// The `tcp=` value of a join string: a port, or `host:port`.
fn parse_tcp_hint(v: &str) -> Result<String> {
    if !v.is_empty() && v.len() <= 5 && v.bytes().all(|b| b.is_ascii_digit()) {
        return match v.parse::<u16>() {
            Ok(n) if n != 0 => Ok(n.to_string()),
            _ => Err(Error::invalid(
                "the TCP port in the join string must be 1-65535",
            )),
        };
    }
    validate_endpoint(v)
        .map_err(|e| Error::invalid(format!("the tcp= part of the join string: {e}")))?;
    Ok(v.to_owned())
}

fn decode_key_part(part: &str, what: &str) -> Result<[u8; 32]> {
    let raw = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| Error::invalid(format!("{what} in join string is not valid base64url")))?;
    raw.try_into()
        .map_err(|_| Error::invalid(format!("{what} in join string has the wrong length")))
}

/// Parse `meshd://host:port/<base64url CA public key>/<base64url secret>[/<epoch>]`.
pub fn parse_join_string(s: &str) -> Result<JoinInfo> {
    let rest = s
        .strip_prefix("meshd://")
        .ok_or_else(|| Error::invalid("join string must start with meshd://"))?;
    let (rest, query) = rest
        .split_once('?')
        .map_or((rest, None), |(r, q)| (r, Some(q)));
    let (mut tcp, mut web) = (None, None);
    // `tcp=` first, then `web=`, each once
    for (n, part) in query.into_iter().flat_map(|q| q.split('&')).enumerate() {
        match (part.split_once('='), n) {
            (Some(("tcp", v)), 0) => tcp = Some(parse_tcp_hint(v)?),
            (Some(("web", v)), _) if web.is_none() => {
                web = Some(
                    web::WebAddr::parse(v)
                        .map_err(|e| {
                            Error::invalid(format!("the web= part of the join string: {e}"))
                        })?
                        .to_string(),
                );
            }
            _ => {
                return Err(Error::invalid(
                    "the join string has a query part other than ?tcp=PORT and web=ADDRESS",
                ))
            }
        }
    }
    let mut parts = rest.split('/');
    let endpoint = parts.next().unwrap_or_default();
    let ca = parts
        .next()
        .ok_or_else(|| Error::invalid("join string is missing the CA key"))?;
    let secret = parts.next().ok_or_else(|| {
        Error::invalid(
            "join string is missing the mesh secret (it should end in /<secret>; get a new one \
             from `meshd lighthouse join-string` on the lighthouse)",
        )
    })?;
    let epoch = match parts.next() {
        None => 1,
        Some(e) => {
            if e.is_empty() || e.len() > 10 || !e.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::invalid(
                    "the epoch in the join string is not a number",
                ));
            }
            match e.parse::<u32>() {
                Ok(n) if n >= 1 => n,
                _ => {
                    return Err(Error::invalid(
                        "the epoch in the join string is out of range",
                    ))
                }
            }
        }
    };
    if parts.next().is_some() {
        return Err(Error::invalid("join string has trailing parts"));
    }
    validate_endpoint(endpoint)?;
    Ok(JoinInfo {
        endpoint: endpoint.to_owned(),
        tcp,
        web,
        ca_pub: decode_key_part(ca, "CA key")?,
        secret: decode_key_part(secret, "mesh secret")?,
        epoch,
    })
}

// ---------- changing the TCP fallback ----------

/// What [`set_tcp`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpChange {
    /// Whether `mesh.toml` was rewritten.
    pub changed: bool,
    /// `listen_tcp` entries that are gone apart from the one that was kept.
    pub dropped: Vec<String>,
}

/// Turn the TCP fallback on at `port`, or off (`None`), in the `mesh.toml` of
/// `dir`. Keys, secrets and every other setting (comments included) stay. A
/// `listen_tcp` address of the file is kept with the new port; a `tcp_port`
/// (a port mapping) is removed, so that what the lighthouse listens on and
/// what join strings advertise are the same again. Holds the CA lock, and the
/// file is replaced atomically with its mode.
///
/// The daemon reads `mesh.toml` when it starts: restart it to apply.
pub fn set_tcp(dir: &Path, port: Option<u16>) -> Result<TcpChange> {
    if port == Some(0) {
        return Err(Error::invalid("the TCP port must be 1-65535"));
    }
    let path = p(dir, "mesh.toml");
    // before the lock: that would create ca.lock in any directory named here
    read_file(&path)?;
    let _lock = lock_ca(dir)?;
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let bad = |e: &dyn std::fmt::Display| Error::state(format!("bad mesh.toml: {e}"));
    let old: MeshConfig = toml::from_str(&text).map_err(|e| bad(&e))?;
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| bad(&e))?;
    let first = old
        .listen_tcp
        .first()
        .and_then(|a| a.parse::<SocketAddrV4>().ok());
    let address = first.map_or(Ipv4Addr::UNSPECIFIED, |a| *a.ip());
    let want = port.map(|n| SocketAddrV4::new(address, n).to_string());
    let unchanged = match &want {
        None => old.listen_tcp.is_empty() && old.tcp_port.is_none(),
        Some(w) => old.listen_tcp.as_slice() == std::slice::from_ref(w) && old.tcp_port.is_none(),
    };
    if unchanged {
        return Ok(TcpChange {
            changed: false,
            dropped: Vec::new(),
        });
    }
    let dropped = match port {
        Some(_) => old.listen_tcp.iter().skip(1).cloned().collect(),
        None => Vec::new(),
    };
    doc.remove("tcp_port");
    match &want {
        None => {
            doc.remove("listen_tcp");
        }
        Some(w) => {
            let mut list = toml_edit::Array::new();
            list.push(w.as_str());
            doc["listen_tcp"] = toml_edit::value(list);
        }
    }
    let new_text = doc.to_string();
    // never write a file the lighthouse could not start from
    let new: MeshConfig = toml::from_str(&new_text).map_err(|e| bad(&e))?;
    new.listen_tcp_default()?;
    if new.advertised_tcp() != port {
        return Err(Error::state("mesh.toml: could not change the TCP setting"));
    }
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(TcpChange {
        changed: true,
        dropped,
    })
}

/// A change of the `[web]` settings.
#[derive(Clone, Debug)]
pub enum WebChange {
    /// Turn the HTTPS fallback on for the website `domain`, or change it. The
    /// secret path is kept if there is one; `listen` too, unless given.
    On {
        domain: String,
        listen: Option<String>,
        /// The secret path to use: one that the web server already has
        /// (added by hand). Default: the current one, else a new one.
        path: Option<String>,
        /// Do not tell nodes yet (see [`WebConfig::announce`]), in the same
        /// write: the running lighthouse may look at the file at any moment.
        hold: bool,
    },
    /// Whether nodes are told the address (see [`WebConfig::announce`]).
    Announce(bool),
    /// Replace the secret path.
    NewPath,
    Off,
}

/// Set the address that join strings give (`endpoint`) in the `mesh.toml` of
/// `dir`; every other setting stays. Returns whether the file changed. A
/// `listen_tcp` default follows it as it did before.
pub fn set_endpoint(dir: &Path, endpoint: &str) -> Result<bool> {
    validate_endpoint(endpoint)?;
    let path = p(dir, "mesh.toml");
    // before the lock: that would create ca.lock in any directory named here
    read_file(&path)?;
    let _lock = lock_ca(dir)?;
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let bad = |e: &dyn std::fmt::Display| Error::state(format!("bad mesh.toml: {e}"));
    let old: MeshConfig = toml::from_str(&text).map_err(|e| bad(&e))?;
    if old.endpoint == endpoint {
        return Ok(false);
    }
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| bad(&e))?;
    doc["endpoint"] = toml_edit::value(endpoint);
    let new_text = doc.to_string();
    // never write a file the lighthouse could not start from
    let new: MeshConfig = toml::from_str(&new_text).map_err(|e| bad(&e))?;
    new.listen_tcp_default()?;
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(true)
}

/// Change `[web]` in the `mesh.toml` of `dir`; every other setting (comments
/// included) stays. Returns whether the file changed.
pub fn set_web(dir: &Path, change: WebChange) -> Result<bool> {
    let path = p(dir, "mesh.toml");
    // before the lock: that would create ca.lock in any directory named here
    read_file(&path)?;
    let _lock = lock_ca(dir)?;
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let bad = |e: &dyn std::fmt::Display| Error::state(format!("bad mesh.toml: {e}"));
    let old: MeshConfig = toml::from_str(&text).map_err(|e| bad(&e))?;
    let on = || {
        old.web
            .clone()
            .filter(|w| !w.off)
            .ok_or_else(|| Error::state("the HTTPS fallback is off: turn it on first"))
    };
    let want = match change {
        WebChange::Off => old.web.clone().map(|w| WebConfig { off: true, ..w }),
        WebChange::NewPath => {
            let was = on()?;
            Some(WebConfig {
                path: web::new_path(),
                // the one the web server has: not one that never got there
                previous_path: was.previous_path.clone().or(Some(was.path.clone())),
                ..was
            })
        }
        WebChange::Announce(announce) => {
            let was = on()?;
            // announcing says that the web server has the current path
            let previous_path = was.previous_path.clone().filter(|_| !announce);
            Some(WebConfig {
                announce,
                previous_path,
                ..was
            })
        }
        WebChange::On {
            domain,
            listen,
            path: given,
            hold,
        } => {
            let was = old.web.as_ref();
            let listen = listen
                .or_else(|| was.map(|w| w.listen.clone()))
                .unwrap_or_else(|| web::DEFAULT_LISTEN.into());
            if web::check_listen(&listen)?.port() == 0 {
                return Err(Error::invalid("the web listener's port must be 1-65535"));
            }
            // `DOMAIN:PORT` for a web server that is not on 443
            let (domain, port) = match domain.split_once(':') {
                None => (domain.as_str(), None),
                Some((d, p)) => {
                    let port = p
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .ok_or_else(|| Error::invalid(format!("{p:?} is not a port")))?;
                    (d, Some(port).filter(|p| *p != 443))
                }
            };
            Some(WebConfig {
                domain: web::check_domain(domain)?,
                port,
                path: match given {
                    Some(p) => {
                        web::check_path(&p)?;
                        p
                    }
                    None => was
                        .map(|w| w.path.clone())
                        .filter(|p| web::check_path(p).is_ok())
                        .unwrap_or_else(web::new_path),
                },
                listen,
                previous_path: was.and_then(|w| w.previous_path.clone()),
                announce: !hold && was.is_none_or(|w| w.off || w.announce),
                off: false,
            })
        }
    };
    if want == old.web {
        return Ok(false);
    }
    let mut doc: toml_edit::DocumentMut = text.parse().map_err(|e| bad(&e))?;
    let Some(w) = &want else {
        return Ok(false);
    };
    if !w.off {
        w.check()?;
    }
    if !doc.get("web").is_some_and(toml_edit::Item::is_table) {
        doc["web"] = toml_edit::table();
    }
    let t = doc["web"]
        .as_table_mut()
        .ok_or_else(|| Error::state("mesh.toml: [web] is not a table"))?;
    for (key, value) in [
        ("domain", &w.domain),
        ("path", &w.path),
        ("listen", &w.listen),
    ] {
        t.insert(key, toml_edit::value(value.as_str()));
    }
    // the rest only when it is not the default
    for (key, value) in [
        (
            "previous_path",
            w.previous_path
                .as_deref()
                .filter(|_| !w.off)
                .map(toml_edit::value),
        ),
        ("port", w.port.map(|p| toml_edit::value(i64::from(p)))),
        ("announce", (!w.announce).then(|| toml_edit::value(false))),
        ("off", w.off.then(|| toml_edit::value(true))),
    ] {
        match value {
            Some(v) => {
                t.insert(key, v);
            }
            None => {
                t.remove(key);
            }
        }
    }
    let new_text = doc.to_string();
    // never write a file the lighthouse could not start from
    let new: MeshConfig = toml::from_str(&new_text).map_err(|e| bad(&e))?;
    let want = want.clone().map(|w| WebConfig {
        previous_path: w.previous_path.clone().filter(|_| !w.off),
        ..w
    });
    if new.web != want {
        return Err(Error::state("mesh.toml: could not change the web setting"));
    }
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(true)
}

// ---------- errors that name their file ----------

fn io_ctx(path: &Path, e: io::Error) -> Error {
    Error::Io(io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

/// Prefix an error with the file that caused it. I/O errors keep their kind.
fn file_ctx(path: &Path, e: Error) -> Error {
    match e {
        Error::Io(e) => io_ctx(path, e),
        Error::State(m) => Error::State(format!("{}: {m}", path.display())),
        other => Error::State(format!("{}: {other}", path.display())),
    }
}

fn read_file(path: &Path) -> Result<Vec<u8>> {
    fs::read(path).map_err(|e| io_ctx(path, e))
}

// ---------- locking ----------

/// Exclusive lock on `<dir>/ca.lock`, held until the guard is dropped.
/// A wait for `ca.lock` is said after this, and given up after that.
const LOCK_SAY_AFTER: Duration = Duration::from_secs(3);
const LOCK_GIVE_UP: Duration = Duration::from_secs(60);

pub(crate) fn lock_ca(dir: &Path) -> Result<FileLock> {
    // (first: the lock file is a write)
    check_format(dir)?;
    let path = p(dir, "ca.lock");
    let holder = "another meshd command or the lighthouse service";
    let said = || crate::errln!("meshd: waiting for {}: {holder} holds it", path.display());
    let lock = lock_exclusive_within(&path, LOCK_SAY_AFTER, LOCK_GIVE_UP, said)
        .map_err(|e| io_ctx(&path, e))?
        .ok_or_else(|| {
            Error::state(format!(
                "{} has been held for {} s: stop what holds it (`sudo systemctl stop \
                 meshd-lighthouse`, or another meshd command) and run this again",
                path.display(),
                LOCK_GIVE_UP.as_secs()
            ))
        })?;
    // (again: the holder we waited for may have been a newer release)
    check_format(dir)?;
    Ok(lock)
}

// ---------- key files ----------

fn parse_key32(text: &str) -> Result<[u8; 32]> {
    use zeroize::Zeroize;
    let mut raw = STANDARD
        .decode(text.trim())
        .map_err(|_| Error::state("not valid base64"))?;
    let out =
        <[u8; 32]>::try_from(raw.as_slice()).map_err(|_| Error::state("has the wrong length"));
    raw.zeroize();
    out
}

fn read_key32(path: &Path) -> Result<[u8; 32]> {
    let s = fs::read_to_string(path).map_err(|e| io_ctx(path, e))?;
    parse_key32(&s).map_err(|e| file_ctx(path, e))
}

/// Read a private key file, refusing it if group or others have any access.
/// The mode is taken from the opened file, so it cannot change between the
/// check and the read.
pub(crate) fn read_private_key32(path: &Path) -> Result<[u8; 32]> {
    use zeroize::Zeroize;
    let mut s = crate::secrets::read_private_text(path)?;
    let res = parse_key32(&s).map_err(|e| file_ctx(path, e));
    s.zeroize();
    res
}

pub(crate) fn key_text(key: &[u8; 32]) -> Vec<u8> {
    format!("{}\n", STANDARD.encode(key)).into_bytes()
}

/// Load the CA signing key (only `approve` and `revoke` need this). Refuses a
/// key file that group or others can access.
pub fn load_ca_key(dir: &Path) -> Result<SigningKey> {
    Ok(SigningKey::from_bytes(&read_private_key32(&p(
        dir, "ca.key",
    ))?))
}

/// Load the lighthouse's X25519 private key. Refuses a key file that group or
/// others can access.
pub fn load_lighthouse_key(dir: &Path) -> Result<[u8; 32]> {
    check_format(dir)?;
    read_private_key32(&p(dir, "lighthouse.key"))
}

/// The mesh secrets of the lighthouse directory, from
/// `secrets/mesh.secrets` and nowhere else (the daemon reads no legacy
/// location: see [`migrate_secrets`]). A previous secret whose grace has
/// passed is left out (and not removed from the file: only the daemon and
/// `rotate-secret` write it). The lighthouse daemon needs this; it is not
/// the CA key. Refuses a file that group or others can access.
pub fn load_secrets(dir: &Path) -> Result<SecretSet> {
    Ok(secrets::load(dir)?.expired(now_unix()))
}

/// Move the mesh secret from a legacy place (the bare `mesh.secret` of
/// meshd 0.2, or the top-level `mesh.secrets` of an earlier build) into
/// `secrets/mesh.secrets`, under the CA lock. For the command-line tools,
/// which run unconfined: the lighthouse daemon never does this. Returns
/// whether anything was moved.
pub fn migrate_secrets(dir: &Path) -> Result<bool> {
    // Nothing to move: nothing is written, not even the lock, and the
    // directory's format is for the command that follows to judge. The
    // service runs this before the daemon, which must be the one to say it.
    if !secrets::has_legacy(dir) {
        return Ok(false);
    }
    let _lock = lock_ca(dir)?;
    secrets::migrate(dir)
}

/// The CA public key, **derived from `ca.key`** (which the command-line
/// tools hold) and checked against `ca.pub`, which the daemon was able to
/// rewrite in earlier builds and which backups and restores can mix up. A
/// join string carries this key, and every machine that joins with it trusts
/// it, so it must not come from a file someone else could have replaced.
pub fn verified_ca_pub(dir: &Path) -> Result<[u8; 32]> {
    let derived = load_ca_key(dir)?.verifying_key().to_bytes();
    let on_disk = load_ca_pub(dir)?;
    if derived != on_disk {
        return Err(Error::state(format!(
            "{} does not match {}: the public key on file is not the one of the CA key. The \
             state directory has been changed or restored from a mix of backups. Nothing was \
             printed: a join string with the wrong CA key would make new machines trust \
             another CA. Restore ca.pub from a backup of this directory",
            p(dir, "ca.pub").display(),
            p(dir, "ca.key").display()
        )));
    }
    Ok(derived)
}

/// The current mesh secret (see [`load_secrets`]).
pub fn load_mesh_secret(dir: &Path) -> Result<[u8; 32]> {
    Ok(*load_secrets(dir)?.current())
}

/// The join string of an initialised lighthouse directory, for the current
/// secret. The CA key in it is derived from `ca.key`, not read from
/// `ca.pub` ([`verified_ca_pub`]); a secret in a legacy place is moved first
/// ([`migrate_secrets`]).
pub fn join_string(dir: &Path) -> Result<String> {
    join_string_with(dir, true, true)
}

/// [`join_string`], with or without the `?tcp=` suffix (a 0.3 node rejects a
/// join string that has one).
pub fn join_string_with(dir: &Path, with_tcp: bool, with_web: bool) -> Result<String> {
    let _lock = lock_ca(dir)?;
    secrets::migrate(dir)?;
    let ca_pub = verified_ca_pub(dir)?;
    let mesh = load_mesh(dir)?;
    let set = load_secrets(dir)?;
    let mut s = make_join_string_tcp(
        &mesh.endpoint,
        &ca_pub,
        set.current(),
        set.epoch(),
        mesh.advertised_tcp()
            .filter(|_| with_tcp)
            .map(|p| p.to_string())
            .as_deref(),
    );
    if let Some(w) = mesh
        .web
        .as_ref()
        .filter(|w| with_web && w.announce && !w.off && w.check().is_ok())
    {
        s.push(if s.contains('?') { '&' } else { '?' });
        s.push_str("web=");
        s.push_str(&w.address().to_string());
    }
    Ok(s)
}

pub fn load_ca_pub(dir: &Path) -> Result<[u8; 32]> {
    read_key32(&p(dir, "ca.pub"))
}

pub fn load_lighthouse_cert(dir: &Path) -> Result<Cert> {
    let path = p(dir, "lighthouse.cert");
    Cert::decode(&read_file(&path)?).map_err(|e| file_ctx(&path, e))
}

// ---------- init ----------

/// Create a new CA in `dir`. Returns the join string. Refuses to touch an
/// existing CA.
///
/// Everything is first built in a private staging directory inside `dir` and
/// moved into place, with `ca.key` last: it is the commit point. A failure at
/// any earlier step cleans up after itself, so `init` can simply be re-run.
pub fn init(dir: &Path, network_cidr: &str, endpoint: &str) -> Result<String> {
    init_with(dir, network_cidr, endpoint, None)
}

/// [`init`] with the mesh-wide `pad_data` written to `mesh.toml`.
pub fn init_with(
    dir: &Path,
    network_cidr: &str,
    endpoint: &str,
    pad_data: Option<PadData>,
) -> Result<String> {
    init_full(dir, network_cidr, endpoint, pad_data, None)
}

/// [`init_with`] and the TCP fallback: with `tcp_port` the lighthouse
/// listens on `0.0.0.0:<port>` (`mesh.toml`'s `listen_tcp` and `tcp_port`)
/// and the join string carries `?tcp=<port>`.
pub fn init_full(
    dir: &Path,
    network_cidr: &str,
    endpoint: &str,
    pad_data: Option<PadData>,
    tcp_port: Option<u16>,
) -> Result<String> {
    if tcp_port == Some(0) {
        return Err(Error::invalid("the TCP port must be 1-65535"));
    }
    let (net, prefix) = parse_cidr(network_cidr)?;
    if !(8..=30).contains(&prefix) {
        return Err(Error::invalid("network prefix must be between /8 and /30"));
    }
    validate_endpoint(endpoint)?;

    ensure_dir(dir)?;
    let _lock = lock_ca(dir)?;
    if fs::symlink_metadata(p(dir, "ca.key")).is_ok() {
        return Err(Error::state(format!(
            "a CA already exists in {}; refusing to overwrite",
            dir.display()
        )));
    }
    let stage = dir.join(format!(".init-{:016x}", rand::random::<u64>()));
    fs::DirBuilder::new().mode(0o700).create(&stage)?;
    let mut moved: Vec<PathBuf> = Vec::new();
    let res = init_staged(
        dir, &stage, &mut moved, net, prefix, endpoint, pad_data, tcp_port,
    );
    if res.is_err() {
        for path in moved.iter().rev() {
            // every directory in `moved` was created by this very init
            let _ = if path.is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
        }
    }
    let join = match res {
        Ok(join) => {
            // (emptied by now)
            let _ = fs::remove_dir_all(&stage);
            join
        }
        Err(e) => return Err(crate::fsutil::discard_stage(&stage, e)),
    };
    sync_dir(dir)?;
    Ok(join)
}

#[allow(clippy::too_many_arguments)]
fn init_staged(
    dir: &Path,
    stage: &Path,
    moved: &mut Vec<PathBuf>,
    net: Ipv4Addr,
    prefix: u8,
    endpoint: &str,
    pad_data: Option<PadData>,
    tcp_port: Option<u16>,
) -> Result<String> {
    let lh_ip = Ipv4Addr::from(u32::from(net) + 1);
    let seed = SigningKey::generate(&mut OsRng);
    let ca_pub = seed.verifying_key().to_bytes();
    atomic_write(
        &stage.join("ca.key"),
        &key_text(&seed.to_bytes()),
        MODE_PRIVATE,
    )?;
    atomic_write(&stage.join("ca.pub"), &key_text(&ca_pub), MODE_PUBLIC)?;

    let secret = secrets::generate();
    secrets::save(stage, &SecretSet::initial(secret))?;

    let kp = generate_static_keypair()?;
    atomic_write(
        &stage.join("lighthouse.key"),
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
    atomic_write(&stage.join("lighthouse.cert"), &cert.encode()?, MODE_PUBLIC)?;

    let cfg = MeshConfig {
        network: format_cidr(net, prefix),
        endpoint: endpoint.to_owned(),
        pad_data,
        listen_tcp: tcp_port
            .map(|p| vec![format!("0.0.0.0:{p}")])
            .unwrap_or_default(),
        tcp_port: None,
        web: None,
    };
    let text = toml::to_string(&cfg).map_err(|e| Error::state(e.to_string()))?;
    atomic_write(&stage.join("mesh.toml"), text.as_bytes(), MODE_PUBLIC)?;
    for sub in ["pending", "issued", "revoked", "expired"] {
        ensure_dir(&stage.join(sub))?;
    }

    for name in [
        "ca.pub",
        "lighthouse.key",
        "lighthouse.cert",
        secrets::DIR,
        "mesh.toml",
        "pending",
        "issued",
        "revoked",
        "expired",
    ] {
        let to = p(dir, name);
        fs::rename(stage.join(name), &to).map_err(|e| io_ctx(&to, e))?;
        moved.push(to);
    }
    sync_dir(dir)?;
    // Commit point: a hard link cannot replace an existing ca.key.
    let to = p(dir, "ca.key");
    match fs::hard_link(stage.join("ca.key"), &to) {
        Ok(()) => {}
        Err(e) if is_exists(&e) => {
            return Err(Error::state(format!(
                "a CA already exists in {}; refusing to overwrite",
                dir.display()
            )))
        }
        Err(e) => return Err(io_ctx(&to, e)),
    }
    Ok(make_join_string_tcp(
        endpoint,
        &ca_pub,
        &secret,
        1,
        tcp_port.map(|p| p.to_string()).as_deref(),
    ))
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
    let path = req_path(dir, name);
    // (the daemon writes here, and root's commands read it)
    let s = match read_small(&path).map(String::from_utf8) {
        Ok(Ok(s)) => s,
        Ok(Err(_)) => {
            let e = io::Error::new(io::ErrorKind::InvalidData, "is not text");
            return Err(io_ctx(&path, e));
        }
        Err(e) if is_missing(&e) => return Ok(None),
        Err(e) => return Err(io_ctx(&path, e)),
    };
    // The daemon writes this file, and the owner reads what it says on a
    // terminal: nothing from it goes there as it is.
    let f: PendingFile = toml::from_str(&s).map_err(|e| {
        let what = e.message().escape_default().to_string();
        Error::state(format!("{}: bad pending file: {what}", path.display()))
    })?;
    let pubkey = STANDARD
        .decode(&f.pubkey)
        .ok()
        .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
        .ok_or_else(|| Error::state(format!("{}: bad key in pending file", path.display())))?;
    Ok(Some(PendingRequest {
        name: name.to_owned(),
        pubkey,
        source: match f.source.parse::<SocketAddr>() {
            Ok(a) => a.to_string(),
            Err(_) => f.source.escape_default().take(60).collect(),
        },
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

/// A name that may become a new certificate. One that begins with `-` would be
/// read as an option by the commands it is typed or passed to. (Certificates
/// that have such a name still verify and renew.)
pub(crate) fn check_enroll_name(name: &str) -> Result<()> {
    validate_name(name)?;
    if name.starts_with('-') {
        return Err(Error::invalid("a name may not begin with \"-\""));
    }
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
/// An issued certificate that has expired counts as absent.
pub fn write_pending(
    dir: &Path,
    name: &str,
    pubkey: &[u8; 32],
    source: SocketAddr,
) -> Result<EnrollStatus> {
    write_pending_at(dir, name, pubkey, source, now_unix())
}

/// Like [`write_pending`] with an explicit clock (used by tests).
pub fn write_pending_at(
    dir: &Path,
    name: &str,
    pubkey: &[u8; 32],
    source: SocketAddr,
    now: u64,
) -> Result<EnrollStatus> {
    check_enroll_name(name)?;
    check_pubkey(pubkey)?;
    let _lock = lock_ca(dir)?;
    for _ in 0..2 {
        if let Some(cert) = lookup_issued(dir, name)?.filter(|c| c.not_after >= now) {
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
            requested_at: now,
        };
        let text = toml::to_string(&f).map_err(|e| Error::state(e.to_string()))?;
        ensure_dir(&dir.join("pending"))?;
        match write_new(&req_path(dir, name), text.as_bytes(), MODE_PUBLIC) {
            Ok(()) => return Ok(EnrollStatus::Pending),
            // lost a race with a writer that does not take the lock: re-evaluate
            Err(e) if is_exists(&e) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::state("could not record request"))
}

/// Pending requests, oldest first.
pub fn list_pending(dir: &Path) -> Result<Vec<PendingRequest>> {
    Ok(list_pending_and_bad(dir)?.0)
}

/// [`list_pending`], and why each request that cannot be read was left out:
/// one bad file does not hide the others.
pub fn list_pending_and_bad(dir: &Path) -> Result<(Vec<PendingRequest>, Vec<String>)> {
    check_format(dir)?;
    let (mut v, mut bad) = (Vec::new(), Vec::new());
    for name in pending_names(dir)? {
        match read_pending(dir, &name) {
            Ok(Some(r)) => v.push(r),
            Ok(None) => {}
            Err(e) => bad.push(e.to_string()),
        }
    }
    v.sort_by(|a, b| (a.requested_at, &a.name).cmp(&(b.requested_at, &b.name)));
    Ok((v, bad))
}

pub fn deny(dir: &Path, name: &str) -> Result<()> {
    validate_name(name)?;
    let _lock = lock_ca(dir)?;
    match remove_durable(&req_path(dir, name)) {
        Ok(()) => Ok(()),
        Err(e) if is_missing(&e) => Err(Error::state(format!("no pending request for {name:?}"))),
        Err(e) => Err(e.into()),
    }
}

// ---------- issued / revoked / expired ----------

/// Read every `*.cert` in `path`. A file that does not decode is an error
/// that names it.
fn read_certs(path: &Path) -> Result<Vec<Cert>> {
    let mut v = Vec::new();
    let rd = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(e) if is_missing(&e) => return Ok(v),
        Err(e) => return Err(io_ctx(path, e)),
    };
    for entry in rd {
        let entry = entry.map_err(|e| io_ctx(path, e))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || !fname.ends_with(".cert") {
            continue;
        }
        let file = entry.path();
        let cert = Cert::decode(&read_file(&file)?).map_err(|e| file_ctx(&file, e))?;
        v.push(cert);
    }
    v.sort_by(|a, b| (&a.name, a.serial).cmp(&(&b.name, b.serial)));
    Ok(v)
}

pub fn list_issued(dir: &Path) -> Result<Vec<Cert>> {
    check_format(dir)?;
    read_certs(&dir.join("issued"))
}

pub fn list_revoked(dir: &Path) -> Result<Vec<Cert>> {
    read_certs(&dir.join("revoked"))
}

/// The name under which `pubkey` was revoked, and when, if it was: the latest
/// such time, `None` for a revocation that did not note it. The time is in the
/// file's name (`<name>.<serial>.<time>.cert`), so a backup keeps it.
fn revoked_with_key(dir: &Path, pubkey: &[u8; 32]) -> Result<Option<(String, Option<u64>)>> {
    let path = dir.join("revoked");
    let rd = match fs::read_dir(&path) {
        Ok(rd) => rd,
        Err(e) if is_missing(&e) => return Ok(None),
        Err(e) => return Err(io_ctx(&path, e)),
    };
    let mut found: Option<(String, Option<u64>)> = None;
    for entry in rd {
        let entry = entry.map_err(|e| io_ctx(&path, e))?;
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with('.') || !fname.ends_with(".cert") {
            continue;
        }
        let file = entry.path();
        let cert = Cert::decode(&read_file(&file)?).map_err(|e| file_ctx(&file, e))?;
        if &cert.pubkey != pubkey {
            continue;
        }
        // (a name has no dots)
        let when = fname.split('.').nth(2).and_then(|t| t.parse::<u64>().ok());
        if found.as_ref().is_none_or(|(_, w)| when > *w) {
            found = Some((cert.name, when));
        }
    }
    Ok(found)
}

/// Certificates that were replaced after they expired.
pub fn list_expired(dir: &Path) -> Result<Vec<Cert>> {
    read_certs(&dir.join("expired"))
}

/// The certificate in `issued/` for `name`, whether or not it has expired.
pub fn lookup_issued(dir: &Path, name: &str) -> Result<Option<Cert>> {
    validate_name(name)?;
    let path = issued_path(dir, name);
    match fs::read(&path) {
        Ok(b) => Ok(Some(Cert::decode(&b).map_err(|e| file_ctx(&path, e))?)),
        Err(e) if is_missing(&e) => Ok(None),
        Err(e) => Err(io_ctx(&path, e)),
    }
}

/// The current revocation list, verified against `ca.pub`; `None` if no
/// certificate has ever been revoked.
pub fn load_crl(dir: &Path) -> Result<Option<Crl>> {
    let path = p(dir, "crl");
    let b = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if is_missing(&e) => return Ok(None),
        Err(e) => return Err(io_ctx(&path, e)),
    };
    let crl = Crl::decode(&b).map_err(|e| file_ctx(&path, e))?;
    crl.verify(&load_ca_pub(dir)?)
        .map_err(|e| file_ctx(&path, e))?;
    Ok(Some(crl))
}

/// The highest CRL version ever published, kept apart from the CRL itself so
/// that losing or rolling back `crl` cannot make a version number repeat.
fn read_crl_floor(dir: &Path) -> Result<u64> {
    let path = p(dir, "crl.version");
    match fs::read_to_string(&path) {
        Ok(s) => s
            .trim()
            .parse()
            .map_err(|_| Error::state(format!("{}: not a version number", path.display()))),
        Err(e) if is_missing(&e) => Ok(0),
        Err(e) => Err(io_ctx(&path, e)),
    }
}

/// Written by `lighthouse restore`: serials and revocation list versions go
/// on above this number, so that none given after the backup is used again.
pub(crate) const RESTORED_FLOOR: &str = "restored.floor";

/// When this lighthouse was put back from a backup, if it was.
pub fn restored_on(dir: &Path) -> Option<u64> {
    let time = fs::metadata(p(dir, RESTORED_FLOOR)).ok()?.modified().ok()?;
    let since = time.duration_since(std::time::UNIX_EPOCH).ok()?;
    Some(since.as_secs())
}

fn found_mark(cert: &Cert) -> String {
    format!("{}.{}.found", cert.name, cert.serial)
}

/// For the daemon of a restored lighthouse: `cert`, which has just proved its
/// key, may have been signed after the backup. If it is not on record, leave
/// it in `pending/` for the tools, which file it (see [`take_in_found`]).
pub fn note_unrecorded(dir: &Path, cert: &Cert) -> io::Result<()> {
    if !p(dir, RESTORED_FLOOR).exists() {
        return Ok(());
    }
    let same = |b: Vec<u8>| Cert::decode(&b).is_ok_and(|c| c.serial == cert.serial);
    let replaced = format!("{}.{}.cert", cert.name, cert.serial);
    if fs::read(issued_path(dir, &cert.name)).is_ok_and(same)
        || dir.join("superseded").join(replaced).exists()
    {
        return Ok(());
    }
    let bytes = cert.encode().map_err(io::Error::other)?;
    let mark = dir.join("pending").join(found_mark(cert));
    match write_new(&mark, &bytes, MODE_PUBLIC) {
        Err(e) if !is_exists(&e) => Err(e),
        _ => Ok(()),
    }
}

/// The entries of `pending/`; none if the directory is not there (a lighthouse
/// directory put together by hand may lack it: nothing is waiting then).
fn read_pending_dir(pending: &Path) -> Result<impl Iterator<Item = io::Result<fs::DirEntry>>> {
    match fs::read_dir(pending) {
        Ok(entries) => Ok(Some(entries).into_iter().flatten()),
        Err(e) if is_missing(&e) => Ok(None.into_iter().flatten()),
        Err(e) => Err(io_ctx(pending, e)),
    }
}

/// Put what [`note_unrecorded`] left on record, so that it is listed, renewed
/// and can be revoked, and its address is not given again. Nothing is trusted
/// but the CA's signature. `ca.lock` is held by the caller.
///
/// Where a name then has two keys and both certificates are from before the
/// restore, the older one had been revoked (a name is only given to another
/// key after that), and it is revoked again.
fn take_in_found(dir: &Path) -> Result<()> {
    if !p(dir, RESTORED_FLOOR).exists() {
        return Ok(());
    }
    let (ca_pub, crl) = (load_ca_pub(dir)?, load_crl(dir)?);
    let floor = restored_floor(dir)?;
    let pending = dir.join("pending");
    for entry in read_pending_dir(&pending)? {
        let path = entry.map_err(|e| io_ctx(&pending, e))?.path();
        if path.extension().is_none_or(|e| e != "found") {
            continue;
        }
        let cert = read_small(&path).ok().and_then(|b| Cert::decode(&b).ok());
        let cert = cert.filter(|c| {
            c.kind == Kind::Node
                && validate_name(&c.name).is_ok()
                && c.verify(&ca_pub, now_unix(), crl.as_ref()).is_ok()
        });
        if let Some(cert) = cert {
            file_found(dir, &cert, floor)?;
        }
        let _ = remove_durable(&path);
    }
    Ok(())
}

fn file_found(dir: &Path, cert: &Cert, floor: u64) -> Result<()> {
    let issued = issued_path(dir, &cert.name);
    let (newest, older) = match lookup_issued(dir, &cert.name)? {
        Some(known) if known.serial == cert.serial => return Ok(()),
        Some(known) if known.serial > cert.serial => {
            keep_superseded(dir, cert)?;
            (known, Some(cert.clone()))
        }
        known => {
            if let Some(known) = &known {
                keep_superseded(dir, known)?;
            }
            atomic_write(&issued, &cert.encode()?, MODE_PUBLIC).map_err(|e| io_ctx(&issued, e))?;
            (cert.clone(), known)
        }
    };
    let Some(older) = older.filter(|o| o.pubkey != newest.pubkey && newest.serial < floor) else {
        return Ok(());
    };
    // (if the list cannot be signed, `revoke` of the name still covers both)
    let again = |c: &Cert| c.pubkey == older.pubkey && c.serial < newest.serial;
    match revoke_matching(dir, &cert.name, false, again) {
        Ok(_) => crate::errln!(
            "meshd: {} was revoked and given to another key after the backup; the earlier key is \
             revoked again. Whatever else you revoked since the backup, revoke again now: this \
             new list does not know of it",
            cert.name
        ),
        Err(e) => crate::errln!(
            "meshd: the earlier certificate of {} could not be revoked again: {e}",
            cert.name
        ),
    }
    Ok(())
}

/// [`take_in_found`] for `meshd list`.
pub fn take_in(dir: &Path) -> Result<()> {
    // nothing to record: no lock, which `list` may have no right to take
    let waiting = fs::read_dir(dir.join("pending")).is_ok_and(|entries| {
        entries
            .flatten()
            .any(|e| e.path().extension().is_some_and(|x| x == "found"))
    });
    if !p(dir, RESTORED_FLOOR).exists() || !waiting {
        return Ok(());
    }
    let _lock = lock_ca(dir)?;
    take_in_found(dir)
}

fn restored_floor(dir: &Path) -> Result<u64> {
    let path = p(dir, RESTORED_FLOOR);
    match fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse()
            .map_err(|_| Error::state(format!("{}: not a number", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(io_ctx(&path, e)),
    }
}

fn next_serial(dir: &Path) -> Result<u64> {
    let mut max = load_lighthouse_cert(dir)?.serial.max(restored_floor(dir)?);
    for c in list_issued(dir)?
        .iter()
        .chain(list_revoked(dir)?.iter())
        .chain(list_expired(dir)?.iter())
        .chain(list_superseded(dir)?.iter())
    {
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
    /// If set, refuse unless the pending request's key has this verification
    /// code (case-insensitive, dashes optional).
    pub expect_code: Option<String>,
    /// Issue a certificate although the request's key has been revoked.
    pub again: bool,
}

impl Default for ApproveOpts {
    fn default() -> Self {
        ApproveOpts {
            ip: None,
            routes: vec![],
            exit: false,
            days: DEFAULT_DAYS,
            expect_code: None,
            again: false,
        }
    }
}

/// Mesh IPs that may not be handed out, with the reason. An address stays
/// reserved for a revoked certificate until that certificate expires: a peer
/// that has not seen the newest CRL would still accept it.
fn ips_in_use(dir: &Path, now: u64) -> Result<HashMap<Ipv4Addr, String>> {
    let mut used = HashMap::new();
    for c in list_issued(dir)?
        .into_iter()
        .chain(list_superseded(dir)?)
        .filter(|c| c.not_after >= now)
    {
        used.insert(c.ip, format!("already issued to {:?}", c.name));
    }
    for c in list_revoked(dir)?
        .into_iter()
        .filter(|c| c.not_after >= now)
    {
        used.entry(c.ip).or_insert_with(|| {
            format!(
                "held by {:?}, whose revoked certificate stays valid until {}",
                c.name,
                format_date(c.not_after)
            )
        });
    }
    Ok(used)
}

fn check_ip(
    ip: Ipv4Addr,
    net: Ipv4Addr,
    prefix: u8,
    lh: Ipv4Addr,
    used: &HashMap<Ipv4Addr, String>,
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
    if let Some(why) = used.get(&ip) {
        return Err(Error::state(format!("{ip} is {why}")));
    }
    Ok(())
}

fn allocate_ip(
    net: Ipv4Addr,
    prefix: u8,
    lh: Ipv4Addr,
    used: &HashMap<Ipv4Addr, String>,
    from_the_top: bool,
) -> Result<Ipv4Addr> {
    let base = u32::from(net);
    let bcast = base | !(u32::MAX << (32 - u32::from(prefix)));
    let free = |ip: &Ipv4Addr| *ip != lh && !used.contains_key(ip);
    let mut all = (base + 1..bcast).map(Ipv4Addr::from);
    if from_the_top {
        all.rfind(free)
    } else {
        all.find(free)
    }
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
    let expect_code = opts
        .expect_code
        .as_deref()
        .map(normalize_code)
        .transpose()?;

    let _lock = lock_ca(dir)?;
    take_in_found(dir)?;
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
    if let Some(want) = expect_code {
        if want != req.code() {
            return Err(Error::state(format!(
                "verification code does not match the pending request for {name:?}; \
                 its key may have been replaced (check `meshd pending` and the code \
                 shown on the machine)"
            )));
        }
    }
    if !opts.again {
        if let Some((was, when)) = revoked_with_key(dir, &req.pubkey)? {
            let when = when.map_or_else(String::new, |t| {
                format!(", on {}", crate::cert::format_time(t))
            });
            return Err(Error::state(format!(
                "the key in this request was revoked (as {was:?}{when}): nothing is issued \
                 unless you approve it with --again"
            )));
        }
    }
    let stale = match lookup_issued(dir, name)? {
        Some(c) if c.not_after >= now => {
            return Err(Error::state(format!(
                "a certificate for {name:?} is already issued; revoke it first"
            )))
        }
        other => other,
    };
    let lh = load_lighthouse_cert(dir)?;
    let used = ips_in_use(dir, now)?;
    let ip = match opts.ip {
        Some(ip) => {
            check_ip(ip, net, prefix, lh.ip, &used)?;
            ip
        }
        // (after a restore from the other end: those given since the backup
        // came from the bottom, and are not known before they connect)
        None => allocate_ip(net, prefix, lh.ip, &used, restored_on(dir).is_some())?,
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
    let encoded = cert.encode()?;
    if let Some(old) = stale {
        // Archive, don't revoke: it cannot validate any more. Its serial is
        // still found by `next_serial`, so it is never reused.
        ensure_dir(&dir.join("expired"))?;
        let dest = dir
            .join("expired")
            .join(format!("{name}.{}.cert", old.serial));
        rename_durable(&issued_path(dir, name), &dest).map_err(|e| io_ctx(&dest, e))?;
    }
    match write_new(&issued_path(dir, name), &encoded, MODE_PUBLIC) {
        Ok(()) => {}
        Err(e) if is_exists(&e) => {
            return Err(Error::state(format!(
                "a certificate for {name:?} is already issued"
            )))
        }
        Err(e) => return Err(e.into()),
    }
    match remove_durable(&req_path(dir, name)) {
        Ok(()) => {}
        Err(e) if is_missing(&e) => {}
        Err(e) => return Err(e.into()),
    }
    Ok(cert)
}

// ---------- revoke ----------

/// How long after its `not_after` a revoked certificate's serial is kept.
const CRL_PRUNE_MARGIN_SECS: u64 = 86_400;

/// Revoke the certificate issued to `name` and publish a new signed CRL.
///
/// The new list is the union of the current CRL, every serial in `revoked/`
/// and this certificate, so a lost or rolled-back `crl` cannot un-revoke
/// anything. Its version is above the current CRL's, the floor in
/// `crl.version`, and the number of revocations on record.
///
/// It refuses to build on a CRL that is not there or that is older than the
/// floor ([`check_crl_history`]): that is what a state directory that was
/// tampered with, or restored from an old backup, looks like, and signing a
/// list from what is left would un-revoke certificates. Use
/// [`revoke_with`] to accept that knowingly.
pub fn revoke(dir: &Path, name: &str) -> Result<Crl> {
    revoke_with(dir, name, false)
}

/// [`revoke`], optionally accepting a missing or rolled-back CRL
/// (`--accept-missing-crl`): the new list is then built from `revoked/`
/// alone and its version is taken from the floor.
pub fn revoke_with(dir: &Path, name: &str, accept_missing_crl: bool) -> Result<Crl> {
    validate_name(name)?;
    let _lock = lock_ca(dir)?;
    revoke_locked(dir, name, accept_missing_crl)
}

/// Refuse to go on when the history of the revocation list looks damaged:
/// `crl` is missing although something was published before (the version
/// floor in `crl.version` is above zero, or `revoked/` holds certificates),
/// or its version is below that floor (an older copy was put back). Either
/// way a CRL built from what is on disk could leave out serials the last
/// signed one had. The error tells the admin what to restore.
fn check_crl_history(
    dir: &Path,
    existing: Option<&Crl>,
    floor: u64,
    revoked: &[Cert],
) -> Result<()> {
    let hint = "Restore `crl` (and `crl.version`, `revoked/`) from a backup of the lighthouse \
                directory made after the last revocation, and run this again. If there is no \
                such backup and you know that nothing else was ever revoked, or the revoked \
                certificates have expired, pass --accept-missing-crl to build the list from \
                revoked/ alone";
    match existing {
        None if floor > 0 || !revoked.is_empty() => Err(Error::state(format!(
            "{} is missing, but a revocation list was published before (crl.version is {floor}, \
             revoked/ holds {} certificate(s)). Signing a new list now could un-revoke \
             certificates. {hint}",
            p(dir, "crl").display(),
            revoked.len()
        ))),
        Some(c) if c.version < floor => Err(Error::state(format!(
            "{} is at version {}, below the highest version ever published ({floor}, \
             crl.version): an older copy was put back (or an earlier `meshd revoke` was \
             interrupted between its two writes). Signing a new list from it could \
             un-revoke certificates. {hint}",
            p(dir, "crl").display(),
            c.version
        ))),
        _ => Ok(()),
    }
}

/// [`revoke`] with `ca.lock` already held by the caller.
///
/// Every certificate of `name` that has not expired is revoked: the issued one
/// and those a renewal replaced.
fn revoke_locked(dir: &Path, name: &str, accept_missing_crl: bool) -> Result<Crl> {
    take_in_found(dir)?;
    revoke_matching(dir, name, accept_missing_crl, |_| true)
}

/// Revoke those certificates of `name` that `which` picks.
fn revoke_matching(
    dir: &Path,
    name: &str,
    accept_missing_crl: bool,
    which: impl Fn(&Cert) -> bool,
) -> Result<Crl> {
    let cert = lookup_issued(dir, name)?.filter(&which);
    let now = now_unix();
    let older: Vec<Cert> = list_superseded(dir)?
        .into_iter()
        .filter(|c| c.name == name && c.kind == Kind::Node && which(c))
        .collect();
    if cert.is_none() && older.is_empty() {
        return Err(Error::state(format!("no issued certificate for {name:?}")));
    }
    let key = load_ca_key(dir)?;
    let existing = load_crl(dir)?;
    let floor = read_crl_floor(dir)?;
    let revoked = list_revoked(dir)?;
    if !accept_missing_crl {
        check_crl_history(dir, existing.as_ref(), floor, &revoked)?;
    }

    let mut serials = existing
        .as_ref()
        .map(|c| c.serials.clone())
        .unwrap_or_default();
    serials.extend(revoked.iter().map(|c| c.serial));
    serials.extend(older.iter().chain(&cert).map(|c| c.serial));
    // A certificate that has expired is refused anyway, so its serial need
    // not stay on the list (the list must fit one datagram). Only serials
    // whose not_after is known (from `revoked/`) are pruned, and only a day
    // after expiry, to allow for clocks that run slow. Everything else the
    // previous signed list had stays.
    let expired: HashSet<u64> = revoked
        .iter()
        .chain(&cert)
        .chain(&older)
        .filter(|c| c.not_after.saturating_add(CRL_PRUNE_MARGIN_SECS) < now)
        .map(|c| c.serial)
        .collect();
    serials.retain(|s| !expired.contains(s));
    let mut crl = Crl::new(0, serials);
    // (a longer list of an earlier release may be published again as it is)
    let published = existing.as_ref().is_some_and(|e| e.serials == crl.serials);
    if crl.serials.len() > MAX_CRL_SERIALS && !published {
        return Err(Error::state(format!(
            "cannot revoke {name:?}: the revocation list would hold {} certificates, and at \
             most {MAX_CRL_SERIALS} fit in one datagram (expired certificates are dropped \
             from it automatically). Nothing was changed. Wait for revoked certificates to \
             expire, or start a new mesh with `meshd lighthouse init`",
            crl.serials.len()
        )));
    }

    match existing {
        // Already published (we crashed before moving the certificate).
        Some(e) if e.serials == crl.serials => crl = e,
        existing => {
            let revocations = u64::try_from(crl.serials.len()).unwrap_or(u64::MAX);
            let base = existing
                .map_or(0, |e| e.version)
                .max(floor)
                .max(restored_floor(dir)?)
                .max(revocations.saturating_sub(1));
            crl.version = base
                .checked_add(1)
                .ok_or_else(|| Error::state("CRL version exhausted"))?;
            crl.sign(&key)?;
        }
    }
    let encoded = crl.encode()?;
    // Floor first: a crash between the two writes only skips a number.
    if floor < crl.version {
        atomic_write(
            &p(dir, "crl.version"),
            format!("{}\n", crl.version).as_bytes(),
            MODE_PUBLIC,
        )?;
    }
    atomic_write(&p(dir, "crl"), &encoded, MODE_PUBLIC)?;
    // CRL first: if we crash before the moves, a re-run finishes the job.
    ensure_dir(&dir.join("revoked"))?;
    let moved = |c: &Cert| {
        dir.join("revoked")
            .join(format!("{name}.{}.{now}.cert", c.serial))
    };
    // (the issued one last: it is what a re-run starts from)
    for c in &older {
        let dest = moved(c);
        let from = dir
            .join("superseded")
            .join(format!("{name}.{}.cert", c.serial));
        rename_durable(&from, &dest).map_err(|e| io_ctx(&dest, e))?;
    }
    if let Some(c) = &cert {
        let dest = moved(c);
        rename_durable(&issued_path(dir, name), &dest).map_err(|e| io_ctx(&dest, e))?;
    }
    Ok(crl)
}

// ---------- renewal ----------

fn renew_path(dir: &Path, name: &str) -> PathBuf {
    dir.join("pending").join(format!("{name}.renew"))
}

/// Ask for `name`'s certificate to be renewed: an empty file in `pending/`,
/// which is all the lighthouse daemon may write. It does this for a node whose
/// certificate is due and who has just authenticated with it.
pub fn mark_renewal(dir: &Path, name: &str) -> io::Result<()> {
    if validate_name(name).is_err() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(renew_path(dir, name))
    {
        Err(e) if !is_exists(&e) => Err(e),
        _ => Ok(()),
    }
}

/// What [`renew`] did about one certificate.
#[derive(Debug)]
pub enum RenewOutcome {
    /// A new one was signed.
    Renewed { serial: u64, not_after: u64 },
    /// A dry run: it would be.
    Due { not_after: u64 },
    /// Nothing was signed, and why.
    Refused(String),
}

#[derive(Debug)]
pub struct Renewal {
    pub name: String,
    pub outcome: RenewOutcome,
}

/// Certificates that were replaced by a renewal. They stay valid until they
/// end, so they keep their serial and address, and `revoke` revokes them too.
pub fn list_superseded(dir: &Path) -> Result<Vec<Cert>> {
    read_certs(&dir.join("superseded"))
}

/// Sign the certificates that were asked for (see [`mark_renewal`]) and, when
/// it is due, the lighthouse's own. For root, once a day (`meshd-renew.timer`).
///
/// Nothing in a marker is trusted but its name: the certificate is the one in
/// `issued/`, and it is signed again only if it is valid, not revoked and due,
/// for the same name, key, address, routes and exit flag, for as long as the
/// old one was issued for.
pub fn renew(dir: &Path, dry_run: bool) -> Result<Vec<Renewal>> {
    renew_at(dir, dry_run, now_unix())
}

/// Like [`renew`] with an explicit clock (used by tests).
pub fn renew_at(dir: &Path, dry_run: bool, now: u64) -> Result<Vec<Renewal>> {
    // before the lock: that would create ca.lock in any directory named here
    read_file(&p(dir, "mesh.toml"))?;
    let _lock = lock_ca(dir)?;
    let mut names = Vec::new();
    let pending = dir.join("pending");
    for entry in read_pending_dir(&pending)? {
        let entry = entry.map_err(|e| io_ctx(&pending, e))?;
        let file = entry.file_name().to_string_lossy().into_owned();
        if let Some(name) = file.strip_suffix(".renew") {
            if validate_name(name).is_ok() {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    let lh = load_lighthouse_cert(dir)?;
    // (its own is renewed also when it has run out: nothing works without it)
    // also one dated in the future, which a run with the clock far ahead
    // leaves behind: nothing accepts it until then. (Not one that is older
    // than the first lighthouse certificate: then it is today's clock that is
    // wrong.)
    let first = list_superseded(dir)?
        .into_iter()
        .filter(|c| c.kind == Kind::Lighthouse)
        .map(|c| c.not_before)
        .min();
    let from_the_future = now < lh.not_before && first.is_some_and(|t| now >= t);
    let lh_due = lh.renewal_due(now) || now > lh.not_after || from_the_future;
    let mut done = Vec::new();
    if names.is_empty() && !lh_due {
        if !dry_run {
            note_renewal_run(dir, now)?;
        }
        return Ok(done);
    }
    let ca_pub = load_ca_pub(dir)?;
    let crl = load_crl(dir)?;
    check_crl_history(dir, crl.as_ref(), read_crl_floor(dir)?, &list_revoked(dir)?)?;
    if lh_due {
        let outcome = if dry_run {
            RenewOutcome::Due {
                not_after: lh.not_after,
            }
        } else {
            sign_again(dir, &lh, &p(dir, "lighthouse.cert"), now)?
        };
        done.push(Renewal {
            name: LIGHTHOUSE_NAME.to_owned(),
            outcome,
        });
    }
    let superseded = list_superseded(dir)?;
    for name in names {
        let due = validate_name(&name)
            .and_then(|()| lookup_issued(dir, &name))
            .map_err(|e| e.to_string())
            .and_then(|c| c.ok_or_else(|| "no certificate is issued for it".to_owned()))
            .and_then(|c| {
                // dated in the future, which a run with the clock far ahead
                // leaves behind: the computer did not take it and goes on with
                // the one before, so that one must not be left to run out
                let from_the_future = now < c.not_before
                    && superseded.iter().any(|s| {
                        (&s.name, s.pubkey) == (&c.name, c.pubkey)
                            && s.verify(&ca_pub, now, crl.as_ref()).is_ok()
                    });
                let at = if from_the_future { c.not_before } else { now };
                c.verify(&ca_pub, at, crl.as_ref())
                    .map_err(|e| e.to_string())?;
                if c.name != name || c.kind != Kind::Node {
                    return Err("the certificate on file is not this computer's".to_owned());
                }
                if !from_the_future && !c.renewal_due(now) {
                    return Err(format!("not due: valid until {}", format_date(c.not_after)));
                }
                Ok(c)
            });
        let outcome = match due {
            Err(why) => RenewOutcome::Refused(why),
            Ok(c) if dry_run => RenewOutcome::Due {
                not_after: c.not_after,
            },
            Ok(c) => sign_again(dir, &c, &issued_path(dir, &name), now)?,
        };
        if !dry_run {
            // (a node that is still due is marked again when it next connects)
            let _ = remove_durable(&renew_path(dir, &name));
        }
        done.push(Renewal { name, outcome });
    }
    if !dry_run {
        note_renewal_run(dir, now)?;
    }
    Ok(done)
}

/// Sign `old` again with a new serial and new dates and put it at `path`; the
/// old one is kept in `superseded/`. `ca.lock` is held by the caller. There is
/// no moment without a certificate at `path`: a run that is cut short leaves
/// the old one there, and the next run does it again.
fn sign_again(dir: &Path, old: &Cert, path: &Path, now: u64) -> Result<RenewOutcome> {
    let key = load_ca_key(dir)?;
    let mut new = old.clone();
    new.serial = next_serial(dir)?;
    new.not_before = now.saturating_sub(BACKDATE_SECS);
    new.not_after = now.saturating_add(old.life());
    new.sign(&key)?;
    let encoded = new.encode()?;
    keep_superseded(dir, old)?;
    atomic_write(path, &encoded, MODE_PUBLIC).map_err(|e| io_ctx(path, e))?;
    Ok(RenewOutcome::Renewed {
        serial: new.serial,
        not_after: new.not_after,
    })
}

/// Keep `old` in `superseded/`.
fn keep_superseded(dir: &Path, old: &Cert) -> Result<()> {
    let superseded = dir.join("superseded");
    ensure_dir(&superseded)?;
    sync_dir(dir)?;
    let kept = superseded.join(format!("{}.{}.cert", old.name, old.serial));
    // a copy, not a link: `revoke` moves both, and a rename onto another link
    // of the same file does nothing
    atomic_write(&kept, &old.encode()?, MODE_PUBLIC).map_err(|e| io_ctx(&kept, e))
}

/// The one command that puts a lighthouse's renewal timer back (on a Mac,
/// where there is none, the run itself).
pub const REPAIR_RENEWAL: &str = if cfg!(target_os = "macos") {
    "sudo meshd lighthouse renew"
} else {
    "curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --upgrade"
};

/// When [`renew`] last finished, in seconds. Read by the daemon.
fn renewal_run_path(dir: &Path) -> PathBuf {
    dir.join("renew.ran")
}

fn note_renewal_run(dir: &Path, now: u64) -> Result<()> {
    let path = renewal_run_path(dir);
    let text = format!("{now}\n");
    atomic_write(&path, text.as_bytes(), MODE_PUBLIC).map_err(|e| io_ctx(&path, e))
}

/// A warning if certificates should have been renewed and nothing does it: no
/// run for two days, and a request that old, or a certificate due that long.
/// (The timer is missing after `meshd-setup --upgrade` from 0.8.)
pub fn renewal_overdue(dir: &Path, now: u64) -> Option<String> {
    const GRACE: u64 = 2 * SECS_PER_DAY;
    let ran = fs::read_to_string(renewal_run_path(dir)).ok();
    let ran = ran.and_then(|t| t.trim().parse::<u64>().ok());
    if ran.is_some_and(|t| now.abs_diff(t) <= GRACE) {
        return None;
    }
    let waiting = fs::read_dir(dir.join("pending")).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            e.file_name().to_string_lossy().ends_with(".renew")
                && e.metadata()
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .is_some_and(|t| now.saturating_sub(t.as_secs()) > GRACE)
        })
    });
    let long_due = |c: &Cert| now > c.due_since().saturating_add(GRACE);
    let due = load_lighthouse_cert(dir).is_ok_and(|c| long_due(&c))
        || list_issued(dir).is_ok_and(|l| l.iter().any(|c| now <= c.not_after && long_due(c)));
    (waiting || due).then(|| {
        format!(
            "certificates are due and have not been renewed for two days: is the daily \
             renewal missing? Repair it with:\n  {REPAIR_RENEWAL}"
        )
    })
}

// ---------- is a lighthouse daemon running? ----------

/// The file the lighthouse daemon holds an exclusive lock on for as long as
/// it runs (the kernel drops the lock when the process ends, however it
/// ends). In `pending/`, which the confined daemon may write.
pub fn daemon_lock_path(dir: &Path) -> PathBuf {
    dir.join("pending").join(".lighthouse.lock")
}

/// Whether a lighthouse daemon is running on a state directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Running {
    Yes,
    No,
    /// It cannot be told: no daemon of this version has ever run here (an
    /// older meshd leaves no lock), or the lock cannot be examined.
    Unknown,
}

/// Does a lighthouse daemon of this version hold the lock of `dir` right now?
pub fn lighthouse_running(dir: &Path) -> Running {
    let path = daemon_lock_path(dir);
    let file = match fs::OpenOptions::new().read(true).open(&path) {
        Ok(f) => f,
        Err(_) => return Running::Unknown,
    };
    match file.try_lock() {
        Ok(()) => Running::No,
        Err(fs::TryLockError::WouldBlock) => Running::Yes,
        Err(fs::TryLockError::Error(_)) => Running::Unknown,
    }
}

// ---------- mesh secret rotation ----------

/// What a rotation produced.
pub struct Rotation {
    /// The secrets as they are now: the new current one and, with a grace,
    /// the old one as previous.
    pub secrets: SecretSet,
    /// The join string for the new secret.
    pub join_string: String,
}

/// The join string holds the new secret: never in a `{:?}` (a log line, a
/// failed `assert`, a panic message).
impl std::fmt::Debug for Rotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rotation")
            .field("secrets", &self.secrets)
            .field("join_string", &"<redacted>")
            .finish()
    }
}

fn rotation_result(dir: &Path, set: SecretSet, ca_pub: &[u8; 32]) -> Result<Rotation> {
    let mesh = load_mesh(dir)?;
    let join_string = make_join_string_tcp(
        &mesh.endpoint,
        ca_pub,
        set.current(),
        set.epoch(),
        mesh.advertised_tcp().map(|p| p.to_string()).as_deref(),
    );
    Ok(Rotation {
        secrets: set,
        join_string,
    })
}

/// Rotate the mesh secret: a new one becomes current at the next epoch and
/// the old one is kept as the previous secret for `grace_secs` (none for 0:
/// an immediate cut-over). Refuses while a previous secret is still in
/// grace unless `force`, which drops it. Holds the CA lock, writes
/// `secrets/mesh.secrets` atomically; the running lighthouse notices the file
/// and switches without a restart. The CA key in the join string it returns
/// is derived from `ca.key` ([`verified_ca_pub`]), so this needs `ca.key`
/// (like `approve` and `revoke`, it is run by the administrator).
pub fn rotate_secret(dir: &Path, grace_secs: u64, force: bool) -> Result<Rotation> {
    let _lock = lock_ca(dir)?;
    secrets::migrate(dir)?;
    // everything that can be refused is checked before anything changes
    let ca_pub = verified_ca_pub(dir)?;
    load_mesh(dir)?;
    let now = now_unix();
    let cur = secrets::load(dir)?.expired(now);
    let next = cur.rotate(secrets::generate(), grace_secs, now, force)?;
    secrets::save(dir, &next)?;
    rotation_result(dir, next, &ca_pub)
}

/// `revoke` and `rotate-secret` in one step, under one hold of the CA lock.
/// The rotation is checked first, so a refusal (a previous secret still in
/// grace, without `force`) changes nothing; then the revocation list is
/// published, then the new secrets. That order is what a running
/// lighthouse relies on: when it sees the new secrets, the list that
/// excludes the revoked machine from the distribution is already there.
pub fn revoke_and_rotate(
    dir: &Path,
    name: &str,
    grace_secs: u64,
    force: bool,
) -> Result<(Crl, Rotation)> {
    revoke_and_rotate_with(dir, name, grace_secs, force, false)
}

/// [`revoke_and_rotate`] with the choice of [`revoke_with`].
pub fn revoke_and_rotate_with(
    dir: &Path,
    name: &str,
    grace_secs: u64,
    force: bool,
    accept_missing_crl: bool,
) -> Result<(Crl, Rotation)> {
    validate_name(name)?;
    let _lock = lock_ca(dir)?;
    secrets::migrate(dir)?;
    let ca_pub = verified_ca_pub(dir)?;
    load_mesh(dir)?;
    let now = now_unix();
    let cur = secrets::load(dir)?.expired(now);
    let next = cur.rotate(secrets::generate(), grace_secs, now, force)?;
    let crl = revoke_locked(dir, name, accept_missing_crl)?;
    if let Err(e) = secrets::save(dir, &next) {
        return Err(Error::state(format!(
            "{name} is revoked (revocation list version {}), but the mesh secret could not be \
             rotated: {e}. Run `meshd lighthouse rotate-secret` once that is fixed",
            crl.version
        )));
    }
    Ok((crl, rotation_result(dir, next, &ca_pub)?))
}

#[cfg(test)]
mod tests {
    /// A lighthouse restored from a backup made after `before`, and before
    /// `after`, on the one it was made on.
    fn restored<B, A>(
        before: impl FnOnce(&Path) -> B,
        after: impl FnOnce(&Path) -> A,
    ) -> (std::path::PathBuf, B, A) {
        let t = std::env::temp_dir().join(format!("meshd-found-{:016x}", rand::random::<u64>()));
        let d = t.join("state");
        super::init(&d, "10.77.0.0/24", "vps.example.com:4242").unwrap();
        let b = before(&d);
        let file = t.join("backup");
        crate::backup::backup(&d, &file, "correct horse battery").unwrap();
        let a = after(&d);
        let new = t.join("new");
        crate::backup::restore(&new, &file, "correct horse battery").unwrap();
        (new, b, a)
    }

    fn signed(d: &Path, name: &str, seed: u8) -> Cert {
        let from = "203.0.113.9:5555".parse().unwrap();
        super::write_pending(d, name, &[seed; 32], from).unwrap();
        super::approve(d, name, super::ApproveOpts::default()).unwrap()
    }

    fn revoked(d: &Path, cert: &Cert) -> bool {
        super::load_crl(d)
            .unwrap()
            .is_some_and(|c| c.contains(cert.serial))
    }

    #[test]
    fn an_endpoint_may_be_an_ipv6_address_in_brackets() {
        for ok in [
            "example.com:443",
            "203.0.113.1:1",
            "[2001:db8::1]:443",
            "[::1]:9",
        ] {
            assert!(validate_endpoint(ok).is_ok(), "{ok}");
        }
        for bad in [
            "2001:db8::1:443",
            "[2001:db8::1]",
            "[fe80::1%eth0]:443",
            "[example.com]:443",
            "[]:443",
            "[2001:db8::1]:0",
        ] {
            assert!(validate_endpoint(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_computer_approved_after_the_backup_is_recorded_when_it_connects() {
        let (d, (), laptop) = restored(|_| (), |d| signed(d, "laptop", 2));
        super::note_unrecorded(&d, &laptop).unwrap();
        super::note_unrecorded(&d, &laptop).unwrap();
        // its address is not given again
        let tablet = signed(&d, "tablet", 3);
        assert_ne!(tablet.ip, laptop.ip);
        assert_eq!(
            super::lookup_issued(&d, "laptop").unwrap(),
            Some(laptop.clone())
        );
        super::revoke(&d, "laptop").unwrap();
        assert!(revoked(&d, &laptop));
    }

    /// The name was given to another key after the backup: the earlier
    /// certificate had been revoked, and is again, whichever connects first.
    #[test]
    fn a_name_given_to_another_key_after_the_backup() {
        for old_first in [true, false] {
            let (d, old, new) = restored(
                |d| signed(d, "studio", 1),
                |d| {
                    super::revoke(d, "studio").unwrap();
                    signed(d, "studio", 2)
                },
            );
            let mut order = [&old, &new];
            if !old_first {
                order.reverse();
            }
            for c in order {
                super::note_unrecorded(&d, c).unwrap();
                super::take_in(&d).unwrap();
            }
            assert_eq!(
                super::lookup_issued(&d, "studio").unwrap(),
                Some(new.clone())
            );
            assert!(revoked(&d, &old) && !revoked(&d, &new), "{old_first}");
        }
    }

    /// Nobody is there when the daily renewal runs: it must not publish a
    /// list, which would not have what else was revoked since the backup.
    #[test]
    fn the_daily_renewal_takes_nothing_in() {
        let (d, old, new) = restored(
            |d| signed(d, "studio", 1),
            |d| {
                super::revoke(d, "studio").unwrap();
                signed(d, "studio", 2)
            },
        );
        super::note_unrecorded(&d, &old).unwrap();
        super::note_unrecorded(&d, &new).unwrap();
        let before = super::load_crl(&d).unwrap().map(|c| c.version);
        super::renew(&d, false).unwrap();
        assert_eq!(super::load_crl(&d).unwrap().map(|c| c.version), before);
        super::take_in(&d).unwrap();
        assert!(revoked(&d, &old));
    }

    /// Those approved since the backup got their addresses from the bottom,
    /// and are not known until they connect.
    #[test]
    fn a_restored_lighthouse_gives_addresses_from_the_top() {
        let (d, (), laptop) = restored(|_| (), |d| signed(d, "laptop", 2));
        let tablet = signed(&d, "tablet", 3);
        assert_ne!(tablet.ip, laptop.ip);
        assert_eq!(tablet.ip.to_string(), "10.77.0.254");
    }

    /// `meshd list` runs without root: with nothing to record there is no
    /// lock to take.
    #[test]
    fn nothing_found_takes_no_lock() {
        let (d, (), ()) = restored(|_| (), |_| ());
        std::fs::remove_file(d.join("ca.lock")).unwrap();
        super::take_in(&d).unwrap();
        assert!(!d.join("ca.lock").exists());
    }

    #[test]
    fn revoke_covers_a_certificate_renewed_after_the_backup() {
        let now = now_unix();
        let (d, (), renewed) = restored(
            |d| {
                let from = "203.0.113.9:5555".parse().unwrap();
                super::write_pending(d, "studio", &[1; 32], from).unwrap();
                // due now: signed 700 days ago
                super::approve_at(d, "studio", ApproveOpts::default(), now - 700 * 86_400).unwrap();
            },
            |d| {
                super::mark_renewal(d, "studio").unwrap();
                super::renew(d, false).unwrap();
                super::lookup_issued(d, "studio").unwrap().unwrap()
            },
        );
        super::note_unrecorded(&d, &renewed).unwrap();
        let crl = super::revoke(&d, "studio").unwrap();
        assert!(crl.contains(renewed.serial));
    }

    #[test]
    fn a_lighthouse_that_was_not_restored_notes_nothing() {
        let d = std::env::temp_dir().join(format!("meshd-found-{:016x}", rand::random::<u64>()));
        super::init(&d, "10.77.0.0/24", "vps.example.com:4242").unwrap();
        let c = signed(&d, "studio", 1);
        super::revoke(&d, "studio").unwrap();
        super::note_unrecorded(&d, &c).unwrap();
        assert_eq!(std::fs::read_dir(d.join("pending")).unwrap().count(), 0);
        assert_eq!(super::restored_on(&d), None);
    }

    use super::*;
    use std::collections::HashSet;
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
            "secrets/mesh.secrets",
            "mesh.toml",
            "ca.lock",
        ] {
            assert!(d.join(f).is_file(), "{f}");
        }
        assert!(
            !d.join("mesh.secrets").exists(),
            "no secrets at the top level"
        );
        assert_eq!(mode(&d.join("secrets")), 0o700);
        for sub in ["pending", "issued", "revoked", "expired"] {
            assert!(d.join(sub).is_dir());
        }
        assert_eq!(mode(&d.join("ca.key")), 0o600);
        assert_eq!(mode(&d.join("lighthouse.key")), 0o600);
        assert_eq!(mode(&d.join("secrets/mesh.secrets")), 0o600);
        assert!(
            !d.join("mesh.secret").exists(),
            "init writes the new form only"
        );
        let info = parse_join_string(&js).unwrap();
        assert_eq!(info.epoch, 1);
        assert_eq!(
            js.matches('/').count(),
            4,
            "epoch 1 has no epoch part: {js}"
        );
        assert_eq!(info.endpoint, "vps.example.com:4242");
        assert_eq!(info.ca_pub, load_ca_pub(&d).unwrap());
        assert_eq!(info.secret, load_mesh_secret(&d).unwrap());
        assert_ne!(info.secret, [0u8; 32]);
        assert_eq!(join_string(&d).unwrap(), js);
        // a second lighthouse gets another secret
        let (_, js2) = setup();
        assert_ne!(parse_join_string(&js2).unwrap().secret, info.secret);
        let lh = load_lighthouse_cert(&d).unwrap();
        assert_eq!(lh.kind, Kind::Lighthouse);
        assert_eq!(lh.ip, Ipv4Addr::new(10, 77, 0, 1));
        assert_eq!(lh.serial, 1);
        lh.verify(&info.ca_pub, now_unix(), None).unwrap();
        assert!(lh.not_after - lh.not_before > 3649 * SECS_PER_DAY);
        let cfg = load_mesh(&d).unwrap();
        assert_eq!(cfg.network, "10.77.0.0/24");
        // no stray temp files or staging directories
        for entry in fs::read_dir(&d).unwrap() {
            let n = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!n.contains(".tmp") && !n.starts_with(".init"), "{n}");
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
    fn join_string_tcp_hint() {
        let key = [7u8; 32];
        let secret = [9u8; 32];
        let plain = make_join_string("1.2.3.4:99", &key, &secret);
        for (hint, want) in [
            ("443", "443"),
            ("8443", "8443"),
            ("5.6.7.8:443", "5.6.7.8:443"),
        ] {
            let s = make_join_string_tcp("1.2.3.4:99", &key, &secret, 3, Some(hint));
            assert!(s.ends_with(&format!("/3?tcp={hint}")), "{s}");
            let info = parse_join_string(&s).unwrap();
            assert_eq!(info.tcp.as_deref(), Some(want));
            assert_eq!(info.epoch, 3);
            assert_eq!(info.endpoint, "1.2.3.4:99");
        }
        // without a hint the string is the old one
        assert_eq!(
            make_join_string_tcp("1.2.3.4:99", &key, &secret, 1, None),
            plain
        );
        assert_eq!(parse_join_string(&plain).unwrap().tcp, None);
        for bad in [
            "?tcp=",
            "?tcp=0",
            "?tcp=65536",
            "?tcp=x",
            "?udp=5",
            "?",
            "?tcp=1&x=2",
            "?tcp=1?tcp=2",
        ] {
            assert!(
                parse_join_string(&format!("{plain}{bad}")).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn mesh_toml_tcp_settings() {
        let mut m = MeshConfig {
            network: "10.9.0.0/24".into(),
            endpoint: "1.2.3.4:99".into(),
            pad_data: None,
            listen_tcp: vec![],
            tcp_port: None,
            web: None,
        };
        assert_eq!(m.advertised_tcp(), None);
        m.listen_tcp = vec!["0.0.0.0:443".into()];
        assert_eq!(m.advertised_tcp(), Some(443));
        assert_eq!(m.listen_tcp_addrs().unwrap().len(), 1);
        m.tcp_port = Some(8443);
        assert_eq!(m.advertised_tcp(), Some(8443));
        m.listen_tcp = vec!["nonsense".into()];
        assert!(m.listen_tcp_addrs().is_err());
    }

    /// What the file offers is what `lighthouse run` listens on by default.
    #[test]
    fn the_default_listen_addresses_follow_what_mesh_toml_offers() {
        let mut m = MeshConfig {
            network: "10.9.0.0/24".into(),
            endpoint: "1.2.3.4:99".into(),
            pad_data: None,
            listen_tcp: vec![],
            tcp_port: None,
            web: None,
        };
        assert!(m.listen_tcp_default().unwrap().is_empty());
        m.tcp_port = Some(443);
        assert_eq!(
            m.listen_tcp_default().unwrap(),
            vec!["0.0.0.0:443".parse::<SocketAddrV4>().unwrap()]
        );
        m.listen_tcp = vec!["10.0.0.1:8443".into()];
        assert_eq!(
            m.listen_tcp_default().unwrap(),
            vec!["10.0.0.1:8443".parse::<SocketAddrV4>().unwrap()]
        );
    }

    #[test]
    fn join_string_parsing() {
        let key = [7u8; 32];
        let secret = [9u8; 32];
        let s = make_join_string("1.2.3.4:99", &key, &secret);
        assert_eq!(
            parse_join_string(&s).unwrap(),
            JoinInfo {
                endpoint: "1.2.3.4:99".into(),
                tcp: None,
                web: None,
                ca_pub: key,
                secret,
                epoch: 1,
            }
        );
        // the epoch is the optional fourth part; from 2 on it is written
        let s2 = make_join_string_at("1.2.3.4:99", &key, &secret, 2);
        assert_eq!(s2, format!("{s}/2"));
        assert_eq!(parse_join_string(&s2).unwrap().epoch, 2);
        assert_eq!(make_join_string_at("1.2.3.4:99", &key, &secret, 1), s);
        assert_eq!(
            parse_join_string(&format!("{s}/4294967295")).unwrap().epoch,
            u32::MAX
        );
        for bad in [
            "",
            "0",
            "+2",
            "-2",
            "02x",
            "4294967296",
            "99999999999",
            "1/2",
            " 2",
        ] {
            assert!(parse_join_string(&format!("{s}/{bad}")).is_err(), "{bad:?}");
        }
        // the secret does not show up when the parsed string is printed
        let shown = format!("{:?}", parse_join_string(&s).unwrap());
        assert!(!shown.contains("9, 9"), "{shown}");
        let ca = URL_SAFE_NO_PAD.encode(key);
        let sec = URL_SAFE_NO_PAD.encode(secret);
        let short = URL_SAFE_NO_PAD.encode([1u8; 31]);
        for bad in [
            "".to_owned(),
            "http://x:1/AAAA".to_owned(),
            "meshd://x:1".to_owned(),
            "meshd://x/AAAA".to_owned(),
            "meshd://x:1/AAAA".to_owned(),
            "meshd://x:1/!!!".to_owned(),
            "meshd://:1/AAAA".to_owned(),
            // the old two-part form, without a secret
            format!("meshd://x:1/{ca}"),
            format!("meshd://x:1/{ca}/"),
            format!("meshd://x:1/{ca}/!!!"),
            format!("meshd://x:1/{ca}/{short}"),
            format!("meshd://x:1/{ca}/{sec}/extra"),
            format!("meshd://x:1/{sec}"),
            format!("meshd://:1/{ca}/{sec}"),
        ] {
            assert!(parse_join_string(&bad).is_err(), "{bad}");
        }
        assert!(parse_join_string(&format!("meshd://x:1/{ca}/{sec}")).is_ok());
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

        // name can be re-enrolled; serials never repeat, and the revoked
        // certificate's address stays reserved while that certificate is valid
        enroll(&d, "studio", 2);
        let c2 = approve(&d, "studio", ApproveOpts::default()).unwrap();
        assert_eq!(c2.serial, 3);
        assert_eq!(c2.ip, Ipv4Addr::new(10, 77, 0, 3));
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

    /// Whatever lies where root's commands read what the daemon wrote: none of
    /// it makes them wait, and a link is not followed.
    #[test]
    fn a_pipe_or_a_link_in_pending_holds_up_nothing() {
        let (d, _) = setup();
        enroll(&d, "good", 1);
        let pipe = |p: &Path| {
            let ok = std::process::Command::new("mkfifo")
                .arg(p)
                .status()
                .unwrap();
            assert!(ok.success());
        };
        pipe(&d.join("pending/pipe.req"));
        std::os::unix::fs::symlink(d.join("pending/good.req"), d.join("pending/link.req")).unwrap();
        let mut big = fs::read(d.join("pending/good.req")).unwrap();
        big.extend_from_slice("\n#".as_bytes());
        big.resize(5000, b'x');
        fs::write(d.join("pending/big.req"), big).unwrap();
        fs::write(d.join(RESTORED_FLOOR), "1\n").unwrap();
        pipe(&d.join("pending/x.1.found"));

        let (send, done) = std::sync::mpsc::channel();
        let dir = d.to_path_buf();
        std::thread::spawn(move || {
            take_in_found(&dir).unwrap();
            let (good, bad) = list_pending_and_bad(&dir).unwrap();
            let _ = send.send((good, bad));
        });
        let (good, bad) = done
            .recv_timeout(Duration::from_secs(20))
            .expect("a pipe made it wait");
        assert_eq!(good.iter().map(|r| &*r.name).collect::<Vec<_>>(), ["good"]);
        for (name, why) in [
            ("pipe", "not a regular file"),
            ("link", "is a link"),
            ("big", "too large"),
        ] {
            let said = |b: &String| b.contains(&format!("{name}.req")) && b.contains(why);
            assert!(bad.iter().any(said), "{name}: {bad:?}");
        }
        assert!(!d.join("pending/x.1.found").exists());
    }

    #[test]
    fn a_pipe_for_the_mesh_secrets_holds_up_nothing() {
        let (d, _) = setup();
        let path = secrets::path(&d);
        fs::remove_file(&path).unwrap();
        let ok = std::process::Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&path)
            .status()
            .unwrap();
        assert!(ok.success());
        let (send, done) = std::sync::mpsc::channel();
        let dir = d.to_path_buf();
        std::thread::spawn(move || {
            let _ = send.send(secrets::load(&dir).map(|_| ()));
        });
        let res = done
            .recv_timeout(Duration::from_secs(20))
            .expect("a pipe made it wait");
        let err = res.unwrap_err().to_string();
        assert!(err.contains("not a regular file"), "{err}");
    }

    #[test]
    fn pending_cap_and_deny() {
        let (d, _) = setup();
        for i in 0..MAX_PENDING {
            enroll(&d, &format!("n{i}"), i as u8 + 1);
        }
        assert!(write_pending(&d, "overflow", &[1; 32], src()).is_err());
        // existing names still answered at the cap
        assert_eq!(
            write_pending(&d, "n0", &[1; 32], src()).unwrap(),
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

    // ----- B1: serialised mutations -----

    #[test]
    fn concurrent_approves_get_distinct_serials_and_ips() {
        use std::sync::{Arc, Barrier};
        let (d, _) = setup();
        let rounds = 12usize;
        for i in 0..rounds * 2 {
            enroll(&d, &format!("n{i}"), i as u8 + 1);
        }
        let mut certs = Vec::new();
        for r in 0..rounds {
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|k| {
                    let d = d.clone();
                    let barrier = Arc::clone(&barrier);
                    let name = format!("n{}", r * 2 + k);
                    std::thread::spawn(move || {
                        barrier.wait();
                        approve(&d, &name, ApproveOpts::default()).unwrap()
                    })
                })
                .collect();
            for h in handles {
                certs.push(h.join().unwrap());
            }
        }
        let serials: HashSet<u64> = certs.iter().map(|c| c.serial).collect();
        let ips: HashSet<Ipv4Addr> = certs.iter().map(|c| c.ip).collect();
        assert_eq!(serials.len(), rounds * 2, "duplicate serial issued");
        assert_eq!(ips.len(), rounds * 2, "duplicate mesh IP issued");
        assert_eq!(list_issued(&d).unwrap().len(), rounds * 2);
    }

    #[test]
    fn concurrent_revokes_do_not_lose_each_other() {
        use std::sync::{Arc, Barrier};
        let (d, _) = setup();
        let n = 8usize;
        let mut serials = Vec::new();
        for i in 0..n {
            enroll(&d, &format!("n{i}"), i as u8 + 1);
            serials.push(
                approve(&d, &format!("n{i}"), ApproveOpts::default())
                    .unwrap()
                    .serial,
            );
        }
        for r in 0..n / 2 {
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|k| {
                    let d = d.clone();
                    let barrier = Arc::clone(&barrier);
                    let name = format!("n{}", r * 2 + k);
                    std::thread::spawn(move || {
                        barrier.wait();
                        revoke(&d, &name).unwrap()
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap();
            }
        }
        let crl = load_crl(&d).unwrap().unwrap();
        for s in &serials {
            assert!(crl.contains(*s), "serial {s} lost");
        }
        assert_eq!(crl.version, n as u64, "one version per revocation");
        assert_eq!(list_revoked(&d).unwrap().len(), n);
        assert!(list_issued(&d).unwrap().is_empty());
    }

    #[test]
    fn lock_is_held_for_the_whole_operation() {
        let (d, _) = setup();
        enroll(&d, "x", 1);
        let guard = lock_ca(&d).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let d2 = d.clone();
        let t = std::thread::spawn(move || {
            let r = approve(&d2, "x", ApproveOpts::default());
            tx.send(()).unwrap();
            r
        });
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "approve ran while the CA lock was held elsewhere"
        );
        drop(guard);
        t.join().unwrap().unwrap();
    }

    // ----- S1: verification codes -----

    #[test]
    fn approve_checks_the_expected_code() {
        let (d, _) = setup();
        let key = enroll(&d, "x", 1);
        let code = verification_code("x", &key);
        assert_eq!(code.len(), 19);
        let with = |c: &str| {
            approve(
                &d,
                "x",
                ApproveOpts {
                    expect_code: Some(c.to_owned()),
                    ..Default::default()
                },
            )
        };
        // a code for some other key (e.g. a squatter's) is refused, and
        // nothing changes
        let other = verification_code("x", &[2; 32]);
        assert!(matches!(with(&other), Err(Error::State(_))));
        assert!(with("not a code").is_err());
        assert!(with("").is_err());
        // old-style short code is not enough
        assert!(with(&code[..9]).is_err());
        assert_eq!(list_pending(&d).unwrap().len(), 1);
        assert!(list_issued(&d).unwrap().is_empty());
        // a deny + re-file with another key changes the code
        deny(&d, "x").unwrap();
        enroll(&d, "x", 3);
        assert!(with(&code).is_err(), "code of the old key must not match");
        // right code, any case, dashes optional
        let new_code = verification_code("x", &[3; 32]);
        let c = with(&new_code.to_lowercase().replace('-', "")).unwrap();
        assert_eq!(c.pubkey, [3; 32]);
        assert_eq!(verification_code(&c.name, &c.pubkey), new_code);
    }

    #[test]
    fn a_revoked_key_is_not_certified_again_unless_told() {
        let (d, _) = setup();
        enroll(&d, "studio", 1);
        approve(&d, "studio", ApproveOpts::default()).unwrap();
        revoke(&d, "studio").unwrap();
        // the same key, under its name or another, and nothing is issued
        for name in ["studio", "laptop"] {
            enroll(&d, name, 1);
            let said = approve(&d, name, ApproveOpts::default())
                .unwrap_err()
                .to_string();
            let day = crate::cert::format_date(now_unix());
            assert!(said.contains("was revoked (as \"studio\", on "), "{said}");
            assert!(said.contains(&day) && said.contains("--again"), "{said}");
        }
        assert!(list_issued(&d).unwrap().is_empty());
        // another key is nobody's business
        enroll(&d, "nas", 2);
        approve(&d, "nas", ApproveOpts::default()).unwrap();
        let again = ApproveOpts {
            again: true,
            ..ApproveOpts::default()
        };
        approve(&d, "studio", again).unwrap();
    }

    #[test]
    fn a_pending_file_puts_nothing_of_its_own_on_the_terminal() {
        let (d, _) = setup();
        enroll(&d, "a", 1);
        enroll(&d, "b", 2);
        enroll(&d, "c", 3);
        let file = |n: &str| d.join("pending").join(format!("{n}.req"));
        let good = fs::read_to_string(file("a")).unwrap();
        let source = good.lines().find(|l| l.starts_with("source")).unwrap();
        let nasty = good.replace(source, "source = \"\\u001b[2Jx\\n\"");
        fs::write(file("b"), nasty).unwrap();
        fs::write(file("c"), "source = \u{1b}[31m").unwrap();
        let (list, bad) = list_pending_and_bad(&d).unwrap();
        let names: Vec<&str> = list.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert_eq!(bad.len(), 1);
        assert!(bad[0].contains("c.req"), "{bad:?}");
        let said = list.iter().map(|r| &r.source).chain(&bad);
        for text in said {
            assert!(!text.chars().any(char::is_control), "{text:?}");
        }
    }

    #[test]
    fn a_new_name_does_not_begin_with_a_dash() {
        let (d, _) = setup();
        let from = "203.0.113.9:4000".parse().unwrap();
        for name in ["--help", "-a"] {
            assert!(write_pending(&d, name, &[9; 32], from).is_err(), "{name}");
            assert!(approve(&d, name, ApproveOpts::default()).is_err(), "{name}");
        }
        assert!(list_pending(&d).unwrap().is_empty());
        enroll(&d, "a-b-", 1);
    }

    // ----- S2: revoked addresses stay reserved -----

    #[test]
    fn revoked_ip_stays_reserved_until_expiry() {
        let (d, _) = setup();
        let now = now_unix();
        enroll(&d, "a", 1);
        enroll(&d, "b", 2);
        enroll(&d, "c", 3);
        let a = approve_at(
            &d,
            "a",
            ApproveOpts {
                days: 10,
                ..Default::default()
            },
            now,
        )
        .unwrap();
        assert_eq!(a.ip, Ipv4Addr::new(10, 77, 0, 2));
        revoke(&d, "a").unwrap();
        // automatic allocation skips the revoked address
        let b = approve_at(&d, "b", ApproveOpts::default(), now).unwrap();
        assert_eq!(b.ip, Ipv4Addr::new(10, 77, 0, 3));
        // so does an explicit request, with a message saying why
        let err = approve_at(
            &d,
            "c",
            ApproveOpts {
                ip: Some(a.ip),
                ..Default::default()
            },
            now,
        )
        .unwrap_err();
        assert!(err.to_string().contains("revoked"), "{err}");
        assert_eq!(list_pending(&d).unwrap().len(), 1);
        // once the revoked certificate has expired the address is free again
        let later = a.not_after + 1;
        let c = approve_at(
            &d,
            "c",
            ApproveOpts {
                ip: Some(a.ip),
                ..Default::default()
            },
            later,
        )
        .unwrap();
        assert_eq!(c.ip, a.ip);
    }

    // ----- S4: private key file permissions -----

    #[test]
    fn private_keys_with_group_or_other_bits_are_refused() {
        let (d, _) = setup();
        enroll(&d, "x", 1);
        let set = |f: &str, m: u32| {
            fs::set_permissions(d.join(f), fs::Permissions::from_mode(m)).unwrap()
        };
        assert!(load_ca_key(&d).is_ok());
        assert!(load_lighthouse_key(&d).is_ok());
        set("ca.key", 0o400);
        assert!(load_ca_key(&d).is_ok(), "read-only owner is fine");
        for bad in [0o640, 0o604, 0o644, 0o660, 0o666, 0o610] {
            set("ca.key", bad);
            let err = load_ca_key(&d).unwrap_err().to_string();
            assert!(err.contains("ca.key") && err.contains("chmod 600"), "{err}");
            assert!(approve(&d, "x", ApproveOpts::default()).is_err());
            assert!(revoke(&d, "x").is_err());
            set("lighthouse.key", bad);
            let err = load_lighthouse_key(&d).unwrap_err().to_string();
            assert!(err.contains("lighthouse.key"), "{err}");
            set("lighthouse.key", 0o600);
            set("secrets/mesh.secrets", bad);
            let err = load_mesh_secret(&d).unwrap_err().to_string();
            assert!(
                err.contains("mesh.secrets") && err.contains("chmod 600"),
                "{err}"
            );
            assert!(join_string(&d).is_err());
            set("secrets/mesh.secrets", 0o600);
        }
        // the join string is derived from ca.key, which must be readable too
        assert!(load_mesh_secret(&d).is_ok());
        assert!(join_string(&d).unwrap_err().to_string().contains("ca.key"));
        assert_eq!(list_pending(&d).unwrap().len(), 1, "nothing was signed");
        set("ca.key", 0o600);
        assert!(join_string(&d).is_ok());
        approve(&d, "x", ApproveOpts::default()).unwrap();
    }

    // ----- S5: expired certificates are renewable -----

    #[test]
    fn expired_certificate_is_replaced_on_reapproval() {
        let (d, _) = setup();
        let now = now_unix();
        let old_key = enroll(&d, "x", 1);
        let old = approve_at(
            &d,
            "x",
            ApproveOpts {
                days: 1,
                ..Default::default()
            },
            now - 10 * SECS_PER_DAY,
        )
        .unwrap();
        assert!(old.not_after < now);
        // still listed as issued until replaced
        assert_eq!(list_issued(&d).unwrap(), vec![old.clone()]);
        // enrollment no longer reports the dead certificate, for either key
        assert_eq!(
            write_pending(&d, "x", &[9; 32], src()).unwrap(),
            EnrollStatus::Pending
        );
        deny(&d, "x").unwrap();
        assert_eq!(
            write_pending(&d, "x", &old_key, src()).unwrap(),
            EnrollStatus::Pending
        );
        deny(&d, "x").unwrap();
        let new_key = enroll(&d, "x", 7);
        let new = approve(&d, "x", ApproveOpts::default()).unwrap();
        assert_eq!(new.pubkey, new_key);
        assert!(new.serial > old.serial, "serials are never reused");
        assert_eq!(new.ip, old.ip, "an expired certificate's address is free");
        assert_eq!(lookup_issued(&d, "x").unwrap(), Some(new.clone()));
        // old one archived, not revoked
        let archived = d.join(format!("expired/x.{}.cert", old.serial));
        assert!(archived.is_file());
        assert_eq!(list_expired(&d).unwrap(), vec![old.clone()]);
        assert!(list_revoked(&d).unwrap().is_empty());
        assert!(load_crl(&d).unwrap().is_none());
        // and its serial stays burnt even for other names
        enroll(&d, "y", 8);
        let y = approve(&d, "y", ApproveOpts::default()).unwrap();
        assert!(y.serial > new.serial);
        // a live certificate still blocks re-approval
        enroll(&d, "z", 9);
        approve(&d, "z", ApproveOpts::default()).unwrap();
        fs::write(
            d.join("pending/z.req"),
            format!(
                "pubkey = \"{}\"\nsource = \"x\"\nrequested_at = 1\n",
                STANDARD.encode([5u8; 32])
            ),
        )
        .unwrap();
        assert!(approve(&d, "z", ApproveOpts::default()).is_err());
    }

    #[test]
    fn archived_serial_is_never_reused_even_if_highest() {
        let (d, _) = setup();
        let now = now_unix();
        enroll(&d, "x", 1);
        let old = approve_at(
            &d,
            "x",
            ApproveOpts {
                days: 1,
                ..Default::default()
            },
            now - 10 * SECS_PER_DAY,
        )
        .unwrap();
        enroll(&d, "y", 2);
        // replace x's cert; then take away the replacement so only the
        // archive remembers the old serial
        fs::create_dir_all(d.join("expired")).unwrap();
        fs::rename(
            d.join("issued/x.cert"),
            d.join(format!("expired/x.{}.cert", old.serial)),
        )
        .unwrap();
        let y = approve(&d, "y", ApproveOpts::default()).unwrap();
        assert!(y.serial > old.serial);
    }

    // ----- S6: the CRL cannot shrink or go backwards -----

    /// Four enrolled nodes a, b, c, e and the lighthouse directory they are in.
    fn four_nodes() -> (PathBuf, [u8; 32], Vec<u64>) {
        let (d, js) = setup();
        let ca_pub = parse_join_string(&js).unwrap().ca_pub;
        let mut serials = Vec::new();
        for (i, n) in ["a", "b", "c", "e"].iter().enumerate() {
            enroll(&d, n, i as u8 + 1);
            serials.push(approve(&d, n, ApproveOpts::default()).unwrap().serial);
        }
        (d, ca_pub, serials)
    }

    /// Everything a refused `revoke` must leave alone.
    fn nothing_changed(d: &Path, name: &str, crl_file: Option<&[u8]>) {
        assert!(lookup_issued(d, name).unwrap().is_some(), "{name} moved");
        assert_eq!(fs::read(d.join("crl")).ok().as_deref(), crl_file);
    }

    #[test]
    fn a_missing_crl_is_not_signed_over_without_the_flag() {
        // The reviewer's reproduction: with the state directory writable by
        // the daemon, `crl` and one `revoked/` certificate were deleted; the
        // next `revoke` signed a list without the earlier revocation.
        let (d, ca_pub, serials) = four_nodes();
        let v1 = revoke(&d, "a").unwrap();
        assert_eq!(v1.version, 1);
        fs::remove_file(d.join("crl")).unwrap();
        for f in fs::read_dir(d.join("revoked")).unwrap() {
            fs::remove_file(f.unwrap().path()).unwrap();
        }
        let err = revoke(&d, "b").unwrap_err().to_string();
        assert!(
            err.contains("crl is missing") && err.contains("--accept-missing-crl"),
            "{err}"
        );
        assert!(err.contains("Restore"), "{err}");
        nothing_changed(&d, "b", None);
        assert_eq!(
            fs::read_to_string(d.join("crl.version")).unwrap().trim(),
            "1"
        );
        // knowingly: the list is built from what is there, and says so by
        // its version, which is above the floor
        let v2 = revoke_with(&d, "b", true).unwrap();
        assert!(v2.contains(serials[1]) && v2.version > 1);
        v2.verify(&ca_pub).unwrap();
        // restoring the list is the way that keeps the earlier revocation
        let (d, _, serials) = four_nodes();
        revoke(&d, "a").unwrap();
        let saved = fs::read(d.join("crl")).unwrap();
        fs::remove_file(d.join("crl")).unwrap();
        assert!(revoke(&d, "b").is_err());
        fs::write(d.join("crl"), &saved).unwrap();
        let v = revoke(&d, "b").unwrap();
        assert!(v.contains(serials[0]) && v.contains(serials[1]));
    }

    #[test]
    fn a_rolled_back_crl_is_not_signed_over_without_the_flag() {
        let (d, _ca_pub, serials) = four_nodes();
        revoke(&d, "a").unwrap();
        let crl_v1 = fs::read(d.join("crl")).unwrap();
        let v2 = revoke(&d, "b").unwrap();
        assert_eq!(v2.version, 2);
        // an older, validly signed copy is put back
        fs::write(d.join("crl"), &crl_v1).unwrap();
        let err = revoke(&d, "c").unwrap_err().to_string();
        assert!(
            err.contains("version 1") && err.contains("--accept-missing-crl"),
            "{err}"
        );
        nothing_changed(&d, "c", Some(&crl_v1));
        // knowingly: every serial on record stays, and the version is not reused
        let v3 = revoke_with(&d, "c", true).unwrap();
        for s in &serials[..3] {
            assert!(v3.contains(*s));
        }
        assert!(v3.version > v2.version, "version was reused after rollback");
    }

    #[test]
    fn a_new_list_keeps_every_serial_the_last_one_had_unless_it_expired() {
        let (d, _ca_pub, serials) = four_nodes();
        // a serial on the list whose certificate file is gone is kept: only a
        // certificate known to have expired is pruned
        revoke(&d, "a").unwrap();
        for f in fs::read_dir(d.join("revoked")).unwrap() {
            fs::remove_file(f.unwrap().path()).unwrap();
        }
        let v = revoke(&d, "b").unwrap();
        assert!(
            v.contains(serials[0]),
            "a serial of the last list was dropped"
        );
        assert!(v.contains(serials[1]));
        // crl.version above zero, `crl` and `revoked/` empty: still refused
        let (d, _, _) = four_nodes();
        revoke(&d, "a").unwrap();
        fs::remove_file(d.join("crl")).unwrap();
        fs::remove_dir_all(d.join("revoked")).unwrap();
        fs::create_dir(d.join("revoked")).unwrap();
        assert!(revoke(&d, "b").is_err());
        // crl and crl.version both gone, revoked/ still there
        let (d, _, serials) = four_nodes();
        revoke(&d, "a").unwrap();
        fs::remove_file(d.join("crl")).unwrap();
        fs::remove_file(d.join("crl.version")).unwrap();
        assert!(revoke(&d, "b")
            .unwrap_err()
            .to_string()
            .contains("revoked/"));
        let v4 = revoke_with(&d, "b", true).unwrap();
        assert!(v4.contains(serials[0]) && v4.contains(serials[1]));
        assert_eq!(load_crl(&d).unwrap().unwrap(), v4);
        assert_eq!(
            fs::read_to_string(d.join("crl.version")).unwrap().trim(),
            v4.version.to_string()
        );
    }

    #[test]
    fn a_rotation_does_not_print_its_secret_in_debug_output() {
        let (d, _js) = setup();
        let r = rotate_secret(&d, 0, false).unwrap();
        let shown = format!("{r:?} {:#?}", r);
        assert!(!shown.contains("meshd://"), "{shown}");
        let hex: String = r
            .secrets
            .current()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!shown.contains(&hex), "{shown}");
        assert!(
            !shown.contains(&format!("{:?}", r.secrets.current())),
            "{shown}"
        );
        assert!(shown.contains("redacted"), "{shown}");
    }

    #[test]
    fn the_first_revocation_needs_no_flag() {
        let (d, _ca_pub, _) = four_nodes();
        assert!(!d.join("crl").exists() && !d.join("crl.version").exists());
        assert_eq!(revoke(&d, "a").unwrap().version, 1);
    }

    #[test]
    fn the_join_string_carries_the_ca_key_derived_from_ca_key_not_ca_pub() {
        // The reviewer's second reproduction: `ca.pub` and `mesh.toml`
        // rewritten by something that could write the state directory.
        let (d, js) = setup();
        let real = parse_join_string(&js).unwrap();
        let (other_ca, _) = setup();
        let other_pub = fs::read(other_ca.join("ca.pub")).unwrap();
        fs::write(d.join("ca.pub"), &other_pub).unwrap();
        fs::write(
            d.join("mesh.toml"),
            "network = \"10.77.0.0/24\"\nendpoint = \"203.0.113.66:4242\"\n",
        )
        .unwrap();
        let err = join_string(&d).unwrap_err().to_string();
        assert!(
            err.contains("ca.pub") && err.contains("does not match") && err.contains("ca.key"),
            "{err}"
        );
        assert!(!err.contains("meshd://"), "{err}");
        // rotation refuses before anything is rotated
        let before = fs::read(secrets::path(&d)).unwrap();
        let err = rotate_secret(&d, 0, false).unwrap_err().to_string();
        assert!(err.contains("does not match"), "{err}");
        assert_eq!(
            fs::read(secrets::path(&d)).unwrap(),
            before,
            "rotated anyway"
        );
        assert!(revoke_and_rotate(&d, "nobody", 0, false).is_err());
        // with ca.pub restored the string is the real CA's again, and it is
        // derived: an unreadable or missing ca.pub is an error too
        fs::write(d.join("ca.pub"), key_text(&real.ca_pub)).unwrap();
        assert_eq!(
            parse_join_string(&join_string(&d).unwrap()).unwrap().ca_pub,
            real.ca_pub
        );
        fs::remove_file(d.join("ca.pub")).unwrap();
        assert!(join_string(&d).is_err());
    }

    #[test]
    fn legacy_secret_files_are_moved_by_the_tools_not_read_by_the_daemon_path() {
        let (d, _) = setup();
        let set = secrets::load(&d).unwrap();
        // the unreleased build's top-level file, and a bare 0.2 secret
        fs::rename(secrets::path(&d), d.join("mesh.secrets")).unwrap();
        fs::remove_dir(secrets::dir_path(&d)).unwrap();
        assert!(load_secrets(&d)
            .unwrap_err()
            .to_string()
            .contains("migrate"));
        assert!(migrate_secrets(&d).unwrap());
        assert_eq!(load_secrets(&d).unwrap(), set);
        assert!(!d.join("mesh.secrets").exists());
        fs::write(d.join("mesh.secret"), key_text(set.current())).unwrap();
        fs::set_permissions(d.join("mesh.secret"), fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_dir_all(secrets::dir_path(&d)).unwrap();
        // join-string migrates under the CA lock
        let js = join_string(&d).unwrap();
        assert_eq!(parse_join_string(&js).unwrap().secret, *set.current());
        assert!(!d.join("mesh.secret").exists() && secrets::path(&d).exists());
    }

    #[test]
    fn corrupt_crl_version_file_fails_closed() {
        let (d, _) = setup();
        enroll(&d, "a", 1);
        approve(&d, "a", ApproveOpts::default()).unwrap();
        fs::write(d.join("crl.version"), "banana").unwrap();
        let err = revoke(&d, "a").unwrap_err().to_string();
        assert!(err.contains("crl.version"), "{err}");
        assert!(lookup_issued(&d, "a").unwrap().is_some());
    }

    // ----- N4, N6, N7 -----

    #[test]
    fn zero_key_cannot_enroll() {
        let (d, _) = setup();
        assert!(write_pending(&d, "x", &[0; 32], src()).is_err());
        assert!(list_pending(&d).unwrap().is_empty());
    }

    #[test]
    fn failed_init_leaves_a_directory_that_can_be_initialised() {
        let d = tmp();
        // make one of the final moves fail
        fs::create_dir_all(d.join("mesh.toml/blocker")).unwrap();
        assert!(init(&d, "10.77.0.0/24", "h:1").is_err());
        assert!(!d.join("ca.key").exists(), "no half-initialised CA");
        assert!(!d.join("ca.pub").exists());
        assert!(!d.join("lighthouse.key").exists());
        for entry in fs::read_dir(&d).unwrap() {
            let n = entry.unwrap().file_name().to_string_lossy().into_owned();
            assert!(!n.starts_with(".init"), "staging dir left behind: {n}");
        }
        fs::remove_dir_all(d.join("mesh.toml")).unwrap();
        init(&d, "10.77.0.0/24", "h:1").unwrap();
        assert!(d.join("ca.key").is_file());
        // and a second init is still refused
        assert!(init(&d, "10.77.0.0/24", "h:1").is_err());
    }

    #[test]
    fn corrupt_files_are_named_in_errors() {
        let (d, _) = setup();
        enroll(&d, "a", 1);
        enroll(&d, "b", 2);
        approve(&d, "a", ApproveOpts::default()).unwrap();
        fs::write(d.join("issued/broken.cert"), b"garbage").unwrap();
        let err = list_issued(&d).unwrap_err().to_string();
        assert!(err.contains("broken.cert"), "{err}");
        // approve (which scans issued/) fails closed and says which file
        let err = approve(&d, "b", ApproveOpts::default())
            .unwrap_err()
            .to_string();
        assert!(err.contains("broken.cert"), "{err}");
        fs::remove_file(d.join("issued/broken.cert")).unwrap();

        fs::write(d.join("revoked/old.7.cert"), b"x").unwrap();
        let err = list_revoked(&d).unwrap_err().to_string();
        assert!(err.contains("old.7.cert"), "{err}");
        fs::remove_file(d.join("revoked/old.7.cert")).unwrap();

        fs::write(d.join("issued/a.cert"), b"junk").unwrap();
        let err = lookup_issued(&d, "a").unwrap_err().to_string();
        assert!(err.contains("a.cert"), "{err}");

        fs::write(d.join("crl"), b"junk").unwrap();
        let err = load_crl(&d).unwrap_err().to_string();
        assert!(err.contains("crl"), "{err}");
        fs::write(d.join("pending/b.req"), "not toml ===").unwrap();
        let (rest, bad) = list_pending_and_bad(&d).unwrap();
        assert!(rest.is_empty() && bad.len() == 1, "{bad:?}");
        assert!(bad[0].contains("b.req"), "{bad:?}");
    }

    /// A certificate file in `revoked/` as an earlier `revoke` would have
    /// left it, with the given serial and expiry.
    fn plant_revoked(d: &Path, name: &str, serial: u64, not_after: u64) {
        let key = load_ca_key(d).unwrap();
        let mut c = Cert {
            version: CERT_VERSION,
            kind: Kind::Node,
            serial,
            name: name.into(),
            ip: Ipv4Addr::new(10, 77, 0, 200),
            prefix: 24,
            pubkey: [3; 32],
            exit: false,
            not_before: 1,
            not_after,
            routes: vec![],
            signature: [0; 64],
        };
        c.sign(&key).unwrap();
        ensure_dir(&d.join("revoked")).unwrap();
        fs::write(
            d.join("revoked").join(format!("{name}.{serial}.cert")),
            c.encode().unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn revoke_drops_serials_of_certificates_that_have_expired() {
        let (d, _) = setup();
        enroll(&d, "keep", 1);
        let keep = approve(&d, "keep", ApproveOpts::default()).unwrap();
        let far = now_unix() + 100 * 86_400;
        plant_revoked(&d, "old", 9_001, 1_000); // long expired
        plant_revoked(&d, "recent", 9_002, now_unix() - 3_600); // within the margin
        plant_revoked(&d, "live", 9_003, far);
        // (no `crl` ever existed in this planted directory)
        let crl = revoke_with(&d, "keep", true).unwrap();
        assert_eq!(
            crl.serials,
            vec![keep.serial, 9_002, 9_003]
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert!(!crl.contains(9_001));
        assert_eq!(load_crl(&d).unwrap().unwrap().serials, crl.serials);
    }

    #[test]
    fn revoke_refuses_a_list_that_would_not_fit_one_datagram() {
        let (d, _) = setup();
        enroll(&d, "next", 1);
        approve(&d, "next", ApproveOpts::default()).unwrap();
        let far = now_unix() + 100 * 86_400;
        for i in 0..MAX_CRL_SERIALS as u64 {
            plant_revoked(&d, &format!("r{i}"), 5_000 + i, far);
        }
        // exactly the limit is one too many once `next` is added
        let err = revoke_with(&d, "next", true).unwrap_err().to_string();
        assert!(err.contains(&format!("at most {MAX_CRL_SERIALS}")), "{err}");
        assert!(err.contains("Nothing was changed"), "{err}");
        assert!(load_crl(&d).unwrap().is_none(), "no list was published");
        assert!(lookup_issued(&d, "next").unwrap().is_some(), "still issued");
        // one fewer on record: it fits, and is the limit exactly
        fs::remove_file(d.join("revoked").join("r0.5000.cert")).unwrap();
        let crl = revoke_with(&d, "next", true).unwrap();
        assert_eq!(crl.serials.len(), MAX_CRL_SERIALS);
    }

    // ---------- renewal ----------

    /// A certificate approved `ago` days ago for `days` days.
    fn aged(d: &Path, name: &str, seed: u8, ago: u64, days: u64) -> Cert {
        enroll(d, name, seed);
        let opts = ApproveOpts {
            days,
            ..ApproveOpts::default()
        };
        approve_at(d, name, opts, now_unix() - ago * SECS_PER_DAY).unwrap()
    }

    #[test]
    fn revoke_after_renewal_revokes_every_unexpired_serial() {
        let (d, _) = setup();
        let old = aged(&d, "studio", 1, 700, 730);
        mark_renewal(&d, "studio").unwrap();
        renew(&d, false).unwrap();
        let new = lookup_issued(&d, "studio").unwrap().unwrap();
        assert!(new.serial > old.serial);
        let crl = revoke(&d, "studio").unwrap();
        assert!(crl.contains(new.serial), "the current certificate");
        assert!(crl.contains(old.serial), "the one it replaced, still valid");
        assert!(list_superseded(&d).unwrap().is_empty());
        assert_eq!(list_revoked(&d).unwrap().len(), 2);
        // and a later revocation keeps both
        aged(&d, "nas", 2, 0, 730);
        let crl = revoke(&d, "nas").unwrap();
        assert!(crl.contains(old.serial) && crl.contains(new.serial));
    }

    #[test]
    fn renewal_keeps_everything_but_serial_and_dates() {
        let (d, _) = setup();
        enroll(&d, "studio", 1);
        let now = now_unix();
        let old = approve_at(
            &d,
            "studio",
            ApproveOpts {
                ip: Some(Ipv4Addr::new(10, 77, 0, 9)),
                routes: vec![(Ipv4Addr::new(192, 168, 1, 0), 24)],
                exit: true,
                days: 400,
                expect_code: None,
                again: false,
            },
            now - 320 * SECS_PER_DAY,
        )
        .unwrap();
        mark_renewal(&d, "studio").unwrap();
        // a dry run changes nothing
        let out = renew_at(&d, true, now).unwrap();
        assert!(
            matches!(out[0].outcome, RenewOutcome::Due { .. }),
            "{out:?}"
        );
        assert_eq!(lookup_issued(&d, "studio").unwrap().unwrap(), old);
        assert!(d.join("pending/studio.renew").exists());
        let out = renew_at(&d, false, now).unwrap();
        assert!(
            matches!(out[0].outcome, RenewOutcome::Renewed { .. }),
            "{out:?}"
        );
        assert!(!d.join("pending/studio.renew").exists());
        let new = lookup_issued(&d, "studio").unwrap().unwrap();
        new.verify(&load_ca_pub(&d).unwrap(), now, None).unwrap();
        assert_eq!(
            (
                &new.name,
                new.pubkey,
                new.ip,
                new.prefix,
                &new.routes,
                new.exit
            ),
            (
                &old.name,
                old.pubkey,
                old.ip,
                old.prefix,
                &old.routes,
                old.exit
            )
        );
        assert_eq!(new.life(), old.life());
        assert_eq!(new.not_after, now + 400 * SECS_PER_DAY);
        assert_eq!(list_superseded(&d).unwrap(), vec![old.clone()]);
        // not due any more: a second marker does nothing
        mark_renewal(&d, "studio").unwrap();
        let out = renew_at(&d, false, now).unwrap();
        assert!(
            matches!(out[0].outcome, RenewOutcome::Refused(_)),
            "{out:?}"
        );
        assert_eq!(lookup_issued(&d, "studio").unwrap().unwrap(), new);
        // the node's own request answers with the new certificate
        assert_eq!(
            write_pending(&d, "studio", &[1; 32], src()).unwrap(),
            EnrollStatus::Issued(new)
        );
    }

    #[test]
    fn renewal_is_refused_without_a_marker_or_a_due_certificate() {
        let (d, _) = setup();
        let gone = aged(&d, "gone", 1, 700, 730); // due, never asks
        let young = aged(&d, "young", 2, 1, 730);
        let dead = aged(&d, "dead", 3, 800, 730);
        let revoked = aged(&d, "revoked", 4, 700, 730);
        revoke(&d, "revoked").unwrap();
        for name in ["young", "dead", "revoked", "nobody", "lighthouse"] {
            mark_renewal(&d, name).unwrap();
        }
        let out = renew(&d, false).unwrap();
        assert_eq!(out.len(), 5, "{out:?}");
        assert!(
            out.iter()
                .all(|r| matches!(r.outcome, RenewOutcome::Refused(_))),
            "{out:?}"
        );
        for c in [&gone, &young, &dead] {
            assert_eq!(&lookup_issued(&d, &c.name).unwrap().unwrap(), c);
        }
        assert!(lookup_issued(&d, "revoked").unwrap().is_none());
        assert!(list_superseded(&d).unwrap().is_empty());
        assert_eq!(list_revoked(&d).unwrap(), vec![revoked]);
    }

    #[test]
    fn superseded_certificates_hold_their_serial_and_address() {
        let (d, _) = setup();
        let old = aged(&d, "studio", 1, 700, 730);
        mark_renewal(&d, "studio").unwrap();
        renew(&d, false).unwrap();
        let new = lookup_issued(&d, "studio").unwrap().unwrap();
        // as if issued/ had been lost: the old one still counts
        fs::remove_file(d.join("issued/studio.cert")).unwrap();
        let next = aged(&d, "nas", 2, 0, 730);
        assert!(next.serial > old.serial);
        assert_ne!(next.ip, old.ip);
        // and it can still be revoked
        assert!(revoke(&d, "studio").unwrap().contains(old.serial));
        assert!(new.serial > old.serial);
    }

    #[test]
    fn the_lighthouse_certificate_is_renewed_when_due() {
        let (d, _) = setup();
        let old = load_lighthouse_cert(&d).unwrap();
        assert!(renew(&d, false).unwrap().is_empty());
        let later = old.not_after - 80 * SECS_PER_DAY;
        let out = renew_at(&d, false, later).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].name, LIGHTHOUSE_NAME);
        let new = load_lighthouse_cert(&d).unwrap();
        new.verify(&load_ca_pub(&d).unwrap(), later, None).unwrap();
        assert_eq!(
            (new.kind, new.pubkey, new.ip),
            (old.kind, old.pubkey, old.ip)
        );
        assert_eq!(new.life(), old.life());
        assert!(new.serial > old.serial);
        assert!(revoke(&d, LIGHTHOUSE_NAME).is_err());
        assert!(aged(&d, "studio", 1, 0, 730).serial > new.serial);
    }

    /// A renewal cut short between keeping the old certificate and writing
    /// the new one, then `revoke`: nothing stays behind.
    #[test]
    fn revoke_after_a_renewal_cut_short() {
        let (d, _) = setup();
        let old = aged(&d, "studio", 1, 700, 730);
        keep_superseded(&d, &old).unwrap();
        let crl = revoke(&d, "studio").unwrap();
        assert!(crl.contains(old.serial));
        assert_eq!(lookup_issued(&d, "studio").unwrap(), None);
        assert!(list_superseded(&d).unwrap().is_empty());
    }

    /// The clock was far ahead for one run: the lighthouse's certificate is
    /// dated in the future and the next run signs it again.
    #[test]
    fn lighthouse_certificate_from_the_future_is_renewed() {
        let (d, _) = setup();
        let ca = load_ca_pub(&d).unwrap();
        let now = now_unix();
        let day = SECS_PER_DAY;
        renew_at(&d, false, now + 11 * 365 * day).unwrap();
        renew_at(&d, false, now).unwrap();
        let lh = load_lighthouse_cert(&d).unwrap();
        lh.verify(&ca, now, None).unwrap();
        // the right clock again: nothing more to do
        assert!(renew_at(&d, false, now + day).unwrap().is_empty());
    }

    /// The same for a computer's: it does not take a certificate dated in the
    /// future, and its old one is signed again before it runs out.
    #[test]
    fn a_computers_certificate_from_the_future_is_renewed() {
        let (d, _) = setup();
        let ca = load_ca_pub(&d).unwrap();
        let now = now_unix();
        let old = aged(&d, "studio", 1, 700, 730);
        mark_renewal(&d, "studio").unwrap();
        renew_at(&d, false, now + 20 * SECS_PER_DAY).unwrap();
        let ahead = lookup_issued(&d, "studio").unwrap().unwrap();
        assert!(ahead.not_before > now);
        // the right clock again: the computer still has `old`
        mark_renewal(&d, "studio").unwrap();
        renew_at(&d, false, now).unwrap();
        let new = lookup_issued(&d, "studio").unwrap().unwrap();
        new.verify(&ca, now, None).unwrap();
        assert!(new.serial > ahead.serial && new.not_after > old.not_after);
        assert_eq!((new.pubkey, new.ip), (old.pubkey, old.ip));
    }

    /// Certificates that are due and that nothing renews are noticed.
    #[test]
    fn missing_renewal_is_noticed() {
        let (d, _) = setup();
        let now = now_unix();
        let day = SECS_PER_DAY;
        assert_eq!(renewal_overdue(&d, now), None);
        // due for 10 days (90 days before the end of 730), never renewed
        aged(&d, "studio", 1, 650, 730);
        let w = renewal_overdue(&d, now).unwrap();
        assert!(w.contains(REPAIR_RENEWAL), "{w}");
        // a run that found nothing to do for it (it did not ask) counts
        renew_at(&d, false, now - day).unwrap();
        assert_eq!(renewal_overdue(&d, now), None);
        // but not one from last week
        renew_at(&d, false, now - 7 * day).unwrap();
        assert!(renewal_overdue(&d, now).is_some());
        // a dry run is no run
        renew_at(&d, true, now).unwrap();
        assert!(renewal_overdue(&d, now).is_some());

        // a request that has waited for three days, nothing else due
        let (d, _) = setup();
        aged(&d, "nas", 2, 0, 730);
        mark_renewal(&d, "nas").unwrap();
        assert_eq!(renewal_overdue(&d, now), None);
        assert!(renewal_overdue(&d, now + 3 * day).is_some());
    }

    /// `revoke` takes every replaced certificate with it, whatever the clock
    /// says, and keeps off the list what has run out.
    #[test]
    fn revoke_leaves_no_superseded_certificate() {
        let (d, _) = setup();
        let old = aged(&d, "studio", 1, 800, 730);
        mark_renewal(&d, "studio").unwrap();
        renew_at(&d, false, now_unix() - 100 * SECS_PER_DAY).unwrap();
        assert_eq!(list_superseded(&d).unwrap().len(), 1);
        let crl = revoke(&d, "studio").unwrap();
        assert!(list_superseded(&d).unwrap().is_empty());
        assert!(!crl.contains(old.serial), "{:?}", crl.serials);
    }

    #[test]
    fn the_format_mark_is_looked_at_again_once_the_lock_is_held() {
        let d = std::env::temp_dir().join(format!("meshd-ca-mark-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let held = lock_ca(&d).unwrap();
        let waiting = {
            let d = d.clone();
            std::thread::spawn(move || lock_ca(&d).map(drop).map_err(|e| e.to_string()))
        };
        // (it has looked at the directory and now waits for the lock)
        std::thread::sleep(std::time::Duration::from_millis(500));
        fs::write(p(&d, FORMAT_FILE), "2\n").unwrap();
        drop(held);
        let err = waiting.join().unwrap().unwrap_err();
        assert!(err.contains("format 2"), "{err}");
        fs::remove_dir_all(&d).unwrap();
    }
}
