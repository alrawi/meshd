//! Node configuration and the files in a node directory.
//!
//! ```text
//! <dir>/node.key     base64 X25519 private key, mode 0600
//! <dir>/mesh.secrets TOML: mesh secret epoch, current and previous secret (see
//!                    `secrets`), mode 0600. A bare `mesh.secret` (meshd 0.2) is epoch 1.
//! <dir>/node.cert    certificate issued by the CA
//! <dir>/config.toml  settings below
//! <dir>/crl          newest revocation list seen (written by the daemon)
//! ```

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use snow::params::NoiseParams;
use snow::Builder;

use crate::ca::{key_text, read_private_key32};
use crate::cert::{validate_name, Cert};
use crate::error::{Error, Result};
use crate::fsutil::{atomic_replace, atomic_write, MODE_PRIVATE, MODE_PUBLIC};
use crate::pad::PadData;
use crate::secrets::{self, SecretSet};
use crate::transport::TransportMode;

pub const DEFAULT_NODE_DIR: &str = "/etc/meshd";
pub const DEFAULT_RUNTIME_DIR: &str = "/var/run/meshd";
pub const DEFAULT_INTERFACE: &str = "mesh0";

fn default_true() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

fn default_runtime_dir() -> PathBuf {
    PathBuf::from(DEFAULT_RUNTIME_DIR)
}

fn default_interface() -> String {
    DEFAULT_INTERFACE.to_owned()
}

/// Linux policy routing: the routing table that holds every route meshd
/// installs for destinations outside the mesh (accepted subnet routes and
/// the exit node's default route).
pub const DEFAULT_ROUTE_TABLE: u32 = 51900;
/// Linux: the `SO_MARK` of meshd's own UDP socket. Marked packets never
/// consult [`DEFAULT_ROUTE_TABLE`], so they cannot enter the tunnel.
pub const DEFAULT_FWMARK: u32 = 51900;
/// Seconds between re-reads of the machine's network state, and between
/// re-assertions of meshd's rules and routes.
pub const DEFAULT_REFRESH_SECS: u64 = 30;
/// Linux: the priority of the `ip rule` that keeps the main table's more
/// specific routes ahead of the exit route. meshd's other rules sit right
/// below it (`rule_priority - 1`) and above it (`+ 1`, and `+ 2` for
/// `exit_strict`'s blackhole).
pub const DEFAULT_RULE_PRIORITY: u32 = 31900;
/// The largest and smallest `rule_priority`: the four rules must fit
/// between the `local` rule (0) and the `main` rule (32766), with one more
/// place below them for the mesh network's rule.
pub const MIN_RULE_PRIORITY: u32 = 3;
pub const MAX_RULE_PRIORITY: u32 = 32763;

fn default_route_table() -> u32 {
    DEFAULT_ROUTE_TABLE
}

fn default_fwmark() -> u32 {
    DEFAULT_FWMARK
}

fn default_refresh_secs() -> u64 {
    DEFAULT_REFRESH_SECS
}

fn default_rule_priority() -> u32 {
    DEFAULT_RULE_PRIORITY
}

/// A Linux interface name: 1 to 15 characters of `[A-Za-z0-9_.-]`, not
/// starting with `-` (so that no tool can take it for an option).
pub fn validate_interface(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(Error::state(format!(
            "interface {name:?}: use 1 to 15 characters of letters, digits, '_', '.' or '-', \
             not starting with '-'"
        )))
    }
}

/// A routing table id meshd may use: 0 is unspec; 253 to 255 are the
/// kernel's default, main and local tables.
pub fn validate_route_table(table: u32) -> std::result::Result<(), String> {
    if table == 0 || (253..=255).contains(&table) {
        Err(format!(
            "route_table {table} is reserved; pick another table id"
        ))
    } else {
        Ok(())
    }
}

/// What carries the mesh interface (`device` in `config.toml`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceMode {
    /// The kernel's TUN; on Linux a veth pair when there is no TUN.
    #[default]
    Auto,
    /// The kernel's TUN only.
    Tun,
    /// A veth pair (Linux only).
    Veth,
}

fn is_default_device(d: &DeviceMode) -> bool {
    *d == DeviceMode::Auto
}

/// What to add to a TOML error: a key that this program does not know may be
/// one that a later release writes, after someone went back from it.
pub(crate) fn newer_hint(error: &str) -> &'static str {
    if error.contains("unknown field") {
        " (a newer meshd may have written this)"
    } else {
        ""
    }
}

fn parse_config(path: &Path, text: &str) -> Result<Config> {
    toml::from_str(text).map_err(|e| {
        let newer = newer_hint(e.message());
        Error::state(format!("{}: {e}{newer}", path.display()))
    })
}

// (for fuzz/ only: a way in to what has none; not in any build of meshd)
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_parse_config(text: &str) -> Result<Config> {
    parse_config(Path::new("config.toml"), text)
}

/// `config.toml`. Unknown keys are an error so that a typo in a security
/// relevant setting cannot silently leave it at its default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Lighthouse `host:port`; re-resolved on every handshake attempt.
    pub lighthouse: String,
    /// CA public key, standard base64.
    pub ca_pubkey: String,
    /// UDP port to listen on; 0 picks an ephemeral port.
    #[serde(default)]
    pub listen_port: u16,
    /// Never send to or accept from peers directly; everything goes through
    /// the lighthouse.
    #[serde(default)]
    pub relay_only: bool,
    /// `false`: no IPv6, neither to reach the others nor inside the mesh.
    /// (IPv6 past an exit node is refused all the same.) A meshd older than
    /// 1.0 does not start with the line.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub ipv6: bool,
    /// Install subnet routes advertised by peers' certificates.
    #[serde(default = "default_true")]
    pub accept_routes: bool,
    /// Name of the peer to use as exit node.
    #[serde(default)]
    pub exit_node: Option<String>,
    /// Forward traffic for others. `None`: on if the certificate grants
    /// routes or exit.
    #[serde(default)]
    pub forward: Option<bool>,
    /// Where the daemon keeps its status file.
    #[serde(default = "default_runtime_dir")]
    pub runtime_dir: PathBuf,
    /// Name of the mesh interface on Linux. Ignored on macOS, where the
    /// kernel names the interface `utunN`.
    #[serde(default = "default_interface")]
    pub interface: String,
    /// `"auto"` (the default), `"tun"` or `"veth"`: see DESIGN.md, "Without
    /// /dev/net/tun".
    #[serde(default, skip_serializing_if = "is_default_device")]
    pub device: DeviceMode,
    /// Linux: routing table for the routes meshd installs for destinations
    /// outside the mesh (see DESIGN.md, "Routing"). Ignored on macOS.
    #[serde(default = "default_route_table")]
    pub route_table: u32,
    /// Linux: `SO_MARK` of meshd's own UDP socket; packets with this mark
    /// never use `route_table`. Ignored on macOS.
    #[serde(default = "default_fwmark")]
    pub fwmark: u32,
    /// Linux: base priority of meshd's three `ip rule`s (`rule_priority - 1`,
    /// `rule_priority`, `rule_priority + 1`). Another meshd on the same host
    /// needs its own value, table, fwmark, interface and runtime directory.
    /// Ignored on macOS.
    #[serde(default = "default_rule_priority")]
    pub rule_priority: u32,
    /// Seconds between refreshes (interface addresses, default gateway,
    /// re-assertion of rules and routes).
    #[serde(default = "default_refresh_secs")]
    pub refresh_secs: u64,
    /// With an `exit_node` configured but unavailable, block IPv4 traffic
    /// that would use it instead of letting it go out directly (Linux only).
    #[serde(default)]
    pub exit_strict: bool,
    /// Padding of the datagrams that carry DATA: a number `N` rounds each
    /// up to a multiple of `N` bytes (2 to 1472, never beyond 1472), `"mtu"`
    /// pads each to one constant size, `0` turns it off. Not set (the
    /// default): the lighthouse's mesh-wide default applies, and with none,
    /// no padding. Whatever is set here, `0` included, wins over the
    /// lighthouse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pad_data: Option<PadData>,
    /// How to reach the lighthouse: `"auto"` (the default: UDP, and TCP as
    /// well when UDP stays silent), `"udp"` (never TCP) or `"tcp"` (TCP
    /// only). See DESIGN.md, "TCP fallback".
    #[serde(default, skip_serializing_if = "is_default_transport")]
    pub transport: TransportMode,
    /// Where the lighthouse listens for the TCP fallback, `host:port`. Not
    /// set: port 443 on the host of `lighthouse`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_tcp: Option<String>,
    /// The HTTPS fallback, `DOMAIN[:PORT]/PATH` (see [`crate::web::WebAddr`]):
    /// the lighthouse sends it, and a join string may carry it. While it is
    /// set, TCP to the lighthouse is HTTPS, never the plain stream. A meshd
    /// older than 0.7.0 does not start with it: remove the line first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lighthouse_web: Option<String>,
    /// While there is no user traffic, go silent towards peers and the
    /// lighthouse, and be rung by the lighthouse on one TCP connection. See
    /// DESIGN.md, "Stealth". Needs `transport` `"auto"` or `"tcp"`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stealth: bool,
    /// The silences `stealth` measures the router with, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_ladder: Option<Vec<u64>>,
    /// The shortest silence between two check-ins, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_min_gap: Option<u64>,
    /// Seconds without user traffic before the node rests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stealth_quiet_after: Option<u64>,
    /// Keep `NAME.mesh` for the computers of the mesh in `/etc/hosts`. A
    /// meshd older than 0.9 does not start with this line.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub hosts: bool,
    /// Repairing packets lost on the way, at the price of some extra data.
    /// `"on"`: this computer's line may lose packets; repair with every peer
    /// that can. `"auto"` (the default): only with a peer that has it `"on"`.
    /// `"off"`: never. Unless one of the two ends has it `"on"`, nothing on
    /// the wire differs from 0.7. A meshd older than 0.8 does not start with
    /// this line: remove it before a downgrade.
    #[serde(default, skip_serializing_if = "is_default_repair")]
    pub repair: RepairMode,
}

fn is_default_repair(r: &RepairMode) -> bool {
    *r == RepairMode::Auto
}

/// Who starts repairing packets lost on the way to a peer: see DESIGN.md,
/// "Adaptive repair".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepairMode {
    /// With every peer that can.
    On,
    /// With a peer that asks for it.
    #[default]
    Auto,
    /// Never.
    Off,
}

impl RepairMode {
    pub fn as_str(self) -> &'static str {
        match self {
            RepairMode::On => "on",
            RepairMode::Auto => "auto",
            RepairMode::Off => "off",
        }
    }
}

fn is_default_transport(t: &TransportMode) -> bool {
    *t == TransportMode::Auto
}

/// The default TCP port of the lighthouse.
pub const DEFAULT_TCP_PORT: u16 = 443;

impl Config {
    /// The lighthouse's TCP endpoint as text: `lighthouse_tcp`, else the
    /// host of `lighthouse` with port 443.
    pub fn tcp_endpoint(&self) -> String {
        match &self.lighthouse_tcp {
            Some(t) => t.clone(),
            None => {
                let host = self
                    .lighthouse
                    .rsplit_once(':')
                    .map_or(self.lighthouse.as_str(), |(h, _)| h);
                format!("{host}:{DEFAULT_TCP_PORT}")
            }
        }
    }

    /// A configuration with every optional setting at its default.
    pub fn new(lighthouse: &str, ca_pub: &[u8; 32]) -> Config {
        Config {
            lighthouse: lighthouse.to_owned(),
            ca_pubkey: STANDARD.encode(ca_pub),
            listen_port: 0,
            relay_only: false,
            ipv6: true,
            accept_routes: true,
            exit_node: None,
            forward: None,
            runtime_dir: default_runtime_dir(),
            interface: default_interface(),
            device: DeviceMode::Auto,
            route_table: DEFAULT_ROUTE_TABLE,
            fwmark: DEFAULT_FWMARK,
            rule_priority: DEFAULT_RULE_PRIORITY,
            refresh_secs: DEFAULT_REFRESH_SECS,
            exit_strict: false,
            pad_data: None,
            transport: TransportMode::Auto,
            lighthouse_tcp: None,
            lighthouse_web: None,
            stealth: false,
            stealth_ladder: None,
            stealth_min_gap: None,
            stealth_quiet_after: None,
            hosts: true,
            repair: RepairMode::Auto,
        }
    }

    /// What `stealth` is to do; `None` with it off.
    pub fn stealth_settings(&self) -> Option<crate::stealth::Settings> {
        let secs = Duration::from_secs;
        let d = crate::stealth::Settings::default();
        self.stealth.then(|| crate::stealth::Settings {
            ladder: match &self.stealth_ladder {
                Some(l) => l.iter().map(|s| secs(*s)).collect(),
                None => d.ladder,
            },
            min_gap: self.stealth_min_gap.map_or(d.min_gap, secs),
            quiet_after: self.stealth_quiet_after.map_or(d.quiet_after, secs),
        })
    }

    fn validate_stealth(&self) -> Result<()> {
        let max = u64::from(crate::wire::MAX_RING_IN);
        let bad = |what: String| Err(Error::state(format!("config: {what}")));
        if let Some(l) = &self.stealth_ladder {
            if !(1..=crate::stealth::MAX_LADDER).contains(&l.len())
                || !l.windows(2).all(|w| w[0] < w[1])
                || !l.iter().all(|s| (1..=max).contains(s))
            {
                return bad(format!(
                    "stealth_ladder must be 1 to {} ascending numbers of seconds, at most {max}",
                    crate::stealth::MAX_LADDER
                ));
            }
        }
        if self
            .stealth_min_gap
            .is_some_and(|s| !(1..=max).contains(&s))
        {
            return bad(format!("stealth_min_gap must be 1 to {max} seconds"));
        }
        if self
            .stealth_quiet_after
            .is_some_and(|s| !(1..=86_400).contains(&s))
        {
            return bad("stealth_quiet_after must be 1 to 86400 seconds".into());
        }
        if self.stealth && self.transport == TransportMode::Udp {
            return bad(
                "stealth needs TCP to the lighthouse: it cannot be used with transport = \"udp\""
                    .into(),
            );
        }
        Ok(())
    }

    pub fn ca_pub(&self) -> Result<[u8; 32]> {
        let raw = STANDARD
            .decode(self.ca_pubkey.trim())
            .map_err(|_| Error::state("config: ca_pubkey is not valid base64"))?;
        raw.try_into()
            .map_err(|_| Error::state("config: ca_pubkey has the wrong length"))
    }

    pub fn validate(&self) -> Result<()> {
        crate::ca::validate_endpoint(&self.lighthouse)
            .map_err(|e| Error::state(format!("config: lighthouse: {e}")))?;
        if let Some(t) = &self.lighthouse_tcp {
            crate::ca::validate_endpoint(t)
                .map_err(|e| Error::state(format!("config: lighthouse_tcp: {e}")))?;
        }
        if let Some(w) = &self.lighthouse_web {
            crate::web::WebAddr::parse(w)
                .map_err(|e| Error::state(format!("config: lighthouse_web: {e}")))?;
        }
        self.ca_pub()?;
        validate_interface(&self.interface)?;
        validate_route_table(self.route_table).map_err(|e| Error::state(format!("config: {e}")))?;
        if self.fwmark == 0 {
            return Err(Error::state("config: fwmark must not be 0"));
        }
        if !(MIN_RULE_PRIORITY..=MAX_RULE_PRIORITY).contains(&self.rule_priority) {
            return Err(Error::state(format!(
                "config: rule_priority must be {MIN_RULE_PRIORITY} to {MAX_RULE_PRIORITY} \
                 (meshd uses it and the two priorities next to it)"
            )));
        }
        if !(1..=3600).contains(&self.refresh_secs) {
            return Err(Error::state("config: refresh_secs must be 1 to 3600"));
        }
        if let Some(n) = &self.exit_node {
            validate_name(n).map_err(|e| Error::state(format!("config: exit_node: {e}")))?;
        }
        self.validate_stealth()
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = fs::read_to_string(path).map_err(|e| io_ctx(path, e))?;
        let cfg: Config = parse_config(path, &text)?;
        cfg.validate()
            .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string(self).map_err(|e| Error::state(e.to_string()))?;
        atomic_write(path, text.as_bytes(), MODE_PUBLIC).map_err(|e| io_ctx(path, e))
    }
}

/// Set the TCP port this node uses for the lighthouse's TCP fallback in the
/// `config.toml` of `dir`. Port 443 is the default: `lighthouse_tcp` is then
/// removed, unless it names another host. Every other setting (comments
/// included) stays; the file is replaced atomically with its mode, under the
/// node lock. Returns whether it changed. A running `meshd up` reads it at its
/// next start.
pub fn set_lighthouse_tcp(dir: &Path, port: u16) -> Result<bool> {
    if port == 0 {
        return Err(Error::invalid("the TCP port must be 1-65535"));
    }
    let path = config_path(dir);
    // before the lock: that would create node.lock in any directory named here
    fs::metadata(&path).map_err(|e| io_ctx(&path, e))?;
    let _lock = lock_node(dir)?;
    let old = Config::load(&path)?;
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let host_of = |s: &str| s.rsplit_once(':').map_or(s, |(h, _)| h).to_owned();
    let lighthouse = host_of(&old.lighthouse);
    let host = old
        .lighthouse_tcp
        .as_deref()
        .map_or_else(|| lighthouse.clone(), host_of);
    let want = (port != DEFAULT_TCP_PORT || host != lighthouse).then(|| format!("{host}:{port}"));
    if want == old.lighthouse_tcp {
        return Ok(false);
    }
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
    match &want {
        None => {
            doc.remove("lighthouse_tcp");
        }
        Some(w) => doc["lighthouse_tcp"] = toml_edit::value(w.as_str()),
    }
    let new_text = doc.to_string();
    // never write a file meshd could not start from
    let new: Config = parse_config(&path, &new_text)?;
    new.validate()?;
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(true)
}

/// Set the lighthouse's address in the `config.toml` of `dir`. A
/// `lighthouse_tcp` on the same host moves along, with its port. Everything
/// else stays; whether the file changed.
pub fn set_lighthouse(dir: &Path, endpoint: &str) -> Result<bool> {
    crate::ca::validate_endpoint(endpoint)?;
    let path = config_path(dir);
    // before the lock: that would create node.lock in any directory named here
    fs::metadata(&path).map_err(|e| io_ctx(&path, e))?;
    let _lock = lock_node(dir)?;
    let old = Config::load(&path)?;
    if old.lighthouse == endpoint {
        return Ok(false);
    }
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
    doc["lighthouse"] = toml_edit::value(endpoint);
    match moved_tcp(&old, endpoint) {
        None => {
            doc.remove("lighthouse_tcp");
        }
        Some(tcp) => doc["lighthouse_tcp"] = toml_edit::value(tcp),
    }
    let new_text = doc.to_string();
    // never write a file meshd could not start from
    let new: Config = parse_config(&path, &new_text)?;
    new.validate()?;
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(true)
}

/// `lighthouse_tcp` once the lighthouse is at `endpoint`.
pub(crate) fn moved_tcp(old: &Config, endpoint: &str) -> Option<String> {
    let host_of = |s: &str| s.rsplit_once(':').map_or(s, |(h, _)| h).to_owned();
    let tcp = old.lighthouse_tcp.as_deref()?;
    if host_of(tcp) != host_of(&old.lighthouse) {
        return Some(tcp.to_owned());
    }
    let port = tcp.rsplit_once(':').map_or("", |(_, p)| p);
    Some(format!("{}:{port}", host_of(endpoint)))
}

/// Turn `stealth` on or off in `config.toml`; whether that changed it.
pub fn set_stealth(dir: &Path, on: bool) -> Result<bool> {
    let value = on.then(|| toml_edit::value(true));
    set_setting(dir, "stealth", |c| c.stealth == on, value)
}

/// Set `repair` in `config.toml` (the default is no line); whether that
/// changed it.
pub fn set_repair(dir: &Path, mode: RepairMode) -> Result<bool> {
    let value = (mode != RepairMode::Auto).then(|| toml_edit::value(mode.as_str()));
    set_setting(dir, "repair", |c| c.repair == mode, value)
}

/// Write one line of `config.toml`, or take it out, unless the setting is as
/// wanted already.
fn set_setting(
    dir: &Path,
    key: &str,
    is_set: impl FnOnce(&Config) -> bool,
    value: Option<toml_edit::Item>,
) -> Result<bool> {
    let path = config_path(dir);
    // before the lock: that would create node.lock in any directory named here
    fs::metadata(&path).map_err(|e| io_ctx(&path, e))?;
    let _lock = lock_node(dir)?;
    if is_set(&Config::load(&path)?) {
        return Ok(false);
    }
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
    match value {
        Some(v) => doc[key] = v,
        None => {
            doc.remove(key);
        }
    }
    let new_text = doc.to_string();
    // never write a file meshd could not start from
    let new: Config = parse_config(&path, &new_text)?;
    new.validate()?;
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(true)
}

/// The HTTPS address (its `DOMAIN[:PORT]`) that has worked from this node:
/// from then on the plain stream is not used. In a file of its own, not in
/// `config.toml`, which an older meshd must still be able to read after one
/// line is removed.
pub fn https_worked(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("https_worked")).ok()?;
    Some(text.trim().to_owned()).filter(|t| !t.is_empty())
}

pub fn set_https_worked(dir: &Path, authority: Option<&str>) -> std::io::Result<()> {
    let path = dir.join("https_worked");
    match authority {
        Some(a) => atomic_write(&path, format!("{a}\n").as_bytes(), MODE_PUBLIC),
        None => match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    }
}

/// Set or remove `lighthouse_web` in the `config.toml` of `dir`; every other
/// setting (comments included) stays, and the file is replaced atomically with
/// its mode, under the node lock. A value that is not a web address is refused
/// and nothing changes. Returns whether the file changed.
pub fn set_lighthouse_web(dir: &Path, web: Option<&str>) -> Result<bool> {
    let web = web.map(crate::web::WebAddr::parse).transpose()?;
    let want = web.map(|w| w.to_string());
    let path = config_path(dir);
    // before the lock: that would create node.lock in any directory named here
    fs::metadata(&path).map_err(|e| io_ctx(&path, e))?;
    let _lock = lock_node(dir)?;
    if Config::load(&path)?.lighthouse_web == want {
        return Ok(false);
    }
    let text = fs::read_to_string(&path).map_err(|e| io_ctx(&path, e))?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
    match &want {
        None => {
            doc.remove("lighthouse_web");
        }
        Some(w) => doc["lighthouse_web"] = toml_edit::value(w.as_str()),
    }
    let new_text = doc.to_string();
    // never write a file meshd could not start from
    let new: Config = parse_config(&path, &new_text)?;
    new.validate()?;
    atomic_replace(&path, new_text.as_bytes()).map_err(|e| io_ctx(&path, e))?;
    Ok(true)
}

fn io_ctx(path: &Path, e: io::Error) -> Error {
    Error::Io(io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

pub fn key_path(dir: &Path) -> PathBuf {
    dir.join("node.key")
}

/// The file of the mesh secrets (`secrets/mesh.secrets`).
pub fn secret_path(dir: &Path) -> PathBuf {
    secrets::path(dir)
}

pub fn cert_path(dir: &Path) -> PathBuf {
    dir.join("node.cert")
}

pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("config.toml")
}

/// What `stealth` measured, per network.
pub fn stealth_path(dir: &Path) -> PathBuf {
    dir.join("stealth.toml")
}

pub fn crl_path(dir: &Path) -> PathBuf {
    dir.join("crl")
}

/// The other computers this node remembers (see [`crate::peers`]).
pub fn peers_path(dir: &Path) -> PathBuf {
    dir.join("peers.cache")
}

/// The last address the lighthouse name resolved to.
pub fn last_lighthouse_path(dir: &Path) -> PathBuf {
    dir.join("lighthouse.addr")
}

/// Remember that `lighthouse` (the configured `host:port`) resolved to
/// `addr`, so that a node that cannot resolve the name later (its resolver
/// is only reachable through the tunnel, and the tunnel needs the
/// lighthouse) can still reach the lighthouse. Atomic, mode 0644.
pub fn save_last_lighthouse(dir: &Path, lighthouse: &str, addr: std::net::SocketAddr) {
    let path = last_lighthouse_path(dir);
    let text = format!("{lighthouse}\n{addr}\n");
    if let Err(e) = atomic_write(&path, text.as_bytes(), MODE_PUBLIC) {
        crate::errln!(
            "meshd: cannot save the lighthouse address in {}: {e}",
            path.display()
        );
    }
}

/// The saved address, if it was saved for this very `lighthouse` setting.
pub fn load_last_lighthouse(dir: &Path, lighthouse: &str) -> Option<std::net::SocketAddr> {
    let text = fs::read_to_string(last_lighthouse_path(dir)).ok()?;
    let mut lines = text.lines();
    if lines.next()? != lighthouse {
        return None;
    }
    lines.next()?.trim().parse().ok()
}

/// Load `node.key`, refusing a file that group or others can access.
pub fn load_node_key(dir: &Path) -> Result<[u8; 32]> {
    read_private_key32(&key_path(dir))
}

/// Create `node.key` (mode 0600 from the first byte), failing with
/// `AlreadyExists` if one is there.
pub fn create_node_key(dir: &Path, private: &[u8; 32]) -> io::Result<()> {
    crate::fsutil::write_new(&key_path(dir), &key_text(private), MODE_PRIVATE)
}

/// Load the mesh secrets from `secrets/mesh.secrets` (refusing a file that
/// group or others can access). A previous secret whose grace has passed is
/// not returned. Reads no legacy place: see [`migrate_secrets`].
pub fn load_secrets(dir: &Path) -> Result<SecretSet> {
    Ok(secrets::load(dir)?.expired(crate::cert::now_unix()))
}

/// [`load_secrets`] that also finds the legacy files (`mesh.secret` of meshd
/// 0.2, the top-level `mesh.secrets` of an earlier build), for the
/// command-line tools.
pub fn load_secrets_any(dir: &Path) -> Result<SecretSet> {
    Ok(secrets::load_any(dir)?.expired(crate::cert::now_unix()))
}

/// The lock that serialises every writer of a node's secrets file: `rekey`,
/// `join` and the running daemon (when a SECRET arrives or the previous
/// secret expires). `<dir>/node.lock`, held until the guard is dropped. The
/// directory must exist.
pub fn lock_node(dir: &Path) -> Result<crate::fsutil::FileLock> {
    let path = dir.join("node.lock");
    crate::fsutil::lock_exclusive(&path).map_err(|e| io_ctx(&path, e))
}

/// Move a legacy secrets file into `secrets/mesh.secrets` (under the node
/// lock). Returns whether anything moved.
pub fn migrate_secrets(dir: &Path) -> Result<bool> {
    if !secrets::exists(dir) {
        return Ok(false);
    }
    let _lock = lock_node(dir)?;
    secrets::migrate(dir)
}

/// Write the mesh secrets (mode 0600 from the first byte, atomically),
/// replacing the file whatever it holds. The caller holds [`lock_node`] and
/// has decided that replacing is right (`join` of a new mesh, a fresh
/// install, the online `rekey`); the daemon uses [`save_secrets_guarded`].
pub fn write_secrets(dir: &Path, set: &SecretSet) -> Result<()> {
    secrets::save(dir, set)
}

/// What [`save_secrets_guarded`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    /// The file now holds the set.
    Written,
    /// The file already holds a higher epoch (a `meshd rekey` got there
    /// first): nothing was written, and this is what the file holds.
    Newer(SecretSet),
}

/// Write `set` unless the file already holds a higher epoch, under the node
/// lock: the daemon saves what it learned from the lighthouse, and a
/// concurrent `meshd rekey` must not be undone by it.
pub fn save_secrets_guarded(dir: &Path, set: &SecretSet) -> Result<Saved> {
    let _lock = lock_node(dir)?;
    // an unreadable file (or none) is replaced: we hold a valid set
    if let Some(disk) = secrets::load(dir).ok().filter(|d| d.epoch() > set.epoch()) {
        return Ok(Saved::Newer(disk));
    }
    secrets::save(dir, set)?;
    Ok(Saved::Written)
}

pub fn load_node_cert(dir: &Path) -> Result<Cert> {
    let path = cert_path(dir);
    let bytes = fs::read(&path).map_err(|e| io_ctx(&path, e))?;
    Cert::decode(&bytes).map_err(|e| Error::state(format!("{}: {e}", path.display())))
}

pub fn write_node_cert(dir: &Path, cert: &Cert) -> Result<()> {
    let path = cert_path(dir);
    atomic_write(&path, &cert.encode()?, MODE_PUBLIC).map_err(|e| io_ctx(&path, e))
}

/// Everything `meshd up` needs from a node directory.
pub struct NodeFiles {
    pub config: Config,
    pub cert: Cert,
    pub key: [u8; 32],
    pub secrets: SecretSet,
}

pub fn load_node(dir: &Path) -> Result<NodeFiles> {
    let config = Config::load(&config_path(dir))?;
    let cert = load_node_cert(dir)?;
    let key = load_node_key(dir)?;
    // a secret in a legacy place moves to its new one now (a node directory
    // that cannot be written still starts, from the legacy file)
    let secrets = match migrate_secrets(dir) {
        Ok(_) => load_secrets(dir)?,
        Err(e) => {
            crate::errln!("meshd: cannot move the mesh secret to its new place: {e}");
            load_secrets_any(dir)?
        }
    };
    Ok(NodeFiles {
        config,
        cert,
        key,
        secrets,
    })
}

/// The X25519 public key belonging to a private key.
///
/// `snow` has no direct call for this, so run a throwaway Noise XX handshake
/// with us as initiator: the responder learns our static public key.
pub fn public_from_private(private: &[u8; 32]) -> Result<[u8; 32]> {
    let params: NoiseParams = "Noise_XX_25519_ChaChaPoly_BLAKE2s"
        .parse()
        .map_err(Error::crypto)?;
    let other = Builder::new(params.clone())
        .generate_keypair()
        .map_err(Error::crypto)?;
    let mut ours = Builder::new(params.clone())
        .local_private_key(private)
        .build_initiator()
        .map_err(Error::crypto)?;
    let mut theirs = Builder::new(params)
        .local_private_key(&other.private)
        .build_responder()
        .map_err(Error::crypto)?;
    let mut wire = [0u8; 512];
    let mut sink = [0u8; 512];
    let n = ours.write_message(&[], &mut wire).map_err(Error::crypto)?;
    theirs
        .read_message(&wire[..n], &mut sink)
        .map_err(Error::crypto)?;
    let n = theirs
        .write_message(&[], &mut wire)
        .map_err(Error::crypto)?;
    ours.read_message(&wire[..n], &mut sink)
        .map_err(Error::crypto)?;
    let n = ours.write_message(&[], &mut wire).map_err(Error::crypto)?;
    theirs
        .read_message(&wire[..n], &mut sink)
        .map_err(Error::crypto)?;
    theirs
        .get_remote_static()
        .and_then(|k| <[u8; 32]>::try_from(k).ok())
        .ok_or_else(|| Error::crypto("could not derive public key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::generate_static_keypair;
    use std::os::unix::fs::PermissionsExt;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-cfg-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn defaults_and_roundtrip() {
        let d = tmp();
        let ca = [7u8; 32];
        let c = Config::new("vps.example.com:51820", &ca);
        assert_eq!(c.listen_port, 0);
        assert!(!c.relay_only);
        assert!(c.accept_routes);
        assert_eq!(c.exit_node, None);
        assert_eq!(c.forward, None);
        assert_eq!(c.runtime_dir, PathBuf::from("/var/run/meshd"));
        assert_eq!(c.interface, "mesh0");
        let p = config_path(&d);
        c.save(&p).unwrap();
        assert_eq!(Config::load(&p).unwrap(), c);
        assert_eq!(c.ca_pub().unwrap(), ca);
    }

    #[test]
    fn ipv6_is_on_unless_the_file_says_off() {
        let d = tmp();
        let p = config_path(&d);
        let mut c = Config::new("vps.example.com:51820", &[7u8; 32]);
        assert!(c.ipv6);
        // not written while on: versions before 1.0 refuse unknown keys
        c.save(&p).unwrap();
        assert!(!fs::read_to_string(&p).unwrap().contains("ipv6"));
        assert!(Config::load(&p).unwrap().ipv6);
        c.ipv6 = false;
        c.save(&p).unwrap();
        assert!(fs::read_to_string(&p).unwrap().contains("ipv6 = false"));
        assert!(!Config::load(&p).unwrap().ipv6);
    }

    #[test]
    fn pad_data_is_a_number_the_word_mtu_or_unset() {
        let d = tmp();
        let ca = [7u8; 32];
        let p = config_path(&d);
        let base = Config::new("vps.example.com:51820", &ca);
        assert_eq!(base.pad_data, None);
        // not set: not written either, so that the lighthouse's default
        // keeps applying after a save
        base.save(&p).unwrap();
        assert!(!fs::read_to_string(&p).unwrap().contains("pad_data"));
        for (text, want) in [
            ("pad_data = 0", PadData::Off),
            ("pad_data = 256", PadData::Bucket(256)),
            ("pad_data = 1472", PadData::Bucket(1472)),
            ("pad_data = \"mtu\"", PadData::Mtu),
        ] {
            let body = fs::read_to_string(&p)
                .unwrap()
                .replace("pad_data = 0\n", "");
            fs::write(&p, format!("{body}{text}\n")).unwrap();
            let c = Config::load(&p).unwrap();
            assert_eq!(c.pad_data, Some(want), "{text}");
            c.save(&p).unwrap();
            assert_eq!(Config::load(&p).unwrap(), c);
            base.save(&p).unwrap();
        }
        for bad in [
            "pad_data = 1",
            "pad_data = 1473",
            "pad_data = -1",
            "pad_data = \"auto\"",
            "pad_data = \"\"",
            "pad_data = 256.5",
            "pad_data = true",
        ] {
            base.save(&p).unwrap();
            let body = fs::read_to_string(&p).unwrap();
            fs::write(&p, format!("{body}{bad}\n")).unwrap();
            let e = Config::load(&p).unwrap_err().to_string();
            assert!(e.contains("pad_data"), "{bad}: {e}");
        }
    }

    #[test]
    fn the_last_lighthouse_address_is_remembered_for_the_same_setting_only() {
        let d = tmp();
        let a: std::net::SocketAddr = "203.0.113.1:51820".parse().unwrap();
        assert_eq!(load_last_lighthouse(&d, "lh.example:51820"), None);
        save_last_lighthouse(&d, "lh.example:51820", a);
        assert_eq!(load_last_lighthouse(&d, "lh.example:51820"), Some(a));
        assert_eq!(load_last_lighthouse(&d, "other.example:51820"), None);
        assert_eq!(
            fs::metadata(last_lighthouse_path(&d))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        let b: std::net::SocketAddr = "198.51.100.9:51820".parse().unwrap();
        save_last_lighthouse(&d, "lh.example:51820", b);
        assert_eq!(load_last_lighthouse(&d, "lh.example:51820"), Some(b));
        fs::write(
            last_lighthouse_path(&d),
            "lh.example:51820\nnot an address\n",
        )
        .unwrap();
        assert_eq!(load_last_lighthouse(&d, "lh.example:51820"), None);
    }

    #[test]
    fn interface_names_are_restricted() {
        for ok in ["mesh0", "a", "wg-1.x_y", "123456789012345"] {
            assert!(validate_interface(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-h",
            "--help",
            "-",
            "a b",
            "a/b",
            "a;b",
            "a\"b",
            "x\n",
            "ünï",
            "1234567890123456",
        ] {
            assert!(validate_interface(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn routing_settings_default_and_are_validated() {
        let ca = [7u8; 32];
        let c = Config::new("vps.example.com:51820", &ca);
        assert_eq!(
            (c.route_table, c.fwmark, c.refresh_secs, c.exit_strict),
            (51900, 51900, 30, false)
        );
        let mut bad = c.clone();
        bad.route_table = 254;
        assert!(bad.validate().is_err());
        bad.route_table = 0;
        assert!(bad.validate().is_err());
        let mut bad = c.clone();
        bad.fwmark = 0;
        assert!(bad.validate().is_err());
        assert_eq!(c.rule_priority, 31900);
        for p in [0, 1, 2, 32764, 40000] {
            let mut bad = c.clone();
            bad.rule_priority = p;
            assert!(bad.validate().is_err(), "{p}");
        }
        for p in [3, 100, 32763] {
            let mut ok = c.clone();
            ok.rule_priority = p;
            assert!(ok.validate().is_ok(), "{p}");
        }
        let mut bad = c.clone();
        bad.refresh_secs = 0;
        assert!(bad.validate().is_err());
        bad.refresh_secs = 3601;
        assert!(bad.validate().is_err());
        let mut ok = c;
        ok.route_table = 100;
        ok.fwmark = 0x1234;
        ok.refresh_secs = 2;
        ok.exit_strict = true;
        assert!(ok.validate().is_ok());
    }

    #[test]
    fn minimal_file_uses_defaults() {
        let d = tmp();
        let p = config_path(&d);
        let ca = STANDARD.encode([1u8; 32]);
        fs::write(&p, format!("lighthouse = \"h:1\"\nca_pubkey = \"{ca}\"\n")).unwrap();
        let c = Config::load(&p).unwrap();
        assert!(c.accept_routes && !c.relay_only && c.forward.is_none());
        fs::write(
            &p,
            format!("lighthouse = \"h:1\"\nca_pubkey = \"{ca}\"\nforward = false\nexit_node = \"c\"\nrelay_only = true\naccept_routes = false\nlisten_port = 4000\nruntime_dir = \"/tmp/x\"\n"),
        )
        .unwrap();
        let c = Config::load(&p).unwrap();
        assert_eq!(c.forward, Some(false));
        assert_eq!(c.exit_node.as_deref(), Some("c"));
        assert!(c.relay_only && !c.accept_routes);
        assert_eq!(c.listen_port, 4000);
        assert_eq!(c.interface, "mesh0");
        fs::write(
            &p,
            format!("lighthouse = \"h:1\"\nca_pubkey = \"{ca}\"\ninterface = \"vpn7\"\n"),
        )
        .unwrap();
        assert_eq!(Config::load(&p).unwrap().interface, "vpn7");
    }

    #[test]
    fn interface_names_are_checked() {
        for ok in ["mesh0", "a", "wg-1.x_y", "abcdefghijklmno"] {
            assert!(validate_interface(ok).is_ok(), "{ok}");
        }
        for bad in ["", "abcdefghijklmnop", "a b", "a/b", "a\"b", "é"] {
            assert!(validate_interface(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rejects_typos_and_bad_values() {
        let d = tmp();
        let p = config_path(&d);
        let ca = STANDARD.encode([1u8; 32]);
        let base = format!("lighthouse = \"h:1\"\nca_pubkey = \"{ca}\"\n");
        fs::write(&p, format!("{base}accept_route = false\n")).unwrap();
        assert!(Config::load(&p).is_err());
        fs::write(&p, format!("{base}exit_node = \"Bad Name\"\n")).unwrap();
        assert!(Config::load(&p).is_err());
        fs::write(
            &p,
            format!("lighthouse = \"nohost\"\nca_pubkey = \"{ca}\"\n"),
        )
        .unwrap();
        assert!(Config::load(&p).is_err());
        fs::write(&p, "lighthouse = \"h:1\"\nca_pubkey = \"AAAA\"\n").unwrap();
        assert!(Config::load(&p).is_err());
        assert!(Config::load(&d.join("missing.toml")).is_err());
    }

    #[test]
    fn node_key_is_private_and_not_overwritten() {
        let d = tmp();
        let kp = generate_static_keypair().unwrap();
        create_node_key(&d, &kp.private).unwrap();
        let mode = fs::metadata(key_path(&d)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(load_node_key(&d).unwrap(), kp.private);
        let other = generate_static_keypair().unwrap();
        let e = create_node_key(&d, &other.private).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(load_node_key(&d).unwrap(), kp.private);
        fs::set_permissions(key_path(&d), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_node_key(&d).is_err());
    }

    #[test]
    fn derives_the_public_key() {
        let kp = generate_static_keypair().unwrap();
        assert_eq!(public_from_private(&kp.private).unwrap(), kp.public);
    }

    #[test]
    fn the_daemons_save_never_lowers_the_epoch_on_disk() {
        let d = tmp();
        write_secrets(&d, &SecretSet::from_parts(5, [5u8; 32], None).unwrap()).unwrap();
        let lower = SecretSet::from_parts(2, [2u8; 32], None).unwrap();
        match save_secrets_guarded(&d, &lower).unwrap() {
            Saved::Newer(disk) => assert_eq!(disk.epoch(), 5),
            other => panic!("{other:?}"),
        }
        assert_eq!(load_secrets(&d).unwrap().epoch(), 5);
        assert_eq!(load_secrets(&d).unwrap().current(), &[5u8; 32]);
        // the same epoch and a higher one are written
        let same = SecretSet::from_parts(5, [6u8; 32], None).unwrap();
        assert_eq!(save_secrets_guarded(&d, &same).unwrap(), Saved::Written);
        let higher = SecretSet::from_parts(6, [7u8; 32], None).unwrap();
        assert_eq!(save_secrets_guarded(&d, &higher).unwrap(), Saved::Written);
        assert_eq!(load_secrets(&d).unwrap().epoch(), 6);
        // and an empty directory takes the first one
        let e = tmp();
        assert_eq!(save_secrets_guarded(&e, &lower).unwrap(), Saved::Written);
    }

    #[test]
    fn the_node_lock_serialises_writers() {
        let d = tmp();
        write_secrets(&d, &SecretSet::from_parts(1, [1u8; 32], None).unwrap()).unwrap();
        let held = lock_node(&d).unwrap();
        let d2 = d.clone();
        let t = std::thread::spawn(move || {
            let set = SecretSet::from_parts(2, [2u8; 32], None).unwrap();
            save_secrets_guarded(&d2, &set).unwrap()
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!t.is_finished(), "the save did not wait for the lock");
        assert_eq!(load_secrets(&d).unwrap().epoch(), 1);
        drop(held);
        assert_eq!(t.join().unwrap(), Saved::Written);
        assert_eq!(load_secrets(&d).unwrap().epoch(), 2);
    }

    #[test]
    fn the_device_setting_is_optional_and_checked() {
        let base = "lighthouse = \"h:1\"\nca_pubkey = \"x\"\n";
        let parse = |extra: &str| toml::from_str::<Config>(&format!("{base}{extra}"));
        assert_eq!(parse("").unwrap().device, DeviceMode::Auto);
        for (text, mode) in [
            ("auto", DeviceMode::Auto),
            ("tun", DeviceMode::Tun),
            ("veth", DeviceMode::Veth),
        ] {
            assert_eq!(parse(&format!("device = \"{text}\"")).unwrap().device, mode);
        }
        assert!(parse("device = \"tap\"").is_err());
        // an existing config stays as it was when it is written again
        let c = parse("").unwrap();
        assert!(!toml::to_string(&c).unwrap().contains("device"));
    }

    #[test]
    fn stealth_is_off_by_default_and_checked() {
        let mut c = Config::new("h:1", &[0; 32]);
        assert_eq!(c.stealth_settings(), None);
        assert!(!toml::to_string(&c).unwrap().contains("stealth"));
        c.stealth = true;
        c.validate().unwrap();
        assert_eq!(c.stealth_settings(), Some(Default::default()));
        c.stealth_ladder = Some(vec![2, 4]);
        c.stealth_min_gap = Some(1);
        c.stealth_quiet_after = Some(3);
        c.validate().unwrap();
        let s = c.stealth_settings().unwrap();
        assert_eq!(s.ladder.len(), 2);
        assert_eq!(s.min_gap.as_secs(), 1);
        for ladder in [
            vec![],
            vec![4, 4],
            vec![9, 4],
            vec![0],
            vec![7201],
            vec![1; 13],
        ] {
            c.stealth_ladder = Some(ladder);
            assert!(c.validate().is_err(), "{:?}", c.stealth_ladder);
        }
        c.stealth_ladder = None;
        c.transport = TransportMode::Udp;
        let e = c.validate().unwrap_err().to_string();
        assert!(e.contains("stealth") && e.contains("udp"), "{e}");
    }
}
