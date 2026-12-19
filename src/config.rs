//! Node configuration and the files in a node directory.
//!
//! ```text
//! <dir>/node.key     base64 X25519 private key, mode 0600
//! <dir>/node.cert    certificate issued by the CA
//! <dir>/config.toml  settings below
//! <dir>/crl          newest revocation list seen (written by the daemon)
//! ```

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use snow::params::NoiseParams;
use snow::Builder;

use crate::ca::{key_text, read_private_key32};
use crate::cert::{validate_name, Cert};
use crate::error::{Error, Result};
use crate::fsutil::{atomic_write, MODE_PRIVATE, MODE_PUBLIC};

pub const DEFAULT_NODE_DIR: &str = "/etc/meshd";
pub const DEFAULT_RUNTIME_DIR: &str = "/var/run/meshd";
pub const DEFAULT_INTERFACE: &str = "mesh0";

fn default_true() -> bool {
    true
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

fn default_route_table() -> u32 {
    DEFAULT_ROUTE_TABLE
}

fn default_fwmark() -> u32 {
    DEFAULT_FWMARK
}

fn default_refresh_secs() -> u64 {
    DEFAULT_REFRESH_SECS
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
    /// Name of the TUN interface on Linux. Ignored on macOS, where the
    /// kernel names the interface `utunN`.
    #[serde(default = "default_interface")]
    pub interface: String,
    /// Linux: routing table for the routes meshd installs for destinations
    /// outside the mesh (see DESIGN.md, "Routing"). Ignored on macOS.
    #[serde(default = "default_route_table")]
    pub route_table: u32,
    /// Linux: `SO_MARK` of meshd's own UDP socket; packets with this mark
    /// never use `route_table`. Ignored on macOS.
    #[serde(default = "default_fwmark")]
    pub fwmark: u32,
    /// Seconds between refreshes (interface addresses, default gateway,
    /// re-assertion of rules and routes).
    #[serde(default = "default_refresh_secs")]
    pub refresh_secs: u64,
    /// With an `exit_node` configured but unavailable, block IPv4 traffic
    /// that would use it instead of letting it go out directly (Linux only).
    #[serde(default)]
    pub exit_strict: bool,
}

impl Config {
    /// A configuration with every optional setting at its default.
    pub fn new(lighthouse: &str, ca_pub: &[u8; 32]) -> Config {
        Config {
            lighthouse: lighthouse.to_owned(),
            ca_pubkey: STANDARD.encode(ca_pub),
            listen_port: 0,
            relay_only: false,
            accept_routes: true,
            exit_node: None,
            forward: None,
            runtime_dir: default_runtime_dir(),
            interface: default_interface(),
            route_table: DEFAULT_ROUTE_TABLE,
            fwmark: DEFAULT_FWMARK,
            refresh_secs: DEFAULT_REFRESH_SECS,
            exit_strict: false,
        }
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
        self.ca_pub()?;
        validate_interface(&self.interface)?;
        // 0 is unspec; 253 to 255 are the kernel's default, main and local
        if self.route_table == 0 || (253..=255).contains(&self.route_table) {
            return Err(Error::state(format!(
                "config: route_table {} is reserved; pick another table id",
                self.route_table
            )));
        }
        if self.fwmark == 0 {
            return Err(Error::state("config: fwmark must not be 0"));
        }
        if !(1..=3600).contains(&self.refresh_secs) {
            return Err(Error::state("config: refresh_secs must be 1 to 3600"));
        }
        if let Some(n) = &self.exit_node {
            validate_name(n).map_err(|e| Error::state(format!("config: exit_node: {e}")))?;
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Config> {
        let text = fs::read_to_string(path).map_err(|e| io_ctx(path, e))?;
        let cfg: Config =
            toml::from_str(&text).map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
        cfg.validate()
            .map_err(|e| Error::state(format!("{}: {e}", path.display())))?;
        Ok(cfg)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string(self).map_err(|e| Error::state(e.to_string()))?;
        atomic_write(path, text.as_bytes(), MODE_PUBLIC).map_err(|e| io_ctx(path, e))
    }
}

fn io_ctx(path: &Path, e: io::Error) -> Error {
    Error::Io(io::Error::new(e.kind(), format!("{}: {e}", path.display())))
}

pub fn key_path(dir: &Path) -> PathBuf {
    dir.join("node.key")
}

pub fn cert_path(dir: &Path) -> PathBuf {
    dir.join("node.cert")
}

pub fn config_path(dir: &Path) -> PathBuf {
    dir.join("config.toml")
}

pub fn crl_path(dir: &Path) -> PathBuf {
    dir.join("crl")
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
}

pub fn load_node(dir: &Path) -> Result<NodeFiles> {
    Ok(NodeFiles {
        config: Config::load(&config_path(dir))?,
        cert: load_node_cert(dir)?,
        key: load_node_key(dir)?,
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
}
