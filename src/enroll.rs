//! Node side of enrollment (`meshd join`): request a certificate from the
//! lighthouse and wait for the operator to approve it.

use std::fs;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::ca::parse_join_string;
use crate::cert::{now_unix, validate_name, verification_code, Cert, Kind};
use crate::config::{self, Config};
use crate::error::{Error, Result};
use crate::jitter::{Jitter, DEFAULT_FRACTION};
use crate::obfs::{Obfs, PacketKind, PadPolicy};
use crate::secrets::{self, SecretSet};
use crate::session::generate_static_keypair;
use crate::wire::Packet;

/// How often the request is repeated.
pub const DEFAULT_POLL: Duration = Duration::from_secs(3);
/// After this long without any valid reply, `join` says what to check.
pub const NO_REPLY_HINT_AFTER: Duration = Duration::from_secs(15);
/// ...and repeats it this often while there is still none.
pub const NO_REPLY_HINT_EVERY: Duration = Duration::from_secs(120);
/// The hint text, shared by `join` and `up`.
pub const NO_REPLY_HINT: &str = "no reply from the lighthouse: check the address/port and firewall, that this machine's clock is within two minutes of the lighthouse's, that the join string is current, and that the lighthouse runs the same meshd release as this machine. If the mesh secret was rotated while this machine was offline for longer than the grace period, nothing it sends can be heard: get the current join string from `meshd lighthouse join-string` on the lighthouse and run `meshd rekey` (no new enrollment is needed)";
/// How long `join` waits for approval before giving up.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Clone)]
pub struct JoinOpts {
    /// `meshd://host:port/<CA key>/<mesh secret>`; a secret, see DESIGN.md.
    pub join_string: String,
    pub name: String,
    /// Node directory (`node.key`, `node.cert`, `config.toml` go here).
    pub dir: PathBuf,
    pub poll_interval: Duration,
    pub timeout: Duration,
    /// How long without a valid reply before [`JoinEvent::NoReply`].
    pub hint_after: Duration,
}

impl std::fmt::Debug for JoinOpts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinOpts")
            .field("join_string", &"<redacted>")
            .field("name", &self.name)
            .field("dir", &self.dir)
            .field("poll_interval", &self.poll_interval)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl JoinOpts {
    pub fn new(join_string: &str, name: &str, dir: PathBuf) -> Self {
        JoinOpts {
            join_string: join_string.to_owned(),
            name: name.to_owned(),
            dir,
            poll_interval: DEFAULT_POLL,
            timeout: DEFAULT_TIMEOUT,
            hint_after: NO_REPLY_HINT_AFTER,
        }
    }
}

/// Progress reports from [`join`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JoinEvent {
    /// The verification code of our key; compare it with `meshd pending` on
    /// the lighthouse before approving.
    Code(String),
    /// The lighthouse has the request and waits for the operator.
    Pending,
    /// Nothing valid has come back for a while ([`NO_REPLY_HINT`]); repeated
    /// every [`NO_REPLY_HINT_EVERY`] while that stays so.
    NoReply,
}

/// Read the join string from a file, which must not be readable by group or
/// others (it holds the mesh secret).
pub fn read_join_string_file(path: &std::path::Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .map_err(|e| Error::state(format!("cannot read {}: {e}", path.display())))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(Error::state(format!(
            "{} is readable by other users (mode {:03o}); it holds the mesh secret: run \
             `chmod 600 {}`",
            path.display(),
            mode & 0o777,
            path.display()
        )));
    }
    let text = fs::read_to_string(path)
        .map_err(|e| Error::state(format!("cannot read {}: {e}", path.display())))?;
    Ok(text.trim().to_owned())
}

/// Read the join string from standard input.
pub fn read_join_string_stdin() -> Result<String> {
    let mut text = String::new();
    io::Read::read_to_string(&mut io::stdin().lock(), &mut text)?;
    Ok(text.trim().to_owned())
}

fn resolve_v4(endpoint: &str) -> Result<SocketAddr> {
    endpoint
        .to_socket_addrs()
        .map_err(|e| Error::state(format!("cannot resolve {endpoint}: {e}")))?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| Error::state(format!("{endpoint} has no IPv4 address")))
}

/// Check an issued certificate against everything we know before trusting it.
fn check_issued(bytes: &[u8], ca_pub: &[u8; 32], pubkey: &[u8; 32], name: &str) -> Result<Cert> {
    let cert = Cert::decode(bytes)
        .map_err(|e| Error::state(format!("lighthouse sent an unreadable certificate: {e}")))?;
    cert.verify(ca_pub, now_unix(), None).map_err(|e| {
        Error::state(format!(
            "the certificate from the lighthouse is not valid for the CA key in the join \
             string ({e}); is the join string for this mesh?"
        ))
    })?;
    if cert.kind != Kind::Node {
        return Err(Error::state("lighthouse issued a non-node certificate"));
    }
    if &cert.pubkey != pubkey {
        return Err(Error::state(
            "the certificate was issued for a different key than ours",
        ));
    }
    if cert.name != name {
        return Err(Error::state(format!(
            "the certificate is for {:?}, not {name:?}",
            cert.name
        )));
    }
    Ok(cert)
}

/// Polls in a row that must answer "name taken" before `join` gives up.
const TAKEN_POLLS: u32 = 3;

/// Enroll this machine.
///
/// The static key is created first (an existing `node.key` is reused, so a
/// re-join keeps the key), then the request is repeated every
/// `poll_interval` until the lighthouse answers with a certificate, the name
/// turns out to be taken by another key, or `timeout` passes. The certificate
/// is written only after it verified against the CA key from the join string,
/// is bound to our key and carries our name.
pub fn join(opts: &JoinOpts, mut progress: impl FnMut(JoinEvent)) -> Result<Cert> {
    validate_name(&opts.name)?;
    let info = parse_join_string(&opts.join_string)?;
    let plan = plan_secrets(&opts.dir, &info)?;
    let obfs = Obfs::new(&info.secret);
    let mut jitter = Jitter::new(DEFAULT_FRACTION, None);

    let mut dirb = fs::DirBuilder::new();
    dirb.recursive(true).mode(0o700);
    dirb.create(&opts.dir)?;

    // The key comes first so that nothing is ever sent for a key we have not
    // safely stored.
    let kp = generate_static_keypair()?;
    let private = match config::create_node_key(&opts.dir, &kp.private) {
        Ok(()) => kp.private,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => config::load_node_key(&opts.dir)?,
        Err(e) => return Err(e.into()),
    };
    let public = config::public_from_private(&private)?;

    let lighthouse = resolve_v4(&info.endpoint)?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.connect(lighthouse)?; // the kernel then drops datagrams from anyone else
    let request = Packet::EnrollRequest {
        pubkey: public,
        name: opts.name.clone(),
    }
    .encode()?;

    progress(JoinEvent::Code(verification_code(&opts.name, &public)));

    let started = Instant::now();
    let deadline = started + opts.timeout;
    let mut heard = false;
    let mut last_hint: Option<Instant> = None;
    let mut announced_pending = false;
    // An unauthenticated "name taken" must not end the join on one packet:
    // whoever can spoof the lighthouse's address could. It takes this many
    // polls in a row (a real lighthouse repeats it every poll).
    let mut taken_streak = 0u32;
    let mut buf = vec![0u8; 2048];
    while Instant::now() < deadline {
        // sealed afresh every time: new nonce, timestamp and padding
        let datagram = obfs
            .seal(
                PacketKind::Handshake,
                &request,
                PadPolicy::Auto { pad_data: 0 },
            )
            .ok_or_else(|| Error::state("enrollment request too large to send"))?;
        match sock.send(&datagram) {
            Ok(_) => {}
            // an ICMP "port unreachable" from the previous round: the
            // lighthouse is not up yet, keep trying until the deadline
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
                ) => {}
            Err(e) => return Err(e.into()),
        }
        let round_end = (Instant::now() + jitter.apply(opts.poll_interval)).min(deadline);
        let (mut taken_this_poll, mut pending_this_poll) = (false, false);
        loop {
            let now = Instant::now();
            if now >= round_end {
                break;
            }
            sock.set_read_timeout(Some((round_end - now).max(Duration::from_millis(1))))?;
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e) => match e.kind() {
                    io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted => continue,
                    // The lighthouse is not up (yet); keep trying until the
                    // deadline instead of failing the whole join.
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => {
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }
                    _ => return Err(e.into()),
                },
            };
            // Anything that is not from a holder of the mesh secret (an
            // attacker's reply, noise) is dropped here, unread.
            let Ok(opened) = obfs.open_at(&buf[..n], now_unix()) else {
                continue;
            };
            heard = true;
            match Packet::decode(&opened.packet) {
                Ok(Packet::EnrollPending) => {
                    pending_this_poll = true;
                    if !announced_pending {
                        announced_pending = true;
                        progress(JoinEvent::Pending);
                    }
                }
                Ok(Packet::EnrollTaken) => taken_this_poll = true,
                Ok(Packet::EnrollIssued { cert }) => {
                    let cert = check_issued(&cert, &info.ca_pub, &public, &opts.name)?;
                    save(opts, &info, &cert, plan)?;
                    return Ok(cert);
                }
                _ => {}
            }
        }
        let now = Instant::now();
        if !heard
            && now.saturating_duration_since(started) >= opts.hint_after
            && last_hint.is_none_or(|t| now.saturating_duration_since(t) >= NO_REPLY_HINT_EVERY)
        {
            last_hint = Some(now);
            progress(JoinEvent::NoReply);
        }
        if taken_this_poll && !pending_this_poll {
            taken_streak += 1;
            if taken_streak >= TAKEN_POLLS {
                return Err(Error::state(format!(
                    "the name {:?} is already taken by another machine; choose a different \
                     --name, or have the operator `meshd deny` the old request",
                    opts.name
                )));
            }
        } else {
            taken_streak = 0;
        }
    }
    Err(Error::state(format!(
        "gave up after {}s without approval; ask the operator to run `meshd approve {}`",
        opts.timeout.as_secs(),
        opts.name
    )))
}

/// What `join` does with the mesh secrets of the node directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecretPlan {
    /// A new mesh, or a first join: write the join string's secret.
    Fresh,
    /// Already enrolled in this mesh with this very secret (a renewal):
    /// leave the secrets file alone, a previous secret in it included.
    Keep,
}

/// Is `dir` already enrolled in the mesh of `info` (the same CA key), and
/// if so does the join string agree with the secret it holds? A node that
/// has a newer secret than the string, or the string a newer one than the
/// node, must not go through enrollment: with a newer string the right
/// command is `meshd rekey`, which keeps the key and the certificate.
fn plan_secrets(dir: &std::path::Path, info: &crate::ca::JoinInfo) -> Result<SecretPlan> {
    let Ok(cfg) = Config::load(&config::config_path(dir)) else {
        return Ok(SecretPlan::Fresh);
    };
    if cfg.ca_pub().ok().as_ref() != Some(&info.ca_pub) || !secrets::exists(dir) {
        return Ok(SecretPlan::Fresh);
    }
    let have = config::load_secrets(dir)?;
    match info.epoch.cmp(&have.epoch()) {
        std::cmp::Ordering::Greater => Err(Error::state(format!(
            "{} is already enrolled in this mesh (its key and certificate are fine), and this \
             join string carries a newer mesh secret (epoch {}; this machine has epoch {}): the \
             mesh secret was rotated. Install it with `meshd rekey` (give it the same join \
             string), which keeps the key and certificate and needs no approval. Use `join` \
             only to get a new certificate, after that",
            dir.display(),
            info.epoch,
            have.epoch()
        ))),
        std::cmp::Ordering::Less => Err(Error::state(format!(
            "this join string is for mesh secret epoch {}, older than the epoch {} this machine \
             already has: it is out of date. Get the current one with `meshd lighthouse \
             join-string` on the lighthouse",
            info.epoch,
            have.epoch()
        ))),
        std::cmp::Ordering::Equal => {
            if have.current() == &info.secret {
                Ok(SecretPlan::Keep)
            } else {
                Err(Error::state(format!(
                    "this join string and this machine both say mesh secret epoch {}, but the \
                     secrets differ: the join string is not from this mesh's lighthouse",
                    have.epoch()
                )))
            }
        }
    }
}

/// Write the secrets, `node.cert` and `config.toml`. An existing
/// configuration keeps its settings; only the lighthouse and CA key are
/// replaced.
fn save(opts: &JoinOpts, info: &crate::ca::JoinInfo, cert: &Cert, plan: SecretPlan) -> Result<()> {
    let (endpoint, ca_pub) = (info.endpoint.as_str(), &info.ca_pub);
    let cfg_path = config::config_path(&opts.dir);
    let cfg = match fs::read_to_string(&cfg_path) {
        Ok(_) => {
            let mut c = Config::load(&cfg_path)?;
            c.lighthouse = endpoint.to_owned();
            c.ca_pubkey = Config::new(endpoint, ca_pub).ca_pubkey;
            c
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Config::new(endpoint, ca_pub),
        Err(e) => return Err(e.into()),
    };
    // secrets first, config last: a half-finished join leaves no config that
    // names a lighthouse the node cannot talk to
    if plan == SecretPlan::Fresh {
        config::write_secrets(
            &opts.dir,
            &SecretSet::from_parts(info.epoch, info.secret, None)?,
        )?;
    }
    config::write_node_cert(&opts.dir, cert)?;
    cfg.save(&cfg_path)
}

/// What [`rekey`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RekeyOutcome {
    /// The new secret is installed (a running `meshd up` picks it up within
    /// a few seconds).
    Installed { from_epoch: u32, to_epoch: u32 },
    /// This machine already has exactly this secret.
    AlreadyCurrent { epoch: u32 },
}

/// Install the mesh secret of a fresh join string on a machine that is
/// already enrolled, **without touching its key, certificate or settings**:
/// the way back for a node that was offline for the whole grace period of a
/// rotation and so can no longer be heard. The join string must be for the
/// CA this machine is configured with; one for another mesh is refused (use
/// `join` for that), as is one that is not newer than the secret already
/// here. Returns the outcome and a note if the join string names another
/// lighthouse address than `config.toml`.
pub fn rekey(dir: &std::path::Path, join_string: &str) -> Result<(RekeyOutcome, Option<String>)> {
    let info = parse_join_string(join_string)?;
    let cfg_path = config::config_path(dir);
    let cfg = Config::load(&cfg_path).map_err(|e| match e {
        Error::Io(ref io) if io.kind() == io::ErrorKind::NotFound => Error::state(format!(
            "{} is not enrolled (no config.toml): `meshd rekey` replaces the mesh secret of a \
             machine that has joined; use `meshd join` for a new machine",
            dir.display()
        )),
        other => other,
    })?;
    if cfg.ca_pub()? != info.ca_pub {
        return Err(Error::state(
            "this join string is for another mesh: its CA key is not the one this machine is \
             enrolled with. Nothing was changed. `meshd rekey` only installs a new secret for \
             the mesh this machine is already in; to join a different mesh use `meshd join`",
        ));
    }
    let note = (cfg.lighthouse != info.endpoint).then(|| {
        format!(
            "the join string names the lighthouse {} but config.toml says {}; config.toml is \
             unchanged (edit its `lighthouse` line if the lighthouse moved)",
            info.endpoint, cfg.lighthouse
        )
    });
    let have = config::load_secrets(dir)?;
    if info.epoch == have.epoch() && &info.secret == have.current() {
        return Ok((
            RekeyOutcome::AlreadyCurrent {
                epoch: have.epoch(),
            },
            note,
        ));
    }
    let next = have.rekeyed(info.epoch, info.secret).map_err(|e| {
        if info.epoch == have.epoch() {
            Error::state(format!(
                "this join string and this machine both say mesh secret epoch {}, but the \
                 secrets differ: it is not from this mesh's lighthouse. Nothing was changed",
                have.epoch()
            ))
        } else {
            e
        }
    })?;
    config::write_secrets(dir, &next)?;
    Ok((
        RekeyOutcome::Installed {
            from_epoch: have.epoch(),
            to_epoch: next.epoch(),
        },
        note,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn a_join_string_file_must_be_private() {
        let d = std::env::temp_dir().join(format!("meshd-js-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        let f = d.join("join");
        fs::write(&f, "meshd://x:1/a/b\n").unwrap();
        for bad in [0o644, 0o640, 0o604, 0o660] {
            fs::set_permissions(&f, fs::Permissions::from_mode(bad)).unwrap();
            let e = read_join_string_file(&f).unwrap_err().to_string();
            assert!(e.contains("chmod 600"), "{bad:o}: {e}");
        }
        for good in [0o600, 0o400] {
            fs::set_permissions(&f, fs::Permissions::from_mode(good)).unwrap();
            assert_eq!(read_join_string_file(&f).unwrap(), "meshd://x:1/a/b");
        }
        assert!(read_join_string_file(&d.join("missing")).is_err());
        fs::remove_dir_all(&d).unwrap();
    }
}
