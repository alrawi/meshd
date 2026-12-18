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
use crate::session::generate_static_keypair;
use crate::wire::Packet;

/// How often the request is repeated.
pub const DEFAULT_POLL: Duration = Duration::from_secs(3);
/// How long `join` waits for approval before giving up.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug)]
pub struct JoinOpts {
    pub join_string: String,
    pub name: String,
    /// Node directory (`node.key`, `node.cert`, `config.toml` go here).
    pub dir: PathBuf,
    pub poll_interval: Duration,
    pub timeout: Duration,
}

impl JoinOpts {
    pub fn new(join_string: &str, name: &str, dir: PathBuf) -> Self {
        JoinOpts {
            join_string: join_string.to_owned(),
            name: name.to_owned(),
            dir,
            poll_interval: DEFAULT_POLL,
            timeout: DEFAULT_TIMEOUT,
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

    let deadline = Instant::now() + opts.timeout;
    let mut announced_pending = false;
    // An unauthenticated "name taken" must not end the join on one packet:
    // whoever can spoof the lighthouse's address could. It takes this many
    // polls in a row (a real lighthouse repeats it every poll).
    let mut taken_streak = 0u32;
    let mut buf = vec![0u8; 2048];
    while Instant::now() < deadline {
        match sock.send(&request) {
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
        let round_end = (Instant::now() + opts.poll_interval).min(deadline);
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
            match Packet::decode(&buf[..n]) {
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
                    save(opts, &info.endpoint, &info.ca_pub, &cert)?;
                    return Ok(cert);
                }
                _ => {}
            }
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

/// Write `node.cert` and `config.toml`. An existing configuration keeps its
/// settings; only the lighthouse and CA key are replaced.
fn save(opts: &JoinOpts, endpoint: &str, ca_pub: &[u8; 32], cert: &Cert) -> Result<()> {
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
    config::write_node_cert(&opts.dir, cert)?;
    cfg.save(&cfg_path)
}
