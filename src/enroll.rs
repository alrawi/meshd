//! Node side of enrollment (`meshd join`): request a certificate from the
//! lighthouse and wait for the operator to approve it.

use std::fs;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::ca::parse_join_string;
use crate::cert::{now_unix, verification_code, Cert, Kind};
use crate::config::{self, Config};
use crate::error::{Error, Result};
use crate::jitter::{Jitter, DEFAULT_FRACTION};
use crate::obfs::{now_ts, Addressee, Obfs, PacketKind, PadPolicy};
use crate::secrets::{self, SecretSet};
use crate::session::generate_static_keypair;
use crate::tcp_client::WebRoute;
use crate::tcp_client::{ClientEvent, ClientTiming, TcpClient};
use crate::transport::{AutoTiming, Transport, TransportCtl, TransportMode};
use crate::web::WebAddr;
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
    /// UDP, TCP, or UDP first and TCP as well when UDP stays silent (the
    /// default). `None`: take the join string's word for it, which is `auto`.
    pub transport: Option<TransportMode>,
    /// `auto`: with no reply over UDP for this long, connect over TCP too.
    pub tcp_fallback_after: Duration,
    /// Timers of the TCP connection.
    pub tcp_timing: ClientTiming,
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
            transport: None,
            tcp_fallback_after: Duration::from_secs(10),
            tcp_timing: ClientTiming::default(),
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

/// The lighthouse's TCP endpoint for a join string: its `?tcp=` part (a
/// port, or `host:port`), else port 443 on the host of the lighthouse.
pub(crate) fn tcp_endpoint_of(info: &crate::ca::JoinInfo) -> String {
    let host = info
        .endpoint
        .rsplit_once(':')
        .map_or(info.endpoint.as_str(), |(h, _)| h);
    match &info.tcp {
        Some(t) if t.bytes().all(|b| b.is_ascii_digit()) => format!("{host}:{t}"),
        Some(t) => t.clone(),
        None => format!("{host}:{}", config::DEFAULT_TCP_PORT),
    }
}

/// Where to reach the lighthouse (UDP, or the TCP fallback): its IPv4
/// address, else (it has none, or there is no way there over IPv4) its IPv6
/// one.
fn resolve_address(endpoint: &str) -> Result<SocketAddr> {
    crate::node::resolve(endpoint)
        .or_else(|| endpoint.to_socket_addrs().ok()?.next())
        .ok_or_else(|| Error::state(format!("cannot resolve {endpoint}")))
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
    crate::ca::check_enroll_name(&opts.name)?;
    let info = parse_join_string(&opts.join_string)?;
    // refuse early what `save` would refuse at the end
    plan_secrets(&opts.dir, &info)?;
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

    let lighthouse = resolve_address(&info.endpoint)?;
    let sock = UdpSocket::bind(match lighthouse {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    })?;
    sock.connect(lighthouse)?; // the kernel then drops datagrams from anyone else
    let mode = opts.transport.unwrap_or_default();
    let mut ctl = TransportCtl::new(
        mode,
        AutoTiming {
            fallback_after: opts.tcp_fallback_after,
            ..AutoTiming::default()
        },
        Instant::now(),
    );
    let obfs = Arc::new(obfs);
    // the TCP connection, made when the transport asks for it; what it
    // delivers comes through a channel and is handled with the UDP replies
    let (tcp_tx, tcp_rx) = channel::<ClientEvent>();
    // the way by HTTPS, until the lighthouse has answered through it
    let mut untried: Option<(SocketAddr, WebRoute)> = None;
    // whether the connection that is up is that way
    let mut by_https = false;
    let tcp = if mode == TransportMode::Udp {
        None
    } else {
        // the HTTPS fallback, when the string has one, is on the lighthouse's
        // own address; the plain stream, if the string has one elsewhere, is
        // what is left when it does not work from here
        let web = info.web.as_deref().map(WebAddr::parse).transpose()?;
        let target = match &web {
            Some(w) => Ok(SocketAddr::new(lighthouse.ip(), w.port)),
            None => resolve_address(&crate::enroll::tcp_endpoint_of(&info)),
        };
        let key_obfs = obfs.clone();
        let tx = Mutex::new(tcp_tx);
        let c = TcpClient::start(
            opts.tcp_timing.clone(),
            move || Some(key_obfs.newest_stream_key()),
            move |ev| {
                let _ = tx.lock().unwrap_or_else(PoisonError::into_inner).send(ev);
            },
        )?;
        let web = web.map(|addr| WebRoute {
            proven: false,
            plain: resolve_address(&crate::enroll::tcp_endpoint_of(&info))
                .ok()
                .filter(|a| info.tcp.is_some() && a.port() != addr.port),
            addr,
        });
        let cover_obfs = obfs.clone();
        c.set_cover(move || cover_obfs.cover_datagram());
        match target {
            Ok(a) => {
                // the lighthouse's other address, if it has one
                if let (SocketAddr::V4(v4), Ok(all)) = (a, info.endpoint.to_socket_addrs()) {
                    let v6 = all.into_iter().find_map(|x| match x {
                        SocketAddr::V6(v6) => Some(*v6.ip()),
                        SocketAddr::V4(_) => None,
                    });
                    c.set_other(v6.map(|v6| (*v4.ip(), v6)));
                }
                untried = web.clone().map(|w| (a, w));
                c.set_route(Some(a), web);
            }
            // a name that does not resolve is the same as a lighthouse that
            // does not answer: UDP carries on, and the error is the hint
            Err(e) if mode == TransportMode::Tcp => return Err(e),
            Err(_) => {}
        }
        Some(c)
    };
    let udp_ok = mode != TransportMode::Tcp;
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
    // why the last certificate that came was not taken
    let mut bad_cert: Option<Error> = None;
    let mut buf = vec![0u8; 2048];
    // sealed afresh every time: new nonce, timestamp and padding
    let seal_request = || {
        obfs.seal_out(
            None,
            PacketKind::Handshake,
            &request,
            PadPolicy::Auto { pad_data: 0 },
            now_ts(),
            Some(Addressee::Lighthouse),
        )
        .ok_or_else(|| Error::state("enrollment request too large to send"))
    };
    while Instant::now() < deadline {
        ctl.tick(Instant::now(), heard);
        if let Some(c) = &tcp {
            c.set_wanted(ctl.tcp_wanted());
        }
        let route = ctl.route();
        if route.udp && udp_ok {
            match sock.send(&seal_request()?) {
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
        }
        if let (Some(c), true) = (&tcp, route.tcp) {
            c.send(seal_request()?, false);
        }
        let round_end = (Instant::now() + jitter.apply(opts.poll_interval)).min(deadline);
        let (mut taken_this_poll, mut pending_this_poll) = (false, false);
        loop {
            let now = Instant::now();
            if now >= round_end {
                break;
            }
            // with a TCP connection in play, wait in short slices so that
            // what it delivers is not left for a whole round
            let slice = if tcp.is_some() {
                Duration::from_millis(50)
            } else {
                round_end - now
            };
            sock.set_read_timeout(Some(slice.max(Duration::from_millis(1))))?;
            let mut incoming: Vec<(Transport, Vec<u8>)> = Vec::new();
            match sock.recv(&mut buf) {
                Ok(n) => incoming.push((Transport::Udp, buf[..n].to_vec())),
                Err(e) => match e.kind() {
                    io::ErrorKind::WouldBlock
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::Interrupted => {}
                    // The lighthouse is not up (yet); keep trying until the
                    // deadline instead of failing the whole join.
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    _ => return Err(e.into()),
                },
            }
            while let Ok(ev) = tcp_rx.try_recv() {
                match ev {
                    // the request is the first frame of the stream
                    ClientEvent::Up(web) => {
                        by_https = web.is_some();
                        if let Some(c) = &tcp {
                            c.send(seal_request()?, false);
                        }
                    }
                    ClientEvent::Down => {}
                    ClientEvent::Datagram(d) => {
                        // an authenticated answer through the website: it
                        // works from here, and is not left for the plain
                        // stream
                        if by_https && obfs.open_at(&d, now_unix()).is_ok() {
                            if let (Some(c), Some((a, mut w))) = (&tcp, untried.take()) {
                                w.proven = true;
                                c.set_route(Some(a), Some(w));
                            }
                        }
                        incoming.push((Transport::Tcp, d));
                    }
                }
            }
            for (via, datagram) in incoming {
                // Anything that is not from a holder of the mesh secret (an
                // attacker's reply, noise) is dropped here, unread.
                let Ok(opened) = obfs.open_at(&datagram, now_unix()) else {
                    continue;
                };
                heard = true;
                ctl.heard(via, Instant::now(), 1.0);
                match Packet::decode(&opened.packet) {
                    Ok(Packet::EnrollPending) => {
                        pending_this_poll = true;
                        // (then what came before was not the lighthouse's)
                        bad_cert = None;
                        if !announced_pending {
                            announced_pending = true;
                            progress(JoinEvent::Pending);
                        }
                    }
                    Ok(Packet::EnrollTaken) => taken_this_poll = true,
                    // one that does not check out does not end the join:
                    // whoever can spoof the lighthouse's address could, with
                    // one packet. The real one comes with the next poll.
                    Ok(Packet::EnrollIssued { cert }) => {
                        match check_issued(&cert, &info.ca_pub, &public, &opts.name) {
                            Ok(cert) => {
                                save(opts, &info, &cert)?;
                                return Ok(cert);
                            }
                            Err(e) => bad_cert = Some(e),
                        }
                    }
                    _ => {}
                }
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
    Err(bad_cert.unwrap_or_else(|| {
        Error::state(format!(
            "gave up after {}s without approval; ask the operator to run `meshd approve {}`",
            opts.timeout.as_secs(),
            opts.name
        ))
    }))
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
    let have = config::load_secrets_any(dir)?;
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
/// replaced. Under the node lock, which the daemon's secret persistence and
/// `rekey` also take, and the plan for the secrets is made again under it: a
/// daemon that learned a newer secret while we waited for approval must not
/// be overwritten with the older one of the join string.
fn save(opts: &JoinOpts, info: &crate::ca::JoinInfo, cert: &Cert) -> Result<()> {
    let _lock = config::lock_node(&opts.dir)?;
    secrets::migrate(&opts.dir)?;
    let plan = plan_secrets(&opts.dir, info)?;
    let (endpoint, ca_pub) = (info.endpoint.as_str(), &info.ca_pub);
    let cfg_path = config::config_path(&opts.dir);
    let cfg = match fs::read_to_string(&cfg_path) {
        Ok(_) => {
            let mut c = Config::load(&cfg_path)?;
            if c.lighthouse != endpoint {
                // a TCP endpoint kept for another lighthouse is no use
                c.lighthouse_tcp = None;
                c.lighthouse_web = None;
            }
            c.lighthouse = endpoint.to_owned();
            c.ca_pubkey = Config::new(endpoint, ca_pub).ca_pubkey;
            c
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Config::new(endpoint, ca_pub),
        Err(e) => return Err(e.into()),
    };
    let mut cfg = cfg;
    // the string's TCP endpoint, when it names one (without, port 443 on the
    // lighthouse's host stays the default); `--transport` is kept
    if info.tcp.is_some() {
        cfg.lighthouse_tcp = Some(tcp_endpoint_of(info));
    }
    // the HTTPS address is what the string says, also when that is none: an
    // old one would be all that is tried
    cfg.lighthouse_web = info.web.clone();
    if info.web.is_none() {
        config::set_https_worked(&opts.dir, None)?;
    }
    if let Some(t) = opts.transport {
        cfg.transport = t;
    }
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

/// What [`rekey_online`] or [`rekey_offline`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RekeyOutcome {
    /// The new secret is installed (a running `meshd up` picks it up within
    /// a few seconds). `from_epoch` is 0 when the file held nothing usable.
    Installed { from_epoch: u32, to_epoch: u32 },
    /// This machine already has exactly this secret.
    AlreadyCurrent { epoch: u32 },
}

/// How long the online `rekey` waits for the lighthouse.
pub const DEFAULT_REKEY_TIMEOUT: Duration = Duration::from_secs(30);

/// The join string of a `rekey`, checked against this machine's own
/// configuration: `meshd rekey` replaces the mesh secret of a machine that
/// has joined, for the mesh (the CA key) it is in. Returns the parsed string,
/// the configuration, and a note if the string names another lighthouse
/// address than `config.toml`.
fn prepare_rekey(
    dir: &std::path::Path,
    join_string: &str,
) -> Result<(crate::ca::JoinInfo, Config, Option<String>)> {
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
    Ok((info, cfg, note))
}

/// The HTTPS address in the configuration is what the join string says, none
/// included: how a node that could not be told gets a new one or loses a
/// stale one.
fn keep_web(dir: &std::path::Path, info: &crate::ca::JoinInfo) -> Result<()> {
    config::set_lighthouse_web(dir, info.web.as_deref())?;
    if info.web.is_none() {
        config::set_https_worked(dir, None)?;
    }
    Ok(())
}

/// Install the mesh secret of a join string **without asking the
/// lighthouse** (`meshd rekey --offline`), on a machine that is already
/// enrolled, without touching its key, certificate or settings. The string
/// is not authenticated, so it must be for this machine's mesh (the CA key),
/// strictly newer than what is here and at most
/// [`secrets::MAX_OFFLINE_EPOCH_JUMP`] epochs ahead; anything else is
/// refused. The note it returns says that the string could not be verified.
pub fn rekey_offline(
    dir: &std::path::Path,
    join_string: &str,
) -> Result<(RekeyOutcome, Option<String>)> {
    let (info, _cfg, lh_note) = prepare_rekey(dir, join_string)?;
    let lock = config::lock_node(dir)?;
    secrets::migrate(dir)?;
    let have = config::load_secrets_any(dir)?;
    let unverified = "--offline: nothing could check this join string with the lighthouse. If its \
                      epoch or secret is wrong this machine stays cut off; run `meshd rekey` \
                      again, without --offline, when the lighthouse can be reached"
        .to_owned();
    let note = Some(match lh_note {
        Some(n) => format!("{unverified}. Also: {n}"),
        None => unverified,
    });
    if info.epoch == have.epoch() && &info.secret == have.current() {
        drop(lock);
        keep_web(dir, &info)?;
        return Ok((
            RekeyOutcome::AlreadyCurrent {
                epoch: have.epoch(),
            },
            None,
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
    // (only now that the string has been accepted; this takes the lock too)
    drop(lock);
    keep_web(dir, &info)?;
    Ok((
        RekeyOutcome::Installed {
            from_epoch: have.epoch(),
            to_epoch: next.epoch(),
        },
        note,
    ))
}

/// Contact the lighthouse that `cfg` names with this machine's own key and
/// certificate, REGISTER with epoch 0 and wait for the SECRET it answers
/// with: the answer, if one came, and whether the lighthouse was heard at
/// all. Nothing is written.
fn ask_lighthouse(
    dir: &std::path::Path,
    cfg: Config,
    held: SecretSet,
    timeout: Duration,
) -> Result<(Option<SecretSet>, bool)> {
    use crate::device::NullDevice;
    use crate::node::{bind_socket, Node, NodeMode, NodeOpts, SocketOpts};

    let cert = config::load_node_cert(dir)?;
    let key = config::load_node_key(dir)?;
    let lighthouse = resolve_address(&cfg.lighthouse)?;
    // Linux: marked like the daemon's own sockets (the UDP one and the TCP
    // connection), so that an exit node's policy rules do not send them into
    // the tunnel (needs privilege; the node directory is private to root
    // anyway)
    let marked = SocketOpts {
        fwmark: cfg!(target_os = "linux").then_some(cfg.fwmark),
        bound: Default::default(),
    };
    let (sock, socket_opts) = match bind_socket(0, marked) {
        Ok(s) => (s, marked),
        Err(_) => (
            bind_socket(0, SocketOpts::default())?,
            SocketOpts::default(),
        ),
    };
    let mut opts = NodeOpts::new(
        dir.to_path_buf(),
        cfg,
        cert,
        key,
        held,
        Arc::new(NullDevice::default()),
    );
    opts.mode = NodeMode::Rekey;
    // (it lives for a moment and has nothing to rest from)
    opts.config.stealth = false;
    opts.socket = socket_opts;
    opts.bound_socket = Some(sock);
    opts.lighthouse_hint = Some(lighthouse);
    let node = Node::start(opts)?;
    let deadline = Instant::now() + timeout;
    let got = loop {
        if let Some(set) = node.rekeyed() {
            break Some(set);
        }
        if let Some(e) = node.fatal_error() {
            node.shutdown();
            return Err(Error::state(format!("cannot contact the lighthouse: {e}")));
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let heard = node.lighthouse_connected();
    node.shutdown();
    Ok((got, heard))
}

/// Point an enrolled machine at another address of its lighthouse, after the
/// lighthouse has answered there; whether `config.toml` changed. Without an
/// answer nothing is changed. UDP is what is tried (TCP for a machine set to
/// TCP only): an answer over TCP would say nothing about the port given.
pub fn move_lighthouse(
    dir: &std::path::Path,
    endpoint: &str,
    timeout: Duration,
    transport: Option<TransportMode>,
) -> Result<bool> {
    crate::ca::validate_endpoint(endpoint)?;
    let mut cfg = Config::load(&config::config_path(dir))?;
    if cfg.lighthouse == endpoint {
        return Ok(false);
    }
    config::migrate_secrets(dir)?;
    let held = config::load_secrets_any(dir)?;
    cfg.lighthouse_tcp = config::moved_tcp(&cfg, endpoint);
    cfg.lighthouse = endpoint.to_owned();
    // the website is another way to the lighthouse, whatever its address: it
    // must not answer for the one that is being tried
    cfg.lighthouse_web = None;
    cfg.transport = transport.unwrap_or(match cfg.transport {
        TransportMode::Tcp => TransportMode::Tcp,
        _ => TransportMode::Udp,
    });
    let udp = cfg.transport != TransportMode::Tcp;
    if ask_lighthouse(dir, cfg, held, timeout)?.0.is_none() {
        return Err(Error::state(format!(
            "no answer from the lighthouse at {endpoint} within {}s; the address was not \
             changed. Check that it runs there, that its firewall lets the port in and that \
             this machine's certificate and mesh secret are current (a secret that was \
             rotated while this machine was away: run `meshd rekey` with a new join string \
             first){}",
            timeout.as_secs(),
            if udp {
                ". On a network that blocks UDP, add `--transport tcp`"
            } else {
                ""
            }
        )));
    }
    config::set_lighthouse(dir, endpoint)
}

/// Install the mesh secret **the lighthouse gives**, on a machine that is
/// already enrolled, without touching its key, certificate or settings: the
/// way back for a node that was offline for the whole grace period of a
/// rotation, or whose `mesh.secrets` is wrong in any way (an epoch above the
/// lighthouse's included).
///
/// The join string only has to be one the lighthouse still accepts (the
/// current one, or the previous one during its grace) and for this machine's
/// CA. With the node's own key and certificate this contacts the lighthouse
/// under the string's secret (an ephemeral port, nothing reported about
/// endpoints), checks that its certificate is the lighthouse's, signed by the
/// CA this machine is configured with (as `up` does), REGISTERs with epoch 0
/// and installs exactly the epoch and secret of the SECRET it answers with.
/// So the epoch and the secret both come from the lighthouse; neither is
/// taken from the string. The file is replaced whatever epoch it holds (the
/// authenticated lighthouse is the authority), under the node lock.
///
/// Gives up after `timeout` with an error that says what to check.
pub fn rekey_online(
    dir: &std::path::Path,
    join_string: &str,
    timeout: Duration,
    transport: Option<TransportMode>,
) -> Result<(RekeyOutcome, Option<String>)> {
    let (info, mut cfg, note) = prepare_rekey(dir, join_string)?;
    config::migrate_secrets(dir)?;
    // the string's address is the freshest, and whichever it is, the
    // lighthouse must prove a certificate from our CA
    // The TCP endpoint of the string is the freshest too; a string without
    // one, for another lighthouse address, leaves the default (port 443).
    if info.tcp.is_some() {
        cfg.lighthouse_tcp = info.tcp.as_ref().map(|_| tcp_endpoint_of(&info));
    } else if cfg.lighthouse != info.endpoint {
        cfg.lighthouse_tcp = None;
    }
    cfg.lighthouse_web = info.web.clone();
    cfg.lighthouse = info.endpoint.clone();
    if let Some(t) = transport {
        cfg.transport = t;
    }
    let held = SecretSet::from_parts(info.epoch, info.secret, None)?;
    let (got, heard) = ask_lighthouse(dir, cfg, held, timeout)?;
    let Some(new) = got else {
        return Err(Error::state(if heard {
            format!(
                "the lighthouse was reached but sent no mesh secret within {}s: is this \
                 machine's certificate still valid (not revoked or expired)? Nothing was \
                 changed",
                timeout.as_secs()
            )
        } else {
            format!(
                "no answer from the lighthouse {} within {}s. The join string must be the \
                 current one (or the previous one while its grace period lasts), this machine's \
                 clock within two minutes of the lighthouse's, and the address and firewall \
                 right. Nothing was changed. If the lighthouse cannot be reached at all, \
                 `meshd rekey --offline` installs the secret from the string without \
                 verifying it",
                info.endpoint,
                timeout.as_secs()
            )
        }));
    };
    keep_web(dir, &info)?;
    let _lock = config::lock_node(dir)?;
    let have = secrets::load_any(dir).ok();
    if have
        .as_ref()
        .is_some_and(|h| h.epoch() == new.epoch() && h.current() == new.current())
    {
        return Ok((RekeyOutcome::AlreadyCurrent { epoch: new.epoch() }, note));
    }
    secrets::migrate(dir)?;
    config::write_secrets(dir, &new)?;
    let from_epoch = have.as_ref().map_or(0, SecretSet::epoch);
    let note = if from_epoch > new.epoch() {
        let n = format!(
            "this machine had mesh secret epoch {from_epoch}, above the lighthouse's epoch {} \
             (its file was wrong, or the lighthouse was restored from an older backup); \
             replaced. A `meshd up` that is running at the higher epoch keeps it until it is \
             restarted",
            new.epoch()
        );
        Some(match note {
            Some(m) => format!("{n}. Also: {m}"),
            None => n,
        })
    } else {
        note
    };
    Ok((
        RekeyOutcome::Installed {
            from_epoch,
            to_epoch: new.epoch(),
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
