//! The lighthouse daemon: enrollment endpoint, introducer and relay on one
//! UDP socket.
//!
//! The lighthouse reads `ca.pub`, `lighthouse.key`, `lighthouse.cert` and
//! `crl`, and writes `pending/` through [`ca::write_pending`]. It also reads
//! `mesh.secret`, the key of the obfuscation layer. It never opens `ca.key`.
//!
//! Every datagram goes through [`crate::obfs`] on the way in and out: one that
//! does not carry a valid tag is dropped before anything else sees it (no
//! rate limiter, no half-open table, no parsing) and is only counted.
//!
//! Threads: one runs the socket loop (handshakes, sessions, REGISTER, RELAY,
//! CRL reload); a second does the enrollment disk work so a slow disk or a
//! busy `ca.lock` can never stall relaying. State lives in the socket thread
//! alone, so there is no locking; [`Stats`] are atomics.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use crate::ca::{self, EnrollStatus};
use crate::cert::{net_contains, now_unix, Cert, Crl, Kind};
use crate::config::public_from_private;
use crate::endpoint::endpoint_allowed;
use crate::error::{Error, Result};
use crate::hs::{hs1_key, HalfOpenTable, HALF_OPEN_CAP, HALF_OPEN_EXPIRY, LH_HALF_OPEN_PER_SOURCE};
use crate::limiter::{IpLimiter, Limit, TokenBucket};
use crate::obfs::{kind_of_message, Drops, Obfs, PacketKind, PadPolicy, OVERHEAD};
use crate::pad::{Link, PadData};
use crate::session::{ReadFailure, Responder, Session, TrustAnchor};
use crate::wire::{Message, Packet, MAX_ENDPOINTS, PKT_DATA};

/// Largest inner packet the lighthouse will relay: a DATA packet carrying an
/// IP packet of [`crate::routing::MAX_IP_PACKET`] bytes (13 header + 16 tag +
/// 1 message type + 1368). Wrapped in RELAY (7 bytes of header) and sealed again
/// by the obfuscation layer it is exactly one maximum-size datagram.
pub const MAX_RELAY_INNER: usize = 1398;
/// Sessions kept per node (a node re-handshaking leaves older ones behind
/// until they idle out).
const MAX_SESSIONS_PER_NODE: usize = 4;
const MAX_TRACKED_IPS: usize = 4096;
/// Minimum gap between PINGs prompted by a repeated HS3.
const DUP_PING_GAP: Duration = Duration::from_millis(500);

#[derive(Clone, Debug)]
pub struct Timing {
    /// A node counts as online (and is introduced to others) this long after
    /// its last authenticated packet.
    pub peer_fresh: Duration,
    pub half_open_expiry: Duration,
    /// How often the `crl` file is checked for changes.
    pub crl_check: Duration,
    /// Sessions with no traffic for this long are dropped.
    pub session_idle: Duration,
    /// Socket read timeout; bounds shutdown latency and housekeeping delay.
    pub tick: Duration,
    /// Enrollment requests per source IP.
    pub enroll_per_ip: Limit,
    /// Enrollment requests overall (spoofed sources defeat the per-IP limit).
    pub enroll_global: Limit,
    /// Handshake initiations per source IP.
    pub handshake_per_ip: Limit,
    /// Handshake packets one node may have relayed to others, per second.
    /// (Relayed handshakes cost the receiving node a Diffie-Hellman, so the
    /// per-IP limit on HS1s sent to the lighthouse itself is not enough.)
    pub relay_handshake_per_node: Limit,
    /// REGISTERs honoured per session; more are dropped unanswered. A node
    /// sends one every 10 s.
    pub register_per_session: Limit,
    /// Least time between PEER pushes about one node. Changes that arrive
    /// sooner are coalesced into the next push.
    pub peer_push_gap: Duration,
    /// Padding the lighthouse adds of its own to relayed packets (beyond
    /// the padding their sender asked for), in bytes, per sending node:
    /// the burst, and the refill per second. When a node's budget cannot
    /// cover the padding a packet would get, that packet is relayed with
    /// its sender's padding only (never dropped) and `pad_budget_exhausted`
    /// is counted. See DESIGN.md, "Padding and overhead".
    pub relay_pad_budget: Limit,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            peer_fresh: Duration::from_secs(60),
            half_open_expiry: HALF_OPEN_EXPIRY,
            crl_check: Duration::from_secs(3),
            session_idle: Duration::from_secs(120),
            tick: Duration::from_millis(50),
            enroll_per_ip: Limit {
                burst: 10.0,
                per_sec: 1.0,
            },
            enroll_global: Limit {
                burst: 100.0,
                per_sec: 20.0,
            },
            handshake_per_ip: Limit {
                burst: 64.0,
                per_sec: 32.0,
            },
            relay_handshake_per_node: Limit {
                burst: 32.0,
                per_sec: 8.0,
            },
            register_per_session: Limit {
                burst: 3.0,
                per_sec: 1.0,
            },
            peer_push_gap: Duration::from_secs(1),
            relay_pad_budget: Limit {
                burst: 256.0 * 1024.0,
                per_sec: 64.0 * 1024.0,
            },
        }
    }
}

#[derive(Clone, Debug)]
pub struct LighthouseOpts {
    /// State directory created by `meshd lighthouse init`.
    pub dir: PathBuf,
    pub listen: SocketAddrV4,
    pub timing: Timing,
    /// Test-only: accept loopback addresses as node endpoints (and do not
    /// treat a loopback lighthouse address as "our own"), because the
    /// in-process tests run everything on 127.0.0.1. Defaults to false and is
    /// deliberately not read from any file or command-line flag.
    pub allow_loopback_endpoints: bool,
    /// `pad_data` for this run (`--pad-data`); it wins over `mesh.toml`. It
    /// pads every DATA datagram the lighthouse sends, relayed ones
    /// included, and is the default advertised to nodes.
    pub pad_data: Option<PadData>,
    /// Test-only (like `allow_loopback_endpoints`, not read from any file or
    /// flag): panic the socket thread as soon as it starts, to exercise the
    /// daemon's reaction to a dead worker.
    pub panic_worker_for_test: bool,
}

impl LighthouseOpts {
    pub fn new(dir: PathBuf, listen: SocketAddrV4) -> Self {
        LighthouseOpts {
            dir,
            listen,
            timing: Timing::default(),
            allow_loopback_endpoints: false,
            pad_data: None,
            panic_worker_for_test: false,
        }
    }
}

#[derive(Default)]
struct Counters {
    enroll_accepted: AtomicU64,
    enroll_limited: AtomicU64,
    enroll_queue_full: AtomicU64,
    enroll_errors: AtomicU64,
    handshakes_ok: AtomicU64,
    handshakes_rejected: AtomicU64,
    handshakes_limited: AtomicU64,
    registers: AtomicU64,
    registers_limited: AtomicU64,
    peer_pushes: AtomicU64,
    relayed: AtomicU64,
    relayed_data: AtomicU64,
    relayed_handshake: AtomicU64,
    relay_dropped: AtomicU64,
    relay_limited: AtomicU64,
    pad_budget_exhausted: AtomicU64,
    crl_reloads: AtomicU64,
    nodes_online: AtomicUsize,
    /// Gauges, refreshed every housekeeping tick.
    half_open: AtomicUsize,
    limiter_entries: AtomicUsize,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

impl Stats {
    /// A multi-line report for `lighthouse run`'s SIGUSR1.
    pub fn report(&self) -> String {
        format!(
            "meshd: lighthouse statistics\n\
             \x20 nodes online {}, half-open {}, limiter entries {}\n\
             \x20 handshakes ok {} rejected {} limited {}\n\
             \x20 enrollment accepted {} limited {} queue full {} errors {}\n\
             \x20 relayed {} (data {}, handshake {}), dropped {}, limited {}, relayed without the lighthouse's own padding (budget used up) {}\n\
             \x20 obfuscation drops: {} without a valid tag, {} from another meshd wire version, {} stale (clock more than 2 min off or an old recording), {} replayed, {} refused (replay cache full)\n\
             \x20 packets too large for one datagram, not sent: {}",
            self.nodes_online,
            self.half_open,
            self.limiter_entries,
            self.handshakes_ok,
            self.handshakes_rejected,
            self.handshakes_limited,
            self.enroll_accepted,
            self.enroll_limited,
            self.enroll_queue_full,
            self.enroll_errors,
            self.relayed,
            self.relayed_data,
            self.relayed_handshake,
            self.relay_dropped,
            self.relay_limited,
            self.pad_budget_exhausted,
            self.obfs_invalid,
            self.obfs_other_version,
            self.obfs_stale,
            self.obfs_replayed,
            self.obfs_replay_full,
            self.oversize
        )
    }
}

/// A snapshot of the lighthouse's counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Enrollment requests that passed the rate limit and were queued.
    pub enroll_accepted: u64,
    pub enroll_limited: u64,
    pub enroll_queue_full: u64,
    pub enroll_errors: u64,
    pub handshakes_ok: u64,
    /// Handshakes whose certificate was refused (wrong CA, revoked, expired,
    /// wrong kind, ...).
    pub handshakes_rejected: u64,
    pub handshakes_limited: u64,
    /// REGISTERs honoured / dropped by the per-session limit.
    pub registers: u64,
    pub registers_limited: u64,
    /// PEER messages pushed to other nodes because a node's endpoints (or
    /// the node itself) appeared or changed.
    pub peer_pushes: u64,
    /// RELAY messages accepted for forwarding (counted just before the send),
    /// and how many carried a DATA packet or a handshake packet.
    pub relayed: u64,
    pub relayed_data: u64,
    pub relayed_handshake: u64,
    pub relay_dropped: u64,
    /// Relayed handshake packets dropped by the per-node limit.
    pub relay_limited: u64,
    /// Relayed packets that went out with their sender's padding only,
    /// because the sending node's budget for the lighthouse's own padding
    /// was empty.
    pub pad_budget_exhausted: u64,
    pub crl_reloads: u64,
    /// Nodes with a live session.
    pub nodes_online: usize,
    /// Datagrams dropped by the obfuscation layer for lack of a valid tag
    /// (or for being malformed): port scans, garbage, other meshes, noise.
    pub obfs_invalid: u64,
    /// Authentic HS1 / enrollment requests dropped for a `ts` outside the
    /// window (old recordings, or a clock that is off).
    pub obfs_stale: u64,
    /// Datagrams from a peer that holds the secret but speaks another wire
    /// version (an older release): refused, counted, and logged (rate-
    /// limited) with the sender's address.
    pub obfs_other_version: u64,
    /// Authentic HS1 / enrollment requests inside the window whose nonce was
    /// accepted before: replays, dropped without a reply.
    pub obfs_replayed: u64,
    /// Authentic, fresh HS1 / enrollment requests refused because the replay
    /// cache was full.
    pub obfs_replay_full: u64,
    /// Packets not sent because they did not fit one datagram.
    pub oversize: u64,
    /// Half-open handshakes held now.
    pub half_open: usize,
    /// Source addresses tracked by the rate limiters now.
    pub limiter_entries: usize,
}

pub struct LighthouseHandle {
    addr: SocketAddr,
    pad: PadData,
    counters: Arc<Counters>,
    drops: Arc<Drops>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl LighthouseHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The `pad_data` in effect (flag, else `mesh.toml`, else off).
    pub fn pad_data(&self) -> PadData {
        self.pad
    }

    pub fn stats(&self) -> Stats {
        let c = &self.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        Stats {
            enroll_accepted: get(&c.enroll_accepted),
            enroll_limited: get(&c.enroll_limited),
            enroll_queue_full: get(&c.enroll_queue_full),
            enroll_errors: get(&c.enroll_errors),
            handshakes_ok: get(&c.handshakes_ok),
            handshakes_rejected: get(&c.handshakes_rejected),
            handshakes_limited: get(&c.handshakes_limited),
            registers: get(&c.registers),
            registers_limited: get(&c.registers_limited),
            peer_pushes: get(&c.peer_pushes),
            relayed: get(&c.relayed),
            relayed_data: get(&c.relayed_data),
            relayed_handshake: get(&c.relayed_handshake),
            relay_dropped: get(&c.relay_dropped),
            relay_limited: get(&c.relay_limited),
            pad_budget_exhausted: get(&c.pad_budget_exhausted),
            crl_reloads: get(&c.crl_reloads),
            nodes_online: c.nodes_online.load(Ordering::Relaxed),
            obfs_invalid: self.drops.invalid(),
            obfs_stale: self.drops.stale(),
            obfs_other_version: self.drops.other_version(),
            obfs_replayed: self.drops.replayed(),
            obfs_replay_full: self.drops.replay_full(),
            oversize: self.drops.oversize_count(),
            half_open: c.half_open.load(Ordering::Relaxed),
            limiter_entries: c.limiter_entries.load(Ordering::Relaxed),
        }
    }

    /// Stop both threads and release the socket.
    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    /// Block until the daemon stops (it only stops on `shutdown`/drop, so
    /// the CLI uses this to run forever).
    pub fn wait(mut self) {
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }

    /// Which worker thread has ended (it panicked, or returned) although
    /// nobody asked the daemon to stop: a lighthouse with a dead thread must
    /// not go on running as if it were whole. `None` while all are alive.
    pub fn worker_failure(&self) -> Option<String> {
        if self.stop.load(Ordering::Relaxed) {
            return None;
        }
        self.threads.iter().find(|t| t.is_finished()).map(|t| {
            format!(
                "the {} thread ended unexpectedly",
                t.thread().name().unwrap_or("worker")
            )
        })
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for LighthouseHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

struct EnrollJob {
    src: SocketAddrV4,
    name: String,
    pubkey: [u8; 32],
}

struct LhSess {
    s: Session,
    remote_idx: u32,
    ip: Ipv4Addr,
    serial: u64,
    created: Instant,
    last_rx: Instant,
    heard: bool,
    last_dup_ping: Option<Instant>,
    /// REGISTER budget of this session.
    reg: TokenBucket,
    /// Where the node's authenticated HS3 came from: the only path a
    /// repeated HS3 may be answered on.
    hs_src: SocketAddrV4,
}

struct NodeRec {
    cert: Cert,
    cert_bytes: Vec<u8>,
    /// Session used to send to this node.
    current: u32,
    observed: SocketAddrV4,
    reported: Vec<SocketAddrV4>,
    /// Endpoint list last pushed to the other nodes (`None`: never pushed).
    advertised: Option<Vec<SocketAddrV4>>,
    /// The node's endpoints changed since the last push.
    push_pending: bool,
    pushed_at: Option<Instant>,
    last_seen: Instant,
    /// Length of the REGISTER that made the pending push necessary: the
    /// push is padded no further than that (see [`Bound::Reply`]).
    push_trigger: usize,
}

/// What limits the padding the lighthouse adds to the datagram it sends.
#[derive(Clone, Copy, Debug)]
enum Bound {
    /// Nothing but `pad_data` (messages the lighthouse starts by itself).
    Free,
    /// The datagram answers one of `n` bytes: `pad_data` padding (buckets,
    /// constant size) never takes the reply past the larger of its natural
    /// length and `n`, so a small request cannot get a large answer.
    Reply(usize),
    /// A relayed packet from this node: whatever padding the lighthouse
    /// adds of its own comes out of the node's budget, and is left off when
    /// the budget is empty.
    Budget(Ipv4Addr),
}

type FileKey = (SystemTime, u64, u64);

fn file_key(path: &Path) -> Option<FileKey> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

struct Core {
    sock: Arc<UdpSocket>,
    obfs: Arc<Obfs>,
    drops: Arc<Drops>,
    dir: PathBuf,
    key: [u8; 32],
    cert: Cert,
    cert_bytes: Vec<u8>,
    ca_pub: [u8; 32],
    crl: Option<Crl>,
    crl_msg: Option<Vec<u8>>,
    crl_key: Option<FileKey>,
    next_crl_check: Instant,
    timing: Timing,
    /// Test-only, see [`LighthouseOpts::panic_worker_for_test`].
    panic_worker: bool,
    ctr: Arc<Counters>,
    half: HalfOpenTable<SocketAddrV4>,
    sessions: HashMap<u32, LhSess>,
    nodes: HashMap<Ipv4Addr, NodeRec>,
    hs_limiter: IpLimiter,
    relay_hs_limiter: IpLimiter,
    /// Per sending node: bytes of the lighthouse's own padding on relays.
    pad_budget: IpLimiter,
    /// What bounds the padding of the datagrams sent right now.
    bound: Bound,
    enroll_ip: IpLimiter,
    enroll_global: TokenBucket,
    enroll_tx: SyncSender<EnrollJob>,
    /// The mesh network (lighthouse certificate address and prefix).
    mesh: (Ipv4Addr, u8),
    /// Addresses of this lighthouse that no node may claim as its own
    /// endpoint.
    own_ips: Vec<Ipv4Addr>,
    allow_loopback: bool,
    /// The effective `pad_data`: how this lighthouse pads what it sends, and
    /// the mesh-wide default it tells nodes.
    pad: PadData,
}

/// The lighthouse's own underlay addresses: its listening address if it has
/// a specific one, and what `mesh.toml` says nodes connect to (resolved
/// once, now). Loopback is left out under the test switch, because the tests
/// run the lighthouse and every node on 127.0.0.1.
fn own_addresses(dir: &Path, listen: &SocketAddrV4, allow_loopback: bool) -> Vec<Ipv4Addr> {
    let mut v: Vec<Ipv4Addr> = Vec::new();
    if !listen.ip().is_unspecified() {
        v.push(*listen.ip());
    }
    if let Ok(mesh) = ca::load_mesh(dir) {
        if let Ok(addrs) = mesh.endpoint.to_socket_addrs() {
            for a in addrs {
                if let SocketAddr::V4(a) = a {
                    v.push(*a.ip());
                }
            }
        }
    }
    v.retain(|ip| !(allow_loopback && ip.is_loopback()));
    v.sort();
    v.dedup();
    v
}

/// Start the lighthouse on `opts.listen`.
pub fn start(opts: LighthouseOpts) -> Result<LighthouseHandle> {
    let dir = opts.dir;
    let key = ca::load_lighthouse_key(&dir)?;
    let cert = ca::load_lighthouse_cert(&dir)?;
    let ca_pub = ca::load_ca_pub(&dir)?;
    cert.verify(&ca_pub, now_unix(), None)?;
    if cert.kind != Kind::Lighthouse {
        return Err(Error::state(
            "lighthouse.cert is not a lighthouse certificate",
        ));
    }
    if public_from_private(&key)? != cert.pubkey {
        return Err(Error::state(
            "lighthouse.key does not match lighthouse.cert",
        ));
    }
    let secret = ca::load_mesh_secret(&dir)?;
    let pad = opts
        .pad_data
        .or(ca::load_mesh(&dir)?.pad_data)
        .unwrap_or_default();
    let obfs = Arc::new(Obfs::new(&secret));
    let drops = Arc::new(Drops::default());
    let crl = ca::load_crl(&dir)?;
    let crl_msg = crl.as_ref().map(Crl::encode).transpose()?;
    let sock = UdpSocket::bind(opts.listen)?;
    sock.set_read_timeout(Some(opts.timing.tick))?;
    let addr = sock.local_addr()?;
    let sock = Arc::new(sock);
    let ctr = Arc::new(Counters::default());
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = sync_channel::<EnrollJob>(64);
    let now = Instant::now();
    let t = &opts.timing;
    let (cert_ip, cert_prefix) = (cert.ip, cert.prefix);
    let core = Core {
        sock: sock.clone(),
        obfs: obfs.clone(),
        drops: drops.clone(),
        key,
        cert_bytes: cert.encode()?,
        cert,
        ca_pub,
        crl_key: file_key(&dir.join("crl")),
        crl,
        crl_msg,
        next_crl_check: now + t.crl_check,
        half: HalfOpenTable::new(HALF_OPEN_CAP, LH_HALF_OPEN_PER_SOURCE, t.half_open_expiry),
        sessions: HashMap::new(),
        nodes: HashMap::new(),
        hs_limiter: IpLimiter::new(t.handshake_per_ip, MAX_TRACKED_IPS),
        relay_hs_limiter: IpLimiter::new(t.relay_handshake_per_node, MAX_TRACKED_IPS),
        pad_budget: IpLimiter::new(t.relay_pad_budget, MAX_TRACKED_IPS),
        bound: Bound::Free,
        panic_worker: opts.panic_worker_for_test,
        enroll_ip: IpLimiter::new(t.enroll_per_ip, MAX_TRACKED_IPS),
        enroll_global: TokenBucket::new(t.enroll_global, now),
        enroll_tx: tx,
        mesh: (cert_ip, cert_prefix),
        own_ips: own_addresses(&dir, &opts.listen, opts.allow_loopback_endpoints),
        allow_loopback: opts.allow_loopback_endpoints,
        pad,
        timing: opts.timing.clone(),
        ctr: ctr.clone(),
        dir: dir.clone(),
    };
    let worker_sock = sock.try_clone()?;
    let worker_ctr = ctr.clone();
    let worker_obfs = obfs.clone();
    let worker = thread::Builder::new()
        .name("meshd-enroll".into())
        .spawn(move || enroll_worker(rx, worker_sock, worker_obfs, dir, worker_ctr))?;
    let stop2 = stop.clone();
    let drops2 = drops.clone();
    let main = thread::Builder::new()
        .name("meshd-lighthouse".into())
        .spawn(move || run(core, sock, drops2, stop2))?;
    Ok(LighthouseHandle {
        addr,
        pad,
        counters: ctr,
        drops,
        stop,
        threads: vec![main, worker],
    })
}

fn run(mut core: Core, sock: Arc<UdpSocket>, drops: Arc<Drops>, stop: Arc<AtomicBool>) {
    assert!(!core.panic_worker, "test-only worker panic");
    let mut buf = vec![0u8; 4096];
    let mut next_housekeeping = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                // The tag is checked before anything else looks at the
                // datagram: a stranger's packet reaches no limiter, no table
                // and no parser, and is not answered.
                match core.obfs.open_at(&buf[..n], now_unix()) {
                    Ok(o) => core.handle(Instant::now(), src, &o.packet, n),
                    Err(r) => {
                        if let Some(line) = drops.reject(r, *src.ip(), "lighthouse") {
                            crate::errln!("{line}");
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused => {}
                _ => thread::sleep(Duration::from_millis(10)),
            },
        }
        // once per tick, not once per datagram: it scans every session
        let now = Instant::now();
        if now >= next_housekeeping {
            next_housekeeping = now + core.timing.tick;
            core.housekeeping(now);
        }
    }
    // `core` drops here, closing the enrollment channel and so ending the
    // worker; the socket closes once both threads let go of it.
}

fn enroll_worker(
    rx: Receiver<EnrollJob>,
    sock: UdpSocket,
    obfs: Arc<Obfs>,
    dir: PathBuf,
    ctr: Arc<Counters>,
) {
    let mut last_log: Option<Instant> = None;
    for job in rx {
        let reply = match ca::write_pending(&dir, &job.name, &job.pubkey, SocketAddr::V4(job.src)) {
            Ok(EnrollStatus::Pending) => Packet::EnrollPending,
            Ok(EnrollStatus::NameTaken) => Packet::EnrollTaken,
            Ok(EnrollStatus::Issued(cert)) => match cert.encode() {
                Ok(cert) => Packet::EnrollIssued { cert },
                Err(_) => continue,
            },
            Err(e) => {
                bump(&ctr.enroll_errors);
                if last_log.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    last_log = Some(Instant::now());
                    crate::errln!("meshd: lighthouse: enrollment from {}: {e}", job.src);
                }
                continue;
            }
        };
        if let Some(datagram) = reply.encode().ok().and_then(|bytes| {
            obfs.seal(
                PacketKind::Handshake,
                &bytes,
                PadPolicy::Auto { pad_data: 0 },
            )
        }) {
            let _ = sock.send_to(&datagram, job.src);
        }
    }
}

impl Core {
    fn endpoint_ok(&self, e: &SocketAddrV4) -> bool {
        endpoint_allowed(e, self.mesh, &self.own_ips, self.allow_loopback)
    }

    /// What other nodes are told about `rec`: the observed address first,
    /// then what the node reported about itself, minus anything that fails
    /// the endpoint rules, at most [`MAX_ENDPOINTS`] in all.
    fn endpoints_of(&self, rec: &NodeRec) -> Vec<SocketAddrV4> {
        let mut v: Vec<SocketAddrV4> = Vec::new();
        for e in std::iter::once(&rec.observed).chain(&rec.reported) {
            if self.endpoint_ok(e) && !v.contains(e) {
                v.push(*e);
            }
        }
        v.truncate(MAX_ENDPOINTS);
        v
    }

    /// Wrap a packet of class `kind` in the obfuscation layer and send it,
    /// padded as `pad_data` says and as far as the current [`Bound`] allows.
    fn send(&mut self, to: SocketAddrV4, packet: &[u8], kind: PacketKind) {
        let policy = self.pad.policy(kind, Link::Lighthouse);
        let base = OVERHEAD + packet.len();
        let pad = match (self.bound, policy) {
            // Random control padding is at most 63 bytes whatever the
            // request was, and the handshake range is not `pad_data`: only
            // the padding that `pad_data` asks for is held to the request.
            (Bound::Reply(n), PadPolicy::Bucket(_) | PadPolicy::To(_)) => {
                let extra = policy.amount(kind, base).min(n.saturating_sub(base));
                PadPolicy::To(u16::try_from(base + extra).unwrap_or(u16::MAX))
            }
            (Bound::Budget(node), p) => {
                let mut extra = p.amount(kind, base);
                if extra > 0 && !self.pad_budget.take(node, extra as f64, Instant::now()) {
                    bump(&self.ctr.pad_budget_exhausted);
                    extra = 0;
                }
                PadPolicy::To(u16::try_from(base + extra).unwrap_or(u16::MAX))
            }
            (_, p) => p,
        };
        if let Some(datagram) = self.obfs.seal(kind, packet, pad) {
            let _ = self.sock.send_to(&datagram, to);
        } else if let Some(line) = self.drops.oversize(packet.len()) {
            crate::errln!("{line}");
        }
    }

    fn alloc_idx(&self) -> u32 {
        loop {
            let i = rand::random::<u32>();
            if i != 0 && !self.sessions.contains_key(&i) && !self.half.contains(i) {
                return i;
            }
        }
    }

    /// `datagram_len` is the length of the datagram `buf` came in: whatever
    /// this packet makes the lighthouse send in answer is padded no further
    /// than that (see [`Bound::Reply`]).
    fn handle(&mut self, now: Instant, src: SocketAddrV4, buf: &[u8], datagram_len: usize) {
        let Ok(pkt) = Packet::decode(buf) else {
            return;
        };
        self.bound = Bound::Reply(datagram_len);
        self.dispatch(now, src, pkt, datagram_len);
        self.bound = Bound::Free;
    }

    fn dispatch(&mut self, now: Instant, src: SocketAddrV4, pkt: Packet, datagram_len: usize) {
        match pkt {
            Packet::EnrollRequest { pubkey, name } => self.on_enroll(now, src, pubkey, name),
            Packet::Hs1 { init_idx, msg } => self.on_hs1(now, src, init_idx, &msg),
            Packet::Hs3 { resp_idx, msg } => self.on_hs3(now, src, resp_idx, &msg),
            Packet::Data {
                receiver_idx,
                counter,
                ciphertext,
            } => self.on_data(now, src, receiver_idx, counter, &ciphertext, datagram_len),
            _ => {}
        }
    }

    // ---------- enrollment ----------

    fn on_enroll(&mut self, now: Instant, src: SocketAddrV4, pubkey: [u8; 32], name: String) {
        let limit = self.timing.enroll_global;
        if !self.enroll_ip.allow(*src.ip(), now) || !self.enroll_global.allow(limit, now) {
            bump(&self.ctr.enroll_limited);
            return;
        }
        match self.enroll_tx.try_send(EnrollJob { src, name, pubkey }) {
            Ok(()) => bump(&self.ctr.enroll_accepted),
            Err(TrySendError::Full(_)) => bump(&self.ctr.enroll_queue_full),
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    // ---------- handshake (responder only) ----------

    fn on_hs1(&mut self, now: Instant, src: SocketAddrV4, init_idx: u32, msg: &[u8]) {
        if !self.hs_limiter.allow(*src.ip(), now) {
            bump(&self.ctr.handshakes_limited);
            return;
        }
        let key = hs1_key(init_idx, msg);
        if let Some(hs2) = self.half.cached_hs2(&key).map(<[u8]>::to_vec) {
            self.send(src, &hs2, PacketKind::Handshake);
            return;
        }
        self.half.purge(now);
        if !self.half.has_room(*src.ip()) {
            return;
        }
        let Ok(mut r) = Responder::new(&self.key, self.cert_bytes.clone()) else {
            return;
        };
        if r.read_msg1(msg).is_err() {
            return;
        }
        let Ok(m2) = r.write_msg2() else {
            return;
        };
        let resp_idx = self.alloc_idx();
        let Ok(wire) = (Packet::Hs2 {
            resp_idx,
            init_idx,
            msg: m2,
        })
        .encode() else {
            return;
        };
        if self
            .half
            .insert(resp_idx, key, *src.ip(), r, wire.clone(), now, src)
        {
            self.send(src, &wire, PacketKind::Handshake);
        }
    }

    fn on_hs3(&mut self, now: Instant, src: SocketAddrV4, resp_idx: u32, msg: &[u8]) {
        let Some(mut h) = self.half.take(resp_idx) else {
            // A repeated HS3 for a session we already built: the initiator
            // has not heard from us yet, so say something.
            // The answer goes to the path this session was established on,
            // not to wherever the (unauthenticated) repeat came from.
            let dup = self
                .sessions
                .get_mut(&resp_idx)
                .filter(|s| !s.heard && s.last_dup_ping.is_none_or(|t| now - t >= DUP_PING_GAP))
                .map(|s| {
                    s.last_dup_ping = Some(now);
                    s.hs_src
                });
            if let Some(to) = dup {
                self.send_on(resp_idx, to, &Message::Ping(rand::random()));
            }
            return;
        };
        let Some(responder) = h.take_responder() else {
            return;
        };
        let (net, prefix, lh_ip) = (self.cert.ip, self.cert.prefix, self.cert.ip);
        let res = {
            let anchor = TrustAnchor {
                ca_pub: &self.ca_pub,
                crl: self.crl.as_ref(),
                now: now_unix(),
            };
            responder.read_msg3(msg, &anchor, |p| {
                let c = &p.cert;
                if c.kind != Kind::Node {
                    return Err(Error::invalid("not a node certificate"));
                }
                if !net_contains(net, prefix, c.ip) || c.ip == lh_ip {
                    return Err(Error::invalid("address outside the mesh network"));
                }
                Ok(())
            })
        };
        let (session, ident) = match res {
            Ok(x) => x,
            Err(ReadFailure::Unchanged(responder, _)) => {
                // Not a genuine msg3 (garbage, or a forged copy): the
                // handshake stays pending for the real one.
                self.half.put_back(h.with_responder(*responder));
                return;
            }
            Err(ReadFailure::Rejected(_)) => {
                bump(&self.ctr.handshakes_rejected);
                return;
            }
        };
        let ip = ident.cert.ip;
        if let Some(rec) = self.nodes.get(&ip) {
            // An older certificate for the same address, with another key,
            // is a stale identity.
            if rec.cert.serial > ident.cert.serial && rec.cert.pubkey != ident.cert.pubkey {
                bump(&self.ctr.handshakes_rejected);
                return;
            }
        }
        bump(&self.ctr.handshakes_ok);
        let idx = resp_idx;
        // A new key for this address replaces the old identity outright.
        let replace = self
            .nodes
            .get(&ip)
            .is_some_and(|r| r.cert.pubkey != ident.cert.pubkey);
        if replace {
            let old: Vec<u32> = self
                .sessions
                .iter()
                .filter(|(_, s)| s.ip == ip)
                .map(|(i, _)| *i)
                .collect();
            for i in old {
                self.sessions.remove(&i);
            }
            self.nodes.remove(&ip);
        }
        self.sessions.insert(
            idx,
            LhSess {
                s: session,
                remote_idx: h.init_idx,
                ip,
                serial: ident.cert.serial,
                created: now,
                last_rx: now,
                heard: false,
                last_dup_ping: None,
                reg: TokenBucket::new(self.timing.register_per_session, now),
                hs_src: src,
            },
        );
        match self.nodes.get_mut(&ip) {
            Some(rec) => {
                if ident.cert.serial >= rec.cert.serial {
                    rec.cert = ident.cert;
                    rec.cert_bytes = ident.cert_bytes;
                }
                rec.current = idx;
                rec.observed = src;
                rec.last_seen = now;
            }
            None => {
                self.nodes.insert(
                    ip,
                    NodeRec {
                        cert: ident.cert,
                        cert_bytes: ident.cert_bytes,
                        current: idx,
                        observed: src,
                        reported: Vec::new(),
                        advertised: None,
                        push_pending: false,
                        pushed_at: None,
                        last_seen: now,
                        push_trigger: 0,
                    },
                );
            }
        }
        self.trim_sessions(ip);
        self.update_online(now);
        // Confirms the session to the initiator (which resends HS3 until it
        // hears from us).
        self.send_on(idx, src, &Message::Ping(rand::random()));
    }

    /// Keep at most [`MAX_SESSIONS_PER_NODE`] sessions per node, dropping the
    /// oldest that are not current.
    fn trim_sessions(&mut self, ip: Ipv4Addr) {
        let current = self.nodes.get(&ip).map(|r| r.current);
        let mut mine: Vec<(Instant, u32)> = self
            .sessions
            .iter()
            .filter(|(i, s)| s.ip == ip && Some(**i) != current)
            .map(|(i, s)| (s.created, *i))
            .collect();
        mine.sort();
        let excess = (mine.len() + 1).saturating_sub(MAX_SESSIONS_PER_NODE);
        for (_, i) in mine.into_iter().take(excess) {
            self.sessions.remove(&i);
        }
    }

    // ---------- transport ----------

    /// Seal `msg` on session `idx` and send it to `to`.
    fn send_on(&mut self, idx: u32, to: SocketAddrV4, msg: &Message) -> bool {
        let Some(s) = self.sessions.get_mut(&idx) else {
            return false;
        };
        let Ok(plain) = msg.encode() else {
            return false;
        };
        let Ok((counter, ct)) = s.s.seal(&plain) else {
            return false;
        };
        let Ok(wire) = (Packet::Data {
            receiver_idx: s.remote_idx,
            counter,
            ciphertext: ct,
        })
        .encode() else {
            return false;
        };
        self.send(to, &wire, kind_of_message(msg));
        true
    }

    /// Send to a node's current session at its observed address.
    fn send_msg(&mut self, ip: Ipv4Addr, msg: &Message) -> bool {
        let Some(rec) = self.nodes.get(&ip) else {
            return false;
        };
        let (idx, to) = (rec.current, rec.observed);
        self.send_on(idx, to, msg)
    }

    fn is_fresh(&self, rec: &NodeRec, now: Instant) -> bool {
        now.saturating_duration_since(rec.last_seen) <= self.timing.peer_fresh
    }

    fn on_data(
        &mut self,
        now: Instant,
        src: SocketAddrV4,
        idx: u32,
        counter: u64,
        ct: &[u8],
        datagram_len: usize,
    ) {
        let Some(s) = self.sessions.get_mut(&idx) else {
            return;
        };
        let Ok(plain) = s.s.open(counter, ct) else {
            return;
        };
        s.last_rx = now;
        s.heard = true;
        let ip = s.ip;
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        // Every authenticated packet refreshes the node's address.
        rec.observed = src;
        rec.last_seen = now;
        let Ok(msg) = Message::decode(&plain) else {
            return;
        };
        match msg {
            Message::Ping(nonce) => {
                self.send_on(idx, src, &Message::Pong(nonce));
            }
            Message::Register { endpoints } => {
                self.on_register(now, ip, idx, src, endpoints, datagram_len);
            }
            Message::Relay {
                ip: dst,
                inner,
                pad,
            } => self.on_relay(now, ip, dst, inner, pad),
            // PONG just proves liveness; nodes may not send anything else.
            _ => {}
        }
    }

    // ---------- REGISTER / PEER ----------

    fn peer_message(&self, rec: &NodeRec) -> Message {
        Message::Peer {
            endpoints: self.endpoints_of(rec),
            cert: rec.cert_bytes.clone(),
        }
    }

    fn on_register(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        idx: u32,
        src: SocketAddrV4,
        endpoints: Vec<SocketAddrV4>,
        datagram_len: usize,
    ) {
        let limit = self.timing.register_per_session;
        let allowed = self
            .sessions
            .get_mut(&idx)
            .is_some_and(|s| s.reg.allow(limit, now));
        if !allowed {
            bump(&self.ctr.registers_limited);
            return;
        }
        bump(&self.ctr.registers);
        let mut reported: Vec<SocketAddrV4> = Vec::new();
        for e in endpoints {
            if self.endpoint_ok(&e) && !reported.contains(&e) {
                reported.push(e);
            }
        }
        reported.truncate(MAX_ENDPOINTS - 1);
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        rec.reported = reported;
        // Other nodes hear about a change by a push (below, or from
        // housekeeping), at most once per `peer_push_gap` per node.
        let changed = self
            .nodes
            .get(&ip)
            .is_some_and(|rec| Some(self.endpoints_of(rec)) != rec.advertised);
        if let Some(rec) = self.nodes.get_mut(&ip) {
            rec.push_pending = changed;
            if changed {
                rec.push_trigger = datagram_len;
            }
        }
        // Reply: one PEER per other node seen recently, the CRL if there is
        // one, and a PONG so a node with no peers and no CRL still hears us.
        let mut replies: Vec<Message> = self
            .nodes
            .iter()
            .filter(|(other, rec)| **other != ip && self.is_fresh(rec, now))
            .map(|(_, rec)| self.peer_message(rec))
            .collect();
        if let Some(crl) = &self.crl_msg {
            replies.push(Message::Crl(crl.clone()));
        }
        replies.push(Message::PadData(self.pad));
        replies.push(Message::Pong(0));
        for m in &replies {
            self.send_on(idx, src, m);
        }
        self.flush_pushes(now);
    }

    /// Push PEER for every node whose endpoints changed, unless it was
    /// pushed less than `peer_push_gap` ago (then it waits for the next
    /// call). A node that changed and changed back has nothing to say.
    fn flush_pushes(&mut self, now: Instant) {
        let gap = self.timing.peer_push_gap;
        let due: Vec<Ipv4Addr> = self
            .nodes
            .iter()
            .filter(|(_, r)| {
                r.push_pending
                    && r.pushed_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= gap)
            })
            .map(|(ip, _)| *ip)
            .collect();
        for ip in due {
            let Some(rec) = self.nodes.get(&ip) else {
                continue;
            };
            let eps = self.endpoints_of(rec);
            let unchanged = rec.advertised.as_ref() == Some(&eps);
            let msg = self.peer_message(rec);
            let trigger = rec.push_trigger;
            if let Some(rec) = self.nodes.get_mut(&ip) {
                rec.push_pending = false;
                if unchanged {
                    continue;
                }
                rec.advertised = Some(eps);
                rec.pushed_at = Some(now);
            }
            let others: Vec<Ipv4Addr> = self
                .nodes
                .iter()
                .filter(|(o, rec)| **o != ip && self.is_fresh(rec, now))
                .map(|(o, _)| *o)
                .collect();
            // A push is answered to nobody in particular: it is held to the
            // size of the REGISTER that caused it.
            let outer = std::mem::replace(&mut self.bound, Bound::Reply(trigger));
            for o in others {
                if self.send_msg(o, &msg) {
                    bump(&self.ctr.peer_pushes);
                }
            }
            self.bound = outer;
        }
    }

    // ---------- RELAY ----------

    /// `from` is the authenticated session's mesh IP; it is the only source
    /// the destination ever sees.
    ///
    /// The lighthouse cannot look inside a DATA packet, so it cannot tell a
    /// relayed keepalive from relayed traffic. The sender can, and has put
    /// the padding for the packet's class in `pad` (authenticated by its
    /// session with us); the leg to the destination carries the same
    /// amount, and then this lighthouse's own `pad_data` applies on top.
    /// A relayed handshake packet is told apart by its type and is padded
    /// into the common handshake range instead.
    fn on_relay(&mut self, now: Instant, from: Ipv4Addr, dst: Ipv4Addr, inner: Vec<u8>, pad: u16) {
        let online = self
            .nodes
            .get(&dst)
            .is_some_and(|rec| self.is_fresh(rec, now));
        if inner.len() > MAX_RELAY_INNER || dst == from || !online {
            bump(&self.ctr.relay_dropped);
            return;
        }
        // A relayed handshake packet makes the destination do a
        // Diffie-Hellman and take a half-open slot, so how many one node may
        // push at others is limited (data packets are not).
        if inner.first() != Some(&PKT_DATA) && !self.relay_hs_limiter.allow(from, now) {
            bump(&self.ctr.relay_limited);
            return;
        }
        // Count before sending: the destination may already have processed
        // the packet by the time we return, and observers rely on the
        // counters being ahead of the delivery, never behind it.
        bump(&self.ctr.relayed);
        bump(if inner.first() == Some(&PKT_DATA) {
            &self.ctr.relayed_data
        } else {
            &self.ctr.relayed_handshake
        });
        let pad = if inner.first() == Some(&PKT_DATA) {
            pad
        } else {
            0
        };
        // The sender's own padding is mirrored as it is; the lighthouse's
        // `pad_data` on top of it is paid for from the sender's budget.
        let outer = std::mem::replace(&mut self.bound, Bound::Budget(from));
        let sent = self.send_msg(
            dst,
            &Message::Relay {
                ip: from,
                inner,
                pad,
            },
        );
        self.bound = outer;
        if !sent {
            bump(&self.ctr.relay_dropped);
        }
    }

    // ---------- housekeeping ----------

    /// Nodes with a live session that were heard from recently.
    fn update_online(&self, now: Instant) {
        let n = self
            .nodes
            .values()
            .filter(|r| self.is_fresh(r, now))
            .count();
        self.ctr.nodes_online.store(n, Ordering::Relaxed);
    }

    fn remove_session(&mut self, idx: u32) {
        let Some(s) = self.sessions.remove(&idx) else {
            return;
        };
        let ip = s.ip;
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        if rec.current != idx {
            return;
        }
        // Fall back to the newest session that is left, if any.
        let next = self
            .sessions
            .iter()
            .filter(|(_, s)| s.ip == ip)
            .max_by_key(|(_, s)| s.created)
            .map(|(i, _)| *i);
        match next {
            Some(i) => rec.current = i,
            None => {
                self.nodes.remove(&ip);
            }
        }
    }

    fn housekeeping(&mut self, now: Instant) {
        self.half.purge(now);
        let idle = self.timing.session_idle;
        let dead: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.saturating_duration_since(s.last_rx) >= idle)
            .map(|(i, _)| *i)
            .collect();
        for i in dead {
            self.remove_session(i);
        }
        self.check_crl(now);
        self.flush_pushes(now);
        self.update_online(now);
        self.ctr.half_open.store(self.half.len(), Ordering::Relaxed);
        self.ctr.limiter_entries.store(
            self.hs_limiter.len()
                + self.relay_hs_limiter.len()
                + self.pad_budget.len()
                + self.enroll_ip.len(),
            Ordering::Relaxed,
        );
    }

    fn check_crl(&mut self, now: Instant) {
        if now < self.next_crl_check {
            return;
        }
        self.next_crl_check = now + self.timing.crl_check;
        let key = file_key(&self.dir.join("crl"));
        if key == self.crl_key {
            return;
        }
        match ca::load_crl(&self.dir) {
            Ok(Some(crl)) => {
                self.crl_key = key;
                // never go back to an older list
                if self
                    .crl
                    .as_ref()
                    .is_some_and(|old| crl.version <= old.version)
                {
                    return;
                }
                let Ok(bytes) = crl.encode() else {
                    return;
                };
                bump(&self.ctr.crl_reloads);
                self.crl = Some(crl);
                self.crl_msg = Some(bytes.clone());
                self.drop_revoked(now);
                let all: Vec<Ipv4Addr> = self.nodes.keys().copied().collect();
                for ip in all {
                    self.send_msg(ip, &Message::Crl(bytes.clone()));
                }
            }
            Ok(None) => self.crl_key = key,
            // keep the old list and try again at the next check
            Err(e) => crate::errln!("meshd: lighthouse: cannot load crl: {e}"),
        }
    }

    /// Forget every node and session whose certificate is revoked.
    fn drop_revoked(&mut self, now: Instant) {
        let Some(crl) = self.crl.clone() else {
            return;
        };
        let dead: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, s)| crl.contains(s.serial))
            .map(|(i, _)| *i)
            .collect();
        for i in dead {
            self.remove_session(i);
        }
        let revoked: Vec<Ipv4Addr> = self
            .nodes
            .iter()
            .filter(|(_, r)| crl.contains(r.cert.serial))
            .map(|(ip, _)| *ip)
            .collect();
        for ip in revoked {
            self.sessions.retain(|_, s| s.ip != ip);
            self.nodes.remove(&ip);
        }
        self.update_online(now);
    }
}
