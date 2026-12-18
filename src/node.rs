//! The node engine: lighthouse session, peer sessions, direct/relayed paths,
//! routing and filtering, over a real UDP socket and a [`Device`].
//!
//! Threads (blocking I/O, no async runtime):
//!
//! * UDP: receives datagrams and feeds the engine;
//! * device: reads packets "from the OS" and feeds the engine;
//! * timer: ticks timers and writes the status file;
//! * resolver: resolves the lighthouse name when a handshake is due, so a slow
//!   resolver never delays a timer (it is not joined at shutdown);
//! * hooks: runs the [`Hooks`] callbacks, so a slow or re-entrant hook can
//!   never stall packet processing or deadlock on the state lock.
//!
//! All protocol state is one [`Engine`] behind a mutex. Engine methods never
//! do I/O: they append datagrams, device packets, the CRL to save and the
//! handshake math still to do to an [`Out`] that the caller carries out
//! after releasing the lock. Nothing here blocks while the
//! lock is held, and nothing panics on network input: every decoder returns
//! a `Result`, and every table an unauthenticated sender can touch is bounded.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::cert::{format_cidr, net_contains, now_unix, Cert, Crl, Kind};
use crate::config::{self, public_from_private, Config};
use crate::device::Device;
use crate::endpoint::endpoint_allowed;
use crate::error::{Error, Result};
use crate::fsutil::{atomic_write, ensure_dir, MODE_PUBLIC};
use crate::hs::{
    hs1_key, HalfOpen, HalfOpenTable, Hs1Key, HALF_OPEN_EXPIRY, NODE_HALF_OPEN_DIRECT,
    NODE_HALF_OPEN_PER_SOURCE, NODE_HALF_OPEN_RELAYED,
};
use crate::limiter::{IpLimiter, Limit, TokenBucket};
use crate::routing::{self, DropReason, Outbound, Policy, RouteTable};
use crate::session::{Initiator, PeerIdentity, ReadFailure, Responder, Session, TrustAnchor};
use crate::wire::{Message, Packet, MAX_ENDPOINTS};

pub use crate::routing::{ExitInfo, RouteEntry};

/// Packets queued per peer while its handshake runs.
pub const QUEUE_LIMIT: usize = 16;
/// Peers remembered (all of them hold CA-signed certificates).
const MAX_PEERS: usize = 1024;
/// Direct addresses learned from authenticated packets, per peer.
const MAX_LEARNED: usize = 4;
/// Sessions kept per peer; a peer re-handshaking in a loop cannot make us
/// hold more (the oldest go first).
const MAX_PEER_SESSIONS: usize = 8;
/// HS3 retransmissions before a session that never got an answer is dropped.
const HS3_MAX_TRIES: u32 = 10;
/// Largest inner packet we put into a RELAY message.
const MAX_RELAY_INNER: usize = crate::lighthouse::MAX_RELAY_INNER;
const DEVICE_BUF: usize = 4096;
/// Sources tracked by each per-source rate limiter.
const MAX_TRACKED_SOURCES: usize = 4096;

/// All timers. The defaults are DESIGN.md's values; tests shorten them.
#[derive(Clone, Debug)]
pub struct Timing {
    /// REGISTER interval.
    pub register_interval: Duration,
    /// Re-handshake with the lighthouse after this long without hearing it.
    pub lighthouse_dead_after: Duration,
    /// HS1 / HS3 retransmission interval.
    pub handshake_retry: Duration,
    /// HS1 transmissions before giving up on a handshake.
    pub handshake_tries: u32,
    /// Direct PING interval.
    pub ping_interval: Duration,
    /// A peer is direct this long after a PONG arrives directly.
    pub direct_window: Duration,
    /// A peer with nothing heard for this long is dead (its sessions go).
    pub peer_dead_after: Duration,
    /// The initiator starts a new handshake after this long.
    pub rekey_after: Duration,
    /// Peers the lighthouse stopped listing, with no session, are forgotten
    /// after this long.
    pub peer_prune_after: Duration,
    pub status_interval: Duration,
    /// Socket read timeout and timer period.
    pub tick: Duration,
    /// HS1s accepted from one source IP over UDP. A peer sends at most
    /// `handshake_tries` per attempt, one attempt a second.
    pub hs1_direct_per_ip: Limit,
    /// HS1s accepted over UDP from everyone; bounds the Diffie-Hellman work a
    /// spoofed-source flood can cause.
    pub hs1_direct_global: Limit,
    /// HS1s accepted through the lighthouse from one peer (by the mesh IP the
    /// lighthouse names), in their own budget and half-open pool.
    pub hs1_relayed_per_peer: Limit,
    /// Hook events are held back this long and coalesced: if a value changes
    /// and changes back within the window, the platform layer never hears of
    /// it, and a burst of changes produces one call per kind.
    pub hook_debounce: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            register_interval: Duration::from_secs(10),
            lighthouse_dead_after: Duration::from_secs(35),
            handshake_retry: Duration::from_secs(1),
            handshake_tries: 5,
            ping_interval: Duration::from_secs(5),
            direct_window: Duration::from_secs(15),
            peer_dead_after: Duration::from_secs(60),
            rekey_after: Duration::from_secs(3600),
            peer_prune_after: Duration::from_secs(300),
            status_interval: Duration::from_secs(5),
            tick: Duration::from_millis(100),
            hs1_direct_per_ip: Limit {
                burst: 16.0,
                per_sec: 4.0,
            },
            hs1_direct_global: Limit {
                burst: 256.0,
                per_sec: 256.0,
            },
            hs1_relayed_per_peer: Limit {
                burst: 8.0,
                per_sec: 2.0,
            },
            hook_debounce: Duration::from_millis(500),
        }
    }
}

/// Callbacks for the platform layer. They run on a dedicated thread, only when
/// the value actually changed, and debounced ([`Timing::hook_debounce`]): a
/// burst of changes is delivered as the final value, routes first, then the
/// exit node, then endpoints.
pub trait Hooks: Send + Sync {
    /// The set of accepted subnet routes changed.
    fn on_routes_changed(&self, _routes: &[RouteEntry]) {}
    /// The exit node was resolved, changed, or went away.
    fn on_exit_changed(&self, _exit: Option<&ExitInfo>) {}
    /// The set of underlay addresses that exit routing must keep outside the
    /// tunnel (host routes via the original gateway) changed. It holds the
    /// resolved lighthouse address and the endpoints of peers that are
    /// *proven* direct, meaning a PONG sealed under the peer's session key
    /// arrived from that address within the direct window. Candidate
    /// endpoints that peers or the lighthouse merely claim are never
    /// reported: a hostile mesh node chooses what it claims.
    fn on_endpoints_changed(&self, _ips: &[Ipv4Addr]) {}
}

/// Hooks that do nothing.
pub struct NoHooks;
impl Hooks for NoHooks {}

/// Resolves the lighthouse's `host:port` to an IPv4 address. Blocking, and
/// called on its own thread.
pub type Resolver = Arc<dyn Fn(&str) -> Option<SocketAddrV4> + Send + Sync>;

pub struct NodeOpts {
    /// Node directory; the engine persists the CRL here.
    pub dir: PathBuf,
    pub config: Config,
    pub cert: Cert,
    /// Our X25519 private key.
    pub key: [u8; 32],
    pub device: Arc<dyn Device>,
    pub hooks: Arc<dyn Hooks>,
    /// Addresses of our interfaces, reported to the lighthouse together with
    /// the listening port. (Enumerating interfaces needs libc and arrives
    /// with the platform layer.)
    pub local_ips: Vec<Ipv4Addr>,
    /// Subnets of our interfaces: peers' routes overlapping them are skipped.
    pub local_subnets: Vec<(Ipv4Addr, u8)>,
    pub timing: Timing,
    /// Test-only: accept loopback addresses as peer endpoints, because the
    /// in-process tests run every node on 127.0.0.1. Defaults to false and is
    /// deliberately not read from `config.toml` or the command line.
    pub allow_loopback_endpoints: bool,
    /// Name resolution for the lighthouse address (default: the system
    /// resolver). Replaceable so tests can make it slow.
    pub resolver: Option<Resolver>,
}

impl NodeOpts {
    pub fn new(
        dir: PathBuf,
        config: Config,
        cert: Cert,
        key: [u8; 32],
        device: Arc<dyn Device>,
    ) -> Self {
        NodeOpts {
            dir,
            config,
            cert,
            key,
            device,
            hooks: Arc::new(NoHooks),
            local_ips: Vec::new(),
            local_subnets: Vec::new(),
            timing: Timing::default(),
            allow_loopback_endpoints: false,
            resolver: None,
        }
    }
}

// ---------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathState {
    /// A PONG arrived directly from the peer recently.
    Direct,
    /// A session exists; data goes through the lighthouse.
    Relayed,
    /// No live session.
    Idle,
}

impl std::fmt::Display for PathState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PathState::Direct => "direct",
            PathState::Relayed => "relayed",
            PathState::Idle => "idle",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LighthouseState {
    Up,
    /// Handshaking, or not heard recently.
    Connecting,
}

#[derive(Clone, Debug)]
pub struct PeerStatus {
    pub name: String,
    pub ip: Ipv4Addr,
    pub path: PathState,
    /// The direct endpoint while direct, else the first known candidate.
    pub endpoint: Option<SocketAddrV4>,
    pub last_seen_secs: Option<u64>,
    /// Accepted subnet routes that go through this peer.
    pub routes: Vec<(Ipv4Addr, u8)>,
    /// Is this our chosen exit node?
    pub exit: bool,
    /// Live sessions with this peer (two while simultaneous handshakes or a
    /// rekey overlap).
    pub sessions: usize,
}

/// What the engine has done with packets so far.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// IP packets sent to peers / delivered to the device.
    pub tx_ip: u64,
    pub rx_ip: u64,
    pub drop_malformed: u64,
    pub drop_no_route: u64,
    pub drop_unknown_peer: u64,
    pub drop_queue_full: u64,
    pub drop_handshake_failed: u64,
    pub drop_no_path: u64,
    pub drop_inbound_src: u64,
    pub drop_inbound_dst: u64,
    /// Handshakes refused or failed (bad or revoked certificate, ...).
    pub handshakes_rejected: u64,
    pub handshakes_completed: u64,
    /// HS1s dropped by a rate limit or because the half-open table (or the
    /// sender's share of it) was full.
    pub handshakes_limited: u64,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub relay_only: bool,
    pub lighthouse_addr: Option<SocketAddrV4>,
    pub lighthouse: LighthouseState,
    pub lighthouse_heard_secs: Option<u64>,
    pub peers: Vec<PeerStatus>,
    pub routes: Vec<RouteEntry>,
    pub exit: Option<ExitInfo>,
    pub counters: Counters,
    /// Unix time of the snapshot.
    pub updated: u64,
}

impl Status {
    pub fn peer(&self, name: &str) -> Option<&PeerStatus> {
        self.peers.iter().find(|p| p.name == name)
    }

    /// The text of the status file.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "updated: {}", self.updated);
        let _ = writeln!(s, "node: {} {}/{}", self.name, self.ip, self.prefix);
        if self.relay_only {
            let _ = writeln!(s, "mode: relay only");
        }
        let lh = match self.lighthouse {
            LighthouseState::Up => "up",
            LighthouseState::Connecting => "connecting",
        };
        let addr = self
            .lighthouse_addr
            .map_or_else(|| "unresolved".to_owned(), |a| a.to_string());
        let heard = self
            .lighthouse_heard_secs
            .map_or_else(String::new, |h| format!(", heard {h}s ago"));
        let _ = writeln!(s, "lighthouse: {addr} {lh}{heard}");
        match &self.exit {
            Some(e) => {
                let _ = writeln!(s, "exit node: {} ({})", e.name, e.ip);
            }
            None => {
                let _ = writeln!(s, "exit node: none");
            }
        }
        let _ = writeln!(s, "peers: {}", self.peers.len());
        for p in &self.peers {
            let endpoint = p.endpoint.map_or_else(|| "-".to_owned(), |e| e.to_string());
            let seen = p
                .last_seen_secs
                .map_or_else(|| "never".to_owned(), |t| format!("{t}s ago"));
            let mut used: Vec<String> = p.routes.iter().map(|&(n, l)| format_cidr(n, l)).collect();
            if p.exit {
                used.push("exit node".to_owned());
            }
            let routes = if used.is_empty() {
                "-".to_owned()
            } else {
                used.join(",")
            };
            let _ = writeln!(
                s,
                "  {:<20} {:<15} {:<8} {:<21} seen {:<10} routes {routes}",
                p.name, p.ip, p.path, endpoint, seen
            );
        }
        let c = &self.counters;
        let _ = writeln!(
            s,
            "packets: sent {} received {} dropped {}",
            c.tx_ip,
            c.rx_ip,
            c.drop_malformed
                + c.drop_no_route
                + c.drop_unknown_peer
                + c.drop_queue_full
                + c.drop_handshake_failed
                + c.drop_no_path
                + c.drop_inbound_src
                + c.drop_inbound_dst
        );
        s
    }
}

// ---------------------------------------------------------------------------
// engine
// ---------------------------------------------------------------------------

/// How a packet reached us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetPath {
    Direct(SocketAddrV4),
    /// Inside a RELAY from the lighthouse; the address is the sender's mesh
    /// IP, filled in by the lighthouse from its authenticated session.
    Relay(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Lighthouse,
    Peer(Ipv4Addr),
}

#[derive(Default)]
struct Out {
    udp: Vec<(SocketAddrV4, Vec<u8>)>,
    dev: Vec<Vec<u8>>,
    /// HS1s that passed the cheap checks. The Diffie-Hellman work for the
    /// answer is done by the caller with the engine lock released, then
    /// handed to [`Engine::complete_hs1`].
    jobs: Vec<Hs1Job>,
    /// A newer CRL to save (version, encoded). The engine never does I/O; the
    /// caller writes it once the lock is released.
    persist_crl: Option<(u64, Vec<u8>)>,
}

/// An admitted HS1 waiting for its HS2 to be computed.
struct Hs1Job {
    path: NetPath,
    init_idx: u32,
    msg: Vec<u8>,
    key: Hs1Key,
    src: Ipv4Addr,
}

/// Our long-term secrets, immutable, so the handshake math can run without
/// the engine lock.
struct Creds {
    key: [u8; 32],
    cert: Vec<u8>,
}

/// The responder's half of the work for an HS1: read msg1 (no secret
/// operation) and write msg2 (three X25519 operations).
fn compute_hs2(creds: &Creds, msg: &[u8]) -> Option<(Responder, Vec<u8>)> {
    let mut r = Responder::new(&creds.key, creds.cert.clone()).ok()?;
    r.read_msg1(msg).ok()?;
    let m2 = r.write_msg2().ok()?;
    Some((r, m2))
}

enum HookEvent {
    Routes(Vec<RouteEntry>),
    Exit(Option<ExitInfo>),
    Endpoints(Vec<Ipv4Addr>),
}

struct Hs3 {
    pkt: Vec<u8>,
    tries: u32,
    next: Instant,
}

struct Sess {
    s: Session,
    remote_idx: u32,
    target: Target,
    initiator: bool,
    created: Instant,
    last_rx: Instant,
    /// Has an authenticated packet arrived on this session?
    heard: bool,
    /// Initiator only: HS3, resent until `heard`.
    hs3: Option<Hs3>,
    last_dup_ping: Option<Instant>,
    /// Responder only: the path the HS1 arrived on. A repeated HS3 is
    /// answered there and nowhere else.
    hs_path: Option<NetPath>,
}

impl Sess {
    /// An initiator session is usable once the responder proved it holds it;
    /// a responder session is usable at once.
    fn usable(&self) -> bool {
        !self.initiator || self.heard
    }
}

struct PendingInit {
    init: Initiator,
    hs1: Vec<u8>,
    target: Target,
    tries: u32,
    next: Instant,
    /// Direct addresses this HS1 went to; a direct HS2 is accepted only from
    /// one of them.
    sent_to: Vec<SocketAddrV4>,
    /// Immediate restarts after a wrong-peer answer (see `on_hs2`).
    restarts: u8,
}

/// Addresses remembered per pending handshake.
const MAX_SENT_TO: usize = 64;
/// Immediate restarts after an authentic HS2 from the wrong party.
const MAX_HS_RESTARTS: u8 = 3;

struct Peer {
    cert: Cert,
    /// Candidates from the lighthouse's PEER messages.
    endpoints: Vec<SocketAddrV4>,
    /// Addresses authenticated packets came from.
    learned: Vec<SocketAddrV4>,
    listed_at: Instant,
    last_rx: Option<Instant>,
    /// Direct endpoint and when it stops counting as direct.
    direct: Option<(SocketAddrV4, Instant)>,
    queue: VecDeque<Vec<u8>>,
    /// Local index of our pending outgoing handshake.
    hs: Option<u32>,
    hs_cooldown: Option<Instant>,
    last_ping: Option<Instant>,
    /// Local indexes of this peer's sessions, oldest first.
    sessions: Vec<u32>,
}

impl Peer {
    fn new(cert: Cert, now: Instant) -> Peer {
        Peer {
            cert,
            endpoints: Vec::new(),
            learned: Vec::new(),
            listed_at: now,
            last_rx: None,
            direct: None,
            queue: VecDeque::new(),
            hs: None,
            hs_cooldown: None,
            last_ping: None,
            sessions: Vec::new(),
        }
    }

    fn candidates(&self) -> Vec<SocketAddrV4> {
        let mut v = self.endpoints.clone();
        for l in &self.learned {
            if !v.contains(l) {
                v.push(*l);
            }
        }
        v
    }
}

struct LhState {
    addr: Option<SocketAddrV4>,
    /// Newest session that has heard from the lighthouse.
    sess: Option<u32>,
    last_rx: Option<Instant>,
    /// Local index of our pending handshake.
    init: Option<u32>,
    last_register: Option<Instant>,
    next_attempt: Instant,
}

struct Engine {
    name: String,
    creds: Arc<Creds>,
    ca_pub: [u8; 32],
    /// Our listening port, for the endpoints we report.
    port: u16,
    timing: Timing,
    relay_only: bool,
    policy: Policy,
    own_serial: u64,
    local_endpoints: Vec<SocketAddrV4>,
    crl: Option<Crl>,
    lh: LhState,
    sessions: HashMap<u32, Sess>,
    inits: HashMap<u32, PendingInit>,
    /// Half-open handshakes by how the HS1 arrived: over UDP, or relayed by
    /// the lighthouse. Separate tables and budgets, so flooding one path
    /// cannot lock out the other.
    half_direct: HalfOpenTable<NetPath>,
    half_relayed: HalfOpenTable<NetPath>,
    hs1_ip: IpLimiter,
    hs1_global: TokenBucket,
    hs1_relayed: IpLimiter,
    peers: HashMap<Ipv4Addr, Peer>,
    table: RouteTable,
    dirty: bool,
    warned: HashSet<(Ipv4Addr, u8, String)>,
    notified_endpoints: Vec<Ipv4Addr>,
    events: Option<Sender<HookEvent>>,
    ctr: Counters,
    allow_loopback: bool,
}

fn push_unique(v: &mut Vec<SocketAddrV4>, a: SocketAddrV4, cap: usize) -> bool {
    if v.contains(&a) {
        return false;
    }
    if v.len() >= cap {
        v.remove(0);
    }
    v.push(a);
    true
}

impl Engine {
    fn anchor(&self) -> TrustAnchor<'_> {
        TrustAnchor {
            ca_pub: &self.ca_pub,
            crl: self.crl.as_ref(),
            now: now_unix(),
        }
    }

    /// May `e` be used as a peer's endpoint? (See [`endpoint_allowed`].)
    fn endpoint_ok(&self, e: &SocketAddrV4) -> bool {
        // The test switch also stops treating a loopback lighthouse as "the
        // lighthouse's own address", since every test node shares it.
        let lh: Vec<Ipv4Addr> = self
            .lh
            .addr
            .map(|a| *a.ip())
            .filter(|ip| !(self.allow_loopback && ip.is_loopback()))
            .into_iter()
            .collect();
        endpoint_allowed(
            e,
            (self.policy.ip, self.policy.prefix),
            &lh,
            self.allow_loopback,
        )
    }

    fn alloc_idx(&self) -> u32 {
        loop {
            let i = rand::random::<u32>();
            if i != 0
                && !self.sessions.contains_key(&i)
                && !self.inits.contains_key(&i)
                && !self.half_direct.contains(i)
                && !self.half_relayed.contains(i)
            {
                return i;
            }
        }
    }

    fn lh_usable(&self) -> bool {
        self.lh.sess.is_some() && self.lh.addr.is_some()
    }

    fn seal_wire(&mut self, idx: u32, msg: &Message) -> Option<Vec<u8>> {
        let s = self.sessions.get_mut(&idx)?;
        let plain = msg.encode().ok()?;
        let (counter, ct) = s.s.seal(&plain).ok()?;
        Packet::Data {
            receiver_idx: s.remote_idx,
            counter,
            ciphertext: ct,
        }
        .encode()
        .ok()
    }

    /// Send a ready wire packet to the lighthouse.
    fn send_lighthouse(&mut self, msg: &Message, out: &mut Out) -> bool {
        let (Some(idx), Some(addr)) = (self.lh.sess, self.lh.addr) else {
            return false;
        };
        match self.seal_wire(idx, msg) {
            Some(w) => {
                out.udp.push((addr, w));
                true
            }
            None => false,
        }
    }

    /// Wrap a wire packet for `dst` in a RELAY through the lighthouse.
    fn relay_wire(&mut self, dst: Ipv4Addr, inner: Vec<u8>, out: &mut Out) -> bool {
        if inner.len() > MAX_RELAY_INNER {
            return false;
        }
        self.send_lighthouse(&Message::Relay { ip: dst, inner }, out)
    }

    /// Deliver a wire packet along `path`.
    fn send_path(&mut self, path: NetPath, wire: Vec<u8>, out: &mut Out) {
        match path {
            NetPath::Direct(a) => out.udp.push((a, wire)),
            NetPath::Relay(ip) => {
                self.relay_wire(ip, wire, out);
            }
        }
    }

    fn send_msg(&mut self, idx: u32, path: NetPath, msg: &Message, out: &mut Out) {
        if let Some(w) = self.seal_wire(idx, msg) {
            self.send_path(path, w, out);
        }
    }

    /// Handshake packets for a peer go through the relay and to every known
    /// endpoint at once; the first to complete wins. Returns the direct
    /// addresses used.
    fn send_hs(
        &mut self,
        target: Target,
        wire: &[u8],
        extra: Option<SocketAddrV4>,
        out: &mut Out,
    ) -> Vec<SocketAddrV4> {
        let mut sent = Vec::new();
        match target {
            Target::Lighthouse => {
                if let Some(a) = self.lh.addr {
                    out.udp.push((a, wire.to_vec()));
                    sent.push(a);
                }
            }
            Target::Peer(ip) => {
                if self.lh_usable() {
                    self.relay_wire(ip, wire.to_vec(), out);
                }
                if !self.relay_only {
                    let mut c = self
                        .peers
                        .get(&ip)
                        .map(Peer::candidates)
                        .unwrap_or_default();
                    if let Some(e) = extra {
                        if !c.contains(&e) {
                            c.push(e);
                        }
                    }
                    for a in c {
                        out.udp.push((a, wire.to_vec()));
                        sent.push(a);
                    }
                }
            }
        }
        sent
    }

    // ----- input -----

    fn on_udp(&mut self, now: Instant, src: SocketAddrV4, buf: &[u8], out: &mut Out) {
        self.on_wire(now, NetPath::Direct(src), buf, out);
    }

    fn on_wire(&mut self, now: Instant, path: NetPath, buf: &[u8], out: &mut Out) {
        let Ok(pkt) = Packet::decode(buf) else {
            return;
        };
        match pkt {
            Packet::Hs1 { init_idx, msg } => self.on_hs1(now, path, init_idx, &msg, out),
            Packet::Hs2 {
                resp_idx,
                init_idx,
                msg,
            } => self.on_hs2(now, path, resp_idx, init_idx, &msg, out),
            Packet::Hs3 { resp_idx, msg } => self.on_hs3(now, path, resp_idx, &msg, out),
            Packet::Data {
                receiver_idx,
                counter,
                ciphertext,
            } => self.on_data(now, path, receiver_idx, counter, &ciphertext, out),
            // enrollment packets are for the join client and the lighthouse
            _ => {}
        }
    }

    // ----- handshake: responder -----

    fn half_for(&mut self, path: NetPath) -> &mut HalfOpenTable<NetPath> {
        match path {
            NetPath::Direct(_) => &mut self.half_direct,
            NetPath::Relay(_) => &mut self.half_relayed,
        }
    }

    /// Take a half-open handshake out of whichever table holds it.
    fn take_half(&mut self, resp_idx: u32) -> Option<HalfOpen<NetPath>> {
        self.half_direct
            .take(resp_idx)
            .or_else(|| self.half_relayed.take(resp_idx))
    }

    /// The cheap part of answering an HS1, under the engine lock: rate
    /// limits (per source, so a flood from one address or one relayed peer
    /// is cut before it costs anything), the duplicate cache, and the
    /// half-open budget of this path and source. What is left is queued in
    /// `out.jobs` for the Diffie-Hellman work.
    fn on_hs1(&mut self, now: Instant, path: NetPath, init_idx: u32, msg: &[u8], out: &mut Out) {
        if self.relay_only && matches!(path, NetPath::Direct(_)) {
            return;
        }
        let src = match path {
            NetPath::Direct(a) => *a.ip(),
            NetPath::Relay(ip) => ip,
        };
        let allowed = match path {
            NetPath::Direct(_) => {
                let global = self.timing.hs1_direct_global;
                self.hs1_ip.allow(src, now) && self.hs1_global.allow(global, now)
            }
            NetPath::Relay(_) => self.hs1_relayed.allow(src, now),
        };
        if !allowed {
            self.ctr.handshakes_limited += 1;
            return;
        }
        let key = hs1_key(init_idx, msg);
        if let Some(hs2) = self.half_for(path).cached_hs2(&key).map(<[u8]>::to_vec) {
            self.send_path(path, hs2, out);
            return;
        }
        let table = self.half_for(path);
        table.purge(now);
        if !table.has_room(src) {
            self.ctr.handshakes_limited += 1;
            return;
        }
        out.jobs.push(Hs1Job {
            path,
            init_idx,
            msg: msg.to_vec(),
            key,
            src,
        });
    }

    /// The rest of an HS1, with the HS2 computed (or not: `None` for a
    /// message that did not parse).
    fn complete_hs1(
        &mut self,
        now: Instant,
        job: Hs1Job,
        computed: Option<(Responder, Vec<u8>)>,
        out: &mut Out,
    ) {
        let Some((responder, m2)) = computed else {
            return;
        };
        let resp_idx = self.alloc_idx();
        let Ok(wire) = (Packet::Hs2 {
            resp_idx,
            init_idx: job.init_idx,
            msg: m2,
        })
        .encode() else {
            return;
        };
        let stored = self.half_for(job.path).insert(
            resp_idx,
            job.key,
            job.src,
            responder,
            wire.clone(),
            now,
            job.path,
        );
        if stored {
            self.send_path(job.path, wire, out);
        }
    }

    /// Do the queued Diffie-Hellman work inline. The daemon does it with the
    /// lock released ([`Shared::with`]); this is for callers that own the
    /// engine outright.
    #[cfg(test)]
    #[allow(dead_code)]
    fn run_jobs(&mut self, now: Instant, out: &mut Out) {
        for job in std::mem::take(&mut out.jobs) {
            let computed = compute_hs2(&self.creds.clone(), &job.msg);
            self.complete_hs1(now, job, computed, out);
        }
    }

    fn on_hs3(&mut self, now: Instant, path: NetPath, resp_idx: u32, msg: &[u8], out: &mut Out) {
        if self.relay_only && matches!(path, NetPath::Direct(_)) {
            return;
        }
        let Some(mut h) = self.take_half(resp_idx) else {
            // Repeated HS3 for a session we built: the initiator has not
            // heard from us yet. Answer on the path its HS1 arrived on, not
            // on the (unauthenticated) path of the repeat.
            let reply = self.sessions.get_mut(&resp_idx).and_then(|s| {
                let ok = !s.initiator
                    && !s.heard
                    && s.last_dup_ping.is_none_or(|t| {
                        now.saturating_duration_since(t) >= Duration::from_millis(200)
                    });
                if ok {
                    s.last_dup_ping = Some(now);
                }
                s.hs_path.filter(|_| ok)
            });
            if let Some(to) = reply {
                self.send_msg(resp_idx, to, &Message::Ping, out);
            }
            return;
        };
        let Some(responder) = h.take_responder() else {
            return;
        };
        let hs1_path = h.ctx;
        let init_idx = h.init_idx;
        let (own_ip, own_prefix) = (self.policy.ip, self.policy.prefix);
        let learn_ok = matches!(path, NetPath::Direct(a) if self.endpoint_ok(&a));
        // A handshake that came through the lighthouse is bound to the mesh
        // IP the lighthouse named, on the HS1 path and on the HS3 path alike.
        let bound_to: Vec<Ipv4Addr> = [hs1_path, path]
            .into_iter()
            .filter_map(|p| match p {
                NetPath::Relay(ip) => Some(ip),
                NetPath::Direct(_) => None,
            })
            .collect();
        let res = {
            let anchor = self.anchor();
            responder.read_msg3(msg, &anchor, |p| {
                let c = &p.cert;
                if c.kind != Kind::Node {
                    return Err(Error::invalid("not a node certificate"));
                }
                if c.ip == own_ip || !net_contains(own_ip, own_prefix, c.ip) {
                    return Err(Error::invalid("address outside the mesh network"));
                }
                if bound_to.iter().any(|&v| v != c.ip) {
                    return Err(Error::invalid("relayed from another address"));
                }
                Ok(())
            })
        };
        let (session, ident) = match res {
            Ok(x) => x,
            Err(ReadFailure::Unchanged(responder, _)) => {
                // Not a genuine msg3 for this handshake: it stays pending
                // (with its original expiry) for the real one.
                self.half_for(hs1_path)
                    .put_back(h.with_responder(*responder));
                return;
            }
            Err(ReadFailure::Rejected(_)) => {
                self.ctr.handshakes_rejected += 1;
                return;
            }
        };
        let ip = ident.cert.ip;
        if !self.adopt_peer_cert(&ident, now) {
            self.ctr.handshakes_rejected += 1;
            return;
        }
        self.ctr.handshakes_completed += 1;
        self.sessions.insert(
            resp_idx,
            Sess {
                s: session,
                remote_idx: init_idx,
                target: Target::Peer(ip),
                initiator: false,
                created: now,
                last_rx: now,
                heard: false,
                hs3: None,
                last_dup_ping: Some(now),
                hs_path: Some(hs1_path),
            },
        );
        if let Some(p) = self.peers.get_mut(&ip) {
            p.sessions.push(resp_idx);
            p.last_rx = Some(now);
            if let (NetPath::Direct(a), true) = (path, learn_ok) {
                if push_unique(&mut p.learned, a, MAX_LEARNED) {
                    self.dirty = true;
                }
            }
        }
        self.cap_peer_sessions(ip);
        // Confirm the session to the initiator right away, where its HS1
        // came from.
        self.send_msg(resp_idx, hs1_path, &Message::Ping, out);
        self.flush_queue(ip, now, out);
    }

    /// Record the certificate a handshake produced. Returns false if the
    /// identity is stale (an older certificate with a different key).
    fn adopt_peer_cert(&mut self, ident: &PeerIdentity, now: Instant) -> bool {
        let cert = &ident.cert;
        match self.peers.get(&cert.ip) {
            Some(p) if p.cert.serial > cert.serial && p.cert.pubkey != cert.pubkey => false,
            Some(_) => {
                self.update_peer_cert(cert.clone());
                true
            }
            None => {
                if self.peers.len() >= MAX_PEERS {
                    return false;
                }
                self.peers.insert(cert.ip, Peer::new(cert.clone(), now));
                self.dirty = true;
                true
            }
        }
    }

    /// Replace a peer's certificate by a newer one (higher serial); drop its
    /// sessions if the key changed. Same or lower serial: keep what we have.
    fn update_peer_cert(&mut self, cert: Cert) {
        let ip = cert.ip;
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        if cert.serial <= p.cert.serial {
            return;
        }
        let key_changed = p.cert.pubkey != cert.pubkey;
        p.cert = cert;
        self.dirty = true;
        if key_changed {
            self.drop_peer_sessions(ip);
        }
    }

    // ----- handshake: initiator -----

    fn start_handshake(&mut self, target: Target, now: Instant, out: &mut Out) {
        self.start_handshake_restart(target, 0, now, out);
    }

    fn start_handshake_restart(
        &mut self,
        target: Target,
        restarts: u8,
        now: Instant,
        out: &mut Out,
    ) {
        let Ok(mut init) = Initiator::new(&self.creds.key, self.creds.cert.clone()) else {
            return;
        };
        let Ok(m1) = init.write_msg1() else {
            return;
        };
        let idx = self.alloc_idx();
        let Ok(wire) = (Packet::Hs1 {
            init_idx: idx,
            msg: m1,
        })
        .encode() else {
            return;
        };
        match target {
            Target::Lighthouse => self.lh.init = Some(idx),
            Target::Peer(ip) => match self.peers.get_mut(&ip) {
                Some(p) => p.hs = Some(idx),
                None => return,
            },
        }
        let sent_to = self.send_hs(target, &wire, None, out);
        self.inits.insert(
            idx,
            PendingInit {
                init,
                hs1: wire,
                target,
                tries: 1,
                next: now + self.timing.handshake_retry,
                sent_to,
                restarts,
            },
        );
    }

    fn ensure_handshake(&mut self, ip: Ipv4Addr, now: Instant, out: &mut Out) {
        let Some(p) = self.peers.get(&ip) else {
            return;
        };
        let waiting_for_answer = p.sessions.iter().any(|i| {
            self.sessions
                .get(i)
                .is_some_and(|s| s.initiator && !s.heard)
        });
        if p.hs.is_some() || waiting_for_answer || p.hs_cooldown.is_some_and(|t| now < t) {
            return;
        }
        self.start_handshake(Target::Peer(ip), now, out);
    }

    fn on_init_failed(&mut self, target: Target, now: Instant) {
        let retry = self.timing.handshake_retry;
        match target {
            Target::Lighthouse => {
                self.lh.init = None;
                self.lh.next_attempt = now + retry;
            }
            Target::Peer(ip) => {
                if let Some(p) = self.peers.get_mut(&ip) {
                    p.hs = None;
                    p.hs_cooldown = Some(now + retry);
                    self.ctr.drop_handshake_failed += p.queue.len() as u64;
                    p.queue.clear();
                }
            }
        }
    }

    fn on_hs2(
        &mut self,
        now: Instant,
        path: NetPath,
        resp_idx: u32,
        init_idx: u32,
        msg: &[u8],
        out: &mut Out,
    ) {
        let Some(pi) = self.inits.get(&init_idx) else {
            return;
        };
        let target = pi.target;
        let allowed = match (target, path) {
            // a direct HS2 only from an address this HS1 was sent to
            (Target::Lighthouse, NetPath::Direct(a)) => pi.sent_to.contains(&a),
            (Target::Lighthouse, NetPath::Relay(_)) => false,
            (Target::Peer(_), NetPath::Direct(a)) => !self.relay_only && pi.sent_to.contains(&a),
            (Target::Peer(ip), NetPath::Relay(src)) => src == ip,
        };
        if !allowed {
            return;
        }
        let Some(PendingInit {
            init,
            hs1,
            target,
            tries,
            next,
            sent_to,
            restarts,
        }) = self.inits.remove(&init_idx)
        else {
            return;
        };
        let res = {
            let anchor = self.anchor();
            init.read_msg2(msg, &anchor, |p| match target {
                Target::Lighthouse if p.cert.kind == Kind::Lighthouse => Ok(()),
                Target::Peer(ip) if p.cert.kind == Kind::Node && p.cert.ip == ip => Ok(()),
                _ => Err(Error::invalid("responder is not who we expected")),
            })
        };
        let accepted = match res {
            Ok(a) => a,
            Err(ReadFailure::Unchanged(init, _)) => {
                // Garbage, or a forged copy: not an answer to our HS1. The
                // handshake and everything queued behind it carry on.
                self.inits.insert(
                    init_idx,
                    PendingInit {
                        init: *init,
                        hs1,
                        target,
                        tries,
                        next,
                        sent_to,
                        restarts,
                    },
                );
                return;
            }
            Err(ReadFailure::Rejected(_)) => {
                self.ctr.handshakes_rejected += 1;
                // An authentic answer from the wrong party over UDP (a
                // stale NAT mapping now owned by another node, say) says
                // nothing about the peer we want, whose own HS2 may still
                // come through the relay: start over at once, keeping the
                // queue, a few times before giving up.
                if let (Target::Peer(_), NetPath::Direct(_)) = (target, path) {
                    if restarts < MAX_HS_RESTARTS {
                        self.start_handshake_restart(target, restarts + 1, now, out);
                        return;
                    }
                }
                self.on_init_failed(target, now);
                return;
            }
        };
        let Ok((m3, session, ident)) = accepted.write_msg3() else {
            self.on_init_failed(target, now);
            return;
        };
        if matches!(target, Target::Peer(_)) && !self.adopt_peer_cert(&ident, now) {
            self.ctr.handshakes_rejected += 1;
            self.on_init_failed(target, now);
            return;
        }
        let Ok(hs3) = (Packet::Hs3 { resp_idx, msg: m3 }).encode() else {
            self.on_init_failed(target, now);
            return;
        };
        self.ctr.handshakes_completed += 1;
        self.sessions.insert(
            init_idx,
            Sess {
                s: session,
                remote_idx: resp_idx,
                target,
                initiator: true,
                created: now,
                last_rx: now,
                heard: false,
                hs3: Some(Hs3 {
                    pkt: hs3.clone(),
                    tries: 1,
                    next: now + self.timing.handshake_retry,
                }),
                last_dup_ping: None,
                hs_path: None,
            },
        );
        let mut extra = None;
        let learn_ok = matches!(path, NetPath::Direct(a) if self.endpoint_ok(&a));
        match target {
            Target::Lighthouse => self.lh.init = None,
            Target::Peer(ip) => {
                if let Some(p) = self.peers.get_mut(&ip) {
                    p.hs = None;
                    p.sessions.push(init_idx);
                    p.last_rx = Some(now);
                    if let (NetPath::Direct(a), true) = (path, learn_ok) {
                        extra = Some(a);
                        if push_unique(&mut p.learned, a, MAX_LEARNED) {
                            self.dirty = true;
                        }
                    }
                }
                self.cap_peer_sessions(ip);
            }
        }
        self.send_hs(target, &hs3, extra, out);
    }

    // ----- transport -----

    fn on_data(
        &mut self,
        now: Instant,
        path: NetPath,
        idx: u32,
        counter: u64,
        ct: &[u8],
        out: &mut Out,
    ) {
        let relay_only = self.relay_only;
        let Some(s) = self.sessions.get_mut(&idx) else {
            return;
        };
        // Which paths may carry this session?
        match (s.target, path) {
            (Target::Lighthouse, NetPath::Relay(_)) => return,
            (Target::Peer(_), NetPath::Direct(_)) if relay_only => return,
            (Target::Peer(ip), NetPath::Relay(src)) if src != ip => return,
            _ => {}
        }
        let Ok(plain) = s.s.open(counter, ct) else {
            return;
        };
        s.last_rx = now;
        let first = !s.heard;
        s.heard = true;
        let confirms = first && s.initiator;
        if confirms {
            s.hs3 = None;
        }
        let (target, created) = (s.target, s.created);
        let Ok(msg) = Message::decode(&plain) else {
            return;
        };
        match target {
            Target::Lighthouse => self.lh_rx(now, idx, created, confirms, path, msg, out),
            Target::Peer(ip) => self.peer_rx(now, ip, confirms, idx, path, msg, out),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lh_rx(
        &mut self,
        now: Instant,
        idx: u32,
        created: Instant,
        confirms: bool,
        path: NetPath,
        msg: Message,
        out: &mut Out,
    ) {
        self.lh.last_rx = Some(now);
        let newest = self
            .lh
            .sess
            .and_then(|i| self.sessions.get(&i))
            .is_none_or(|cur| created >= cur.created);
        if (confirms || self.lh.sess.is_none()) && newest {
            let first_up = self.lh.sess.is_none();
            self.lh.sess = Some(idx);
            if first_up {
                eprintln!("meshd: connected to lighthouse");
            }
            // register right away
            self.lh.last_register = None;
        }
        match msg {
            Message::Ping => self.send_msg(idx, path, &Message::Pong, out),
            Message::Pong => {}
            Message::Peer { endpoints, cert } => self.on_peer_msg(now, endpoints, &cert),
            Message::Crl(bytes) => self.on_crl(&bytes, out),
            Message::Relay { ip, inner } => {
                // Only the lighthouse relays, and only once: anything it
                // relays is processed like a UDP packet from that peer.
                self.on_wire(now, NetPath::Relay(ip), &inner, out);
            }
            _ => {}
        }
        if confirms && self.lh.sess == Some(idx) {
            self.send_register(now, out);
        }
    }

    /// The machine's addresses or subnets changed (the laptop moved
    /// networks): report the new endpoints to the lighthouse and rebuild the
    /// route table, which skips routes that overlap a local subnet.
    fn set_local(
        &mut self,
        now: Instant,
        ips: &[Ipv4Addr],
        subnets: Vec<(Ipv4Addr, u8)>,
        out: &mut Out,
    ) {
        let mut eps: Vec<SocketAddrV4> = Vec::new();
        for ip in ips {
            let e = SocketAddrV4::new(*ip, self.port);
            if !eps.contains(&e) {
                eps.push(e);
            }
        }
        eps.truncate(MAX_ENDPOINTS);
        let moved = eps != self.local_endpoints;
        self.local_endpoints = eps;
        if self.policy.local_subnets != subnets {
            self.policy.local_subnets = subnets;
            // a route skipped under the new subnets deserves its warning
            self.warned.clear();
            self.dirty = true;
        }
        if moved && self.lh_usable() {
            self.send_register(now, out);
        }
    }

    fn send_register(&mut self, now: Instant, out: &mut Out) {
        let mut endpoints = self.local_endpoints.clone();
        endpoints.truncate(MAX_ENDPOINTS);
        if self.send_lighthouse(&Message::Register { endpoints }, out) {
            self.lh.last_register = Some(now);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn peer_rx(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        confirms: bool,
        idx: u32,
        path: NetPath,
        msg: Message,
        out: &mut Out,
    ) {
        let direct_window = self.timing.direct_window;
        let relay_only = self.relay_only;
        let src_ok = matches!(path, NetPath::Direct(a) if self.endpoint_ok(&a));
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        p.last_rx = Some(now);
        if let (NetPath::Direct(a), true) = (path, src_ok) {
            if push_unique(&mut p.learned, a, MAX_LEARNED) {
                self.dirty = true;
            }
        }
        match msg {
            Message::Ping => self.send_msg(idx, path, &Message::Pong, out),
            Message::Pong => {
                // The only thing that makes a peer direct: an authenticated
                // PONG that arrived on the underlay from a usable address.
                if let (NetPath::Direct(a), true, false) = (path, src_ok, relay_only) {
                    let changed = p.direct.is_none_or(|(old, until)| old != a || until <= now);
                    p.direct = Some((a, now + direct_window));
                    if changed {
                        self.dirty = true;
                    }
                }
            }
            Message::Ip(pkt) => self.deliver(ip, &pkt, out),
            _ => {}
        }
        if confirms {
            self.flush_queue(ip, now, out);
        }
    }

    /// Inbound IP packet from an authenticated peer.
    fn deliver(&mut self, ip: Ipv4Addr, pkt: &[u8], out: &mut Out) {
        let Some(info) = routing::parse_ipv4(pkt) else {
            self.ctr.drop_malformed += 1;
            return;
        };
        let Some(peer) = self.peers.get(&ip) else {
            return;
        };
        match routing::check_inbound(&self.policy, &self.table, &peer.cert, info.src, info.dst) {
            Ok(()) => {
                self.ctr.rx_ip += 1;
                out.dev.push(pkt[..info.len].to_vec());
            }
            Err(DropReason::SourceNotAllowed) => self.ctr.drop_inbound_src += 1,
            Err(_) => self.ctr.drop_inbound_dst += 1,
        }
    }

    // ----- outbound -----

    fn on_device_packet(&mut self, now: Instant, pkt: &[u8], out: &mut Out) {
        let Some(info) = routing::parse_ipv4(pkt) else {
            self.ctr.drop_malformed += 1;
            return;
        };
        let decision = {
            let peers = &self.peers;
            routing::select_outbound(
                &self.policy,
                &self.table,
                |ip| peers.contains_key(&ip),
                info.dst,
            )
        };
        match decision {
            Outbound::Peer(ip) => self.send_ip(ip, pkt[..info.len].to_vec(), now, out),
            Outbound::Drop(DropReason::UnknownPeer) => self.ctr.drop_unknown_peer += 1,
            Outbound::Drop(_) => self.ctr.drop_no_route += 1,
        }
    }

    /// Newest session of a peer that may carry data.
    fn best_session(&self, ip: Ipv4Addr) -> Option<u32> {
        let p = self.peers.get(&ip)?;
        p.sessions
            .iter()
            .rev()
            .find(|i| self.sessions.get(i).is_some_and(Sess::usable))
            .copied()
    }

    fn direct_endpoint(&self, ip: Ipv4Addr, now: Instant) -> Option<SocketAddrV4> {
        if self.relay_only {
            return None;
        }
        self.peers
            .get(&ip)?
            .direct
            .filter(|(_, until)| *until > now)
            .map(|(a, _)| a)
    }

    fn send_ip(&mut self, ip: Ipv4Addr, pkt: Vec<u8>, now: Instant, out: &mut Out) {
        match self.best_session(ip) {
            Some(idx) => self.send_data(ip, idx, pkt, now, out),
            None => {
                let Some(p) = self.peers.get_mut(&ip) else {
                    return;
                };
                if p.queue.len() >= QUEUE_LIMIT {
                    self.ctr.drop_queue_full += 1;
                } else {
                    p.queue.push_back(pkt);
                }
                self.ensure_handshake(ip, now, out);
            }
        }
    }

    fn send_data(&mut self, ip: Ipv4Addr, idx: u32, pkt: Vec<u8>, now: Instant, out: &mut Out) {
        let path = match self.direct_endpoint(ip, now) {
            Some(a) => NetPath::Direct(a),
            None if self.lh_usable() => NetPath::Relay(ip),
            None => {
                self.ctr.drop_no_path += 1;
                return;
            }
        };
        self.ctr.tx_ip += 1;
        self.send_msg(idx, path, &Message::Ip(pkt), out);
    }

    fn flush_queue(&mut self, ip: Ipv4Addr, now: Instant, out: &mut Out) {
        let Some(idx) = self.best_session(ip) else {
            return;
        };
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        let queued: Vec<Vec<u8>> = p.queue.drain(..).collect();
        for pkt in queued {
            self.send_data(ip, idx, pkt, now, out);
        }
    }

    // ----- lighthouse messages -----

    fn on_peer_msg(&mut self, now: Instant, endpoints: Vec<SocketAddrV4>, cert_bytes: &[u8]) {
        let Ok(cert) = Cert::decode(cert_bytes) else {
            return;
        };
        // A certificate we already hold and verified needs no second
        // Ed25519 check (revocations remove peers when the CRL arrives).
        let known = self.peers.get(&cert.ip).is_some_and(|p| p.cert == cert);
        let ok = cert.kind == Kind::Node
            && cert.ip != self.policy.ip
            && net_contains(self.policy.ip, self.policy.prefix, cert.ip)
            && cert.serial != self.own_serial
            && (known
                || cert
                    .verify(&self.ca_pub, now_unix(), self.crl.as_ref())
                    .is_ok());
        if !ok {
            return;
        }
        let ip = cert.ip;
        match self.peers.get(&ip) {
            None => {
                if self.peers.len() >= MAX_PEERS {
                    return;
                }
                self.peers.insert(ip, Peer::new(cert, now));
                self.dirty = true;
            }
            Some(p) if p.cert.serial > cert.serial && p.cert.pubkey != cert.pubkey => return,
            Some(_) => self.update_peer_cert(cert),
        }
        let mut eps: Vec<SocketAddrV4> = Vec::new();
        for e in endpoints {
            if self.endpoint_ok(&e) && !eps.contains(&e) {
                eps.push(e);
            }
        }
        eps.truncate(MAX_ENDPOINTS);
        if let Some(p) = self.peers.get_mut(&ip) {
            p.listed_at = now;
            if p.endpoints != eps {
                p.endpoints = eps;
                self.dirty = true;
            }
        }
    }

    fn on_crl(&mut self, bytes: &[u8], out: &mut Out) {
        let Ok(crl) = Crl::decode(bytes) else {
            return;
        };
        if crl.verify(&self.ca_pub).is_err() {
            return;
        }
        if self.crl.as_ref().is_some_and(|c| crl.version <= c.version) {
            return;
        }
        // Saved by the caller after the lock is released. Versions only go
        // up in memory, and the writer refuses to go backwards, so a late
        // write cannot undo a newer one.
        out.persist_crl = Some((crl.version, bytes.to_vec()));
        if crl.contains(self.own_serial) {
            eprintln!("meshd: this node's certificate has been revoked");
        }
        let revoked: Vec<Ipv4Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| crl.contains(p.cert.serial))
            .map(|(ip, _)| *ip)
            .collect();
        self.crl = Some(crl);
        for ip in revoked {
            self.remove_peer(ip);
        }
    }

    // ----- removal -----

    fn remove_session(&mut self, idx: u32) {
        let Some(s) = self.sessions.remove(&idx) else {
            return;
        };
        match s.target {
            Target::Peer(ip) => {
                if let Some(p) = self.peers.get_mut(&ip) {
                    p.sessions.retain(|i| *i != idx);
                }
            }
            Target::Lighthouse => {
                if self.lh.sess == Some(idx) {
                    // fall back to the newest other session that has heard
                    self.lh.sess = self
                        .sessions
                        .iter()
                        .filter(|(_, s)| s.target == Target::Lighthouse && s.heard)
                        .max_by_key(|(_, s)| s.created)
                        .map(|(i, _)| *i);
                }
            }
        }
    }

    /// Remove a peer's oldest sessions beyond [`MAX_PEER_SESSIONS`].
    fn cap_peer_sessions(&mut self, ip: Ipv4Addr) {
        loop {
            let oldest = match self.peers.get(&ip) {
                Some(p) if p.sessions.len() > MAX_PEER_SESSIONS => p.sessions[0],
                _ => return,
            };
            self.remove_session(oldest);
        }
    }

    fn drop_peer_sessions(&mut self, ip: Ipv4Addr) {
        let idxs: Vec<u32> = self
            .peers
            .get(&ip)
            .map(|p| p.sessions.clone())
            .unwrap_or_default();
        for i in idxs {
            self.remove_session(i);
        }
        if let Some(p) = self.peers.get_mut(&ip) {
            p.direct = None;
        }
    }

    fn remove_peer(&mut self, ip: Ipv4Addr) {
        self.drop_peer_sessions(ip);
        if let Some(hs) = self.peers.get(&ip).and_then(|p| p.hs) {
            self.inits.remove(&hs);
        }
        if self.peers.remove(&ip).is_some() {
            self.dirty = true;
        }
    }

    // ----- timers -----

    fn lh_wants_handshake(&self, now: Instant) -> bool {
        if self.lh.init.is_some() || now < self.lh.next_attempt {
            return false;
        }
        let unanswered = self
            .sessions
            .values()
            .any(|s| s.target == Target::Lighthouse && s.initiator && !s.heard);
        if unanswered {
            return false;
        }
        match self.lh.sess.and_then(|i| self.sessions.get(&i)) {
            None => true,
            Some(s) => {
                s.initiator && now.saturating_duration_since(s.created) >= self.timing.rekey_after
            }
        }
    }

    fn lh_resolved(&mut self, now: Instant, addr: Option<SocketAddrV4>, out: &mut Out) {
        let Some(addr) = addr else {
            self.lh.next_attempt = now + self.timing.handshake_retry;
            return;
        };
        if self.lh.addr != Some(addr) {
            self.lh.addr = Some(addr);
            self.dirty = true;
            self.refilter_endpoints();
        }
        if self.lh_wants_handshake(now) {
            self.start_handshake(Target::Lighthouse, now, out);
        }
    }

    /// Drop stored endpoints that no longer pass the rules (the lighthouse
    /// address just changed).
    fn refilter_endpoints(&mut self) {
        let ips: Vec<Ipv4Addr> = self.peers.keys().copied().collect();
        for ip in ips {
            let keep = |e: &Vec<SocketAddrV4>, this: &Engine| -> Vec<SocketAddrV4> {
                e.iter().filter(|a| this.endpoint_ok(a)).copied().collect()
            };
            let (eps, learned) = match self.peers.get(&ip) {
                Some(p) => (keep(&p.endpoints, self), keep(&p.learned, self)),
                None => continue,
            };
            if let Some(p) = self.peers.get_mut(&ip) {
                p.endpoints = eps;
                p.learned = learned;
            }
        }
    }

    fn tick(&mut self, now: Instant, out: &mut Out) {
        self.half_direct.purge(now);
        self.half_relayed.purge(now);
        self.tick_inits(now, out);
        self.tick_hs3(now, out);
        self.tick_lighthouse(now, out);
        self.tick_peers(now, out);
    }

    fn tick_inits(&mut self, now: Instant, out: &mut Out) {
        let due: Vec<u32> = self
            .inits
            .iter()
            .filter(|(_, p)| p.next <= now)
            .map(|(i, _)| *i)
            .collect();
        for idx in due {
            let max = self.timing.handshake_tries;
            let retry = self.timing.handshake_retry;
            let Some(p) = self.inits.get_mut(&idx) else {
                continue;
            };
            if p.tries >= max {
                let target = p.target;
                self.inits.remove(&idx);
                self.on_init_failed(target, now);
                continue;
            }
            p.tries += 1;
            p.next = now + retry;
            let (wire, target) = (p.hs1.clone(), p.target);
            let sent = self.send_hs(target, &wire, None, out);
            if let Some(p) = self.inits.get_mut(&idx) {
                for a in sent {
                    if !p.sent_to.contains(&a) && p.sent_to.len() < MAX_SENT_TO {
                        p.sent_to.push(a);
                    }
                }
            }
        }
    }

    fn tick_hs3(&mut self, now: Instant, out: &mut Out) {
        let due: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.hs3.as_ref().is_some_and(|h| h.next <= now))
            .map(|(i, _)| *i)
            .collect();
        let retry = self.timing.handshake_retry;
        for idx in due {
            let Some(s) = self.sessions.get_mut(&idx) else {
                continue;
            };
            let target = s.target;
            let Some(h) = s.hs3.as_mut() else {
                continue;
            };
            if h.tries >= HS3_MAX_TRIES {
                self.remove_session(idx);
                self.on_init_failed(target, now);
                continue;
            }
            h.tries += 1;
            h.next = now + retry;
            let pkt = h.pkt.clone();
            self.send_hs(target, &pkt, None, out);
        }
    }

    fn tick_lighthouse(&mut self, now: Instant, out: &mut Out) {
        if let Some(last) = self.lh.last_rx {
            if now.saturating_duration_since(last) >= self.timing.lighthouse_dead_after {
                eprintln!("meshd: lighthouse silent; reconnecting");
                let dead: Vec<u32> = self
                    .sessions
                    .iter()
                    .filter(|(_, s)| s.target == Target::Lighthouse)
                    .map(|(i, _)| *i)
                    .collect();
                for i in dead {
                    self.remove_session(i);
                }
                self.lh.sess = None;
                self.lh.last_rx = None;
                self.lh.next_attempt = now;
            }
        }
        if self.lh_usable()
            && self
                .lh
                .last_register
                .is_none_or(|t| now.saturating_duration_since(t) >= self.timing.register_interval)
        {
            self.send_register(now, out);
        }
        // older lighthouse sessions (after a rekey) idle out
        let dead_after = self.timing.peer_dead_after;
        let current = self.lh.sess;
        let stale: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(i, s)| {
                s.target == Target::Lighthouse
                    && s.heard
                    && Some(**i) != current
                    && now.saturating_duration_since(s.last_rx) >= dead_after
            })
            .map(|(i, _)| *i)
            .collect();
        for i in stale {
            self.remove_session(i);
        }
    }

    fn tick_peers(&mut self, now: Instant, out: &mut Out) {
        let dead_after = self.timing.peer_dead_after;
        let ips: Vec<Ipv4Addr> = self.peers.keys().copied().collect();
        for ip in ips {
            // liveness: one clock per peer, not per session
            let (has_sessions, silent) = match self.peers.get(&ip) {
                Some(p) => (
                    !p.sessions.is_empty(),
                    p.last_rx
                        .is_none_or(|t| now.saturating_duration_since(t) >= dead_after),
                ),
                None => continue,
            };
            if has_sessions && silent {
                self.drop_peer_sessions(ip);
            }
            if let Some(p) = self.peers.get_mut(&ip) {
                if p.direct.is_some_and(|(_, until)| until <= now) {
                    p.direct = None;
                    self.dirty = true;
                }
            }
            // non-current sessions with no traffic for a while go away
            let best = self.best_session(ip);
            let stale: Vec<u32> = self
                .peers
                .get(&ip)
                .map(|p| p.sessions.clone())
                .unwrap_or_default()
                .into_iter()
                .filter(|i| {
                    Some(*i) != best
                        && self.sessions.get(i).is_some_and(|s| {
                            s.heard && now.saturating_duration_since(s.last_rx) >= dead_after
                        })
                })
                .collect();
            for i in stale {
                self.remove_session(i);
            }
            // queued packets without any handshake under way
            if self.best_session(ip).is_none()
                && self.peers.get(&ip).is_some_and(|p| !p.queue.is_empty())
            {
                self.ensure_handshake(ip, now, out);
            }
            // rekey: the initiator of the newest session starts over
            if let Some(idx) = self.best_session(ip) {
                let due = self.sessions.get(&idx).is_some_and(|s| {
                    s.initiator
                        && now.saturating_duration_since(s.created) >= self.timing.rekey_after
                });
                if due {
                    self.ensure_handshake(ip, now, out);
                }
                let ping_due = self.peers.get(&ip).is_some_and(|p| {
                    p.last_ping.is_none_or(|t| {
                        now.saturating_duration_since(t) >= self.timing.ping_interval
                    })
                });
                if ping_due {
                    self.do_ping(ip, idx, now, out);
                }
            }
            // forget peers the lighthouse no longer lists
            let prune = self.peers.get(&ip).is_some_and(|p| {
                p.sessions.is_empty()
                    && p.hs.is_none()
                    && p.queue.is_empty()
                    && now.saturating_duration_since(p.listed_at) >= self.timing.peer_prune_after
            });
            if prune {
                self.remove_peer(ip);
            }
        }
    }

    /// Direct PING to the current endpoint, or to every candidate if the
    /// peer is not direct; plus a relayed PING when not direct, so a peer
    /// that is only reachable through the lighthouse stays alive.
    fn do_ping(&mut self, ip: Ipv4Addr, idx: u32, now: Instant, out: &mut Out) {
        if let Some(p) = self.peers.get_mut(&ip) {
            p.last_ping = Some(now);
        }
        let direct = self.direct_endpoint(ip, now);
        if !self.relay_only {
            let targets = match direct {
                Some(a) => vec![a],
                None => self
                    .peers
                    .get(&ip)
                    .map(Peer::candidates)
                    .unwrap_or_default(),
            };
            if !targets.is_empty() {
                if let Some(w) = self.seal_wire(idx, &Message::Ping) {
                    for a in targets {
                        out.udp.push((a, w.clone()));
                    }
                }
            }
        }
        if direct.is_none() && self.lh_usable() {
            // sealed separately: the receiver drops copies of one packet
            if let Some(w) = self.seal_wire(idx, &Message::Ping) {
                self.relay_wire(ip, w, out);
            }
        }
    }

    // ----- bookkeeping -----

    fn send_event(&self, ev: HookEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    /// Recompute routes and notify hooks, if peers or addresses changed.
    fn finish(&mut self, now: Instant) {
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let table = {
            let certs: Vec<&Cert> = self.peers.values().map(|p| &p.cert).collect();
            routing::build_table(&self.policy, &certs)
        };
        for s in &table.skipped {
            if self.warned.insert((s.net, s.prefix, s.peer.clone())) {
                eprintln!(
                    "meshd: warning: not installing route {} from {}: {}",
                    format_cidr(s.net, s.prefix),
                    s.peer,
                    s.reason
                );
            }
        }
        if table.routes != self.table.routes {
            self.send_event(HookEvent::Routes(table.routes.clone()));
        }
        if table.exit != self.table.exit {
            self.send_event(HookEvent::Exit(table.exit.clone()));
        }
        self.table = table;
        let mut ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
        if let Some(a) = self.lh.addr {
            ips.insert(*a.ip());
        }
        // Only endpoints proven by a directly arrived, authenticated PONG:
        // what peers merely claim must not steer the platform's routes.
        for p in self.peers.values() {
            if let Some((a, until)) = p.direct {
                if until > now {
                    ips.insert(*a.ip());
                }
            }
        }
        let ips: Vec<Ipv4Addr> = ips.into_iter().collect();
        if ips != self.notified_endpoints {
            self.notified_endpoints = ips.clone();
            self.send_event(HookEvent::Endpoints(ips));
        }
    }

    fn status(&self, now: Instant) -> Status {
        let mut peers: Vec<PeerStatus> = self
            .peers
            .values()
            .map(|p| {
                let live = p
                    .sessions
                    .iter()
                    .any(|i| self.sessions.get(i).is_some_and(Sess::usable));
                let direct = self.direct_endpoint(p.cert.ip, now);
                let path = if !live {
                    PathState::Idle
                } else if direct.is_some() {
                    PathState::Direct
                } else {
                    PathState::Relayed
                };
                PeerStatus {
                    name: p.cert.name.clone(),
                    ip: p.cert.ip,
                    path,
                    endpoint: direct.or_else(|| p.candidates().first().copied()),
                    last_seen_secs: p
                        .last_rx
                        .map(|t| now.saturating_duration_since(t).as_secs()),
                    routes: self
                        .table
                        .routes
                        .iter()
                        .filter(|r| r.via == p.cert.ip)
                        .map(|r| (r.net, r.prefix))
                        .collect(),
                    exit: self.table.exit.as_ref().is_some_and(|e| e.ip == p.cert.ip),
                    sessions: p.sessions.len(),
                }
            })
            .collect();
        peers.sort_by_key(|p| u32::from(p.ip));
        let heard = self
            .lh
            .last_rx
            .map(|t| now.saturating_duration_since(t).as_secs());
        Status {
            name: self.name.clone(),
            ip: self.policy.ip,
            prefix: self.policy.prefix,
            relay_only: self.relay_only,
            lighthouse_addr: self.lh.addr,
            lighthouse: if self.lh_usable() {
                LighthouseState::Up
            } else {
                LighthouseState::Connecting
            },
            lighthouse_heard_secs: heard,
            peers,
            routes: self.table.routes.clone(),
            exit: self.table.exit.clone(),
            counters: self.ctr.clone(),
            updated: now_unix(),
        }
    }
}

// ---------------------------------------------------------------------------
// threads and handle
// ---------------------------------------------------------------------------

struct Shared {
    state: Mutex<Engine>,
    creds: Arc<Creds>,
    /// Node directory (the CRL is saved there) and the version last saved.
    dir: PathBuf,
    crl_saved: Mutex<u64>,
    /// Wakes the resolver thread; `resolving` is set while a lookup is due or
    /// running so the timer asks only once.
    resolve_tx: Sender<()>,
    resolving: AtomicBool,
    sock: UdpSocket,
    device: Arc<dyn Device>,
    stop: AtomicBool,
    runtime_dir: PathBuf,
    timing: Timing,
}

fn lock(m: &Mutex<Engine>) -> MutexGuard<'_, Engine> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    /// Run `f` on the engine, then perform its I/O with the lock released.
    fn with<R>(&self, f: impl FnOnce(&mut Engine, Instant, &mut Out) -> R) -> R {
        let (r, jobs) = self.locked(f);
        // The Diffie-Hellman work for admitted HS1s runs here, with the lock
        // released, so a burst of handshakes never stalls data or timers.
        for job in jobs {
            let computed = compute_hs2(&self.creds, &job.msg);
            self.locked(|e, now, out| e.complete_hs1(now, job, computed, out));
        }
        r
    }

    /// `f` on the engine under the lock, then its I/O with the lock
    /// released. Returns what `f` returned and the HS1 jobs it queued.
    fn locked<R>(&self, f: impl FnOnce(&mut Engine, Instant, &mut Out) -> R) -> (R, Vec<Hs1Job>) {
        let mut out = Out::default();
        let now = Instant::now();
        let r = {
            let mut e = lock(&self.state);
            let r = f(&mut e, now, &mut out);
            e.finish(now);
            r
        };
        for (to, pkt) in out.udp {
            let _ = self.sock.send_to(&pkt, to);
        }
        for pkt in out.dev {
            if let Err(e) = self.device.send(&pkt) {
                eprintln!("meshd: device write failed: {e}");
            }
        }
        if let Some((version, bytes)) = out.persist_crl.take() {
            self.save_crl(version, &bytes);
        }
        (r, out.jobs)
    }

    /// Write the CRL file, never replacing it with an older version.
    fn save_crl(&self, version: u64, bytes: &[u8]) {
        let mut saved = self
            .crl_saved
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if version <= *saved {
            return;
        }
        let path = config::crl_path(&self.dir);
        match atomic_write(&path, bytes, MODE_PUBLIC) {
            Ok(()) => *saved = version,
            Err(e) => eprintln!("meshd: cannot save {}: {e}", path.display()),
        }
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }
}

fn udp_loop(sh: Arc<Shared>) {
    let mut buf = vec![0u8; 4096];
    while !sh.stopping() {
        match sh.sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                sh.with(|e, now, out| e.on_udp(now, src, &buf[..n], out));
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
    }
}

fn device_loop(sh: Arc<Shared>) {
    let mut buf = vec![0u8; DEVICE_BUF];
    while !sh.stopping() {
        match sh.device.recv(&mut buf) {
            Ok(0) => {}
            Ok(n) => {
                sh.with(|e, now, out| e.on_device_packet(now, &buf[..n], out));
            }
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => {}
                io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof => {
                    if !sh.stopping() {
                        eprintln!("meshd: device closed: {e}");
                    }
                    break;
                }
                _ => {
                    eprintln!("meshd: device read failed: {e}");
                    thread::sleep(Duration::from_millis(50));
                }
            },
        }
    }
}

/// Resolve the lighthouse name to an IPv4 address (blocking; never called
/// with the engine lock held).
fn resolve(host: &str) -> Option<SocketAddrV4> {
    host.to_socket_addrs().ok()?.find_map(|a| match a {
        SocketAddr::V4(v4) => Some(v4),
        SocketAddr::V6(_) => None,
    })
}

fn write_status(sh: &Shared, ensured: &mut bool) {
    let text = {
        let e = lock(&sh.state);
        e.status(Instant::now()).render()
    };
    if !*ensured {
        *ensured = ensure_dir(&sh.runtime_dir).is_ok();
    }
    let path = sh.runtime_dir.join("status");
    if let Err(e) = atomic_write(&path, text.as_bytes(), MODE_PUBLIC) {
        eprintln!("meshd: cannot write {}: {e}", path.display());
    }
}

fn timer_loop(sh: Arc<Shared>) {
    let mut next_status = Instant::now();
    let mut dir_ready = false;
    while !sh.stopping() {
        thread::sleep(sh.timing.tick);
        let now = Instant::now();
        // Name resolution may block for seconds; it happens on its own
        // thread so timers never wait for it.
        if lock(&sh.state).lh_wants_handshake(now) && !sh.resolving.swap(true, Ordering::SeqCst) {
            let _ = sh.resolve_tx.send(());
        }
        sh.with(|e, now, out| e.tick(now, out));
        if now >= next_status {
            next_status = now + sh.timing.status_interval;
            write_status(&sh, &mut dir_ready);
        }
    }
}

/// Resolves the lighthouse name when asked and hands the answer to the
/// engine. Holds only a weak reference, and is never joined, so a lookup
/// stuck in the resolver cannot delay shutdown or keep the socket open.
fn resolver_loop(rx: Receiver<()>, sh: Weak<Shared>, host: String, resolver: Resolver) {
    for () in rx {
        let addr = resolver(&host);
        let Some(sh) = sh.upgrade() else {
            return;
        };
        if !sh.stopping() {
            sh.with(|e, now, out| e.lh_resolved(now, addr, out));
        }
        sh.resolving.store(false, Ordering::SeqCst);
    }
}

/// Delivers hook events to `hooks`. Events are held for `debounce` after the
/// first one and coalesced per kind; a value equal to the last delivered one
/// is not delivered again.
fn hook_loop(rx: Receiver<HookEvent>, hooks: Arc<dyn Hooks>, debounce: Duration) {
    let mut routes: Vec<RouteEntry> = Vec::new();
    let mut exit: Option<ExitInfo> = None;
    let mut endpoints: Vec<Ipv4Addr> = Vec::new();
    let mut open = true;
    while open {
        let Ok(first) = rx.recv() else {
            break;
        };
        let mut batch = vec![first];
        let deadline = Instant::now() + debounce;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(ev) => batch.push(ev),
                Err(RecvTimeoutError::Timeout) => break,
                Err(RecvTimeoutError::Disconnected) => {
                    open = false;
                    break;
                }
            }
        }
        // the last value of each kind wins
        let (mut r, mut x, mut e) = (None, None, None);
        for ev in batch {
            match ev {
                HookEvent::Routes(v) => r = Some(v),
                HookEvent::Exit(v) => x = Some(v),
                HookEvent::Endpoints(v) => e = Some(v),
            }
        }
        if let Some(v) = r.filter(|v| *v != routes) {
            hooks.on_routes_changed(&v);
            routes = v;
        }
        if let Some(v) = x.filter(|v| *v != exit) {
            hooks.on_exit_changed(v.as_ref());
            exit = v;
        }
        if let Some(v) = e.filter(|v| *v != endpoints) {
            hooks.on_endpoints_changed(&v);
            endpoints = v;
        }
    }
}

pub struct Node;

impl Node {
    /// Start the engine: bind the socket and spawn the threads.
    pub fn start(opts: NodeOpts) -> Result<NodeHandle> {
        let NodeOpts {
            dir,
            config,
            cert,
            key,
            device,
            hooks,
            local_ips,
            local_subnets,
            timing,
            allow_loopback_endpoints: opts_allow_loopback,
            resolver,
        } = opts;
        let engine_dir = dir;
        config.validate()?;
        let ca_pub = config.ca_pub()?;
        if cert.kind != Kind::Node {
            return Err(Error::state("node.cert is not a node certificate"));
        }
        if public_from_private(&key)? != cert.pubkey {
            return Err(Error::state(
                "node.cert was not issued for node.key (re-run `meshd join`)",
            ));
        }
        let crl = load_saved_crl(&engine_dir, &ca_pub);
        cert.verify(&ca_pub, now_unix(), crl.as_ref())
            .map_err(|e| {
                Error::state(format!(
                    "this node's certificate is not usable ({e}); re-run `meshd join` and have \
                 the operator approve it again"
                ))
            })?;

        let sock = UdpSocket::bind(("0.0.0.0", config.listen_port))?;
        sock.set_read_timeout(Some(timing.tick))?;
        let addr = sock.local_addr()?;
        let port = addr.port();
        let local_endpoints: Vec<SocketAddrV4> = local_ips
            .iter()
            .map(|ip| SocketAddrV4::new(*ip, port))
            .collect();

        let (tx, rx) = channel();
        let now = Instant::now();
        let engine = Engine {
            name: cert.name.clone(),
            creds: Arc::new(Creds {
                key,
                cert: cert.encode()?,
            }),
            ca_pub,
            port,
            relay_only: config.relay_only,
            policy: Policy::new(&cert, &config, &local_subnets),
            own_serial: cert.serial,
            local_endpoints,
            crl,
            lh: LhState {
                addr: None,
                sess: None,
                last_rx: None,
                init: None,
                last_register: None,
                next_attempt: now,
            },
            sessions: HashMap::new(),
            inits: HashMap::new(),
            half_direct: HalfOpenTable::new(
                NODE_HALF_OPEN_DIRECT,
                NODE_HALF_OPEN_PER_SOURCE,
                HALF_OPEN_EXPIRY,
            ),
            half_relayed: HalfOpenTable::new(
                NODE_HALF_OPEN_RELAYED,
                NODE_HALF_OPEN_PER_SOURCE,
                HALF_OPEN_EXPIRY,
            ),
            hs1_ip: IpLimiter::new(timing.hs1_direct_per_ip, MAX_TRACKED_SOURCES),
            hs1_global: TokenBucket::new(timing.hs1_direct_global, now),
            hs1_relayed: IpLimiter::new(timing.hs1_relayed_per_peer, MAX_TRACKED_SOURCES),
            peers: HashMap::new(),
            table: RouteTable::default(),
            dirty: false,
            warned: HashSet::new(),
            notified_endpoints: Vec::new(),
            events: Some(tx),
            ctr: Counters::default(),
            allow_loopback: opts_allow_loopback,
            timing: timing.clone(),
        };
        let (resolve_tx, resolve_rx) = channel();
        let crl_version = engine.crl.as_ref().map_or(0, |c| c.version);
        let shared = Arc::new(Shared {
            creds: engine.creds.clone(),
            dir: engine_dir,
            crl_saved: Mutex::new(crl_version),
            resolve_tx,
            resolving: AtomicBool::new(false),
            state: Mutex::new(engine),
            sock,
            device,
            stop: AtomicBool::new(false),
            runtime_dir: config.runtime_dir.clone(),
            timing,
        });
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
            thread::Builder::new().name(name.into()).spawn(f)
        };
        let mut threads = Vec::new();
        let s = shared.clone();
        threads.push(spawn("meshd-udp", Box::new(move || udp_loop(s)))?);
        let s = shared.clone();
        threads.push(spawn("meshd-device", Box::new(move || device_loop(s)))?);
        let s = shared.clone();
        threads.push(spawn("meshd-timer", Box::new(move || timer_loop(s)))?);
        // not in `threads`: a lookup stuck in the resolver must not hold up
        // shutdown (see `resolver_loop`)
        let weak = Arc::downgrade(&shared);
        let host = config.lighthouse.clone();
        let resolver: Resolver = resolver.unwrap_or_else(|| Arc::new(resolve));
        spawn(
            "meshd-resolver",
            Box::new(move || resolver_loop(resolve_rx, weak, host, resolver)),
        )?;
        let debounce = shared.timing.hook_debounce;
        let hook_thread = spawn(
            "meshd-hooks",
            Box::new(move || hook_loop(rx, hooks, debounce)),
        )?;
        Ok(NodeHandle {
            shared,
            addr,
            threads,
            hook_thread: Some(hook_thread),
        })
    }
}

/// The persisted CRL, if it exists and its signature verifies.
fn load_saved_crl(dir: &Path, ca_pub: &[u8; 32]) -> Option<Crl> {
    let path = config::crl_path(dir);
    let bytes = std::fs::read(&path).ok()?;
    match Crl::decode(&bytes).and_then(|c| c.verify(ca_pub).map(|()| c)) {
        Ok(c) => Some(c),
        Err(e) => {
            eprintln!("meshd: ignoring {}: {e}", path.display());
            None
        }
    }
}

pub struct NodeHandle {
    shared: Arc<Shared>,
    addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
    hook_thread: Option<JoinHandle<()>>,
}

impl NodeHandle {
    /// A snapshot of the node's state.
    pub fn status(&self) -> Status {
        lock(&self.shared.state).status(Instant::now())
    }

    /// The machine's interface addresses or subnets changed (a laptop moved
    /// to another network). Replaces the values given at start: the new
    /// addresses are reported to the lighthouse in a REGISTER right away, and
    /// the route table is rebuilt, so a peer's subnet route that now overlaps
    /// a local subnet is dropped (and one that no longer does is installed),
    /// with `Hooks::on_routes_changed` reporting the difference.
    pub fn set_local(&self, local_ips: &[Ipv4Addr], local_subnets: &[(Ipv4Addr, u8)]) {
        self.shared
            .with(|e, now, out| e.set_local(now, local_ips, local_subnets.to_vec(), out));
    }

    /// The UDP address the node listens on (port is the bound one).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop all threads and release the socket.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        self.shared.device.close();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        // dropping the sender ends the hook thread after it drains
        lock(&self.shared.state).events = None;
        if let Some(t) = self.hook_thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for NodeHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Rec {
        routes: Mutex<Vec<Vec<RouteEntry>>>,
        endpoints: Mutex<Vec<Vec<Ipv4Addr>>>,
    }

    impl Hooks for Rec {
        fn on_routes_changed(&self, r: &[RouteEntry]) {
            self.routes.lock().unwrap().push(r.to_vec());
        }
        fn on_endpoints_changed(&self, e: &[Ipv4Addr]) {
            self.endpoints.lock().unwrap().push(e.to_vec());
        }
    }

    fn ip(d: u8) -> Ipv4Addr {
        Ipv4Addr::new(203, 0, 113, d)
    }

    #[test]
    fn hook_events_are_coalesced_and_unchanged_values_are_not_repeated() {
        let (tx, rx) = channel();
        let rec = Arc::new(Rec::default());
        let hooks: Arc<dyn Hooks> = rec.clone();
        let t = thread::spawn(move || hook_loop(rx, hooks, Duration::from_millis(150)));
        // a burst of 200 different values: one call, with the last
        for i in 0..200u8 {
            tx.send(HookEvent::Endpoints(vec![ip(i)])).unwrap();
        }
        // a value that changes and changes back inside the window: no call
        tx.send(HookEvent::Routes(vec![RouteEntry {
            net: ip(0),
            prefix: 24,
            via: ip(9),
            peer: "r".into(),
        }]))
        .unwrap();
        tx.send(HookEvent::Routes(vec![])).unwrap();
        thread::sleep(Duration::from_millis(400));
        assert_eq!(*rec.endpoints.lock().unwrap(), vec![vec![ip(199)]]);
        assert!(rec.routes.lock().unwrap().is_empty());
        // the same value again is not a change
        tx.send(HookEvent::Endpoints(vec![ip(199)])).unwrap();
        thread::sleep(Duration::from_millis(300));
        assert_eq!(rec.endpoints.lock().unwrap().len(), 1);
        // events still queued when the sender goes away are delivered
        tx.send(HookEvent::Endpoints(vec![ip(7)])).unwrap();
        drop(tx);
        t.join().unwrap();
        assert_eq!(rec.endpoints.lock().unwrap().len(), 2);
        assert_eq!(rec.endpoints.lock().unwrap()[1], vec![ip(7)]);
    }
}
