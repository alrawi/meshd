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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cert::{format_cidr, net_contains, now_unix, Cert, Crl, Kind};
use crate::config::{self, public_from_private, Config, RepairMode};
use crate::device::Device;
use crate::endpoint::{endpoint6_allowed, endpoint_allowed};
use crate::error::{Error, Result};
use crate::fsutil::{atomic_write, ensure_dir, file_key, FileKey, MODE_PRIVATE, MODE_PUBLIC};
use crate::hs::{
    hs1_key, HalfOpen, HalfOpenTable, Hs1Key, HALF_OPEN_EXPIRY, NODE_HALF_OPEN_DIRECT,
    NODE_HALF_OPEN_PER_SOURCE, NODE_HALF_OPEN_RELAYED,
};
use crate::jitter::{Jitter, DEFAULT_FRACTION};
use crate::limiter::{IpLimiter, Limit, TokenBucket};
use crate::obfs::Addressee;
use crate::obfs::{kind_of_message, now_ts, Drops, Obfs, PacketKind, MAX_DATAGRAM6, OVERHEAD};
use crate::pad::{Link, PadChoice, PadData, PadSource};
use crate::peers;
use crate::platform::cmd::{Cmd, Runner as _, SystemRunner};
use crate::platform::sys;
use crate::probe::{self, Dialer};
use crate::repair::{Rx, RxStats, Tx, TxStats, REPAIR_BURST};
use crate::routing::{self, mesh6_prefix, DropReason, Outbound, Policy, RouteTable};
use crate::secrets::{self, SecretSet};
use crate::session::{Initiator, PeerIdentity, ReadFailure, Responder, Session, TrustAnchor};
use crate::stealth::{self, Action, Draw, ProbeCmd, ProbeResult, Profiles, Stealth};
use crate::tcp_client::WebRoute;
use crate::tcp_client::{ClientEvent, ClientTiming, TcpClient};
use crate::transport::{AutoTiming, Route, Transport, TransportCtl, TransportMode};
use crate::web::WebAddr;
use crate::wire::{list_digest, Have, Message, Packet, CAPS_IPV6, CAPS_IPV6_EXIT, MAX_ENDPOINTS};

mod coding;
use coding::Coding;

pub use crate::routing::{ExitInfo, RouteEntry};

/// Packets queued per peer while its handshake runs.
pub const QUEUE_LIMIT: usize = 16;
/// Peers remembered (all of them hold CA-signed certificates).
const MAX_PEERS: usize = 1024;
/// How often one address that leads nowhere wakes a resting node, and how many
/// such addresses are remembered.
const STRAY_WAKE: Limit = Limit {
    burst: 1.0,
    per_sec: 1.0 / 300.0,
};
const MAX_STRAYS: usize = 64;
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
    /// A node whose certificate is due for renewal asks for the new one this
    /// long after its start, and then this often.
    pub renew_after_start: Duration,
    pub renew_every: Duration,
    /// Without a lighthouse session for this long, the remembered computers
    /// are called directly. `peers.cache` is first written `cache_first`
    /// after the start, and then at most every `cache_every`.
    pub remember_after: Duration,
    pub cache_first: Duration,
    pub cache_every: Duration,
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
    /// Every PING, REGISTER and handshake-retry interval is multiplied by a
    /// random factor in `[1 - jitter, 1 + jitter]` (0 turns it off), so the
    /// intervals on the wire are not a fixed number.
    pub jitter: f64,
    /// Fixes the jitter sequence (tests). `None`: random.
    pub jitter_seed: Option<u64>,
    /// A PONG makes a peer direct only if it echoes the nonce of a PING sent
    /// to the address it came from within this long.
    pub ping_nonce_ttl: Duration,
    /// With no session to the lighthouse after this long, say what to check
    /// (the clock, the address, the join string), and again every
    /// `no_reply_hint_every` while it stays so.
    pub no_reply_hint_after: Duration,
    pub no_reply_hint_every: Duration,
    /// How often `mesh.secrets` is checked for a change made behind the
    /// daemon's back (`meshd rekey`).
    pub secrets_file_check: Duration,
    /// `transport = "auto"`: with no session to the lighthouse for this
    /// long, bring TCP up as well.
    pub tcp_fallback_after: Duration,
    /// While on TCP: probe UDP again about this often (jittered).
    pub tcp_reprobe_every: Duration,
    /// ... and, after returns to UDP that failed, at most this seldom (the
    /// interval doubles).
    pub tcp_reprobe_cap: Duration,
    /// How UDP proves itself before the node goes back to it (see
    /// [`AutoTiming`]): replies, over this long, probed this often, a round
    /// failing after this much silence.
    pub udp_confirm_replies: u32,
    pub udp_confirm_window: Duration,
    pub udp_confirm_gap: Duration,
    pub udp_confirm_silence: Duration,
    /// The TCP connection's own timers.
    pub tcp_client: ClientTiming,
    /// The fixed timeouts of `stealth`.
    pub stealth: stealth::Timing,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            renew_after_start: Duration::from_secs(600),
            renew_every: Duration::from_secs(86_400),
            remember_after: Duration::from_secs(5),
            cache_first: Duration::from_secs(10),
            cache_every: Duration::from_secs(300),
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
            jitter: DEFAULT_FRACTION,
            jitter_seed: None,
            ping_nonce_ttl: Duration::from_secs(5),
            no_reply_hint_after: Duration::from_secs(15),
            no_reply_hint_every: Duration::from_secs(120),
            secrets_file_check: Duration::from_secs(2),
            tcp_fallback_after: Duration::from_secs(10),
            tcp_reprobe_every: Duration::from_secs(300),
            tcp_reprobe_cap: Duration::from_secs(3600),
            udp_confirm_replies: 3,
            udp_confirm_window: Duration::from_secs(10),
            udp_confirm_gap: Duration::from_secs(2),
            udp_confirm_silence: Duration::from_secs(6),
            tcp_client: ClientTiming::default(),
            stealth: stealth::Timing::default(),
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
    /// The mesh addresses of the other computers that are known here (those
    /// with a name: listed or remembered, neither revoked nor expired). They
    /// are theirs whatever the local network says.
    fn on_members_changed(&self, _members: &[(Ipv4Addr, String)]) {}
    /// The exit node was resolved, changed, or went away.
    fn on_exit_changed(&self, _exit: Option<&ExitInfo>) {}
    /// The set of underlay addresses meshd talks to outside the tunnel
    /// changed. It holds the resolved lighthouse address and the endpoints
    /// of peers that are *proven* direct, meaning a PONG sealed under the
    /// peer's session key arrived from that address within the direct
    /// window. Candidate endpoints that peers or the lighthouse merely claim
    /// are never reported: a hostile mesh node chooses what it claims. The
    /// platform layer needs no routes for them (the socket is kept off the
    /// tunnel by `SO_MARK` / `IP_BOUND_IF`); it uses the list to refuse
    /// subnet routes that would cover them.
    fn on_endpoints_changed(&self, _ips: &[Ipv4Addr]) {}
    /// Where meshd's TCP connection to the lighthouse may go changed: every
    /// address known for the lighthouse, with the ports of the plain stream
    /// and of the HTTPS fallback. Delivered at once.
    fn on_lighthouse_changed(&self, _at: &[SocketAddr]) {}
    /// Extra lines for the status file (platform state: exit route, skipped
    /// routes, warnings). Called from the status writer every few seconds;
    /// must not block.
    fn status_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Hooks that do nothing.
pub struct NoHooks;
impl Hooks for NoHooks {}

/// Resolves the lighthouse's `host:port` to an IPv4 address. Blocking, and
/// called on its own thread.
pub type Resolver = Arc<dyn Fn(&str) -> Option<SocketAddr> + Send + Sync>;

/// What the engine is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NodeMode {
    /// A member of the mesh (`meshd up`).
    #[default]
    Normal,
    /// `meshd rekey`: contact the lighthouse under the mesh secret of a join
    /// string, with the node's own key and certificate, REGISTER with epoch
    /// 0 and take the SECRET the lighthouse answers with (see
    /// [`NodeHandle::rekeyed`]). Nothing is written to the node directory
    /// (the caller installs the result under the node lock), no endpoint is
    /// reported, nothing is learned about peers and nothing is forwarded.
    Rekey,
}

pub struct NodeOpts {
    /// Node directory; the engine persists the CRL here.
    pub dir: PathBuf,
    pub config: Config,
    pub cert: Cert,
    /// Our X25519 private key.
    pub key: [u8; 32],
    /// The mesh secrets of the obfuscation layer (`mesh.secrets`).
    pub secrets: SecretSet,
    pub device: Arc<dyn Device>,
    pub hooks: Arc<dyn Hooks>,
    /// Addresses of our interfaces, reported to the lighthouse together with
    /// the listening port. (Enumerating interfaces needs libc and arrives
    /// with the platform layer.)
    pub local_ips: Vec<Ipv4Addr>,
    /// The same for IPv6.
    pub local_ips6: Vec<Ipv6Addr>,
    /// The device takes IPv6 packets and has the mesh's IPv6 address (or
    /// there is no device to ask). `false`: none inside the mesh.
    pub ipv6_inner: bool,
    /// Subnets of our interfaces: peers' routes overlapping them are skipped.
    pub local_subnets: Vec<(Ipv4Addr, u8)>,
    /// The network of the default route, if known (see
    /// [`NodeHandle::set_network`]); else `stealth` goes by all subnets.
    pub network: Option<Vec<(Ipv4Addr, u8)>>,
    pub timing: Timing,
    /// Test-only: accept loopback addresses as peer endpoints, because the
    /// in-process tests run every node on 127.0.0.1. Defaults to false and is
    /// deliberately not read from `config.toml` or the command line.
    pub allow_loopback_endpoints: bool,
    /// Test-only: the wall clock reads this many seconds later, as it does
    /// after the machine has slept.
    pub wall_ahead: Option<Arc<AtomicU32>>,
    /// Name resolution for the lighthouse address (default: the system
    /// resolver). Replaceable so tests can make it slow.
    pub resolver: Option<Resolver>,
    /// How the UDP socket is kept off the tunnel (platform layer).
    pub socket: SocketOpts,
    /// A socket the caller already bound with [`bind_socket`] (so that its
    /// port is known, and it exists, before any route is installed). `None`:
    /// bind one now.
    pub bound_socket: Option<UdpSocket>,
    /// The lighthouse's address if the caller already knows it (resolved
    /// just now, or remembered from the last run). Handshakes to it start at
    /// once and do not wait for the resolver, which may be unable to answer
    /// (its server can be reachable only through the tunnel).
    pub lighthouse_hint: Option<SocketAddr>,
    pub mode: NodeMode,
}

/// Socket options that keep meshd's own packets out of the tunnel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketOpts {
    /// Linux: `SO_MARK` for the UDP socket (needs `CAP_NET_ADMIN`).
    pub fwmark: Option<u32>,
    /// macOS: what the sockets are bound to.
    pub bound: Bound,
}

/// macOS: the interface the sockets of each family are bound to
/// (`IP_BOUND_IF`, `IPV6_BOUND_IF`). The two default routes need not leave
/// by the same one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bound {
    pub v4: Option<u32>,
    pub v6: Option<u32>,
}

impl Bound {
    /// The interface for a socket to `addr`.
    pub fn to(self, addr: SocketAddr) -> Option<u32> {
        if addr.is_ipv6() {
            self.v6
        } else {
            self.v4
        }
    }
}

/// Bind the node's UDP socket on `0.0.0.0:port` with `opts` applied.
pub fn bind_socket(port: u16, opts: SocketOpts) -> io::Result<UdpSocket> {
    bind_udp(port, opts)
}

/// `peers.cache`, or nothing.
fn read_cache(dir: &Path) -> String {
    use std::io::Read as _;
    let mut text = String::new();
    let read = std::fs::File::open(config::peers_path(dir))
        .and_then(|f| f.take(peers::MAX_BYTES).read_to_string(&mut text));
    if read.is_err() {
        text.clear();
    }
    text
}

/// The node's socket. With no `listen_port` set, the port of the last run if
/// it is free: the others find the node there while the lighthouse is away.
pub fn bind_node_socket(dir: &Path, listen_port: u16, opts: SocketOpts) -> io::Result<UdpSocket> {
    if listen_port == 0 {
        if let Some(port) = peers::parse(&read_cache(dir)).and_then(|c| c.port) {
            if let Ok(s) = bind_udp(port, opts) {
                return Ok(s);
            }
        }
    }
    bind_udp(listen_port, opts)
}

/// The IPv6 socket beside `sock`: the same port if that one is free, else
/// any. `None` on a machine without IPv6.
fn bind_udp6(port: u16, opts: SocketOpts) -> Option<UdpSocket> {
    if !sys::has_ipv6() {
        return None;
    }
    match bind_marked6(port, opts).or_else(|_| bind_marked6(0, opts)) {
        Ok(s) => {
            sys::enlarge_udp_buffers(&s);
            Some(s)
        }
        Err(e) => {
            crate::errln!("meshd: no IPv6: {e}");
            None
        }
    }
}

/// [`bind_marked`] for IPv6, and for IPv6 only.
fn bind_marked6(port: u16, opts: SocketOpts) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(mark) = opts.fwmark {
        s.set_mark(mark)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot set SO_MARK {mark}: {e}")))?;
    }
    #[cfg(target_os = "macos")]
    if let Some(i) = opts.bound.v6 {
        s.bind_device_by_index_v6(std::num::NonZeroU32::new(i))
            .map_err(|e| io::Error::new(e.kind(), format!("cannot bind to interface {i}: {e}")))?;
    }
    let _ = opts;
    s.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)).into())?;
    Ok(s.into())
}

fn bind_udp(port: u16, opts: SocketOpts) -> io::Result<UdpSocket> {
    let sock = bind_marked(port, opts)?;
    sys::enlarge_udp_buffers(&sock);
    Ok(sock)
}

/// A UDP socket that keeps off the tunnel.
fn bind_marked(port: u16, opts: SocketOpts) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(mark) = opts.fwmark {
        s.set_mark(mark)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot set SO_MARK {mark}: {e}")))?;
    }
    #[cfg(target_os = "macos")]
    if let Some(i) = opts.bound.v4 {
        s.bind_device_by_index_v4(std::num::NonZeroU32::new(i))
            .map_err(|e| io::Error::new(e.kind(), format!("cannot bind to interface {i}: {e}")))?;
    }
    let _ = opts;
    s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
    Ok(s.into())
}

/// Without the lighthouse, how often a silent exit node or router is called.
const RECALL_EVERY: Duration = Duration::from_secs(30);

/// Said of an exit node in use that is silent.
const EXIT_SILENT: &str = "does not answer: nothing goes out through it until it is back \
     (to leave it, restart meshd without `exit_node` in config.toml)";

/// Print a message at most once per `every`, counting what was held back.
struct LogLimit {
    every: Duration,
    st: Mutex<(Option<Instant>, u64)>,
}

impl LogLimit {
    fn new(every: Duration) -> LogLimit {
        LogLimit {
            every,
            st: Mutex::new((None, 0)),
        }
    }

    fn log(&self, msg: impl FnOnce() -> String) {
        let mut g = self.st.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        if g.0.is_some_and(|t| now < t + self.every) {
            g.1 += 1;
            return;
        }
        let held = std::mem::take(&mut g.1);
        g.0 = Some(now);
        drop(g);
        if held > 0 {
            crate::errln!("{} (and {held} more since the last message)", msg());
        } else {
            crate::errln!("{}", msg());
        }
    }
}

/// An error that says the network under the socket changed or is gone.
fn is_network_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(
            libc::ENETUNREACH
                | libc::EHOSTUNREACH
                | libc::ENETDOWN
                | libc::EADDRNOTAVAIL
                | libc::EHOSTDOWN
        )
    )
}

impl NodeOpts {
    pub fn new(
        dir: PathBuf,
        config: Config,
        cert: Cert,
        key: [u8; 32],
        secrets: impl Into<SecretSet>,
        device: Arc<dyn Device>,
    ) -> Self {
        NodeOpts {
            dir,
            config,
            cert,
            key,
            secrets: secrets.into(),
            device,
            hooks: Arc::new(NoHooks),
            local_ips: Vec::new(),
            local_ips6: Vec::new(),
            ipv6_inner: true,
            local_subnets: Vec::new(),
            network: None,
            timing: Timing::default(),
            allow_loopback_endpoints: false,
            wall_ahead: None,
            resolver: None,
            socket: SocketOpts::default(),
            bound_socket: None,
            lighthouse_hint: None,
            mode: NodeMode::Normal,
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
    pub endpoint: Option<SocketAddr>,
    pub last_seen_secs: Option<u64>,
    /// Accepted subnet routes that go through this peer.
    pub routes: Vec<(Ipv4Addr, u8)>,
    /// Is this our chosen exit node?
    pub exit: bool,
    /// Known from `peers.cache`, not from the lighthouse.
    pub remembered: bool,
    /// Live sessions with this peer (two while simultaneous handshakes or a
    /// rekey overlap).
    pub sessions: usize,
    /// What `repair` does for the packets of this peer, while it carries any.
    pub repair: Option<String>,
    /// The counts behind `repair`, to and from this peer, from the first.
    pub repair_counts: Option<(TxStats, RxStats)>,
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
    /// Packets of meshd's own socket or lighthouse connection that a route
    /// led back into the tunnel.
    pub drop_own: u64,
    /// Handshakes refused or failed (bad or revoked certificate, ...).
    pub handshakes_rejected: u64,
    pub handshakes_completed: u64,
    /// HS1s dropped by a rate limit or because the half-open table (or the
    /// sender's share of it) was full.
    pub handshakes_limited: u64,
    /// Datagrams the obfuscation layer dropped for lack of a valid tag
    /// (scans, garbage, another mesh's traffic): counted, never logged,
    /// never answered.
    pub drop_obfs: u64,
    /// Authentic HS1s outside the `ts` window (a peer whose clock is off, or
    /// an old recording): counted, and logged (rate-limited) with the
    /// peer's clock error.
    pub drop_obfs_stale: u64,
    /// Authentic HS1s whose nonce was accepted before (replays), and fresh
    /// ones refused because the replay cache was full.
    pub drop_obfs_replayed: u64,
    pub drop_obfs_replay_full: u64,
    /// Packets this node could not send because they do not fit one datagram.
    pub drop_oversize: u64,
    /// Datagrams accepted under the previous mesh secret (the grace window
    /// of a rotation), counted by the socket thread.
    pub rx_previous_key: u64,
    /// SECRET messages from the lighthouse that were adopted, and ones that
    /// were ignored (not newer than what this node has).
    pub secrets_adopted: u64,
    pub secrets_ignored: u64,
    /// Gauges: half-open handshakes held, and source addresses tracked by
    /// the HS1 rate limiters, at the time of the snapshot.
    pub half_open: u64,
    pub limiter_entries: u64,
}

#[derive(Clone, Debug)]
pub struct Status {
    /// Our certificate (renewed without a restart).
    pub cert: Cert,
    pub name: String,
    pub ip: Ipv4Addr,
    pub prefix: u8,
    /// Our IPv6 mesh address; `None`: no IPv6 inside the mesh here.
    pub ip6: Option<Ipv6Addr>,
    pub relay_only: bool,
    pub lighthouse_addr: Option<SocketAddr>,
    pub lighthouse: LighthouseState,
    /// How the lighthouse is reached right now (once it has been heard).
    pub lighthouse_transport: Option<Transport>,
    /// The domain of the HTTPS fallback, if this node knows one; TCP is
    /// HTTPS then. `tcp_used` is false with `transport = "udp"`.
    pub web: Option<String>,
    pub tcp_used: bool,
    /// Why the last HTTPS connection was not made.
    /// The current TCP connection is by HTTPS (not the plain stream).
    pub on_https: bool,
    /// The address has worked from this node.
    pub web_proven: bool,
    /// Why the last attempt by HTTPS failed.
    pub web_error: Option<String>,
    pub lighthouse_heard_secs: Option<u64>,
    /// What `stealth` is doing; `None` with it off.
    pub stealth: Option<String>,
    /// `repair` of the config.
    pub repair: RepairMode,
    pub peers: Vec<PeerStatus>,
    pub routes: Vec<RouteEntry>,
    pub exit: Option<ExitInfo>,
    /// The exit node does not answer; traffic for it waits.
    pub exit_silent: bool,
    /// The name server meshd asks by itself for the lighthouse's name,
    /// because the ordinary lookup goes into the exit node's dead tunnel.
    pub own_lookup: Option<IpAddr>,
    pub counters: Counters,
    /// Where the first of meshd's own packets that came out of the tunnel
    /// device was going, among those for an address that has to be reached
    /// outside the tunnel: a route leads there.
    pub own_astray: Option<IpAddr>,
    /// The `pad_data` in effect and where it comes from.
    pub pad_data: PadData,
    pub pad_source: PadSource,
    /// The mesh secret epoch in use and, in the grace window of a rotation,
    /// the Unix time until which the previous secret is still accepted.
    pub secret_epoch: u32,
    pub secret_previous_until: Option<u64>,
    /// Unix time of the snapshot.
    pub updated: u64,
    /// The daemon's process id and start time: a status file that does not
    /// carry the pid of the process you started is an old one.
    pub pid: u32,
    pub started: u64,
}

impl Status {
    pub fn peer(&self, name: &str) -> Option<&PeerStatus> {
        self.peers.iter().find(|p| p.name == name)
    }

    /// The text of the status file.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "updated: {}", self.updated);
        let _ = writeln!(s, "pid: {}", self.pid);
        let _ = writeln!(s, "started: {}", self.started);
        let _ = writeln!(s, "node: {} {}/{}", self.name, self.ip, self.prefix);
        if let Some(a) = self.ip6 {
            let _ = writeln!(s, "ipv6 address: {a}");
        }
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
        let lh = match (self.lighthouse, self.lighthouse_transport) {
            (LighthouseState::Up, Some(Transport::Tcp)) if self.on_https && self.web_proven => {
                format!("{lh} (https)")
            }
            // the website took the request; the lighthouse has not been
            // heard through it yet
            (LighthouseState::Up, Some(Transport::Tcp)) if self.on_https => "connecting".to_owned(),
            (LighthouseState::Up, Some(t)) => format!("{lh} ({t})"),
            _ => lh.to_owned(),
        };
        let heard = self
            .lighthouse_heard_secs
            .map_or_else(String::new, |h| format!(", heard {h}s ago"));
        let _ = writeln!(s, "lighthouse: {addr} {lh}{heard}");
        if let Some(server) = self.own_lookup {
            let _ = writeln!(
                s,
                "lighthouse: asking {server} for its address, outside the tunnel (the ordinary \
                 lookup goes through the exit node)"
            );
        }
        let _ = writeln!(s, "certificate: {}", self.cert.validity(self.updated));
        if self.updated > self.cert.not_after {
            let _ = writeln!(
                s,
                "cut off: this computer's certificate has ended, so the others no longer talk \
                 to it"
            );
        }
        if let Some(st) = &self.stealth {
            let _ = writeln!(s, "stealth: {st}");
        }
        // the default goes without saying
        if self.repair != RepairMode::Auto {
            let _ = writeln!(s, "repair: {}", self.repair.as_str());
        }
        let down = self.lighthouse != LighthouseState::Up;
        match &self.web {
            _ if !self.tcp_used => {}
            Some(domain) => {
                let state = match (self.web_proven, &self.web_error) {
                    (true, _) => "ready",
                    (false, None) if self.on_https => "address known, trying it now",
                    (false, None) => "address known, not tried yet",
                    (false, Some(_)) => "address known, not working yet",
                };
                let _ = writeln!(s, "https fallback: {state} ({domain})");
                if let Some(e) = self.web_error.as_ref().filter(|_| down || !self.web_proven) {
                    let _ = writeln!(s, "https fallback: the last attempt failed: {e}");
                }
            }
            None if down => {
                let _ = writeln!(
                    s,
                    "https fallback: no address yet (the lighthouse sends one over UDP if it \
                     has one; a new join string carries it too)"
                );
            }
            None => {}
        }
        match &self.exit {
            Some(e) => {
                let _ = writeln!(s, "exit node: {} ({})", e.name, e.ip);
                if self.exit_silent {
                    let _ = writeln!(s, "exit node {} {EXIT_SILENT}", e.name);
                }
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
                "  {:<20} {:<15} {:<8} {:<21} seen {:<10} routes {routes}{}",
                p.name,
                p.ip,
                p.path,
                endpoint,
                seen,
                if p.remembered { "  (remembered)" } else { "" }
            );
            if let Some(repair) = &p.repair {
                let _ = writeln!(s, "    repair: {repair}");
            }
        }
        let pad = match self.pad_data {
            PadData::Off => "off".to_owned(),
            p => p.to_string(),
        };
        let _ = writeln!(s, "pad_data: {pad} (source: {})", self.pad_source);
        let _ = writeln!(s, "mesh secret: epoch {}", self.secret_epoch);
        if let Some(until) = self.secret_previous_until {
            let _ = writeln!(
                s,
                "previous secret accepted until {}",
                crate::cert::format_time(until)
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
                + c.drop_own
        );
        if let Some(to) = self.own_astray {
            let _ = writeln!(
                s,
                "warning: a route leads meshd's own packets to {to} into the tunnel ({} dropped)",
                c.drop_own
            );
        }
        let _ = writeln!(
            s,
            "obfuscation: {} datagrams without a valid tag dropped, {} stale, {} replayed, \
             {} refused (replay cache full)",
            c.drop_obfs, c.drop_obfs_stale, c.drop_obfs_replayed, c.drop_obfs_replay_full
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
    Direct(SocketAddr),
    /// The TCP stream to the lighthouse (only the lighthouse is ever at the
    /// other end: a TCP node reaches peers through the relay).
    LhTcp,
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
    /// Wire packets to send, each with the class that tells the obfuscation
    /// layer how to pad it.
    udp: Vec<(SocketAddr, Vec<u8>, PacketKind)>,
    /// The computer each HS1 in `udp` that goes to one is for, by its
    /// sender index.
    hs1_for: HashMap<u32, Ipv4Addr>,
    dev: Vec<Vec<u8>>,
    /// HS1s that passed the cheap checks. The Diffie-Hellman work for the
    /// answer is done by the caller with the engine lock released, then
    /// handed to [`Engine::complete_hs1`].
    jobs: Vec<Hs1Job>,
    /// A newer CRL to save (version, encoded). The engine never does I/O; the
    /// caller writes it once the lock is released.
    persist_crl: Option<(u64, Vec<u8>)>,
    /// The new content of `peers.cache`.
    persist_peers: Option<String>,
    /// A renewed certificate to write to `node.cert`.
    persist_cert: Option<Cert>,
    /// A new HTTPS address to write to `config.toml` (`None` inside: remove
    /// it).
    persist_web: Option<Option<WebAddr>>,
    /// The web address with this authority has worked.
    persist_https_worked: Option<String>,
    /// New mesh secrets for the key ring, and whether they are to be
    /// written to `mesh.secrets` (not when they were read from it). Applied
    /// by the caller before anything in `udp` is sealed.
    secrets: Option<(SecretSet, bool)>,
    /// What this call answers: the address a datagram came from and the
    /// epoch of the key it came under. Datagrams to that address are sealed
    /// under that key while it is held, so a node that has not learned a
    /// new mesh secret yet can read the answer.
    reply_key: Option<(SocketAddr, u32)>,
    /// Datagrams for the lighthouse over the TCP stream, with their class
    /// (sealed and queued by the caller like `udp`).
    tcp: Vec<(Vec<u8>, PacketKind)>,
    /// The epoch of the key the datagram being answered over TCP came under.
    tcp_reply_epoch: Option<u32>,
    /// Drop the TCP connection and make a new one.
    tcp_reset: bool,
    /// Make another TCP connection beside the current one and move to it.
    tcp_replace: bool,
    /// The machine moved to another network.
    net_changed: bool,
    /// The acknowledgement of a web address, to be sent once the address has
    /// been saved: session, path and the value.
    web_ack: Option<(u32, NetPath, String)>,
    /// The new secrets do not yet call for a new TCP connection.
    keep_stream: bool,
    /// Replace the TCP connection if its stream key is not the newest.
    rekey_stream: bool,
    /// Probe connections of `stealth` to start and to stop.
    probes: Vec<(ProbeCmd, Option<Box<Dialer>>)>,
    /// The new content of `stealth.toml`.
    persist_stealth: Option<String>,
    /// Read the TCP segment counter of the doorbell and report it, with the
    /// silence that ended (`None`: a rest begins).
    segments: Option<Option<Duration>>,
}

/// A session this old on which the peer has said nothing of itself is taken
/// for one of a program that never does.
const CAPS_GRACE: Duration = Duration::from_secs(10);
/// Relayed data for a session we do not have starts a handshake with its
/// sender at most this often.
const UNKNOWN_SESSION_EVERY: Duration = Duration::from_secs(3);
/// And not while our newest usable session is younger than this: what comes
/// for another is then late, of one that it replaced. An older one may be
/// ours alone: after handshakes that crossed, each end sends on a different
/// session, and an outage can leave one of them at one end only.
const UNKNOWN_SESSION_FRESH: Duration = Duration::from_secs(15);
/// What a direct address has left when the lighthouse unlists it again within
/// a PING round: long enough for a PONG, if it still answers.
const UNLISTED_GRACE: Duration = Duration::from_secs(1);
/// How long relayed packets are held for a doorbell that does not answer.
const DOUBT_MAX: Duration = Duration::from_secs(10);

/// The node woke and does not know whether its doorbell connection still
/// works.
struct Doubt {
    since: Instant,
    pinged: bool,
    replaced: bool,
}

/// A resting node renews its lighthouse session after this long.
const SESSION_MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// How long after a check probe's request the node speaks up.
const NUDGE_AFTER: Duration = Duration::from_millis(300);

/// Is probe `id` the check of the lighthouse (step 0 of a ladder)?
fn is_check(id: u32) -> bool {
    id & 0xff == 0
}

/// Why stealth is unavailable, once.
fn stealth_said(why: Option<String>) {
    if let Some(why) = why {
        crate::errln!("meshd: stealth unavailable, staying active: {why}");
    }
}

fn keepalive_note(every: Duration) -> String {
    format!(
        "something on the way sends TCP keepalives about every {} s (a web server in front \
         of the lighthouse? Caddy stops with `servers {{ keepalive_interval -1s }}`, see \
         \"Stealth\" in the install notes)",
        every.as_secs().max(1)
    )
}

/// May `pkt` be the first frame of a TCP connection to the lighthouse? Only
/// an HS1 of our own. A peer's handshake in a RELAY is a handshake too, for
/// its padding, but the lighthouse takes it for a violation there.
fn opens_connection(pkt: &[u8]) -> bool {
    pkt.first() == Some(&crate::wire::PKT_HS1)
}

/// An admitted HS1 waiting for its HS2 to be computed.
struct Hs1Job {
    /// The key and certificate to answer with.
    creds: Arc<Creds>,
    path: NetPath,
    init_idx: u32,
    msg: Vec<u8>,
    key: Hs1Key,
    src: IpAddr,
    reply_key: Option<(SocketAddr, u32)>,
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
    /// Not held back like the others: the route to a new computer goes in as
    /// it becomes known.
    Members(Vec<(Ipv4Addr, String)>),
    Routes(Vec<RouteEntry>),
    Exit(Option<ExitInfo>),
    Endpoints(Vec<Ipv4Addr>),
    /// Not held back either: a connection there follows at once.
    Lighthouse(Vec<SocketAddr>),
}

struct Hs3 {
    pkt: Vec<u8>,
    tries: u32,
    next: Instant,
    /// See `PendingInit::relayed`.
    relayed: bool,
}

struct Sess {
    s: Session,
    remote_idx: u32,
    target: Target,
    initiator: bool,
    created: Instant,
    /// When this end starts over, if this is still its newest session: the
    /// initiator first, the other end later, in case the first does not. After
    /// two calls at the same moment each end's newest session is the one the
    /// other started. (A peer that is no longer heard has no session left.)
    renew: Instant,
    last_rx: Instant,
    /// Has an authenticated packet arrived on this session?
    heard: bool,
    /// What the peer said of itself on it (CAPS).
    caps: Option<u32>,
    /// Initiator only: HS3, resent until `heard`.
    hs3: Option<Hs3>,
    last_dup_ping: Option<Instant>,
    /// Responder only: the path the HS1 arrived on. A repeated HS3 is
    /// answered there and nowhere else.
    hs_path: Option<NetPath>,
    /// `stealth`: nothing more is sent on it, and it is still received on
    /// until this time (the peer may use it a little longer than we do).
    lapsed: Option<Instant>,
}

impl Sess {
    /// An initiator session is usable once the responder proved it holds it;
    /// a responder session is usable at once.
    fn usable(&self) -> bool {
        self.lapsed.is_none() && (!self.initiator || self.heard)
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
    sent_to: Vec<SocketAddr>,
    /// The HS1 of a lighthouse handshake also went over the TCP stream (an
    /// HS2 is accepted from there then).
    sent_tcp: bool,
    /// Immediate restarts after a wrong-peer answer (see `on_hs2`).
    restarts: u8,
    /// Send through the relay only, not to the peer's addresses.
    relayed: bool,
}

/// Where the lighthouse's TCP endpoint is.
struct TcpSpec {
    /// The host of the lighthouse, so its address (resolved for UDP) is
    /// used.
    same_host: bool,
    host: String,
    port: u16,
}

/// What a lighthouse-bound send reached.
#[derive(Default)]
struct Reached {
    udp: Vec<SocketAddr>,
    tcp: bool,
}

/// Addresses remembered per pending handshake.
const MAX_SENT_TO: usize = 64;
/// Immediate restarts after an authentic HS2 from the wrong party.
const MAX_HS_RESTARTS: u8 = 3;

struct Peer {
    cert: Cert,
    /// Candidates from the lighthouse's PEER messages.
    endpoints: Vec<SocketAddr>,
    /// Addresses authenticated packets came from.
    learned: Vec<SocketAddr>,
    listed_at: Instant,
    last_rx: Option<Instant>,
    /// Direct endpoint and when it stops counting as direct.
    direct: Option<(SocketAddr, Instant)>,
    queue: VecDeque<Vec<u8>>,
    /// Local index of our pending outgoing handshake.
    hs: Option<u32>,
    hs_cooldown: Option<Instant>,
    /// When the next direct PING round is due.
    next_ping: Option<Instant>,
    /// When relayed data for an unknown session last had us start a
    /// handshake.
    unknown_at: Option<Instant>,
    /// When the direct address was last dropped for leaving the list.
    unlisted_at: Option<Instant>,
    /// When a packet from a new source address last had us PING it at once
    /// (at most once per `ping_interval`).
    last_triggered_ping: Option<Instant>,
    /// PINGs sent directly lately, newest last (see [`SentPing`]).
    pings: VecDeque<SentPing>,
    /// Local indexes of this peer's sessions, oldest first.
    sessions: Vec<u32>,
    /// From `peers.cache`; the lighthouse has not listed it.
    remembered: bool,
    /// The newest certificate held for it has ended.
    ended: bool,
    /// What it last said of itself (CAPS), for its names.
    caps: u32,
}

/// A PING sent straight to one address (not through the relay): a PONG proves
/// a path only by echoing this nonce from exactly this address. Every
/// address gets a PING and a nonce of its own, so an echo from anywhere else
/// proves nothing about this one.
struct SentPing {
    nonce: u64,
    at: Instant,
    to: SocketAddr,
}

/// PINGs remembered per peer, one per address: a few rounds' worth of the
/// most a peer can have (32 listed endpoints and a few learned ones); older
/// ones are forgotten (a PONG that arrives later than that is stale anyway).
const MAX_PENDING_PINGS: usize = 256;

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
            next_ping: None,
            unknown_at: None,
            unlisted_at: None,
            last_triggered_ping: None,
            pings: VecDeque::new(),
            sessions: Vec::new(),
            remembered: false,
            ended: false,
            caps: 0,
        }
    }

    /// Remember a direct PING, sent to `to` alone.
    fn note_ping(&mut self, nonce: u64, to: SocketAddr, now: Instant, ttl: Duration) {
        self.forget_stale_pings(now, ttl);
        while self.pings.len() >= MAX_PENDING_PINGS {
            self.pings.pop_front();
        }
        self.pings.push_back(SentPing { nonce, at: now, to });
    }

    fn forget_stale_pings(&mut self, now: Instant, ttl: Duration) {
        while self
            .pings
            .front()
            .is_some_and(|p| now.saturating_duration_since(p.at) > ttl)
        {
            self.pings.pop_front();
        }
    }

    /// Does a PONG echoing `nonce` that arrived from `from` answer the PING we
    /// sent to exactly that address within `ttl`? If so the PING is used up.
    fn take_ping(&mut self, nonce: u64, from: SocketAddr, now: Instant, ttl: Duration) -> bool {
        self.forget_stale_pings(now, ttl);
        match self
            .pings
            .iter()
            .position(|p| p.nonce == nonce && p.to == from)
        {
            Some(i) => {
                self.pings.remove(i);
                true
            }
            None => false,
        }
    }

    fn candidates(&self) -> Vec<SocketAddr> {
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
    addr: Option<SocketAddr>,
    /// Where REGISTER6 goes: the lighthouse over IPv6, if it has a name or
    /// an address there.
    addr6: Option<SocketAddrV6>,
    /// The last address a packet of the lighthouse came from.
    worked: Option<SocketAddr>,
    /// Newest session that has heard from the lighthouse.
    sess: Option<u32>,
    last_rx: Option<Instant>,
    /// Local index of our pending handshake.
    init: Option<u32>,
    /// When the next REGISTER is due (`None`: now).
    next_register: Option<Instant>,
    next_attempt: Instant,
    /// Since when there has been no session to the lighthouse, and when the
    /// "no reply" hint was last given.
    waiting_since: Instant,
    last_hint: Option<Instant>,
    /// Where the TCP connection goes (see [`Engine::update_tcp_addr`]).
    tcp_addr: Option<SocketAddr>,
    /// The resolved TCP endpoint when it is on another host than the
    /// lighthouse.
    tcp_named: Option<SocketAddr>,
    /// The plain stream's address while the HTTPS fallback is known and the
    /// plain one is somewhere else.
    tcp_plain: Option<SocketAddr>,
    /// Every address the lighthouse's names were last found to have.
    named: BTreeSet<IpAddr>,
    /// The `not_after` of the certificate the lighthouse showed last.
    ends: Option<u64>,
    /// The first frame of the current TCP connection (an HS1) has been
    /// queued: nothing else may go before it.
    tcp_hello: bool,
    /// The session whose HS2 came over TCP: what a doorbell needs.
    tcp_sess: Option<u32>,
    /// When the lighthouse was last really heard, over either way.
    heard_at: Option<Instant>,
}

struct Engine {
    name: String,
    /// Unix time this engine was created.
    started: u64,
    creds: Arc<Creds>,
    /// Our certificate (the one in `creds`).
    cert: Cert,
    /// The one in `node.cert`: `cert`, unless a renewed one could not be saved.
    /// What the status shows, and what decides when to ask.
    saved_cert: Cert,
    /// When to ask for a new certificate next, while ours is due.
    next_renew: Instant,
    /// When a new certificate was taken up.
    cert_since: Option<Instant>,
    /// What goes into `peers.cache`, by mesh address.
    cache: BTreeMap<Ipv4Addr, peers::Entry>,
    /// The file as last read or written, and when to look again.
    cache_text: String,
    cache_next: Instant,
    /// When remembered exit nodes and routers are called next.
    recall_next: Instant,
    /// The name server meshd itself asks for the lighthouse (see [`OwnLookup`]).
    own_lookup: Option<IpAddr>,
    /// The exit node in use has been reported silent.
    exit_silent: bool,
    ca_pub: [u8; 32],
    /// Our listening port, for the endpoints we report.
    port: u16,
    timing: Timing,
    relay_only: bool,
    policy: Policy,
    local_endpoints: Vec<SocketAddrV4>,
    /// The port of the IPv6 socket, if there is one.
    port6: Option<u16>,
    local_endpoints6: Vec<SocketAddrV6>,
    /// The IPv6 addresses of our interfaces, all of them.
    own6: Vec<Ipv6Addr>,
    /// The IPv4 addresses of our interfaces, all of them.
    own4: Vec<Ipv4Addr>,
    /// The local port of the TCP connection to the lighthouse (the last one:
    /// the system still sends for one that has just ended) and where it goes.
    tcp_ends: Option<(u16, SocketAddr)>,
    /// Source, destination and identification of the fragmented datagram of
    /// ours that was dropped last: its other fragments carry no port.
    own_fragment: Option<(IpAddr, IpAddr, u32)>,
    own_astray: Option<IpAddr>,
    /// The lighthouse's IPv4 addresses as the platform has them: the one in
    /// use for UDP and the last known ones for TCP and HTTPS.
    lh_ips: BTreeSet<Ipv4Addr>,
    /// We are an exit node and the system carries IPv6 for it (NAT, a
    /// default route).
    carries6: bool,
    crl: Option<Crl>,
    lh: LhState,
    /// Which way lighthouse packets go (UDP, TCP or both); see
    /// [`TransportCtl`].
    ctl: TransportCtl,
    tcp: Option<TcpSpec>,
    /// The HTTPS fallback's address: the configuration's, then whatever the
    /// lighthouse says. While set, the TCP connection is HTTPS.
    web: Option<WebAddr>,
    /// A web address of the lighthouse that was not one has been logged.
    web_refused: bool,
    /// The address has worked: no way back to the plain stream.
    web_proven: bool,
    /// The address in use could not be written to `config.toml`.
    web_unsaved: bool,
    /// The authority of the web address the current TCP connection was made
    /// to (`None`: it is the plain stream).
    tcp_web: Option<String>,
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
    notified_lighthouse: Vec<SocketAddr>,
    notified_members: Vec<(Ipv4Addr, String)>,
    members_due: Option<Instant>,
    events: Option<Sender<HookEvent>>,
    ctr: Counters,
    last_refusal_log: Option<Instant>,
    allow_loopback: bool,
    jitter: Jitter,
    /// Drops of the obfuscation layer, counted by the socket thread.
    drops: Arc<Drops>,
    /// `pad_data`: this node's own setting and the lighthouse's default.
    pad: PadChoice,
    /// The mesh secrets this node holds (the key ring of the socket layer
    /// is kept in step by [`Shared::locked`] through `Out::secrets`).
    secrets: SecretSet,
    mode: NodeMode,
    /// [`NodeMode::Rekey`]: what the lighthouse's SECRET made of the secrets.
    rekeyed: Option<SecretSet>,
    stealth: Option<Box<Stealth>>,
    /// Since when this node has been silent towards its peers, while their
    /// sessions may still be alive.
    quiet_since: Option<Instant>,
    /// When peers that still send to a resting node have given up.
    peers_gone: Option<Instant>,
    doubt: Option<Doubt>,
    /// TCP segments received on the doorbell when last looked, and how often
    /// something else sends some (a web server's keepalives).
    segments: Option<u32>,
    /// The doorbell has carried more than check-ins since then.
    news: bool,
    keepalives: Option<Duration>,
    /// And has just stopped doing so.
    keepalives_stopped: bool,
    /// The default route's network, where the platform says.
    network: Option<Vec<(Ipv4Addr, u8)>>,
    /// `stealth`: the node list as the lighthouse sent it, whether taken or
    /// refused: what a check-in's digest is of. At most [`MAX_PEERS`] of it;
    /// a longer list never matches, and is not sent for ever (see the
    /// lighthouse's `SentList`).
    listed: HashMap<Ipv4Addr, (Vec<u8>, Vec<SocketAddrV4>)>,
    /// `stealth`: see [`Engine::stray_traffic`].
    strays: IpLimiter,
    coding: Coding,
}

/// Everything an [`Engine`] is built from.
struct EngineParams<'a> {
    cert: &'a Cert,
    key: [u8; 32],
    ca_pub: [u8; 32],
    config: &'a Config,
    local_ips: &'a [Ipv4Addr],
    local_subnets: &'a [(Ipv4Addr, u8)],
    network: Option<Vec<(Ipv4Addr, u8)>>,
    crl: Option<Crl>,
    port: u16,
    timing: Timing,
    allow_loopback: bool,
    events: Option<Sender<HookEvent>>,
    drops: Arc<Drops>,
    secrets: SecretSet,
    mode: NodeMode,
    /// What `stealth` measured before (`stealth.toml`).
    profiles: Profiles,
    /// `peers.cache` as it was on disk.
    cached: String,
    now: Instant,
}

fn tcp_spec(config: &Config) -> Option<TcpSpec> {
    if config.transport == TransportMode::Udp {
        return None;
    }
    let ep = config.tcp_endpoint();
    let (host, port) = ep.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let lh_host = config.lighthouse.rsplit_once(':').map_or("", |(h, _)| h);
    Some(TcpSpec {
        same_host: host == lh_host,
        host: host.to_owned(),
        port,
    })
}

fn v4_of(a: SocketAddr) -> Option<SocketAddrV4> {
    match a {
        SocketAddr::V4(a) => Some(a),
        SocketAddr::V6(_) => None,
    }
}

fn push_unique(v: &mut Vec<SocketAddr>, a: SocketAddr, cap: usize) -> bool {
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
    fn new(p: EngineParams<'_>) -> Result<Engine> {
        let EngineParams {
            cert,
            key,
            ca_pub,
            config,
            local_ips,
            local_subnets,
            network,
            crl,
            port,
            timing,
            allow_loopback,
            events,
            drops,
            secrets,
            mode,
            profiles,
            cached,
            now,
        } = p;
        let stealth = config
            .stealth_settings()
            .filter(|_| mode == NodeMode::Normal && config.transport != TransportMode::Udp)
            .map(|settings| {
                Box::new(Stealth::new(
                    settings,
                    timing.stealth,
                    profiles,
                    stealth::network_key(network.as_deref().unwrap_or(local_subnets)),
                    now_unix(),
                    now,
                ))
            });
        let local_endpoints: Vec<SocketAddrV4> = local_ips
            .iter()
            .map(|ip| SocketAddrV4::new(*ip, port))
            .collect();
        let mut cache = BTreeMap::new();
        if let Some(c) = peers::parse(&cached).filter(|_| mode == NodeMode::Normal) {
            for e in c.peers.into_iter().take(MAX_PEERS) {
                // (the signature and the revocation list, as for one the
                // lighthouse sends. Not the clock: whoever sets it wrong must
                // not get a known computer's address and name back)
                let when = now_unix().max(e.cert.not_before).min(e.cert.not_after);
                if e.cert.kind == Kind::Node
                    && e.cert.ip != cert.ip
                    && net_contains(cert.ip, cert.prefix, e.cert.ip)
                    && e.cert.serial != cert.serial
                    && e.cert.verify(&ca_pub, when, crl.as_ref()).is_ok()
                {
                    cache.insert(e.cert.ip, e);
                }
            }
        }
        Ok(Engine {
            cache,
            cache_text: cached,
            cache_next: now + timing.cache_first,
            recall_next: now,
            own_lookup: None,
            exit_silent: false,
            name: cert.name.clone(),
            started: now_unix(),
            creds: Arc::new(Creds {
                key,
                cert: cert.encode()?,
            }),
            cert: cert.clone(),
            saved_cert: cert.clone(),
            next_renew: now + timing.renew_after_start,
            cert_since: None,
            ca_pub,
            port,
            relay_only: config.relay_only,
            policy: Policy::new(cert, config, local_subnets),
            local_endpoints,
            port6: None,
            local_endpoints6: Vec::new(),
            own6: Vec::new(),
            own4: local_ips.to_vec(),
            tcp_ends: None,
            own_fragment: None,
            own_astray: None,
            lh_ips: BTreeSet::new(),
            carries6: false,
            crl,
            lh: LhState {
                addr: None,
                addr6: None,
                worked: None,
                sess: None,
                last_rx: None,
                init: None,
                next_register: None,
                next_attempt: now,
                waiting_since: now,
                last_hint: None,
                tcp_addr: None,
                tcp_named: None,
                tcp_plain: None,
                named: BTreeSet::new(),
                ends: None,
                tcp_hello: false,
                tcp_sess: None,
                heard_at: None,
            },
            ctl: TransportCtl::new(
                config.transport,
                AutoTiming {
                    fallback_after: timing.tcp_fallback_after,
                    reprobe_every: timing.tcp_reprobe_every,
                    reprobe_cap: timing.tcp_reprobe_cap,
                    confirm_replies: timing.udp_confirm_replies,
                    confirm_window: timing.udp_confirm_window,
                    confirm_gap: timing.udp_confirm_gap,
                    confirm_silence: timing.udp_confirm_silence,
                },
                now,
            ),
            tcp: tcp_spec(config),
            web: config
                .lighthouse_web
                .as_deref()
                .and_then(|w| WebAddr::parse(w).ok()),
            web_refused: false,
            web_proven: false,
            tcp_web: None,
            web_unsaved: false,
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
            notified_lighthouse: Vec::new(),
            notified_members: Vec::new(),
            members_due: None,
            events,
            ctr: Counters::default(),
            last_refusal_log: None,
            allow_loopback,
            jitter: Jitter::new(timing.jitter, timing.jitter_seed),
            drops,
            pad: PadChoice {
                local: config.pad_data,
                advertised: None,
            },
            secrets,
            mode,
            rekeyed: None,
            stealth,
            quiet_since: None,
            peers_gone: None,
            doubt: None,
            segments: None,
            news: false,
            keepalives: None,
            keepalives_stopped: false,
            network,
            listed: HashMap::new(),
            strays: IpLimiter::new(STRAY_WAKE, MAX_STRAYS),
            coding: Coding::new(config.repair),
            timing,
        })
    }

    fn anchor(&self) -> TrustAnchor<'_> {
        TrustAnchor {
            ca_pub: &self.ca_pub,
            crl: self.crl.as_ref(),
            now: now_unix(),
        }
    }

    /// May `e` be used as a peer's endpoint? (See [`endpoint_allowed`].)
    fn endpoint_ok(&self, e: &SocketAddr) -> bool {
        // The test switch also stops treating a loopback lighthouse as "the
        // lighthouse's own address", since every test node shares it.
        let lh: Vec<IpAddr> = self
            .lh
            .addr
            .map(|a| a.ip())
            .into_iter()
            .chain(self.lh.addr6.map(|a| IpAddr::V6(*a.ip())))
            .chain(self.lh.tcp_addr.map(|a| a.ip()))
            .filter(|ip| !(self.allow_loopback && ip.is_loopback()))
            .collect();
        // (a mesh address would lead into the tunnel itself)
        if let (SocketAddr::V6(a), Some(p)) = (e, self.policy.prefix6) {
            if a.ip().octets().starts_with(&p) {
                return false;
            }
        }
        match e {
            SocketAddr::V4(e) => {
                let lh: Vec<Ipv4Addr> = lh
                    .iter()
                    .filter_map(|ip| match ip {
                        IpAddr::V4(ip) => Some(*ip),
                        IpAddr::V6(_) => None,
                    })
                    .collect();
                let mesh = (self.policy.ip, self.policy.prefix);
                endpoint_allowed(e, mesh, &lh, self.allow_loopback)
            }
            // (nothing to send it from)
            SocketAddr::V6(e) => {
                self.port6.is_some() && endpoint6_allowed(e, &lh, self.allow_loopback)
            }
        }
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

    /// `d` with this engine's jitter.
    fn jit(&mut self, d: Duration) -> Duration {
        self.jitter.apply(d)
    }

    /// A random factor around 1, this engine's jitter.
    fn jitter_factor(&mut self) -> f64 {
        self.jit(Duration::from_secs(1)).as_secs_f64()
    }

    /// Send a PING with a fresh nonce on session `idx`. One going straight to
    /// an address is remembered, so that only a PONG echoing it, from there,
    /// can make the peer direct.
    fn send_ping(&mut self, ip: Ipv4Addr, idx: u32, path: NetPath, now: Instant, out: &mut Out) {
        let nonce: u64 = rand::random();
        if let NetPath::Direct(a) = path {
            let ttl = self.timing.ping_nonce_ttl;
            if let Some(p) = self.peers.get_mut(&ip) {
                p.note_ping(nonce, a, now, ttl);
            }
        }
        self.send_msg(idx, path, &Message::Ping(nonce), out);
    }

    fn lh_usable(&self) -> bool {
        self.lh.sess.is_some() && (self.lh.addr.is_some() || self.ctl.tcp_is_up())
    }

    /// Where a lighthouse-bound packet goes now: the transports in play,
    /// limited to what can carry it (a UDP address; a connected stream).
    fn lh_route(&self) -> Route {
        let r = self.ctl.route();
        Route {
            udp: r.udp && self.lh.addr.is_some(),
            tcp: r.tcp && self.ctl.tcp_is_up(),
        }
    }

    /// Put `wire` on the transports of `route`. `hello`: the datagram is an
    /// HS1, which may open a TCP connection (nothing else may).
    fn push_lh(&mut self, wire: Vec<u8>, kind: PacketKind, hello: bool, out: &mut Out) -> Reached {
        let route = self.lh_route();
        let mut reached = Reached::default();
        if route.tcp && (hello || self.lh.tcp_hello) {
            self.lh.tcp_hello = true;
            reached.tcp = true;
            out.tcp.push((wire.clone(), kind));
        }
        if route.udp {
            if let Some(a) = self.lh.addr {
                out.udp.push((a, wire, kind));
                reached.udp.push(a);
            }
        }
        reached
    }

    fn seal_wire(&mut self, idx: u32, msg: &Message) -> Option<Vec<u8>> {
        let s = self.sessions.get_mut(&idx)?;
        let plain = msg.encode().ok()?;
        let (counter, ct) = s.s.seal(&plain).ok()?;
        let packet = Packet::Data {
            receiver_idx: s.remote_idx,
            counter,
            ciphertext: ct,
        };
        self.note_sealed(idx, counter, msg);
        packet.encode().ok()
    }

    /// Send a message to the lighthouse; `kind` is how its datagram is
    /// padded.
    fn send_lighthouse(&mut self, msg: &Message, kind: PacketKind, out: &mut Out) -> bool {
        let Some(idx) = self.lh.sess else {
            return false;
        };
        if !self.lh_usable() {
            return false;
        }
        match self.seal_wire(idx, msg) {
            Some(w) => {
                let r = self.push_lh(w, kind, false, out);
                r.tcp || !r.udp.is_empty()
            }
            None => false,
        }
    }

    /// Wrap a wire packet for `dst` in a RELAY through the lighthouse. `kind`
    /// is the class of the packet inside, and the datagram to the lighthouse
    /// is padded like one of that class.
    ///
    /// A handshake packet is padded by the obfuscation layer (the lighthouse
    /// can tell it is one and pads its leg the same way). Anything else is a
    /// DATA packet the lighthouse cannot look into, so the padding for its
    /// class is put in the RELAY message itself, which the lighthouse
    /// repeats on its leg; the obfuscation layer adds nothing more.
    fn relay_wire(
        &mut self,
        dst: Ipv4Addr,
        inner: Vec<u8>,
        kind: PacketKind,
        out: &mut Out,
    ) -> bool {
        if inner.len() > MAX_RELAY_INNER {
            return false;
        }
        let (pad, kind) = if kind == PacketKind::Handshake {
            (0, kind)
        } else {
            let mut pad = self.pad.effective().0.relay_pad(kind, inner.len());
            if self.lh.addr.is_some_and(|a| a.is_ipv6()) {
                pad = crate::pad::relay_pad_within(pad, inner.len(), MAX_DATAGRAM6);
            }
            (pad, PacketKind::Sized)
        };
        self.send_lighthouse(
            &Message::Relay {
                ip: dst,
                inner,
                pad,
            },
            kind,
            out,
        )
    }

    /// Deliver a wire packet of class `kind` along `path`.
    fn send_path(&mut self, path: NetPath, wire: Vec<u8>, kind: PacketKind, out: &mut Out) {
        match path {
            NetPath::Direct(a) => out.udp.push((a, wire, kind)),
            NetPath::LhTcp => {
                // (nothing goes on a connection kept for receiving only)
                if self.ctl.lingering() {
                    self.push_lh(wire, kind, false, out);
                } else if self.lh.tcp_hello && self.ctl.tcp_is_up() {
                    out.tcp.push((wire, kind));
                }
            }
            NetPath::Relay(ip) => {
                self.relay_wire(ip, wire, kind, out);
            }
        }
    }

    fn send_msg(&mut self, idx: u32, path: NetPath, msg: &Message, out: &mut Out) {
        if let Some(w) = self.seal_wire(idx, msg) {
            self.send_path(path, w, kind_of_message(msg), out);
        }
    }

    /// Handshake packets for a peer go through the relay and to every known
    /// endpoint at once; the first to complete wins. Returns the direct
    /// addresses used.
    fn send_hs(
        &mut self,
        target: Target,
        wire: &[u8],
        extra: Option<SocketAddr>,
        relayed: bool,
        out: &mut Out,
    ) -> Reached {
        let mut sent = Reached::default();
        match target {
            Target::Lighthouse => {
                // an HS1 may open a TCP connection; HS3 and the rest only
                // follow it
                let hello = matches!(Packet::decode(wire), Ok(Packet::Hs1 { .. }));
                sent = self.push_lh(wire.to_vec(), PacketKind::Handshake, hello, out);
            }
            Target::Peer(ip) => {
                if self.lh_usable() {
                    self.relay_wire(ip, wire.to_vec(), PacketKind::Handshake, out);
                }
                if !self.relay_only && !relayed {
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
                    if let Ok(Packet::Hs1 { init_idx, .. }) = Packet::decode(wire) {
                        out.hs1_for.insert(init_idx, ip);
                    }
                    for a in c {
                        out.udp.push((a, wire.to_vec(), PacketKind::Handshake));
                        sent.udp.push(a);
                    }
                }
            }
        }
        sent
    }

    // ----- input -----

    fn on_udp(&mut self, now: Instant, src: SocketAddr, buf: &[u8], out: &mut Out) {
        self.on_wire(now, NetPath::Direct(src), buf, out);
    }

    /// [`Engine::on_udp`] for a datagram that opened under the key of
    /// `epoch`: whatever goes back to `src` meanwhile is sealed under that
    /// key.
    fn on_udp_keyed(
        &mut self,
        now: Instant,
        src: SocketAddr,
        epoch: u32,
        buf: &[u8],
        out: &mut Out,
    ) {
        out.reply_key = Some((src, epoch));
        self.on_udp(now, src, buf, out);
    }

    /// A datagram of the lighthouse that arrived over the TCP stream and
    /// opened under the key of `epoch`. Only the answer to our HS1 and
    /// transport DATA make sense there (a node never answers handshakes on
    /// the stream, and handshakes with peers go through the relay).
    fn on_tcp_keyed(&mut self, now: Instant, epoch: u32, buf: &[u8], out: &mut Out) {
        out.tcp_reply_epoch = Some(epoch);
        match Packet::decode(buf) {
            Ok(Packet::Hs2 {
                resp_idx,
                init_idx,
                msg,
            }) => self.on_hs2(now, NetPath::LhTcp, resp_idx, init_idx, &msg, out),
            Ok(Packet::Data {
                receiver_idx,
                counter,
                ciphertext,
            }) => self.on_data(now, NetPath::LhTcp, receiver_idx, counter, &ciphertext, out),
            Ok(Packet::EnrollIssued { cert }) => self.on_renewed(&cert, now, out),
            _ => {}
        }
    }

    /// The TCP connection to the lighthouse is up. Its first frame has to
    /// be an HS1, so a new lighthouse handshake starts at once (whatever
    /// session there is goes on until the new one takes over).
    fn on_tcp_up(&mut self, web: Option<String>, now: Instant, out: &mut Out) {
        self.tcp_web = web;
        self.ctl.tcp_connected();
        self.lh.tcp_hello = false;
        if let Some(old) = self.lh.init.take() {
            self.inits.remove(&old);
        }
        self.start_handshake(Target::Lighthouse, now, out);
    }

    fn on_tcp_down(&mut self, now: Instant, out: &mut Out) {
        self.drop_tcp();
        if let Some(st) = self.stealth.as_mut() {
            let (action, said) = st.lost(now);
            stealth_said(said);
            self.stealth_act(action, now, out);
        }
    }

    /// Nothing more goes on the current TCP connection.
    fn drop_tcp(&mut self) {
        self.tcp_web = None;
        self.ctl.tcp_lost();
        self.lh.tcp_hello = false;
        self.lh.tcp_sess = None;
    }

    /// Where the TCP endpoint is, once the lighthouse address is known (or
    /// it was resolved on its own). The HTTPS fallback is always on the
    /// lighthouse's own address: its domain is only SNI and `Host`.
    fn update_tcp_addr(&mut self) {
        let Some(spec) = &self.tcp else { return };
        let on_lighthouse = match &self.web {
            Some(web) => Some(web.port),
            None => spec.same_host.then_some(spec.port),
        };
        let on = |port| self.lh.addr.map(|a| SocketAddr::new(a.ip(), port));
        let plain = match spec.same_host {
            true => on(spec.port),
            false => self.lh.tcp_named,
        };
        self.lh.tcp_addr = match on_lighthouse {
            Some(port) => on(port),
            None => self.lh.tcp_named,
        };
        // (where the web server is, there is no plain stream)
        self.lh.tcp_plain = plain.filter(|p| self.web.is_some() && Some(*p) != self.lh.tcp_addr);
    }

    /// How the TCP client is to use the HTTPS fallback.
    fn web_route(&self) -> Option<WebRoute> {
        self.web.as_ref().map(|addr| WebRoute {
            addr: addr.clone(),
            proven: self.web_proven,
            plain: self.lh.tcp_plain,
        })
    }

    /// The address in `config.toml` was changed by someone else (`meshd
    /// rekey`, or an edit).
    fn on_web_setting(&mut self, web: Option<WebAddr>, worked: bool) {
        self.web = web;
        self.web_proven = worked;
        self.web_unsaved = false;
        self.update_tcp_addr();
    }

    /// The lighthouse said where its HTTPS fallback is (empty: it is off).
    /// Only the lighthouse session leads here. A value that is not a web
    /// address changes nothing.
    fn on_web(&mut self, address: &str, out: &mut Out) -> bool {
        let web = match address {
            "" => None,
            a => match WebAddr::parse(a) {
                Ok(web) => Some(web),
                Err(e) => {
                    if !std::mem::replace(&mut self.web_refused, true) {
                        crate::errln!(
                            "meshd: ignored an unusable HTTPS address from the lighthouse: {e}"
                        );
                    }
                    return false;
                }
            },
        };
        if web != self.web {
            let authority = |w: &Option<WebAddr>| w.as_ref().map(WebAddr::authority);
            if authority(&web) != authority(&self.web) {
                self.web_proven = false;
            }
            match &web {
                Some(w) => crate::errln!(
                    "meshd: the lighthouse gave the address of its HTTPS fallback ({})",
                    w.authority()
                ),
                None => crate::errln!("meshd: the lighthouse turned its HTTPS fallback off"),
            }
            self.web = web.clone();
            self.update_tcp_addr();
            out.persist_web = Some(web);
        } else if self.web_unsaved {
            out.persist_web = Some(web);
        }
        true
    }

    /// The name to resolve for the TCP endpoint when it is not on the
    /// lighthouse's host (`host:port`).
    fn tcp_name(&self) -> Option<String> {
        self.tcp
            .as_ref()
            .filter(|t| !t.same_host)
            .map(|t| format!("{}:{}", t.host, t.port))
    }

    /// The lighthouse's two addresses, when both are known: a TCP connection
    /// to the one is tried at the other if it leads nowhere.
    fn tcp_other(&self) -> Option<(Ipv4Addr, Ipv6Addr)> {
        match (self.lh.addr, self.lh.addr6) {
            (Some(SocketAddr::V4(a)), Some(b)) => Some((*a.ip(), *b.ip())),
            _ => None,
        }
    }

    fn lh_tcp_resolved(&mut self, addr: Option<SocketAddr>) {
        if self.tcp.as_ref().is_some_and(|t| !t.same_host) && addr.is_some() {
            self.lh.tcp_named = addr;
            self.update_tcp_addr();
        }
    }

    /// While on TCP: ask the lighthouse over UDP too. An authenticated
    /// answer on UDP moves the node back to it; and if UDP does not
    /// answer, the next REGISTER over TCP puts the lighthouse's idea of
    /// our path right again.
    fn probe_udp(&mut self, now: Instant, pings: u32, out: &mut Out) {
        let (Some(idx), Some(addr)) = (self.lh.sess, self.lh.addr) else {
            return;
        };
        for _ in 0..pings {
            if let Some(w) = self.seal_wire(idx, &Message::Ping(rand::random())) {
                out.udp.push((addr, w, PacketKind::Control));
            }
        }
        let soon = now + Duration::from_secs(1).min(self.timing.register_interval);
        self.lh.next_register = Some(soon);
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
            Packet::EnrollIssued { cert } => {
                let from_lighthouse = match path {
                    NetPath::Direct(a) => Some(a) == self.lh.addr,
                    NetPath::LhTcp => true,
                    NetPath::Relay(_) => false,
                };
                if from_lighthouse {
                    self.on_renewed(&cert, now, out);
                }
            }
            // the other enrollment packets are for the join client and the
            // lighthouse
            _ => {}
        }
    }

    // ----- certificate renewal -----

    /// With our certificate due, ask the lighthouse for the new one: the
    /// enrollment request again, with our own key and name. Not before there
    /// is a session, which is what has the lighthouse sign one.
    fn ask_renewal(&mut self, now: Instant, out: &mut Out) {
        if self.mode != NodeMode::Normal
            || now < self.next_renew
            || !self.lh_usable()
            || !self.saved_cert.renewal_due(now_unix())
        {
            return;
        }
        let request = Packet::EnrollRequest {
            pubkey: self.cert.pubkey,
            name: self.name.clone(),
        };
        let Ok(wire) = request.encode() else { return };
        self.push_lh(wire, PacketKind::Handshake, false, out);
        self.next_renew = now + self.jit(self.timing.renew_every);
    }

    /// The answer to [`Engine::ask_renewal`]: take the certificate if it is
    /// ours, signed by the CA, and ends later than the one we have. (A
    /// lighthouse that has not renewed it, or an older one, sends what we
    /// have: nothing happens.)
    fn on_renewed(&mut self, bytes: &[u8], now: Instant, out: &mut Out) {
        // the doorbell carried more than a check-in
        self.news = true;
        if self.mode != NodeMode::Normal {
            return;
        }
        let Ok(cert) = Cert::decode(bytes) else {
            return;
        };
        let old = &self.saved_cert;
        if cert.kind != Kind::Node
            || cert.pubkey != old.pubkey
            || cert.name != old.name
            || (cert.ip, cert.prefix) != (old.ip, old.prefix)
            || cert.not_after <= old.not_after
            || cert.serial <= old.serial
            || cert
                .verify(&self.ca_pub, now_unix(), self.crl.as_ref())
                .is_err()
        {
            return;
        }
        // in use already: only saving it failed
        if cert == self.cert {
            out.persist_cert = Some(cert);
            return;
        }
        crate::errln!(
            "meshd: the certificate has been renewed: valid until {}",
            crate::cert::format_date(cert.not_after)
        );
        self.creds = Arc::new(Creds {
            key: self.creds.key,
            cert: bytes.to_vec(),
        });
        self.cert = cert.clone();
        self.cert_since = Some(now);
        out.persist_cert = Some(cert);
        // the lighthouse first: it tells the others. A resting node does that
        // at its next check-in.
        if !self.quiet() {
            if let Some(old) = self.lh.init.take() {
                self.inits.remove(&old);
            }
            self.start_handshake(Target::Lighthouse, now, out);
        }
    }

    // ----- handshake: responder -----

    fn half_for(&mut self, path: NetPath) -> &mut HalfOpenTable<NetPath> {
        match path {
            NetPath::Direct(_) | NetPath::LhTcp => &mut self.half_direct,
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
            NetPath::Direct(a) => a.ip(),
            NetPath::LhTcp => return,
            NetPath::Relay(ip) => IpAddr::V4(ip),
        };
        let allowed = match path {
            NetPath::Direct(_) | NetPath::LhTcp => {
                let global = self.timing.hs1_direct_global;
                self.hs1_ip.allow(src, now) && self.hs1_global.allow(global, now)
            }
            NetPath::Relay(_) => self.hs1_relayed.allow(src, now),
        };
        if !allowed {
            self.ctr.handshakes_limited += 1;
            return;
        }
        // somebody has a packet for us (relayed, or straight to an address
        // the router still passes: it knew the mesh secret)
        self.stealth_traffic(now, out);
        let key = hs1_key(init_idx, msg);
        if let Some(hs2) = self.half_for(path).cached_hs2(&key).map(<[u8]>::to_vec) {
            self.send_path(path, hs2, PacketKind::Handshake, out);
            return;
        }
        let table = self.half_for(path);
        table.purge(now);
        if !table.has_room(src) {
            self.ctr.handshakes_limited += 1;
            return;
        }
        out.jobs.push(Hs1Job {
            creds: self.creds.clone(),
            path,
            init_idx,
            msg: msg.to_vec(),
            key,
            src,
            reply_key: out.reply_key,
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
        out.reply_key = job.reply_key;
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
            self.send_path(job.path, wire, PacketKind::Handshake, out);
        }
    }

    /// Do the queued Diffie-Hellman work inline. The daemon does it with the
    /// lock released ([`Shared::with`]); this is for callers that own the
    /// engine outright.
    #[cfg(test)]
    #[allow(dead_code)]
    fn run_jobs(&mut self, now: Instant, out: &mut Out) {
        for job in std::mem::take(&mut out.jobs) {
            let computed = compute_hs2(&job.creds, &job.msg);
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
                match (s.target, s.hs_path) {
                    (Target::Peer(ip), Some(to)) if ok => Some((ip, to)),
                    _ => None,
                }
            });
            if let Some((ip, to)) = reply {
                self.send_ping(ip, resp_idx, to, now, out);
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
                NetPath::Direct(_) | NetPath::LhTcp => None,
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
        // later than the initiator, by about a quarter of the interval
        let after = self.timing.rekey_after;
        let renew = now + after + self.jit(after / 4);
        self.sessions.insert(
            resp_idx,
            Sess {
                s: session,
                remote_idx: init_idx,
                target: Target::Peer(ip),
                initiator: false,
                created: now,
                renew,
                last_rx: now,
                heard: false,
                caps: None,
                hs3: None,
                last_dup_ping: Some(now),
                hs_path: Some(hs1_path),
                lapsed: None,
            },
        );
        if let Some(p) = self.peers.get_mut(&ip) {
            self.dirty |= p.remembered;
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
        self.send_ping(ip, resp_idx, hs1_path, now, out);
        self.flush_queue(ip, now, out);
    }

    /// Record the certificate a handshake produced. Returns false if the
    /// identity is stale (an older certificate with a different key).
    fn adopt_peer_cert(&mut self, ident: &PeerIdentity, now: Instant) -> bool {
        let cert = &ident.cert;
        match self.peers.get(&cert.ip) {
            Some(p) if p.cert.serial >= cert.serial && p.cert.pubkey != cert.pubkey => false,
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
        self.start_handshake_restart(target, 0, false, now, out);
    }

    fn start_handshake_restart(
        &mut self,
        target: Target,
        restarts: u8,
        relayed: bool,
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
        let sent = self.send_hs(target, &wire, None, relayed, out);
        let next = now + self.jit(self.timing.handshake_retry);
        self.inits.insert(
            idx,
            PendingInit {
                init,
                hs1: wire,
                target,
                tries: 1,
                next,
                sent_to: sent.udp,
                sent_tcp: sent.tcp,
                restarts,
                relayed,
            },
        );
    }

    fn ensure_handshake(&mut self, ip: Ipv4Addr, now: Instant, out: &mut Out) {
        self.ensure_handshake_by(ip, false, now, out);
    }

    /// `true`: one was started.
    fn ensure_handshake_by(
        &mut self,
        ip: Ipv4Addr,
        relayed: bool,
        now: Instant,
        out: &mut Out,
    ) -> bool {
        if !relayed {
            self.widen_handshake(ip, now);
        }
        let Some(p) = self.peers.get(&ip) else {
            return false;
        };
        let waiting_for_answer = p.sessions.iter().any(|i| {
            self.sessions
                .get(i)
                .is_some_and(|s| s.initiator && !s.heard)
        });
        if p.hs.is_some() || waiting_for_answer || p.hs_cooldown.is_some_and(|t| now < t) {
            return false;
        }
        self.start_handshake_restart(Target::Peer(ip), 0, relayed, now, out);
        true
    }

    /// A handshake of our own is wanted while the one under way goes through
    /// the relay only (it answers stray data): let that one go every way, at
    /// the next tick. The lighthouse may be gone, and the two ends may reach
    /// each other directly.
    fn widen_handshake(&mut self, ip: Ipv4Addr, now: Instant) {
        let Some(p) = self.peers.get(&ip) else {
            return;
        };
        let last = self.timing.handshake_tries.saturating_sub(1);
        if let Some(i) = p.hs.and_then(|h| self.inits.get_mut(&h)) {
            // (not the last restart after false answers: where it would go
            // again, the next false one waits)
            if i.relayed && i.restarts < MAX_HS_RESTARTS {
                i.relayed = false;
                i.next = now;
                i.tries = i.tries.min(last);
            }
        }
        for idx in &p.sessions {
            let unanswered = self
                .sessions
                .get_mut(idx)
                .filter(|s| s.initiator && !s.heard);
            if let Some(h) = unanswered.and_then(|s| s.hs3.as_mut()) {
                if h.relayed {
                    h.relayed = false;
                    h.next = now;
                    h.tries = h.tries.min(HS3_MAX_TRIES - 1);
                }
            }
        }
    }

    /// Say (at most once every 30 s) that a handshake we started was refused
    /// and why: otherwise a peer that never comes up is silent.
    fn log_refusal(
        &mut self,
        now: Instant,
        target: Target,
        path: NetPath,
        why: &dyn std::fmt::Debug,
    ) {
        if self
            .last_refusal_log
            .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(30))
        {
            return;
        }
        self.last_refusal_log = Some(now);
        crate::errln!("meshd: handshake with {target:?} refused ({path:?}): {why:?}");
    }

    fn on_init_failed(&mut self, target: Target, now: Instant) {
        let retry = self.jit(self.timing.handshake_retry);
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
            (Target::Lighthouse, NetPath::LhTcp) => pi.sent_tcp,
            (Target::Lighthouse, NetPath::Relay(_)) => false,
            (Target::Peer(_), NetPath::LhTcp) => false,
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
            sent_tcp,
            restarts,
            relayed,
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
                        sent_tcp,
                        restarts,
                        relayed,
                    },
                );
                return;
            }
            Err(ReadFailure::Rejected(e)) => {
                self.ctr.handshakes_rejected += 1;
                self.log_refusal(now, target, path, &e);
                // An authentic answer from the wrong party over UDP (a
                // stale NAT mapping now owned by another node, say) says
                // nothing about the peer we want, whose own HS2 may still
                // come through the relay: start over at once, keeping the
                // queue, a few times before giving up.
                if let (Target::Peer(_), NetPath::Direct(_)) = (target, path) {
                    if restarts < MAX_HS_RESTARTS {
                        // The last one goes where no false answer can come
                        // from: through the relay only.
                        let relayed =
                            relayed || (restarts + 1 == MAX_HS_RESTARTS && self.lh_usable());
                        self.start_handshake_restart(target, restarts + 1, relayed, now, out);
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
            self.log_refusal(
                now,
                target,
                path,
                &"certificate not adopted (older serial or too many peers)",
            );
            self.on_init_failed(target, now);
            return;
        }
        let Ok(hs3) = (Packet::Hs3 { resp_idx, msg: m3 }).encode() else {
            self.on_init_failed(target, now);
            return;
        };
        if target == Target::Lighthouse {
            self.lh.ends = Some(ident.cert.not_after);
            self.heard_lighthouse(path, now);
            self.lh.heard_at = Some(now);
            if path == NetPath::LhTcp {
                self.lh.tcp_sess = Some(init_idx);
            }
        }
        let hs3_next = now + self.jit(self.timing.handshake_retry);
        self.ctr.handshakes_completed += 1;
        self.sessions.insert(
            init_idx,
            Sess {
                s: session,
                remote_idx: resp_idx,
                target,
                initiator: true,
                created: now,
                renew: now + self.timing.rekey_after,
                last_rx: now,
                heard: false,
                caps: None,
                hs3: Some(Hs3 {
                    pkt: hs3.clone(),
                    tries: 1,
                    next: hs3_next,
                    relayed,
                }),
                last_dup_ping: None,
                hs_path: None,
                lapsed: None,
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
                    self.dirty |= p.remembered;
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
        self.send_hs(target, &hs3, extra, relayed, out);
        if target == Target::Lighthouse {
            self.doorbell_answered(now, out);
        }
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
            let from = match path {
                NetPath::Relay(ip) => Some(ip),
                // (this node is back on its old port; at rest, the sender's
                // PINGs are not to wake it)
                NetPath::Direct(a) if !relay_only && !self.quiet() => self
                    .peers
                    .iter()
                    .find(|(ip, p)| {
                        p.endpoints.contains(&a)
                            || self
                                .cache
                                .get(ip)
                                .is_some_and(|e| e.direct.map(SocketAddr::V4) == Some(a))
                    })
                    .map(|(ip, _)| *ip),
                _ => None,
            };
            if let Some(ip) = from {
                self.on_unknown_session(ip, now, out);
            }
            return;
        };
        // Which paths may carry this session?
        match (s.target, path) {
            (Target::Lighthouse, NetPath::Relay(_)) => return,
            (Target::Peer(_), NetPath::LhTcp) => return,
            (Target::Peer(_), NetPath::Direct(_)) if relay_only => return,
            (Target::Peer(ip), NetPath::Relay(src)) if src != ip => return,
            _ => {}
        }
        let Ok(plain) = s.s.open(counter, ct) else {
            return;
        };
        let last_rx = std::mem::replace(&mut s.last_rx, now);
        let first = !s.heard;
        s.heard = true;
        let confirms = first && s.initiator;
        if confirms {
            s.hs3 = None;
        }
        let (target, created) = (s.target, s.created);
        let decoded = Message::decode(&plain);
        let mut plain = plain;
        if matches!(target, Target::Lighthouse) {
            // a SECRET message is the mesh secret in the clear: do not leave
            // the decrypted datagram in freed memory (the message wipes its
            // own copy when dropped)
            zeroize::Zeroize::zeroize(&mut plain);
        }
        let msg = match decoded {
            Ok(msg) => msg,
            // (what this program does not know may be the first to arrive on
            // a session: it counts like the PING that was sent before it, or
            // the packets that wait for the handshake would wait for good)
            Err(_) if confirms => Message::Pong(0),
            Err(_) => return,
        };
        // neither keeps a session alive
        if matches!(msg, Message::Report(_) | Message::Repair { .. }) {
            s.last_rx = last_rx;
        }
        match target {
            Target::Lighthouse => self.lh_rx(now, idx, created, confirms, path, msg, out),
            Target::Peer(ip) => {
                self.peer_rx(now, ip, confirms, idx, counter, path, msg, out);
                // the first packet heard on a session: now the peer reads
                // what we send on it, and is told what we take
                if first && !self.quiet() {
                    self.send_caps(ip, idx, path, out);
                }
            }
        }
    }

    /// The lighthouse relayed data of `ip` for a session we do not have (we
    /// restarted, or gave it up while at rest): `ip` goes on sending into it
    /// until it gives up, so make a new one. The handshake goes the way the
    /// data came, through the relay only: anyone can cause it, and it is not
    /// to be sprayed at whatever addresses `ip` has listed.
    fn on_unknown_session(&mut self, ip: Ipv4Addr, now: Instant, out: &mut Out) {
        let fresh = self
            .best_session(ip)
            .and_then(|i| self.sessions.get(&i))
            .is_some_and(|s| now.saturating_duration_since(s.created) < UNKNOWN_SESSION_FRESH);
        if fresh {
            return;
        }
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        if p.unknown_at
            .is_some_and(|t| now.saturating_duration_since(t) < UNKNOWN_SESSION_EVERY)
        {
            return;
        }
        self.stealth_traffic(now, out);
        // (through the relay only; without the lighthouse there is none)
        if self.ensure_handshake_by(ip, self.lh_usable(), now, out) {
            if let Some(p) = self.peers.get_mut(&ip) {
                p.unknown_at = Some(now);
            }
        }
    }

    /// An authenticated packet of the lighthouse arrived on `path`.
    fn heard_lighthouse(&mut self, path: NetPath, now: Instant) -> bool {
        let t = match path {
            NetPath::LhTcp => Transport::Tcp,
            _ => Transport::Udp,
        };
        let jf = self.jitter_factor();
        self.ctl.heard(t, now, jf)
    }

    /// The lighthouse was heard, authenticated, on `path`. Through the web
    /// server: the HTTPS fallback works from here.
    fn note_https_works(&mut self, path: NetPath, out: &mut Out) {
        let Some(web) = &self.web else { return };
        if path != NetPath::LhTcp
            || self.web_proven
            || self.tcp_web.as_deref() != Some(web.authority().as_str())
        {
            return;
        }
        self.web_proven = true;
        crate::errln!(
            "meshd: the HTTPS fallback works from here; the plain TCP stream is not used any more"
        );
        out.persist_https_worked = Some(web.authority());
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
        self.lh.heard_at = Some(now);
        if matches!(path, NetPath::Direct(a) if Some(a) == self.lh.addr) {
            self.lh.worked = self.lh.addr;
        }
        let took_over = self.heard_lighthouse(path, now);
        self.doorbell_answered(now, out);
        self.note_https_works(path, out);
        let newest = self
            .lh
            .sess
            .and_then(|i| self.sessions.get(&i))
            .is_none_or(|cur| created >= cur.created);
        if (confirms || self.lh.sess.is_none()) && newest {
            let first_up = self.lh.sess.is_none();
            self.lh.sess = Some(idx);
            if first_up {
                self.forget_remembered();
                crate::errln!("meshd: connected to lighthouse");
            }
            // register right away
            self.lh.next_register = None;
        }
        // What was sent over both since waking may reach the lighthouse over
        // TCP last, and take it back to a connection that is about to close.
        if took_over {
            self.send_lighthouse(&Message::Ping(rand::random()), PacketKind::Control, out);
        }
        if self.mode == NodeMode::Rekey {
            // only what `meshd rekey` is for: the secret, and a revocation
            // that says why nothing will ever work
            match msg {
                Message::Ping(nonce) => self.send_msg(idx, path, &Message::Pong(nonce), out),
                Message::Crl(bytes) => self.on_crl(&bytes, out),
                Message::Secret {
                    epoch,
                    current,
                    previous_not_after,
                } => self.on_secret(epoch, current.0, previous_not_after, out),
                _ => {}
            }
            if confirms && self.lh.sess == Some(idx) {
                self.send_register(now, out);
            }
            return;
        }
        self.news |= !matches!(msg, Message::Ring(_) | Message::RestAck(_));
        match msg {
            Message::Ping(nonce) => self.send_msg(idx, path, &Message::Pong(nonce), out),
            Message::Pong(_) => {}
            Message::Peer { endpoints, cert } => self.on_peer_msg(now, endpoints, &cert),
            Message::Peer6 { ip, endpoints } => self.on_peer6_msg(now, ip, endpoints),
            Message::PeerList(listed) if path == NetPath::LhTcp => {
                self.listed.retain(|ip, _| listed.contains(ip));
                // (an active node forgets who is gone in its own time)
                if self.quiet() {
                    let gone: Vec<Ipv4Addr> = self
                        .peers
                        .keys()
                        .filter(|ip| !listed.contains(ip) && !self.chosen_exit(**ip))
                        .copied()
                        .collect();
                    for ip in gone {
                        self.remove_peer(ip);
                    }
                }
            }
            Message::Crl(bytes) => self.on_crl(&bytes, out),
            Message::PadData(p) => self.pad.advertised = Some(p),
            Message::Web(address) => {
                if self.on_web(&address, out) {
                    if out.persist_web.is_some() {
                        out.web_ack = Some((idx, path, address));
                    } else {
                        self.send_msg(idx, path, &Message::WebAck(address), out);
                    }
                }
            }
            // On the lighthouse session only: `lh_rx` is reached through a
            // session that was set up with a lighthouse certificate, never
            // through a relayed packet (see `on_data`).
            Message::Secret {
                epoch,
                current,
                previous_not_after,
            } => self.on_secret(epoch, current.0, previous_not_after, out),
            // (only what came down the doorbell)
            Message::RestAck(nonce) if path == NetPath::LhTcp => {
                let action = self.stealth.as_mut().and_then(|s| s.ack(now, nonce));
                self.stealth_act(action, now, out);
            }
            Message::Ring(nonce) if path == NetPath::LhTcp => self.on_ring(now, idx, nonce, out),
            Message::Relay { ip, inner, .. } => {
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
        self.own4 = ips.to_vec();
        let mut eps: Vec<SocketAddrV4> = Vec::new();
        for ip in ips {
            let e = SocketAddrV4::new(*ip, self.port);
            if !eps.contains(&e) {
                eps.push(e);
            }
        }
        eps.truncate(MAX_ENDPOINTS);
        let moved = eps != self.local_endpoints;
        // an address went away, or there was none before (not: a bridge or a
        // VPN appeared beside)
        let left = self.local_endpoints.is_empty()
            || self.local_endpoints.iter().any(|e| !eps.contains(e));
        if moved {
            // what was learned about UDP on the old network is void
            self.ctl.network_changed(now);
            out.net_changed = true;
            self.coding_moved();
        }
        self.local_endpoints = eps;
        let other_subnets = self.policy.local_subnets != subnets;
        if moved || other_subnets {
            if let Some(st) = self.stealth.as_mut() {
                let key = stealth::network_key(self.network.as_deref().unwrap_or(&subnets));
                // (without an address gone or another default route, the
                // connections and what is being measured on them stand)
                if left || key != st.network() {
                    let (action, stop) = st.network_changed(now, now_unix(), key);
                    self.order_probes(stop, out);
                    self.stealth_act(action, now, out);
                }
            }
        }
        if other_subnets {
            self.policy.local_subnets = subnets;
            // a route skipped under the new subnets deserves its warning
            self.warned.clear();
            self.dirty = true;
        }
        if moved && self.lh_usable() {
            self.send_register(now, out);
        }
        if moved {
            // ping the peers on the next tick, so that they learn the new
            // address and the direct paths are proven again
            for p in self.peers.values_mut() {
                p.next_ping = Some(now);
            }
        }
    }

    /// The network of the default route, as just read.
    fn set_network(&mut self, now: Instant, network: Vec<(Ipv4Addr, u8)>, out: &mut Out) {
        if self.network.as_ref() == Some(&network) {
            return;
        }
        let key = stealth::network_key(&network);
        // (not the first time it is read)
        if self.network.is_some() {
            self.coding_moved();
        }
        if let Some(st) = self.stealth.as_mut().filter(|st| key != st.network()) {
            let (action, stop) = st.network_changed(now, now_unix(), key);
            self.order_probes(stop, out);
            self.stealth_act(action, now, out);
        }
        self.network = Some(network);
    }

    /// The lighthouse sent the mesh secret of a newer epoch. Taken only if
    /// the epoch is strictly above ours (see [`SecretSet::adopt`]); the key
    /// ring and the file follow through `out`.
    fn on_secret(&mut self, epoch: u32, current: [u8; 32], previous_not_after: u64, out: &mut Out) {
        if self.mode == NodeMode::Rekey {
            // The lighthouse is the authority: this session proved its
            // certificate against the CA, and it answered a REGISTER that
            // said epoch 0. What it says replaces what the join string
            // claimed, epoch included, whatever that was. The first answer
            // counts.
            if self.rekeyed.is_none() {
                self.rekeyed = SecretSet::from_lighthouse(
                    epoch,
                    current,
                    previous_not_after,
                    self.secrets.current(),
                    now_unix(),
                );
            }
            return;
        }
        let Some(next) = self
            .secrets
            .adopt(epoch, current, previous_not_after, now_unix())
        else {
            self.ctr.secrets_ignored += 1;
            return;
        };
        self.ctr.secrets_adopted += 1;
        crate::errln!(
            "meshd: the mesh secret was rotated: now epoch {}{}",
            next.epoch(),
            match next.previous_not_after() {
                Some(t) => format!(
                    " (the previous one is still accepted until {})",
                    crate::cert::format_time(t)
                ),
                None => String::new(),
            }
        );
        self.secrets = next.clone();
        // A new connection would wake a resting node, and end its rest: the
        // one it rests on serves until it wakes, or the lighthouse closes it
        // with the old secret.
        out.keep_stream = self.quiet();
        out.secrets = Some((next, true));
    }

    /// `mesh.secrets` changed on disk (`meshd rekey`): adopt it if it is
    /// newer than what this node holds. Never goes back.
    fn on_secrets_file(&mut self, set: SecretSet, out: &mut Out) {
        if set.epoch() <= self.secrets.epoch() {
            return;
        }
        crate::errln!(
            "meshd: mesh.secrets changed: now epoch {} (was {})",
            set.epoch(),
            self.secrets.epoch()
        );
        self.secrets = set.clone();
        out.secrets = Some((set, false));
    }

    fn send_register(&mut self, now: Instant, out: &mut Out) {
        // (a resting node says nothing, and nothing over UDP)
        if !self.quiet() {
            self.register(now, out);
        }
    }

    fn register(&mut self, now: Instant, out: &mut Out) {
        let mut endpoints = self.local_endpoints.clone();
        endpoints.truncate(MAX_ENDPOINTS);
        // `meshd rekey` says "I have nothing" (epoch 0, which gets a SECRET
        // whatever the lighthouse is at) and reports no endpoint: its port is
        // not one that peers should be told to use
        let epoch = if self.mode == NodeMode::Rekey {
            endpoints.clear();
            0
        } else {
            self.secrets.epoch()
        };
        if self.send_lighthouse(
            &Message::Register { epoch, endpoints },
            PacketKind::Control,
            out,
        ) {
            self.lh.next_register = Some(now + self.jit(self.timing.register_interval));
            self.register6(out);
        }
    }

    /// After a REGISTER, the same session says over IPv6 where it is seen
    /// there (REGISTER6 from the IPv6 socket). A lighthouse with no IPv6
    /// address gets it the usual way, and answers with PEER6 all the same.
    fn register6(&mut self, out: &mut Out) {
        let to = self.lh.addr6.map(SocketAddr::V6).or(self.lh.addr);
        let (Some(_), Some(to), Some(idx)) = (self.port6, to, self.lh.sess) else {
            return;
        };
        if self.mode == NodeMode::Normal {
            let said = Message::Register6(self.local_endpoints6.clone());
            self.send_msg(idx, NetPath::Direct(to), &said, out);
        }
    }

    /// Our IPv6 addresses with the port of the IPv6 socket.
    fn endpoints6(&self, ips: &[Ipv6Addr]) -> Vec<SocketAddrV6> {
        let Some(port) = self.port6 else {
            return Vec::new();
        };
        let ours = ips.iter().take(MAX_ENDPOINTS - 1);
        ours.map(|ip| SocketAddrV6::new(*ip, port, 0, 0)).collect()
    }

    /// The machine's IPv6 addresses changed: the lighthouse is told.
    fn set_local6(&mut self, now: Instant, ips: &[Ipv6Addr], out: &mut Out) {
        self.own6 = ips.to_vec();
        let eps = self.endpoints6(ips);
        if eps != self.local_endpoints6 {
            self.local_endpoints6 = eps;
            if self.lh.sess.is_some() {
                self.send_register(now, out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn peer_rx(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        confirms: bool,
        idx: u32,
        counter: u64,
        path: NetPath,
        msg: Message,
        out: &mut Out,
    ) {
        let direct_window = self.timing.direct_window;
        let nonce_ttl = self.timing.ping_nonce_ttl;
        let relay_only = self.relay_only;
        let src_ok = matches!(path, NetPath::Direct(a) if self.endpoint_ok(&a));
        let quiet = self.quiet();
        let lapsed = self.sessions.get(&idx).is_some_and(|s| s.lapsed.is_some());
        // the session our data to this peer is sent on
        let current = self.best_session(ip) == Some(idx);
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        if !matches!(msg, Message::Report(_) | Message::Repair { .. }) {
            p.last_rx = Some(now);
        }
        if let (NetPath::Direct(a), true) = (path, src_ok) {
            if push_unique(&mut p.learned, a, MAX_LEARNED) {
                self.dirty = true;
            }
        }
        if lapsed {
            // Deliver, and answer on a new session: the peer may give this
            // one up before an answer on it arrives.
            if let Message::Ip(pkt) | Message::FlowIp { packet: pkt, .. } = msg {
                self.stealth_traffic(now, out);
                self.deliver(ip, &pkt, out);
                self.ensure_handshake(ip, now, out);
            }
            return;
        }
        let msg = self.coded_rx(now, ip, idx, counter, path, msg, out);
        match msg {
            None => {}
            // (a PING does not wake: its sender gives up on us instead)
            Some(Message::Ping(_)) if quiet => {}
            Some(Message::Ping(nonce)) => self.send_msg(idx, path, &Message::Pong(nonce), out),
            Some(Message::Pong(nonce)) => {
                // The only thing that makes a peer direct: an authenticated
                // PONG that arrived on the underlay from a usable address
                // and echoes the nonce of a PING we sent to that very
                // address a moment ago. (A peer could otherwise have a PONG
                // it holds the key for sent from a spoofed source.) And it
                // must be on the session our data uses: a peer that answers
                // on an old one may have lost that one, and would ignore
                // what we then send straight to it.
                if let (NetPath::Direct(a), true, false, true) = (path, src_ok, relay_only, current)
                {
                    let Some(p) = self.peers.get_mut(&ip) else {
                        return;
                    };
                    if p.take_ping(nonce, a, now, nonce_ttl) {
                        let changed = p.direct.is_none_or(|(old, until)| old != a || until <= now);
                        p.direct = Some((a, now + direct_window));
                        if changed {
                            self.dirty = true;
                        }
                    }
                }
            }
            Some(Message::Caps(flags)) => {
                if let Some(s) = self.sessions.get_mut(&idx) {
                    s.caps = Some(flags);
                }
                self.note_caps(ip, flags);
            }
            // (a `FlowIp` on a path that is not coded is delivered like any)
            Some(Message::Ip(pkt) | Message::FlowIp { packet: pkt, .. }) => {
                self.stealth_traffic(now, out);
                self.deliver(ip, &pkt, out);
            }
            Some(_) => {}
        }
        // after the match: a PONG that just proved `a` needs no second PING
        if let (NetPath::Direct(a), true, false) = (path, src_ok, relay_only) {
            if !self.quiet() {
                self.ping_new_source(ip, idx, a, now, out);
            }
        }
        if confirms {
            self.flush_queue(ip, now, out);
        }
    }

    /// An authenticated packet of peer `ip` came from `a`, which the caller
    /// found usable. Unless that is the direct endpoint already, PING it now
    /// instead of waiting for the next round: the PONG makes it direct about
    /// one round trip later. The source address of a packet proves nothing
    /// and can be forged, so this is limited to one PING per peer per
    /// `ping_interval`, whatever the number of addresses.
    ///
    /// The limit is one timestamp per peer, not per address, on purpose: it
    /// caps reflection at one PING per interval per peer. The cost is that a
    /// spurious injected source can spend that budget and hold off the instant
    /// probe of a genuine new address for up to `ping_interval`, at which point
    /// the periodic `do_ping` round recovers it anyway (the pre-change
    /// behaviour), so this never recovers slower than before.
    fn ping_new_source(
        &mut self,
        ip: Ipv4Addr,
        idx: u32,
        a: SocketAddr,
        now: Instant,
        out: &mut Out,
    ) {
        if self.direct_endpoint(ip, now) == Some(a) {
            return;
        }
        let interval = self.timing.ping_interval;
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        if p.last_triggered_ping
            .is_some_and(|t| now.saturating_duration_since(t) < interval)
        {
            return;
        }
        p.last_triggered_ping = Some(now);
        // on the session our data uses, not the one the packet came on: only
        // its PONG says the peer can read what we would send there
        let idx = self.best_session(ip).unwrap_or(idx);
        self.send_ping(ip, idx, NetPath::Direct(a), now, out);
    }

    /// Say what we take, on a session the peer's packets have arrived on. A
    /// meshd of 0.9 or older ignores it.
    fn send_caps(&mut self, ip: Ipv4Addr, idx: u32, path: NetPath, out: &mut Out) {
        if self.policy.prefix6.is_none() || !self.peers.contains_key(&ip) {
            return;
        }
        let exit = if self.carries6() { CAPS_IPV6_EXIT } else { 0 };
        self.send_msg(idx, path, &Message::Caps(CAPS_IPV6 | exit), out);
    }

    /// Do we carry IPv6 as an exit node?
    fn carries6(&self) -> bool {
        self.carries6 && self.policy.exit && self.policy.forward
    }

    /// The system started or stopped carrying IPv6 for us as an exit node:
    /// every computer we talk to is told at once.
    fn set_carries6(&mut self, now: Instant, on: bool, out: &mut Out) {
        if std::mem::replace(&mut self.carries6, on) == on {
            return;
        }
        let ips: Vec<Ipv4Addr> = self.peers.keys().copied().collect();
        for ip in ips {
            let Some(idx) = self.best_session(ip) else {
                continue;
            };
            if !self.sessions.get(&idx).is_some_and(|s| s.heard) {
                continue;
            }
            match self.direct_endpoint(ip, now) {
                Some(a) if !self.relay_only => {
                    self.send_caps(ip, idx, NetPath::Direct(a), out);
                }
                _ if self.lh_usable() => self.send_caps(ip, idx, NetPath::Relay(ip), out),
                _ => {}
            }
        }
    }

    /// What the peer takes now; the chosen exit node's word changes routes.
    fn note_caps(&mut self, ip: Ipv4Addr, caps: u32) {
        let Some(p) = self.peers.get_mut(&ip) else {
            return;
        };
        if std::mem::replace(&mut p.caps, caps) != caps && self.chosen_exit(ip) {
            self.dirty = true;
        }
    }

    /// What the peer takes: as said on its newest session, or, while that is
    /// too new for it to have said anything, on an earlier one; with no
    /// session that has been heard, as it said last.
    fn peer_caps(&self, ip: Ipv4Addr, now: Instant) -> u32 {
        let Some(p) = self.peers.get(&ip) else {
            return 0;
        };
        let sessions = p.sessions.iter().rev();
        for s in sessions.filter_map(|i| self.sessions.get(i)) {
            if let Some(caps) = s.caps {
                return caps;
            }
            if s.heard && now.saturating_duration_since(s.created) >= CAPS_GRACE {
                return 0;
            }
        }
        p.caps
    }

    /// Inbound IP packet from an authenticated peer.
    fn deliver(&mut self, ip: Ipv4Addr, pkt: &[u8], out: &mut Out) {
        if self.policy.prefix6.is_some() && pkt.first().is_some_and(|b| b >> 4 == 6) {
            return self.deliver6(ip, pkt, out);
        }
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

    fn deliver6(&mut self, ip: Ipv4Addr, pkt: &[u8], out: &mut Out) {
        let Some(info) = routing::parse_ipv6(pkt) else {
            self.ctr.drop_malformed += 1;
            return;
        };
        let Some(peer) = self.peers.get(&ip) else {
            return;
        };
        let carry = self.carries6().then_some(&self.own6[..]);
        match routing::check_inbound6(&self.policy, &peer.cert, carry, info.src, info.dst) {
            Ok(()) => {
                self.ctr.rx_ip += 1;
                out.dev.push(pkt[..info.len].to_vec());
            }
            Err(DropReason::SourceNotAllowed) => self.ctr.drop_inbound_src += 1,
            Err(_) => self.ctr.drop_inbound_dst += 1,
        }
    }

    // ----- outbound -----

    /// An IPv6 packet from the device: for a mesh address, or nowhere.
    fn on_device_packet6(&mut self, now: Instant, pkt: &[u8], out: &mut Out) {
        let Some(info) = routing::parse_ipv6(pkt) else {
            self.ctr.drop_malformed += 1;
            return;
        };
        let peers = &self.peers;
        let known = |ip| peers.contains_key(&ip);
        let exit = self.table.exit.as_ref().filter(|e| e.ipv6).map(|e| e.ip);
        match routing::select_outbound6(&self.policy, known, exit, info.dst) {
            Outbound::Peer(ip) => {
                self.stealth_traffic(now, out);
                self.send_ip(ip, pkt[..info.len].to_vec(), now, out);
            }
            Outbound::Drop(DropReason::UnknownPeer) => {
                if let Some(ip) = self.policy.mesh4_of(info.dst) {
                    self.stray_traffic(ip, now, out);
                }
                self.ctr.drop_unknown_peer += 1;
            }
            // (what the system sends on any interface by itself, to all
            // computers of a link, is not counted)
            Outbound::Drop(_) => {
                let link_local = info.dst.segments()[0] & 0xffc0 == 0xfe80;
                if !info.dst.is_multicast() && !link_local {
                    self.ctr.drop_no_route += 1;
                }
            }
        }
    }

    /// Whether a packet from the device is one meshd sent itself, on its UDP
    /// socket or its connection to the lighthouse. Such a one must never go
    /// into the tunnel: wrapped, it is a datagram to the same place, which
    /// the same route leads back here, and so on without end. Nobody else can
    /// send from these ports at our own addresses; what is forwarded for
    /// guests and the local network has another source.
    fn own_packet(&mut self, pkt: &[u8]) -> bool {
        let Some(p) = routing::sent(pkt) else {
            return false;
        };
        let (ours, port) = match p.src {
            IpAddr::V4(a) => (a == self.cert.ip || self.own4.contains(&a), Some(self.port)),
            IpAddr::V6(a) => (
                self.policy.ip6() == Some(a) || self.own6.contains(&a),
                self.port6,
            ),
        };
        if !ours {
            return false;
        }
        let key = p.fragment.map(|id| (p.src, p.dst, id));
        let Some((from, to)) = p.ports else {
            return p.proto == 17 && key.is_some() && key == self.own_fragment;
        };
        let own = match p.proto {
            17 => Some(from) == port,
            _ => self
                .tcp_ends
                .is_some_and(|(l, peer)| l == from && peer == SocketAddr::new(p.dst, to)),
        };
        if p.proto == 17 && key.is_some() {
            if own {
                self.own_fragment = key;
            } else if self.own_fragment == key {
                self.own_fragment = None;
            }
        }
        own
    }

    /// Whether `ip` is an address meshd has to reach outside the tunnel: the
    /// lighthouse's, or a proven peer's. A route that leads there is wrong. A
    /// probe of an address inside a subnet route, of a member behind a subnet
    /// router for one, is dropped like the rest, but nothing is wrong.
    fn must_stay_outside(&self, now: Instant, ip: IpAddr) -> bool {
        let lighthouse = [
            self.lh.addr,
            self.lh.addr6.map(SocketAddr::V6),
            self.lh.tcp_addr,
            self.lh.tcp_plain,
            self.tcp_ends.map(|(_, peer)| peer),
        ];
        lighthouse.into_iter().flatten().any(|a| a.ip() == ip)
            || self.peers.values().any(|p| {
                p.direct
                    .is_some_and(|(a, until)| until > now && a.ip() == ip)
            })
    }

    fn on_device_packet(&mut self, now: Instant, pkt: &[u8], out: &mut Out) {
        if self.own_packet(pkt) {
            self.ctr.drop_own += 1;
            let to = routing::sent(pkt).filter(|p| self.must_stay_outside(now, p.dst));
            if let (None, Some(p)) = (self.own_astray, to) {
                self.own_astray = Some(p.dst);
                crate::errln!(
                    "meshd: warning: a route leads meshd's own packets to {} into the tunnel; \
                     they are dropped",
                    p.dst
                );
            }
            return;
        }
        if self.policy.prefix6.is_some() && pkt.first().is_some_and(|b| b >> 4 == 6) {
            return self.on_device_packet6(now, pkt, out);
        }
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
            Outbound::Peer(ip) => {
                self.stealth_traffic(now, out);
                self.send_ip(ip, pkt[..info.len].to_vec(), now, out);
            }
            Outbound::Drop(DropReason::UnknownPeer) => {
                // (the mesh's own broadcast address is nobody)
                let host = u32::MAX
                    .checked_shr(u32::from(self.policy.prefix))
                    .unwrap_or(0);
                if u32::from(info.dst) & host != host {
                    self.stray_traffic(info.dst, now, out);
                }
                self.ctr.drop_unknown_peer += 1;
            }
            Outbound::Drop(reason) => {
                if reason == DropReason::NoRoute {
                    self.stray_traffic(info.dst, now, out);
                }
                self.ctr.drop_no_route += 1;
            }
        }
    }

    /// A packet for somebody not known here. A resting node may not have
    /// heard of a new peer or route yet, so it wakes; but only so often for
    /// one address, lest a program that goes on calling into the void keeps it
    /// awake for good. (What the system sends out of every interface on its
    /// own is not somebody calling.)
    fn stray_traffic(&mut self, dst: Ipv4Addr, now: Instant, out: &mut Out) {
        if dst.is_multicast() || dst.is_broadcast() || dst.is_link_local() {
            return;
        }
        if self.stealth.is_some() && self.strays.allow(dst, now) {
            self.stealth_traffic(now, out);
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

    fn direct_endpoint(&self, ip: Ipv4Addr, now: Instant) -> Option<SocketAddr> {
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
        let direct = self.direct_endpoint(ip, now);
        if direct.is_none() && self.doubt.is_some() {
            if let Some(p) = self.peers.get_mut(&ip) {
                if p.queue.len() >= QUEUE_LIMIT {
                    self.ctr.drop_queue_full += 1;
                } else {
                    p.queue.push_back(pkt);
                }
            }
            return;
        }
        let path = match direct {
            Some(a) => NetPath::Direct(a),
            None if self.lh_usable() => NetPath::Relay(ip),
            None => {
                self.ctr.drop_no_path += 1;
                return;
            }
        };
        // IPv6 goes only to a peer that said it takes it
        if pkt.first().is_some_and(|b| b >> 4 == 6) && self.peer_caps(ip, now) & CAPS_IPV6 == 0 {
            self.ctr.drop_no_route += 1;
            return;
        }
        self.ctr.tx_ip += 1;
        self.send_packet(ip, idx, path, pkt, now, out);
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
        if self.stealth.is_some()
            && (self.listed.len() < MAX_PEERS || self.listed.contains_key(&cert.ip))
        {
            self.listed
                .insert(cert.ip, (cert_bytes.to_vec(), endpoints.clone()));
        }
        // A certificate we already hold and verified needs no second
        // Ed25519 check (revocations remove peers when the CRL arrives).
        let known = self.peers.get(&cert.ip).is_some_and(|p| p.cert == cert);
        let ok = cert.kind == Kind::Node
            && cert.ip != self.policy.ip
            && net_contains(self.policy.ip, self.policy.prefix, cert.ip)
            && cert.serial != self.cert.serial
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
            Some(p) if p.cert.serial >= cert.serial && p.cert.pubkey != cert.pubkey => return,
            Some(_) => self.update_peer_cert(cert),
        }
        let eps = self.usable(endpoints.into_iter().map(SocketAddr::V4));
        if let Some(p) = self.peers.get_mut(&ip) {
            p.listed_at = now;
            self.dirty |= p.remembered;
            p.remembered = false;
        }
        self.relist(now, ip, eps, false);
    }

    /// PEER6: the IPv6 addresses of a peer the lighthouse has listed.
    fn on_peer6_msg(&mut self, now: Instant, ip: Ipv4Addr, endpoints: Vec<SocketAddrV6>) {
        let eps = self.usable(endpoints.into_iter().map(SocketAddr::V6));
        self.relist(now, ip, eps, true);
    }

    /// Those of a listed peer's addresses that are any use.
    fn usable(&self, listed: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
        let mut eps: Vec<SocketAddr> = Vec::new();
        for e in listed {
            if self.endpoint_ok(&e) && !eps.contains(&e) {
                eps.push(e);
            }
        }
        eps.truncate(MAX_ENDPOINTS);
        eps
    }

    /// The lighthouse's addresses of peer `ip` in one family are now `fresh`;
    /// those of the other family stay.
    fn relist(&mut self, now: Instant, ip: Ipv4Addr, fresh: Vec<SocketAddr>, v6: bool) {
        let every = self.timing.ping_interval;
        if let Some(p) = self.peers.get_mut(&ip) {
            let says_nothing = fresh.is_empty();
            let kept = p.endpoints.iter().copied().filter(|a| a.is_ipv6() != v6);
            let mut eps: Vec<SocketAddr> = kept.collect();
            // (IPv4 before IPv6)
            if v6 {
                eps.extend(fresh);
            } else {
                eps.splice(0..0, fresh);
            }
            if p.endpoints != eps {
                // The direct address was one the lighthouse listed and is no
                // longer: the peer has moved (or restarted). Relay until it
                // is proven direct again, rather than send into the old
                // address until the window ends. (A list with nothing says
                // nothing, and an address it never had is not its to drop.)
                // Not at once again within a PING round: a lighthouse that
                // swaps two lists back and forth must not hold the pair on
                // the relay. Then the address is only suspected: it has a
                // moment to answer, which a healthy one does.
                let gone = p
                    .direct
                    .filter(|(a, _)| !says_nothing && p.endpoints.contains(a) && !eps.contains(a));
                if let Some((a, until)) = gone {
                    let soonest = now + UNLISTED_GRACE;
                    if p.unlisted_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= every)
                    {
                        p.unlisted_at = Some(now);
                        p.direct = None;
                        p.next_ping = Some(now);
                    } else if until > soonest {
                        p.direct = Some((a, soonest));
                        p.next_ping = Some(now);
                    }
                }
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
        if crl.contains(self.cert.serial) {
            crate::errln!("meshd: this node's certificate has been revoked");
        }
        let revoked: Vec<Ipv4Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| crl.contains(p.cert.serial))
            .map(|(ip, _)| *ip)
            .collect();
        self.cache.retain(|_, e| !crl.contains(e.cert.serial));
        self.crl = Some(crl);
        for ip in revoked {
            self.remove_peer(ip);
        }
    }

    // ----- removal -----

    fn drop_lighthouse(&mut self, now: Instant) {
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
        self.lh.waiting_since = now;
        self.lh.last_rx = None;
        self.lh.next_attempt = now;
        // the fallback clock starts now
        self.ctl.session_lost(now);
    }

    fn remove_session(&mut self, idx: u32) {
        let Some(s) = self.sessions.remove(&idx) else {
            return;
        };
        match s.target {
            Target::Peer(ip) => {
                if let Some(p) = self.peers.get_mut(&ip) {
                    p.sessions.retain(|i| *i != idx);
                    self.dirty |= p.remembered;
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

    /// Is `ip` the exit node in use? It is never dropped for being silent:
    /// its routes would go with it, and traffic would leave directly.
    fn chosen_exit(&self, ip: Ipv4Addr) -> bool {
        self.table.exit.as_ref().is_some_and(|e| e.ip == ip)
    }

    /// The exit node in use, when it does not answer: nothing heard from it
    /// for `peer_dead_after`, and either the lighthouse no longer lists it or
    /// a handshake to it has failed since.
    fn silent_exit(&self, now: Instant) -> Option<&ExitInfo> {
        let exit = self.table.exit.as_ref()?;
        let p = self.peers.get(&exit.ip)?;
        let dead = self.timing.peer_dead_after;
        let old = |t: Instant| now.saturating_duration_since(t) >= dead;
        let unlisted = self.lh.sess.is_some() && old(p.listed_at);
        let failed = p
            .hs_cooldown
            .is_some_and(|c| p.last_rx.is_none_or(|t| c > t));
        (!self.quiet() && p.last_rx.is_none_or(old) && (unlisted || failed)).then_some(exit)
    }

    /// Whether the exit node carries IPv6 it says on a session, and until it
    /// has, IPv6 is refused here, so no IPv6 traffic would open one: an exit
    /// node never heard from is called.
    fn call_exit(&mut self, now: Instant, out: &mut Out) {
        if self.policy.prefix6.is_none() || self.quiet() {
            return;
        }
        let Some(ip) = self.table.exit.as_ref().map(|e| e.ip) else {
            return;
        };
        let new = self
            .peers
            .get(&ip)
            .is_some_and(|p| p.last_rx.is_none() && !p.ended);
        if new && self.best_session(ip).is_none() {
            self.ensure_handshake(ip, now, out);
        }
    }

    fn tick_exit(&mut self, now: Instant) {
        let silent = self.silent_exit(now).map(|e| e.name.clone());
        if silent.is_some() == self.exit_silent {
            return;
        }
        // (without the lighthouse an idle node cannot tell: what was said
        // stays said until the exit node is heard)
        if silent.is_none()
            && self
                .table
                .exit
                .as_ref()
                .is_some_and(|e| !self.heard(e.ip, now))
        {
            return;
        }
        self.exit_silent = silent.is_some();
        match silent {
            Some(name) => crate::errln!("meshd: exit node {name} {EXIT_SILENT}"),
            None if self.table.exit.is_some() => {
                crate::errln!("meshd: the exit node answers again");
            }
            None => {}
        }
    }

    /// Was `ip` heard within `peer_dead_after`?
    fn heard(&self, ip: Ipv4Addr, now: Instant) -> bool {
        self.peers
            .get(&ip)
            .and_then(|p| p.last_rx)
            .is_some_and(|t| now.saturating_duration_since(t) < self.timing.peer_dead_after)
    }

    fn remove_peer(&mut self, ip: Ipv4Addr) {
        self.drop_peer_sessions(ip);
        if let Some(hs) = self.peers.get(&ip).and_then(|p| p.hs) {
            self.inits.remove(&hs);
        }
        if self.peers.remove(&ip).is_some() {
            self.dirty = true;
        }
        self.listed.remove(&ip);
        self.coding.forget(ip);
    }

    // ----- timers -----

    /// With an exit node configured, the ordinary lookup of the lighthouse's
    /// name may go into a tunnel that only the lighthouse can bring back.
    fn own_lookup_due(&self, now: Instant) -> bool {
        self.policy.exit_node.is_some()
            && self.lh.sess.is_none()
            && now.saturating_duration_since(self.lh.waiting_since)
                >= self.timing.lighthouse_dead_after
    }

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
            // (not while resting: the doorbell's session is renewed at a
            // check-in)
            Some(s) => {
                !self.quiet()
                    && s.initiator
                    && now.saturating_duration_since(s.created) >= self.timing.rekey_after
            }
        }
    }

    fn lh_resolved(&mut self, now: Instant, addr: Option<SocketAddr>, out: &mut Out) {
        // (nor one inside the mesh, which only the mesh could reach)
        let addr = addr.filter(|a| match a.ip() {
            IpAddr::V4(ip) => {
                crate::platform::net::network_of(ip, self.cert.prefix)
                    != crate::platform::net::network_of(self.cert.ip, self.cert.prefix)
            }
            IpAddr::V6(_) => true,
        });
        let Some(addr) = addr else {
            // The name cannot be resolved right now (the resolver may only
            // be reachable through the tunnel). With an address we know,
            // go on with that one.
            if self.lh.addr.is_some() {
                if self.lh_wants_handshake(now) {
                    self.start_handshake(Target::Lighthouse, now, out);
                }
            } else {
                self.lh.next_attempt = now + self.jit(self.timing.handshake_retry);
            }
            return;
        };
        if self.lh.addr != Some(addr) {
            self.lh.addr = Some(addr);
            self.update_tcp_addr();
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
            let keep = |e: &Vec<SocketAddr>, this: &Engine| -> Vec<SocketAddr> {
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
        // The previous mesh secret stops being accepted at its time on this
        // machine's clock (the key ring checks that itself on every
        // datagram); this is what wipes it from memory and from the file.
        if self.mode == NodeMode::Normal && self.secrets.expire(now_unix()) {
            crate::errln!("meshd: the previous mesh secret has expired and is no longer accepted");
            out.secrets = Some((self.secrets.clone(), true));
        }
        self.tick_certificates(now_unix(), now);
        self.half_direct.purge(now);
        self.half_relayed.purge(now);
        self.ctl.tick(now, self.lh.sess.is_some());
        self.tick_inits(now, out);
        self.tick_hs3(now, out);
        self.tick_lighthouse(now, out);
        self.tick_stealth(now, out);
        self.tick_remembered(now, out);
        self.call_exit(now, out);
        self.tick_exit(now);
        self.tick_peers(now, out);
        self.coding_tick(now);
    }

    // ----- certificates that end -----

    /// A session ends with the certificate: one that the newest certificate
    /// held for the other end has outlived (`unix`, the clock a handshake
    /// goes by) is closed. The computer stays known, so that a clock that was
    /// wrong for a while undoes nothing, but its routes go, except those of
    /// the exit node in use: its traffic waits rather than go out directly.
    fn tick_certificates(&mut self, unix: u64, now: Instant) {
        let changed: Vec<Ipv4Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| (p.cert.not_after < unix) != p.ended)
            .map(|(ip, _)| *ip)
            .collect();
        for ip in changed {
            if let Some(p) = self.peers.get_mut(&ip) {
                p.ended = !p.ended;
                self.dirty = true;
                if p.ended {
                    crate::errln!(
                        "meshd: the certificate of {} ended on {}: nothing goes to it or is \
                         taken from it until it has a new one",
                        p.cert.name,
                        crate::cert::format_date(p.cert.not_after)
                    );
                    p.queue.clear();
                    if let Some(hs) = p.hs.take() {
                        self.inits.remove(&hs);
                    }
                }
            }
        }
        // (an older certificate of its, still valid, does not bring it back)
        let ended: Vec<Ipv4Addr> = self
            .peers
            .iter()
            .filter(|(_, p)| p.ended && !p.sessions.is_empty())
            .map(|(ip, _)| *ip)
            .collect();
        for ip in ended {
            self.drop_peer_sessions(ip);
        }
        if self.lh.ends.is_some_and(|end| end < unix) {
            self.lh.ends = None;
            crate::errln!(
                "meshd: the lighthouse's certificate has ended: its session is closed until it \
                 shows a new one"
            );
            self.drop_lighthouse(now);
        }
    }

    // ----- remembered computers -----

    /// Without the lighthouse, know the remembered computers; keep the file.
    fn tick_remembered(&mut self, now: Instant, out: &mut Out) {
        if self.mode != NodeMode::Normal {
            return;
        }
        if !self.relay_only
            && self.lh.sess.is_none()
            && now.saturating_duration_since(self.lh.waiting_since) >= self.timing.remember_after
        {
            self.recall(now);
            // (no route leads to a remembered exit node or router until it
            // has answered, so no traffic calls it: this does)
            if now >= self.recall_next {
                self.recall_next = now + RECALL_EVERY;
                let quiet: Vec<Ipv4Addr> = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.remembered && p.sessions.is_empty())
                    .filter(|(_, p)| p.cert.exit || !p.cert.routes.is_empty())
                    .map(|(ip, _)| *ip)
                    .collect();
                for ip in quiet {
                    self.ensure_handshake(ip, now, out);
                }
            }
        }
        if now >= self.cache_next {
            out.persist_peers = self.cache_changed(now);
            let wait = if out.persist_peers.is_some() {
                self.timing.cache_every
            } else {
                self.timing.cache_first
            };
            self.cache_next = now + wait;
        }
    }

    fn recall(&mut self, now: Instant) {
        let anchor = self.anchor();
        let missing: Vec<peers::Entry> = self
            .cache
            .values()
            .filter(|e| !self.peers.contains_key(&e.cert.ip))
            // (it may have run out since it was read)
            .filter(|e| e.cert.verify(anchor.ca_pub, anchor.now, anchor.crl).is_ok())
            .cloned()
            .collect();
        for e in missing {
            if self.peers.len() >= MAX_PEERS {
                return;
            }
            let mut to = Vec::new();
            for a in e.direct.iter().chain(&e.endpoints).copied() {
                let a = SocketAddr::V4(a);
                if self.endpoint_ok(&a) && !to.contains(&a) {
                    to.push(a);
                }
            }
            to.truncate(MAX_ENDPOINTS);
            let ip = e.cert.ip;
            let mut p = Peer::new(e.cert, now);
            p.endpoints = to;
            p.remembered = true;
            self.peers.insert(ip, p);
            self.dirty = true;
        }
    }

    /// The lighthouse is there: its list alone counts. A remembered computer
    /// with no session goes, and comes back if it is listed.
    fn forget_remembered(&mut self) {
        let idle: Vec<Ipv4Addr> = self
            .peers
            .iter()
            .filter(|(ip, p)| p.remembered && p.sessions.is_empty() && !self.chosen_exit(**ip))
            .map(|(ip, _)| *ip)
            .collect();
        for ip in idle {
            self.remove_peer(ip);
        }
    }

    /// Take what is known of this peer into `cache`.
    fn keep(&mut self, ip: Ipv4Addr, now: Instant) {
        let Some(p) = self.peers.get(&ip) else {
            return;
        };
        let old = self
            .cache
            .get(&ip)
            .filter(|e| e.cert.pubkey == p.cert.pubkey);
        // (a remembered one's list holds what was recalled, not what the
        // lighthouse said)
        // (peers.cache holds IPv4 addresses)
        let listed: Vec<SocketAddrV4> = p.endpoints.iter().copied().filter_map(v4_of).collect();
        let endpoints = match old {
            Some(e) if p.remembered || listed.is_empty() => e.endpoints.clone(),
            _ => listed,
        };
        let e = peers::Entry {
            cert: p.cert.clone(),
            endpoints,
            direct: self
                .direct_endpoint(ip, now)
                .and_then(v4_of)
                .or_else(|| old.and_then(|e| e.direct)),
        };
        // the same computer under another address was enrolled again
        self.cache.retain(|ip, o| {
            *ip == e.cert.ip || o.cert.name != e.cert.name || o.cert.serial > e.cert.serial
        });
        // a computer whose certificate has ended stays known, until the room
        // is needed for one whose certificate has not
        let unix = now_unix();
        if self.cache.len() >= MAX_PEERS
            && !self.cache.contains_key(&e.cert.ip)
            && e.cert.not_after >= unix
        {
            let ended = self.cache.values().find(|o| o.cert.not_after < unix);
            if let Some(ip) = ended.map(|o| o.cert.ip) {
                self.cache.remove(&ip);
            }
        }
        if self.cache.len() < MAX_PEERS || self.cache.contains_key(&e.cert.ip) {
            self.cache.insert(e.cert.ip, e);
        }
    }

    /// The computers of the mesh by name, this one included, from
    /// certificates that verified.
    /// The names for `/etc/hosts`: every computer with its IPv4 mesh address,
    /// and with the IPv6 one too where it is known to take IPv6.
    fn names(&self) -> Vec<(IpAddr, String)> {
        // by name: the newest certificate speaks for it
        let mut by_name: BTreeMap<&str, &Cert> = BTreeMap::new();
        let known = self.cache.values().map(|e| &e.cert);
        for c in known
            .chain(self.peers.values().map(|p| &p.cert))
            .chain([&self.cert])
        {
            if self.crl.as_ref().is_some_and(|r| r.contains(c.serial)) {
                continue;
            }
            let slot = by_name.entry(&c.name).or_insert(c);
            if c.serial > slot.serial {
                *slot = c;
            }
        }
        // and by address, which may have been given to another computer since
        let mut by_ip: BTreeMap<Ipv4Addr, &Cert> = BTreeMap::new();
        for c in by_name.into_values() {
            let slot = by_ip.entry(c.ip).or_insert(c);
            if c.serial > slot.serial {
                *slot = c;
            }
        }
        let mut v: Vec<(Ipv4Addr, String)> = by_ip
            .into_values()
            .map(|c| (c.ip, c.name.clone()))
            .collect();
        v.sort();
        let takes6 =
            |ip| ip == self.cert.ip || self.peers.get(&ip).is_some_and(|p| p.caps & CAPS_IPV6 != 0);
        let mut all = Vec::with_capacity(2 * v.len());
        for (ip, name) in v {
            all.push((IpAddr::V4(ip), name.clone()));
            if let Some(prefix) = self.policy.prefix6.filter(|_| takes6(ip)) {
                all.push((IpAddr::V6(routing::mesh6_addr(prefix, ip)), name));
            }
        }
        all
    }

    /// The new content of `peers.cache`, if it differs from the last.
    fn cache_changed(&mut self, now: Instant) -> Option<String> {
        let ips: Vec<Ipv4Addr> = self.peers.keys().copied().collect();
        for ip in ips {
            self.keep(ip, now);
        }
        let all: Vec<&peers::Entry> = self.cache.values().collect();
        let text = peers::render(self.port, &all);
        if text == self.cache_text {
            return None;
        }
        self.cache_text.clone_from(&text);
        Some(text)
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
            let retry = self.jit(self.timing.handshake_retry);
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
            let (wire, target, relayed) = (p.hs1.clone(), p.target, p.relayed);
            let sent = self.send_hs(target, &wire, None, relayed, out);
            if let Some(p) = self.inits.get_mut(&idx) {
                p.sent_tcp |= sent.tcp;
                for a in sent.udp {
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
        for idx in due {
            let retry = self.jit(self.timing.handshake_retry);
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
            let (pkt, relayed) = (h.pkt.clone(), h.relayed);
            self.send_hs(target, &pkt, None, relayed, out);
        }
    }

    /// The hint to print if the lighthouse has not answered for a while
    /// (rate-limited: after `no_reply_hint_after`, then every
    /// `no_reply_hint_every`).
    fn no_reply_hint(&mut self, now: Instant) -> Option<&'static str> {
        if self.lh.sess.is_some() {
            self.lh.waiting_since = now;
            self.lh.last_hint = None;
            return None;
        }
        let waited = now.saturating_duration_since(self.lh.waiting_since);
        let due = self
            .lh
            .last_hint
            .is_none_or(|t| now.saturating_duration_since(t) >= self.timing.no_reply_hint_every);
        if waited >= self.timing.no_reply_hint_after && due {
            self.lh.last_hint = Some(now);
            return Some(crate::enroll::NO_REPLY_HINT);
        }
        None
    }

    fn tick_lighthouse(&mut self, now: Instant, out: &mut Out) {
        if let Some(h) = self.no_reply_hint(now) {
            crate::errln!("meshd: {h}");
        }
        // (a resting node hears the lighthouse only when rung)
        if let Some(last) = self.lh.last_rx.filter(|_| !self.quiet()) {
            if now.saturating_duration_since(last) >= self.timing.lighthouse_dead_after {
                crate::errln!("meshd: lighthouse silent; reconnecting");
                self.drop_lighthouse(now);
                // a stream that carried the silence is not trusted either
                out.tcp_reset = self.ctl.tcp_is_up();
            }
        }
        if self.lh.sess.is_some() {
            let jf = self.jitter_factor();
            let pings = self.ctl.probe_udp_due(now, jf);
            if pings > 0 {
                self.probe_udp(now, pings, out);
            }
        }
        if let Some(f) = self.ctl.take_failed_round() {
            crate::errln!(
                "meshd: UDP probe not confirmed ({} replies), staying on tcp; next probe in about {} s",
                f.replies,
                f.next_in.as_secs()
            );
        }
        // With a known address the handshake does not wait for the resolver
        // (which runs in parallel and may take long, or never answer).
        if (self.lh.addr.is_some() || self.ctl.tcp_is_up()) && self.lh_wants_handshake(now) {
            self.start_handshake(Target::Lighthouse, now, out);
        }
        if self.lh_usable() && self.lh.next_register.is_none_or(|t| now >= t) {
            self.send_register(now, out);
        }
        // (a resting node asks when it is rung)
        if !self.quiet() {
            self.ask_renewal(now, out);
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
            let lapsed: Vec<(u32, Instant)> = self
                .peers
                .get(&ip)
                .into_iter()
                .flat_map(|p| &p.sessions)
                .filter_map(|i| Some((*i, self.sessions.get(i)?.lapsed?)))
                .collect();
            if has_sessions && silent && lapsed.is_empty() {
                self.drop_peer_sessions(ip);
            }
            for (i, until) in lapsed {
                if now >= until {
                    self.remove_session(i);
                }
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
                            s.heard
                                && s.lapsed.is_none()
                                && now.saturating_duration_since(s.last_rx) >= dead_after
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
            // rekey (`Sess::renew`)
            if let Some(idx) = self.best_session(ip).filter(|_| !self.quiet()) {
                if self.sessions.get(&idx).is_some_and(|s| now >= s.renew) {
                    self.ensure_handshake(ip, now, out);
                }
                let ping_due = self
                    .peers
                    .get(&ip)
                    .is_some_and(|p| p.next_ping.is_none_or(|t| now >= t));
                if ping_due {
                    self.do_ping(ip, idx, now, out);
                }
            }
            // forget peers the lighthouse no longer lists
            let quiet = self.quiet();
            let chosen = self.chosen_exit(ip);
            let prune = self.peers.get(&ip).is_some_and(|p| {
                // (a resting node is not told who is still there; the chosen
                // exit node goes only when it is revoked, not even when its
                // certificate ends)
                !quiet
                    && !chosen
                    && !(p.remembered && self.lh.sess.is_none())
                    && p.sessions.is_empty()
                    && p.hs.is_none()
                    && p.queue.is_empty()
                    && now.saturating_duration_since(p.listed_at) >= self.timing.peer_prune_after
            });
            if prune {
                // (its name stays)
                self.keep(ip, now);
                self.remove_peer(ip);
            }
        }
    }

    /// Direct PING to the current endpoint, or to every candidate if the
    /// peer is not direct; plus a relayed PING when not direct, so a peer
    /// that is only reachable through the lighthouse stays alive.
    fn do_ping(&mut self, ip: Ipv4Addr, idx: u32, now: Instant, out: &mut Out) {
        let next = now + self.jit(self.timing.ping_interval);
        if let Some(p) = self.peers.get_mut(&ip) {
            p.next_ping = Some(next);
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
            // One PING, with a nonce of its own, per address: a PONG that
            // echoes it from any other address (a hostile peer registers an
            // address it does not control, then answers from somewhere else)
            // proves nothing about this one.
            for a in targets {
                let nonce: u64 = rand::random();
                let Some(w) = self.seal_wire(idx, &Message::Ping(nonce)) else {
                    continue;
                };
                let ttl = self.timing.ping_nonce_ttl;
                if let Some(p) = self.peers.get_mut(&ip) {
                    p.note_ping(nonce, a, now, ttl);
                }
                out.udp.push((a, w, PacketKind::Control));
            }
        }
        // what we take, again (a CAPS may have been lost)
        if self.sessions.get(&idx).is_some_and(|s| s.heard) {
            let path = match direct {
                Some(a) => Some(NetPath::Direct(a)),
                None => self.lh_usable().then_some(NetPath::Relay(ip)),
            };
            if let Some(path) = path {
                self.send_caps(ip, idx, path, out);
            }
            let caps = self.peer_caps(ip, now);
            self.note_caps(ip, caps);
        }
        if direct.is_none() && self.lh_usable() {
            // Sealed separately: the receiver drops copies of one packet. Its
            // nonce is not remembered, since a PONG that comes back through
            // the relay proves nothing about a direct path.
            if let Some(w) = self.seal_wire(idx, &Message::Ping(rand::random())) {
                self.relay_wire(ip, w, PacketKind::Control, out);
            }
        }
    }

    // ----- stealth -----

    /// Going quiet or resting: nothing to peers but what was asked for.
    fn quiet(&self) -> bool {
        self.stealth.as_ref().is_some_and(|s| s.quiet())
    }

    /// Is something going on that forbids a rest?
    fn stealth_busy(&self) -> bool {
        // With an exit node configured, present or not: while it is away its
        // route is gone too, and no packet would tell us to look for it.
        self.policy.exit_node.is_some() || self.peers.values().any(|p| !p.queue.is_empty())
    }

    /// User traffic: an IP packet either way, or a peer asking for a session.
    fn stealth_traffic(&mut self, now: Instant, out: &mut Out) {
        let action = self.stealth.as_mut().and_then(|s| s.traffic(now));
        self.stealth_act(action, now, out);
    }

    fn stealth_act(&mut self, action: Option<Action>, now: Instant, out: &mut Out) {
        match action {
            None => {}
            Some(Action::Open) => {
                self.quiet_since = Some(now);
                self.doubt = None;
                self.peers_gone = Some(now + self.timing.peer_dead_after);
                self.ctl.rest();
            }
            Some(Action::Rest {
                nonce,
                answers,
                ring_in,
            }) => {
                let have = self.have();
                let msg = Message::Rest {
                    have,
                    nonce,
                    answers,
                    ring_in,
                };
                self.send_lighthouse(&msg, PacketKind::Control, out);
            }
            Some(Action::Rested) => {
                self.segments = None;
                self.news = false;
                out.segments = Some(None);
            }
            Some(Action::Wake { reconnect }) => self.stealth_wake(now, reconnect, out),
        }
    }

    /// What this node has of what the lighthouse gives out.
    fn have(&self) -> Have {
        let peers = self
            .listed
            .iter()
            .map(|(ip, (cert, endpoints))| (*ip, cert.clone(), endpoints.clone()));
        Have {
            epoch: self.secrets.epoch(),
            crl: self.crl.as_ref().map_or(0, |c| c.version),
            nodes: list_digest(peers.collect()),
        }
    }

    /// Back to ACTIVE: tell the lighthouse where we are (over both, until
    /// UDP answers) and take up the peers again.
    fn stealth_wake(&mut self, now: Instant, reconnect: bool, out: &mut Out) {
        self.lapse_peer_sessions(now);
        self.quiet_since = None;
        // (the stream was not re-keyed while the node rested)
        out.rekey_stream = true;
        self.ctl.wake(now);
        if reconnect {
            self.drop_tcp();
            out.tcp_reset = true;
        } else if self.ctl.tcp_is_up() && self.lh.heard_at != Some(now) {
            // nothing has just come down the doorbell: the router may have
            // dropped it without either end being told
            self.doubt = Some(Doubt {
                since: now,
                pinged: false,
                replaced: false,
            });
        }
        self.lh.last_rx = self.lh.last_rx.map(|_| now);
        self.send_register(now, out);
        // a packet over UDP alone, after the REGISTER: the answer to the
        // latest one says which way we are reached
        if let (Some(idx), Some(addr)) = (self.lh.sess, self.lh.addr) {
            if self.ctl.route().udp {
                if let Some(w) = self.seal_wire(idx, &Message::Ping(rand::random())) {
                    out.udp.push((addr, w, PacketKind::Control));
                }
            }
        }
        for p in self.peers.values_mut() {
            p.listed_at = now;
            p.next_ping = Some(now);
        }
    }

    /// The lighthouse was heard: what was held for a doubtful doorbell goes
    /// now.
    fn doorbell_answered(&mut self, now: Instant, out: &mut Out) {
        if self.doubt.take().is_none() {
            return;
        }
        for p in self.inits.values_mut() {
            if matches!(p.target, Target::Peer(_)) {
                p.tries = 1;
                p.next = now;
            }
        }
        let ips: Vec<Ipv4Addr> = self.peers.keys().copied().collect();
        for ip in ips {
            self.flush_queue(ip, now, out);
        }
    }

    fn tick_doubt(&mut self, now: Instant, out: &mut Out) {
        let Some(t) = self.stealth.as_ref().map(|s| s.timing()) else {
            return;
        };
        let Some(d) = self.doubt.as_mut() else {
            return;
        };
        let waited = now.saturating_duration_since(d.since);
        if waited >= DOUBT_MAX {
            self.doorbell_answered(now, out);
        } else if waited >= t.wake_replace && !d.replaced {
            d.replaced = true;
            out.tcp_replace = true;
        } else if waited >= t.wake_ping && !d.pinged {
            d.pinged = true;
            // (UDP has had its chance: this asks the doorbell alone)
            if let Some(idx) = self.lh.sess {
                if let Some(w) = self.seal_wire(idx, &Message::Ping(rand::random())) {
                    out.tcp.push((w, PacketKind::Control));
                }
            }
        }
    }

    /// Peers give up on a node that has been silent for `peer_dead_after`:
    /// send nothing more on the sessions from a little before, so that
    /// nothing is sent into one the other side may have dropped, and keep
    /// receiving on them until well after: the other side may still send.
    fn lapse_peer_sessions(&mut self, now: Instant) {
        let limit = self.timing.peer_dead_after * 5 / 6;
        if self
            .quiet_since
            .is_none_or(|t| now.saturating_duration_since(t) < limit)
        {
            return;
        }
        let dead = self.timing.peer_dead_after;
        let Some(until) = self.quiet_since.take().map(|t| t + dead + dead / 4) else {
            return;
        };
        let mut unheard = Vec::new();
        for (i, s) in &mut self.sessions {
            if matches!(s.target, Target::Peer(_)) && s.lapsed.is_none() {
                if s.initiator && !s.heard {
                    unheard.push(*i);
                } else {
                    s.lapsed = Some(until);
                    s.hs3 = None;
                }
            }
        }
        for i in unheard {
            self.remove_session(i);
        }
        for p in self.peers.values_mut() {
            p.direct = None;
            if let Some(hs) = p.hs.take() {
                self.inits.remove(&hs);
            }
        }
        self.dirty = true;
    }

    fn tick_stealth(&mut self, now: Instant, out: &mut Out) {
        let lighthouse = self.lh_usable() && self.lh.tcp_addr.is_some();
        let inputs = stealth::Inputs {
            lighthouse,
            busy: self.stealth_busy(),
            bell_ready: self.ctl.tcp_is_up()
                && self.lh.sess.is_some()
                && self.lh.sess == self.lh.tcp_sess,
        };
        let Some(st) = self.stealth.as_mut() else {
            return;
        };
        let probe = st.profile_tick(now, now_unix(), lighthouse, rand::random());
        let done = st.owes_done();
        let stopped = std::mem::take(&mut self.keepalives_stopped)
            .then(|| st.keepalives_stopped())
            .flatten();
        let draw = Draw {
            nonce: rand::random(),
            unit: rand::random(),
        };
        let (action, said) = st.tick(now, inputs, draw);
        let stops = st.take_stops();
        let opening = st.quiet() && !st.resting();
        stealth_said(said);
        self.order_probes(probe.into_iter().chain(stops).collect(), out);
        self.stealth_act(stopped, now, out);
        self.stealth_act(action, now, out);
        if done && self.send_lighthouse(&Message::ProbeDone, PacketKind::Control, out) {
            if let Some(st) = self.stealth.as_mut() {
                st.done_told();
            }
        }
        // the doorbell needs a session made on it
        let waiting = self.lh.init.is_some()
            || self
                .sessions
                .values()
                .any(|s| s.target == Target::Lighthouse && s.initiator && !s.heard);
        if opening
            && self.quiet()
            && self.ctl.tcp_is_up()
            && self.lh.sess != self.lh.tcp_sess
            && !waiting
            && now >= self.lh.next_attempt
        {
            self.start_handshake(Target::Lighthouse, now, out);
        }
        if self.quiet() {
            self.lapse_peer_sessions(now);
        }
        self.tick_doubt(now, out);
    }

    fn on_ring(&mut self, now: Instant, idx: u32, nonce: u64, out: &mut Out) {
        // a session a day old is renewed, and one made before the certificate
        // was
        let renew = self.sessions.get(&idx).is_some_and(|s| {
            now.saturating_duration_since(s.created) >= SESSION_MAX_AGE
                || self.cert_since.is_some_and(|t| s.created < t)
        });
        if self.stealth.is_some() {
            self.ask_renewal(now, out);
        }
        let Some(st) = self.stealth.as_mut() else {
            return;
        };
        let draw = Draw {
            nonce: rand::random(),
            unit: rand::random(),
        };
        let (action, silence) = st.ring(now, nonce, renew, draw);
        // what peers sent before giving up, or what the lighthouse had to
        // say, is not a keepalive: such a silence is not measured, only
        // counted from
        if action.is_some() {
            let news = std::mem::take(&mut self.news);
            out.segments = silence.map(|s| {
                Some(s).filter(|s| {
                    !news
                        && self
                            .peers_gone
                            .is_some_and(|t| now.checked_sub(*s).is_some_and(|from| from >= t))
                })
            });
        }
        self.stealth_act(action, now, out);
    }

    fn on_segments(&mut self, count: u32, silence: Option<Duration>) {
        let before = self.segments.replace(count);
        let (Some(before), Some(silence)) = (before, silence) else {
            return;
        };
        match stealth::keepalive_period(count.saturating_sub(before), silence) {
            Some(every) => self.on_keepalives(every),
            // a silence that would have shown several of them shows none
            None if self.keepalives.is_some_and(|every| silence >= every * 8) => {
                self.keepalives = None;
                crate::errln!("meshd: stealth: the TCP keepalives on the way have stopped");
                self.keepalives_stopped = true;
            }
            None => {}
        }
    }

    fn on_keepalives(&mut self, every: Duration) {
        if self.keepalives.replace(every).is_none() {
            crate::errln!("meshd: stealth: {}", keepalive_note(every));
        }
    }

    fn order_probes(&mut self, cmds: Vec<ProbeCmd>, out: &mut Out) {
        for cmd in cmds {
            let dialer = matches!(cmd, ProbeCmd::Start { .. })
                .then(|| self.probe_dialer())
                .flatten()
                .map(Box::new);
            out.probes.push((cmd, dialer));
        }
    }

    /// How a probe connects: exactly as the doorbell does.
    fn probe_dialer(&self) -> Option<Dialer> {
        // HTTPS once it works or is all there is, else the plain stream
        let plain = self.lh.tcp_plain.filter(|_| !self.web_proven);
        let (target, web) = match plain {
            Some(p) => (p, None),
            None => (
                self.lh.tcp_addr?,
                self.web.as_ref().map(|addr| WebRoute {
                    addr: addr.clone(),
                    proven: true,
                    plain: None,
                }),
            ),
        };
        Some(Dialer {
            obfs: Arc::new(Obfs::with_secrets(&self.secrets)),
            private_key: self.creds.key,
            cert: self.creds.cert.clone(),
            ca_pub: self.ca_pub,
            crl: self.crl.clone(),
            pad: self.pad.effective().0,
            target,
            other: self.tcp_other(),
            web,
            fwmark: None,
            bound: Bound::default(),
            timing: self.timing.tcp_client.clone(),
        })
    }

    /// One PING on the way packets for this node are to come.
    fn ping_lighthouse(&mut self, _now: Instant, out: &mut Out) {
        self.send_lighthouse(&Message::Ping(rand::random()), PacketKind::Control, out);
    }

    fn on_probe(&mut self, now: Instant, id: u32, result: &ProbeResult, out: &mut Out) {
        if self.stealth.is_none() {
            return;
        }
        // (again, now that the check's connection is going away)
        if is_check(id) {
            self.ping_lighthouse(now, out);
        }
        if let ProbeResult::KeptAlive(every) = result {
            self.on_keepalives(*every);
        }
        let Some(st) = self.stealth.as_mut() else {
            return;
        };
        let (cmds, changed, said, action) = st.probe_result(now, now_unix(), id, result);
        if changed {
            out.persist_stealth = Some(st.profiles().encode());
        }
        stealth_said(said);
        self.order_probes(cmds, out);
        self.stealth_act(action, now, out);
    }

    /// The machine slept: the connections are dead.
    fn on_slept(&mut self, now: Instant, out: &mut Out) {
        let Some(st) = self.stealth.as_mut() else {
            return;
        };
        let (action, stop) = st.slept();
        self.order_probes(stop, out);
        self.stealth_act(action, now, out);
    }

    // ----- bookkeeping -----

    fn send_event(&self, ev: HookEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.send(ev);
        }
    }

    /// See [`Hooks::on_members_changed`].
    fn members(&self) -> Vec<(Ipv4Addr, String)> {
        self.names()
            .into_iter()
            .filter_map(|(ip, name)| match ip {
                IpAddr::V4(ip) if ip != self.cert.ip => Some((ip, name)),
                _ => None,
            })
            .collect()
    }

    fn tell_members(&mut self) {
        let members = self.members();
        if members != self.notified_members {
            self.notified_members.clone_from(&members);
            self.send_event(HookEvent::Members(members));
        }
    }

    /// See [`Hooks::on_lighthouse_changed`].
    fn tell_lighthouse(&mut self) {
        let lh = &self.lh;
        let tcp = [lh.tcp_addr, lh.tcp_plain];
        let mut at: Vec<SocketAddr> = Vec::new();
        for port in tcp.into_iter().flatten().map(|a| a.port()) {
            let heard = [
                lh.addr,
                lh.addr6.map(SocketAddr::V6),
                lh.tcp_addr,
                lh.tcp_plain,
            ];
            let ips = heard.into_iter().flatten().map(|a| a.ip());
            at.extend(
                ips.chain(lh.named.iter().copied())
                    .map(|ip| SocketAddr::new(ip, port)),
            );
        }
        at.sort();
        at.dedup();
        if at != self.notified_lighthouse {
            self.notified_lighthouse.clone_from(&at);
            self.send_event(HookEvent::Lighthouse(at));
        }
    }

    /// Recompute routes and notify hooks, if peers or addresses changed.
    fn finish(&mut self, now: Instant) {
        self.tell_lighthouse();
        // (a list of revocations or the clock changes names without touching a
        // peer: looked at every second besides)
        if self.dirty || self.members_due.is_none_or(|due| now >= due) {
            self.members_due = Some(now + Duration::from_secs(1));
            self.tell_members();
        }
        // (here and not where they are set: this follows every change)
        let lh_ips: BTreeSet<Ipv4Addr> = [self.lh.addr, self.lh.tcp_addr, self.lh.tcp_plain]
            .into_iter()
            .flatten()
            .filter_map(|a| match a.ip() {
                IpAddr::V4(ip) => Some(ip),
                IpAddr::V6(_) => None,
            })
            .collect();
        if lh_ips != self.lh_ips {
            self.lh_ips = lh_ips;
            self.dirty = true;
        }
        if !self.dirty {
            return;
        }
        self.dirty = false;
        let mut table = {
            // (a remembered computer that does not answer must not take
            // traffic: neither its routes nor the exit. The chosen exit node
            // stays, so that nothing leaves directly behind its back.)
            let certs: Vec<&Cert> = self
                .peers
                .iter()
                .filter(|(ip, p)| {
                    self.chosen_exit(**ip)
                        || !p.ended && (!p.remembered || self.best_session(**ip).is_some())
                })
                .map(|(_, p)| &p.cert)
                .collect();
            routing::build_table(&self.policy, &certs)
        };
        if let Some(e) = &mut table.exit {
            e.ipv6 =
                self.policy.prefix6.is_some() && self.peer_caps(e.ip, now) & CAPS_IPV6_EXIT != 0;
        }
        for s in &table.skipped {
            if self.warned.insert((s.net, s.prefix, s.peer.clone())) {
                crate::errln!(
                    "meshd: warning: not installing route {} from {}: {}",
                    format_cidr(s.net, s.prefix),
                    s.peer,
                    s.reason
                );
            }
        }
        // Before the routes and the exit: the platform must know where meshd
        // reaches outside the tunnel when the first route goes in.
        let mut ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
        // (routes past the tunnel are IPv4: what meshd sends over IPv6 is
        // marked or bound to the interface)
        ips.extend(self.lh_ips.iter().copied());
        // Only endpoints proven by a directly arrived, authenticated PONG:
        // what peers merely claim must not steer the platform's routes.
        for p in self.peers.values() {
            if let Some((a, until)) = p.direct {
                if until > now {
                    if let IpAddr::V4(ip) = a.ip() {
                        ips.insert(ip);
                    }
                }
            }
        }
        let ips: Vec<Ipv4Addr> = ips.into_iter().collect();
        if ips != self.notified_endpoints {
            self.notified_endpoints = ips.clone();
            self.send_event(HookEvent::Endpoints(ips));
        }
        if table.routes != self.table.routes {
            self.send_event(HookEvent::Routes(table.routes.clone()));
        }
        if table.exit != self.table.exit {
            self.send_event(HookEvent::Exit(table.exit.clone()));
        }
        self.table = table;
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
                    remembered: p.remembered,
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
                    repair: self.coding.describe(p.cert.ip, now),
                    repair_counts: self.coding.stats(p.cert.ip),
                }
            })
            .collect();
        peers.sort_by_key(|p| u32::from(p.ip));
        let heard = self
            .lh
            .last_rx
            .map(|t| now.saturating_duration_since(t).as_secs());
        // resting, the lighthouse is reached over the doorbell alone, whatever
        // carried the last packets before it
        let doorbell = self.stealth.as_ref().is_some_and(|s| s.resting()) && self.ctl.tcp_is_up();
        let stealth = self.stealth.as_ref().map(|s| {
            let mut line = s.describe(now, self.stealth_busy());
            if let Some(every) = self.keepalives {
                line = format!("{line}; note: {}", keepalive_note(every));
            }
            line
        });
        Status {
            cert: self.saved_cert.clone(),
            ip6: self.policy.ip6(),
            stealth,
            repair: self.coding.mode(),
            web: self
                .web
                .as_ref()
                .filter(|_| self.tcp.is_some())
                .map(WebAddr::authority),
            tcp_used: self.tcp.is_some(),
            web_proven: self.web_proven,
            on_https: self.tcp_web.is_some(),
            web_error: None,
            name: self.name.clone(),
            ip: self.policy.ip,
            prefix: self.policy.prefix,
            relay_only: self.relay_only,
            lighthouse_addr: if doorbell || self.ctl.active() == Some(Transport::Tcp) {
                self.lh.tcp_addr.or(self.lh.addr)
            } else {
                self.lh.addr
            },
            lighthouse_transport: if doorbell {
                Some(Transport::Tcp)
            } else {
                self.ctl.active()
            }
            .filter(|_| self.lh_usable()),
            lighthouse: if self.lh_usable() {
                LighthouseState::Up
            } else {
                LighthouseState::Connecting
            },
            lighthouse_heard_secs: heard,
            peers,
            routes: self.table.routes.clone(),
            exit: self.table.exit.clone(),
            exit_silent: self.exit_silent && self.table.exit.is_some(),
            own_lookup: self.own_lookup.filter(|_| self.lh.sess.is_none()),
            own_astray: self.own_astray,
            counters: {
                let mut c = self.ctr.clone();
                c.drop_obfs = self.drops.invalid();
                c.drop_obfs_stale = self.drops.stale();
                c.drop_obfs_replayed = self.drops.replayed();
                c.drop_obfs_replay_full = self.drops.replay_full();
                c.drop_oversize = self.drops.oversize_count();
                c.handshakes_limited += self.drops.limited().0;
                c.rx_previous_key = self.drops.previous_key();
                c.half_open = (self.half_direct.len() + self.half_relayed.len()) as u64;
                c.limiter_entries = (self.hs1_ip.len() + self.hs1_relayed.len()) as u64;
                c
            },
            pad_data: self.pad.effective().0,
            pad_source: self.pad.effective().1,
            secret_epoch: self.secrets.epoch(),
            secret_previous_until: self
                .secrets
                .live_previous(now_unix())
                .map(|(_, until)| until),
            updated: now_unix(),
            pid: std::process::id(),
            started: self.started,
        }
    }
}

// ---------------------------------------------------------------------------
// threads and handle
// ---------------------------------------------------------------------------

struct Shared {
    state: Mutex<Engine>,
    /// Wakes the thread of `repair`'s millisecond deadlines.
    repair_wake: Condvar,
    /// Node directory (the CRL is saved there) and the version last saved.
    dir: PathBuf,
    crl_saved: Mutex<u64>,
    /// `peers.cache` could not be saved and that has been said.
    peers_unsaved: AtomicBool,
    /// `mesh.secrets` as last seen on disk (written by us or read), and when
    /// to look again: `meshd rekey` replaces the file under a running node.
    secrets_key: Mutex<Option<FileKey>>,
    /// `config.toml` as last looked at, and the HTTPS address in it.
    web_disk: Mutex<(Option<FileKey>, Option<String>)>,
    /// Wakes the resolver thread; `resolving` is set while a lookup is due or
    /// running so the timer asks only once.
    resolve_tx: Sender<()>,
    resolving: AtomicBool,
    sock: UdpSocket,
    /// The IPv6 socket, on a machine that has IPv6.
    sock6: Option<UdpSocket>,
    /// The obfuscation layer around every datagram, and `pad_data` from the
    /// configuration.
    obfs: Obfs,
    drops: Arc<Drops>,
    device: Arc<dyn Device>,
    hooks: Arc<dyn Hooks>,
    stop: AtomicBool,
    /// The device failed for good (the interface is gone): the daemon should
    /// end, not retry.
    fatal: Mutex<Option<String>>,
    /// A send failed with "network unreachable" and the like since last asked.
    net_error: AtomicBool,
    /// Why the last UDP send to the lighthouse failed, if it did (for the
    /// status of an exit node).
    lh_send_error: Mutex<Option<String>>,
    dev_read_log: LogLimit,
    dev_write_log: LogLimit,
    runtime_dir: PathBuf,
    timing: Timing,
    /// [`NodeMode::Rekey`]: write nothing to the node directory or the
    /// runtime directory.
    ephemeral: bool,
    /// See [`NodeOpts::wall_ahead`].
    wall_ahead: Option<Arc<AtomicU32>>,
    /// The TCP connection to the lighthouse (not with `transport = "udp"`).
    tcp: Option<TcpClient>,
    /// `SO_MARK` of the sockets, for a TCP socket made later.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fwmark: Option<u32>,
    /// The interfaces the sockets are bound to (macOS; 0: none).
    bound4: AtomicU32,
    bound6: AtomicU32,
    /// The probe connections under way, by their id, with their stop flags.
    probes: Mutex<HashMap<u32, Arc<AtomicBool>>>,
    /// This, for the threads of the probes.
    me: Weak<Shared>,
}

fn lock(m: &Mutex<Engine>) -> MutexGuard<'_, Engine> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    fn bound(&self) -> Bound {
        let get = |a: &AtomicU32| Some(a.load(Ordering::Relaxed)).filter(|i| *i != 0);
        Bound {
            v4: get(&self.bound4),
            v6: get(&self.bound6),
        }
    }

    /// Run `f` on the engine, then perform its I/O with the lock released.
    fn with<R>(&self, f: impl FnOnce(&mut Engine, Instant, &mut Out) -> R) -> R {
        let (r, jobs) = self.locked(f);
        // The Diffie-Hellman work for admitted HS1s runs here, with the lock
        // released, so a burst of handshakes never stalls data or timers.
        for job in jobs {
            let computed = compute_hs2(&job.creds, &job.msg);
            self.locked(|e, now, out| e.complete_hs1(now, job, computed, out));
        }
        r
    }

    /// `f` on the engine under the lock, then its I/O with the lock
    /// released. Returns what `f` returned and the HS1 jobs it queued.
    fn locked<R>(&self, f: impl FnOnce(&mut Engine, Instant, &mut Out) -> R) -> (R, Vec<Hs1Job>) {
        let mut out = Out::default();
        let now = Instant::now();
        let (r, pad, lighthouse, tcp_want, web, silent, repair_wake) = {
            let mut e = lock(&self.state);
            let r = f(&mut e, now, &mut out);
            e.finish(now);
            (
                r,
                e.pad.effective().0,
                (e.lh.addr, e.lh.addr6.map(SocketAddr::V6)),
                (e.ctl.tcp_wanted(), e.lh.tcp_addr, e.tcp_other()),
                e.web_route(),
                e.quiet(),
                e.coding.wake_timer(),
            )
        };
        if repair_wake {
            self.repair_wake.notify_one();
        }
        if let Some(c) = &self.tcp {
            c.set_silent(silent);
            c.set_other(tcp_want.2);
            c.set_route(tcp_want.1, web);
            c.set_wanted(tcp_want.0);
            if out.net_changed {
                c.network_changed();
            }
            if out.tcp_reset {
                c.reconnect();
            } else if out.tcp_replace {
                c.replace();
            }
            if out.rekey_stream {
                c.rekey_stream();
            }
        }
        // New mesh secrets first: everything sealed below, the REGISTER
        // that tells the lighthouse the new epoch included, uses them.
        if let Some((set, persist)) = out.secrets.take() {
            self.obfs.install(&set);
            // the TCP connection's stream key derives from the secret it
            // was opened under: replace it by one under the new secret
            if let Some(c) = self.tcp.as_ref().filter(|_| !out.keep_stream) {
                c.rekey_stream();
            }
            if persist {
                self.save_secrets(&set);
            }
        }
        // Before anything is sent: an acknowledgement says that the address is
        // kept.
        if let Some(authority) = out.persist_https_worked.take() {
            if !self.ephemeral {
                if let Err(e) = config::set_https_worked(&self.dir, Some(&authority)) {
                    crate::errln!("meshd: cannot note that HTTPS works: {e}");
                }
            }
        }
        if let Some(web) = out.persist_web.take() {
            let saved = self.ephemeral || self.save_web(web.as_ref());
            let ack = out.web_ack.take();
            self.web_saved(saved, ack);
        }
        for (to, pkt, kind) in out.udp {
            let link = if Some(to) == lighthouse.0 || Some(to) == lighthouse.1 {
                Link::Lighthouse
            } else {
                Link::Peer
            };
            let epoch = out.reply_key.filter(|(a, _)| *a == to).map(|(_, e)| e);
            let mut policy = pad.policy(kind, link);
            if to.is_ipv6() {
                policy = policy.within(kind, OVERHEAD + pkt.len(), MAX_DATAGRAM6);
            }
            let peer = match Packet::decode(&pkt) {
                Ok(Packet::Hs1 { init_idx, .. }) => out.hs1_for.get(&init_idx).copied(),
                _ => None,
            };
            let lh = (link == Link::Lighthouse).then_some(Addressee::Lighthouse);
            let whom = peer.map(Addressee::Node).or(lh);
            let Some(datagram) = self
                .obfs
                .seal_out(epoch, kind, &pkt, policy, now_ts(), whom)
            else {
                if let Some(line) = self.drops.oversize(pkt.len()) {
                    crate::errln!("{line}");
                }
                continue;
            };
            let sock = match to {
                SocketAddr::V4(_) => Some(&self.sock),
                SocketAddr::V6(_) => self.sock6.as_ref(),
            };
            let Some(sock) = sock else {
                continue;
            };
            let sent = sock.send_to(&datagram, to);
            // the IPv6 address of a lighthouse that is reached over IPv4: a
            // machine with no way there is as one without IPv6
            if to.is_ipv6() && Some(to) == lighthouse.1 && Some(to) != lighthouse.0 {
                continue;
            }
            if let Err(e) = &sent {
                if is_network_error(e) {
                    self.net_error.store(true, Ordering::Relaxed);
                }
            }
            if link == Link::Lighthouse {
                *self
                    .lh_send_error
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = sent.err().map(|e| e.to_string());
            }
        }
        for (pkt, kind) in out.tcp {
            let Some(c) = &self.tcp else {
                continue;
            };
            let Some(datagram) = self.obfs.seal_out(
                out.tcp_reply_epoch,
                kind,
                &pkt,
                pad.policy(kind, Link::Lighthouse),
                now_ts(),
                Some(Addressee::Lighthouse),
            ) else {
                if let Some(line) = self.drops.oversize(pkt.len()) {
                    crate::errln!("{line}");
                }
                continue;
            };
            c.send_checked(
                datagram,
                matches!(kind, PacketKind::Data | PacketKind::Sized),
                opens_connection(&pkt),
            );
        }
        for pkt in out.dev {
            if let Err(e) = self.device.send(&pkt) {
                self.dev_write_log
                    .log(|| format!("meshd: device write failed: {e}"));
            }
        }
        if let Some((version, bytes)) = out.persist_crl.take() {
            if !self.ephemeral {
                self.save_crl(version, &bytes);
            }
        }
        if let Some(text) = out.persist_peers.take() {
            if !self.ephemeral && !self.save_peers(&text) {
                // (not what is on disk: written again at the next look)
                lock(&self.state).cache_text.clear();
            }
        }
        if let Some(cert) = out.persist_cert.take() {
            if self.ephemeral || self.save_cert(&cert) {
                lock(&self.state).saved_cert = cert;
            }
        }
        for (cmd, dialer) in std::mem::take(&mut out.probes) {
            self.run_probe(cmd, dialer);
        }
        if let Some(text) = out.persist_stealth.take() {
            let path = config::stealth_path(&self.dir);
            if let Err(e) = atomic_write(&path, text.as_bytes(), MODE_PRIVATE) {
                crate::errln!("meshd: cannot save {}: {e}", path.display());
            }
        }
        if let Some(silence) = out.segments {
            if let Some(n) = self.tcp.as_ref().and_then(TcpClient::segments_in) {
                lock(&self.state).on_segments(n, silence);
            }
        }
        (r, out.jobs)
    }

    /// Start or stop a probe connection; each runs on a thread of its own.
    fn run_probe(&self, cmd: ProbeCmd, dialer: Option<Box<Dialer>>) {
        let mut probes = self.probes.lock().unwrap_or_else(PoisonError::into_inner);
        match cmd {
            ProbeCmd::Stop { id } => {
                if let Some(stop) = probes.remove(&id) {
                    stop.store(true, Ordering::Relaxed);
                }
            }
            ProbeCmd::Start {
                id,
                ring_in,
                margin,
            } => {
                let stop = Arc::new(AtomicBool::new(false));
                probes.insert(id, stop.clone());
                drop(probes);
                let me = self.me.clone();
                let dialer = dialer.map(|mut d| {
                    // the node's own layer: it knows what the node has sent
                    d.obfs = Arc::new(self.obfs.clone());
                    d.fwmark = self.fwmark;
                    d.bound = self.bound();
                    d
                });
                // A lighthouse older than probes takes the check's connection
                // for the node's: say something on the right one once the
                // request has had time to arrive.
                let nudge = {
                    let me = me.clone();
                    move || {
                        if is_check(id) {
                            thread::sleep(NUDGE_AFTER);
                            if let Some(sh) = me.upgrade().filter(|sh| !sh.stopping()) {
                                sh.with(|e, now, out| e.ping_lighthouse(now, out));
                            }
                        }
                    }
                };
                let report = move |result: ProbeResult| {
                    let Some(sh) = me.upgrade().filter(|sh| !sh.stopping()) else {
                        return;
                    };
                    if !stop.load(Ordering::Relaxed) {
                        sh.with(|e, now, out| e.on_probe(now, id, &result, out));
                    }
                };
                let stop = self
                    .probes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&id)
                    .cloned();
                let spawned = thread::Builder::new()
                    .name("meshd-probe".into())
                    .stack_size(512 * 1024)
                    .spawn(move || {
                        let result = match (dialer, stop) {
                            (Some(d), Some(stop)) => probe::run(&d, ring_in, margin, &stop, nudge),
                            _ => ProbeResult::NoWay("no TCP address".into()),
                        };
                        report(result);
                    });
                if let Err(e) = spawned {
                    crate::errln!("meshd: cannot start a stealth probe: {e}");
                }
            }
        }
    }

    /// Write `mesh.secrets` (after a SECRET arrived, or a previous secret
    /// expired), and remember the file so that the watcher does not take it
    /// for someone else's change. Under the node lock, and never over a
    /// higher epoch: if `meshd rekey` got there first, its file stays and the
    /// engine takes it.
    fn save_secrets(&self, set: &SecretSet) {
        let newer = {
            let mut key = self
                .secrets_key
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match config::save_secrets_guarded(&self.dir, set) {
                Ok(config::Saved::Written) => {
                    *key = file_key(&secrets::path(&self.dir));
                    None
                }
                Ok(config::Saved::Newer(disk)) => {
                    *key = file_key(&secrets::path(&self.dir));
                    Some(disk)
                }
                Err(e) => {
                    crate::errln!(
                        "meshd: cannot save the mesh secrets in {}: {e}; the new secret is in \
                         use but a restart would start from the old file (the lighthouse \
                         sends it again)",
                        self.dir.display()
                    );
                    None
                }
            }
        };
        if let Some(disk) = newer {
            let disk = disk.expired(now_unix());
            self.with(|e, _, out| e.on_secrets_file(disk, out));
        }
    }

    /// `meshd rekey` (or an operator) replaced `mesh.secrets`: adopt it if
    /// it is newer. Called a few times a second at most from the timer.
    fn check_secrets_file(&self) {
        let path = secrets::path(&self.dir);
        let now_key = file_key(&path);
        {
            let mut key = self
                .secrets_key
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *key == now_key {
                return;
            }
            *key = now_key;
        }
        match config::load_secrets(&self.dir) {
            Ok(set) => self.with(|e, _, out| e.on_secrets_file(set, out)),
            Err(e) => crate::errln!("meshd: cannot read mesh.secrets: {e}"),
        }
    }

    /// The HTTPS address in `config.toml` was changed under us (`meshd
    /// rekey` with a new join string): take it up.
    fn check_web_setting(&self) {
        // (a `rekey` run uses the join string's, not the file's)
        if self.ephemeral {
            return;
        }
        let path = config::config_path(&self.dir);
        let now_key = file_key(&path);
        let web = {
            let mut disk = self.web_disk.lock().unwrap_or_else(PoisonError::into_inner);
            if disk.0 == now_key {
                return;
            }
            disk.0 = now_key;
            // (one that cannot be read is a half-made edit: keep what we have)
            let Ok(config) = Config::load(&path) else {
                return;
            };
            if config.lighthouse_web == disk.1 {
                return;
            }
            disk.1 = config.lighthouse_web;
            disk.1.as_deref().and_then(|w| WebAddr::parse(w).ok())
        };
        let worked = web.as_ref().map(WebAddr::authority) == config::https_worked(&self.dir);
        let worked = worked && web.is_some();
        self.with(|e, _, _| e.on_web_setting(web, worked));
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
            Err(e) => crate::errln!("meshd: cannot save {}: {e}", path.display()),
        }
    }

    fn save_peers(&self, text: &str) -> bool {
        let path = config::peers_path(&self.dir);
        let saved = atomic_write(&path, text.as_bytes(), MODE_PRIVATE);
        // (tried again at every look: said once, until it works again)
        let said = self.peers_unsaved.swap(saved.is_err(), Ordering::Relaxed);
        if let (Err(e), false) = (&saved, said) {
            crate::errln!("meshd: cannot save {}: {e}", path.display());
        }
        saved.is_ok()
    }

    /// Keep a renewed certificate, unless `node.cert` is for another key or
    /// no older any more (`meshd join` ran meanwhile).
    /// Whether it is kept; if not, it is asked for again the next day.
    fn save_cert(&self, cert: &Cert) -> bool {
        let saved = config::lock_node(&self.dir).and_then(|_lock| {
            let old = config::load_node_cert(&self.dir)?;
            if old.pubkey != cert.pubkey || old.not_after >= cert.not_after {
                return Ok(());
            }
            config::write_node_cert(&self.dir, cert)
        });
        if let Err(e) = &saved {
            crate::errln!("meshd: cannot save the renewed certificate: {e}");
        }
        saved.is_ok()
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn status(&self) -> Status {
        let mut status = lock(&self.state).status(Instant::now());
        status.web_error = self.tcp.as_ref().and_then(TcpClient::web_error);
        if status.lighthouse_transport == Some(Transport::Tcp) {
            status.lighthouse_addr = self
                .tcp
                .as_ref()
                .and_then(TcpClient::peer)
                .or(status.lighthouse_addr);
        }
        status
    }

    /// The address was written, or could not be. Not written: not
    /// acknowledged, and written again when the lighthouse says it again.
    fn web_saved(&self, saved: bool, ack: Option<(u32, NetPath, String)>) {
        self.with(|e, _, out| {
            e.web_unsaved = !saved;
            if let Some((idx, path, address)) = ack.filter(|_| saved) {
                e.send_msg(idx, path, &Message::WebAck(address), out);
            }
        });
    }

    /// Keep the lighthouse's HTTPS address for the next start.
    fn save_web(&self, web: Option<&WebAddr>) -> bool {
        let value = web.map(WebAddr::to_string);
        if web.map(WebAddr::authority) != config::https_worked(&self.dir) {
            let _ = config::set_https_worked(&self.dir, None);
        }
        let mut disk = self.web_disk.lock().unwrap_or_else(PoisonError::into_inner);
        match config::set_lighthouse_web(&self.dir, value.as_deref()) {
            Ok(_) => {
                disk.1 = value;
                true
            }
            // (`disk` stays what the file says, so that another edit of it
            // does not bring the old address back)
            Err(e) => {
                crate::errln!(
                    "meshd: cannot save the HTTPS address in {}: {e}; it is in use, and saved \
                     when the lighthouse sends it again",
                    config::config_path(&self.dir).display()
                );
                false
            }
        }
    }
}

fn udp_loop(sh: Arc<Shared>, v6: bool) {
    let Some(sock) = (if v6 {
        sh.sock6.as_ref()
    } else {
        Some(&sh.sock)
    }) else {
        return;
    };
    let mut buf = vec![0u8; 4096];
    while !sh.stopping() {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) => {
                // (an IPv6 address is its address and port: no flow label)
                let src = SocketAddr::new(from.ip(), from.port());
                // Verified before anything else: a datagram without a valid
                // tag never takes the engine lock, reaches a limiter or a
                // table, or gets a reply.
                match sh.obfs.open_from(&buf[..n], now_unix(), src.ip()) {
                    Ok(o) => {
                        if o.previous {
                            sh.drops.count_previous_key();
                        }
                        sh.with(|e, now, out| e.on_udp_keyed(now, src, o.epoch, &o.packet, out));
                    }
                    Err(r) => {
                        if let Some(line) = sh.drops.reject(r, src.ip(), "node") {
                            crate::errln!("{line}");
                        }
                    }
                }
            }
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

/// The TCP client of a node: what its connection tells the engine.
fn start_tcp_client(
    sh: Weak<Shared>,
    timing: ClientTiming,
    fwmark: Option<u32>,
    bound: Bound,
) -> Option<TcpClient> {
    let keys = sh.clone();
    let covers = sh.clone();
    let key = move || keys.upgrade().map(|s| s.obfs.newest_stream_key());
    let on_event = move |ev: ClientEvent| {
        let Some(sh) = sh.upgrade() else {
            return;
        };
        if sh.stopping() {
            return;
        }
        match ev {
            ClientEvent::Up(web) => {
                let ends = sh.tcp.as_ref().and_then(TcpClient::ends);
                sh.with(|e, now, out| {
                    e.tcp_ends = ends.or(e.tcp_ends);
                    e.on_tcp_up(web, now, out)
                })
            }
            ClientEvent::Down => sh.with(|e, now, out| e.on_tcp_down(now, out)),
            ClientEvent::Datagram(d) => match sh.obfs.open_at(&d, now_unix()) {
                Ok(o) => {
                    if o.previous {
                        sh.drops.count_previous_key();
                    }
                    sh.with(|e, now, out| e.on_tcp_keyed(now, o.epoch, &o.packet, out));
                }
                Err(r) => {
                    if let Some(line) = sh.drops.reject(r, Ipv4Addr::UNSPECIFIED, "node") {
                        crate::errln!("{line}");
                    }
                }
            },
        }
    };
    match TcpClient::start(timing, key, on_event) {
        Ok(c) => {
            c.set_socket_opts(fwmark, bound);
            c.set_cover(move || covers.upgrade().and_then(|s| s.obfs.cover_datagram()));
            Some(c)
        }
        Err(e) => {
            crate::errln!("meshd: cannot start the TCP client: {e}");
            None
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
                        crate::errln!("meshd: device closed: {e}");
                        *sh.fatal.lock().unwrap_or_else(PoisonError::into_inner) =
                            Some(format!("the packet device failed: {e}"));
                    }
                    break;
                }
                _ => {
                    sh.dev_read_log
                        .log(|| format!("meshd: device read failed: {e}"));
                    thread::sleep(Duration::from_millis(50));
                }
            },
        }
    }
}

/// Resolve the lighthouse name (blocking; never called with the engine lock
/// held): the address the session goes to. IPv4 before IPv6, unless there is
/// no way there over IPv4. A name's addresses that can be no lighthouse are
/// passed over.
pub fn resolve(host: &str) -> Option<SocketAddr> {
    if let Ok(a) = host.parse::<SocketAddr>() {
        return Some(a);
    }
    let (v4, v6) = lookup(host);
    pick(v4, v6, routable)
}

/// The lighthouse's IPv6 address, if `host` has one.
fn resolve6(host: &str) -> Option<SocketAddrV6> {
    match host.parse::<SocketAddr>() {
        Ok(SocketAddr::V6(a)) => Some(a),
        Ok(SocketAddr::V4(_)) => None,
        Err(_) => lookup(host).1,
    }
}

/// The first usable address of each family that the system knows for `host`.
fn lookup(host: &str) -> (Option<SocketAddrV4>, Option<SocketAddrV6>) {
    let local = host
        .rsplit_once(':')
        .is_some_and(|(name, _)| name.ends_with("localhost"));
    let (mut v4, mut v6) = (None, None);
    for a in host.to_socket_addrs().into_iter().flatten() {
        match a {
            SocketAddr::V4(a) if local || can_be_lighthouse(*a.ip()) => {
                v4.get_or_insert(a);
            }
            SocketAddr::V6(a) if local || can_be_lighthouse6(*a.ip()) => {
                v6.get_or_insert(SocketAddrV6::new(*a.ip(), a.port(), 0, 0));
            }
            _ => {}
        }
    }
    (v4, v6)
}

fn pick(
    v4: Option<SocketAddrV4>,
    v6: Option<SocketAddrV6>,
    routable: impl Fn(SocketAddr) -> bool,
) -> Option<SocketAddr> {
    let (v4, v6) = (v4.map(SocketAddr::V4), v6.map(SocketAddr::V6));
    match (v4, v6) {
        (Some(a), Some(b)) if !routable(a) && routable(b) => Some(b),
        _ => v4.or(v6),
    }
}

/// Whether the system has a way to `to` (nothing is sent).
fn routable(to: SocketAddr) -> bool {
    let from: SocketAddr = match to {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    UdpSocket::bind(from).is_ok_and(|s| s.connect(to).is_ok())
}

/// Not loopback, unspecified, multicast or link-local, nor IPv4 written as
/// IPv6.
fn can_be_lighthouse6(ip: Ipv6Addr) -> bool {
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.segments()[0] & 0xffc0 == 0xfe80
        || ip.to_ipv4_mapped().is_some())
}

/// Not "this network", not loopback, not multicast, reserved or broadcast.
fn can_be_lighthouse(ip: Ipv4Addr) -> bool {
    let first = ip.octets()[0];
    first != 0 && !ip.is_loopback() && first < 224
}

/// At start, before any route goes in: the lighthouse's address. The name is
/// resolved now (waiting at most `wait`: the lookup itself cannot be
/// interrupted, so it runs on a thread of its own) and the answer is
/// remembered in the node directory; if that fails, the address remembered
/// from an earlier run is used. The engine keeps re-resolving in the
/// background either way.
pub fn initial_lighthouse(dir: &Path, host: &str, wait: Duration) -> Option<SocketAddr> {
    if let Ok(a) = host.parse::<SocketAddr>() {
        return Some(a);
    }
    let (tx, rx) = channel();
    let h = host.to_owned();
    let spawned = thread::Builder::new()
        .name("meshd-resolve-start".into())
        .spawn(move || {
            let _ = tx.send(resolve(&h));
        });
    let resolved = match spawned {
        Ok(_) => rx.recv_timeout(wait).ok().flatten(),
        Err(_) => None,
    };
    let cached = config::load_last_lighthouse(dir, host);
    match (resolved, cached) {
        (Some(a), c) => {
            if c != Some(a) {
                config::save_last_lighthouse(dir, host, a);
            }
            crate::errln!("meshd: lighthouse {host} is {a}");
            Some(a)
        }
        (None, Some(c)) => {
            crate::errln!(
                "meshd: cannot resolve the lighthouse name {host} right now; using the address \
                 it had last time, {c}, and trying again in the background"
            );
            Some(c)
        }
        (None, None) => {
            crate::errln!(
                "meshd: cannot resolve the lighthouse name {host} yet and no earlier address is \
                 known; trying again in the background"
            );
            None
        }
    }
}

/// `exit: ACTIVE` only says that the exit route is in. Add what is wrong if
/// meshd cannot reach the lighthouse, and so probably nothing gets through.
fn exit_status_line(line: String, status: &Status, send_error: Option<&str>) -> String {
    if !line.starts_with("exit: ACTIVE") {
        return line;
    }
    // a failing UDP send says nothing while the session runs over TCP
    let send_error = send_error.filter(|_| status.lighthouse_transport != Some(Transport::Tcp));
    let what = match (status.lighthouse, send_error) {
        (LighthouseState::Up, None) => return line,
        (LighthouseState::Up, Some(e)) => format!("sends to the lighthouse fail: {e}"),
        (LighthouseState::Connecting, None) => "the lighthouse is not answering".to_owned(),
        (LighthouseState::Connecting, Some(e)) => {
            format!("the lighthouse is not answering, sends to it fail: {e}")
        }
    };
    format!("{line}, BUT {what}; traffic may not be getting through")
}

fn write_status(sh: &Shared, ensured: &mut bool) {
    let status = sh.status();
    let send_error = sh
        .lh_send_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let mut text = status.render();
    for mut line in sh.hooks.status_lines() {
        if cfg!(target_os = "macos") {
            line = exit_status_line(line, &status, send_error.as_deref());
        }
        text.push_str(&line);
        text.push('\n');
    }
    if !*ensured {
        *ensured = ensure_dir(&sh.runtime_dir).is_ok();
    }
    let path = sh.runtime_dir.join("status");
    if let Err(e) = atomic_write(&path, text.as_bytes(), MODE_PUBLIC) {
        crate::errln!("meshd: cannot write {}: {e}", path.display());
    }
}

fn timer_loop(sh: Arc<Shared>) {
    let mut next_status = Instant::now();
    let mut next_secrets_file = Instant::now();
    let mut dir_ready = false;
    let mut sleep = stealth::SleepWatch::default();
    while !sh.stopping() {
        thread::sleep(sh.timing.tick);
        let now = Instant::now();
        let mut wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        if let Some(ahead) = &sh.wall_ahead {
            wall += Duration::from_secs(ahead.load(Ordering::Relaxed).into());
        }
        if sleep.slept(now, wall) {
            sh.with(|e, now, out| e.on_slept(now, out));
        }
        // Name resolution may block for seconds; it happens on its own
        // thread so timers never wait for it.
        if lock(&sh.state).lh_wants_handshake(now) && !sh.resolving.swap(true, Ordering::SeqCst) {
            let _ = sh.resolve_tx.send(());
        }
        sh.with(|e, now, out| e.tick(now, out));
        if now >= next_secrets_file && !sh.ephemeral {
            next_secrets_file = now + sh.timing.secrets_file_check;
            sh.check_secrets_file();
            sh.check_web_setting();
        }
        if now >= next_status && !sh.ephemeral {
            next_status = now + sh.timing.status_interval;
            write_status(&sh, &mut dir_ready);
        }
    }
}

/// Sleeps until `repair` has a deadline, which without traffic it has none.
fn repair_loop(sh: Arc<Shared>) {
    loop {
        let mut e = lock(&sh.state);
        loop {
            if sh.stopping() {
                return;
            }
            let Some(how_long) = e.coding.sleep(Instant::now()) else {
                break;
            };
            let wake = &sh.repair_wake;
            e = match how_long {
                Some(d) => {
                    let woken = wake.wait_timeout(e, d);
                    woken.unwrap_or_else(PoisonError::into_inner).0
                }
                None => wake.wait(e).unwrap_or_else(PoisonError::into_inner),
            };
        }
        drop(e);
        sh.with(|e, now, out| e.coding_poll(now, out));
    }
}

/// The last address the lighthouse name resolved to, kept in the node
/// directory (written only when it changes).
struct Remember {
    dir: PathBuf,
    last: Option<SocketAddr>,
    enabled: bool,
}

impl Remember {
    fn update(&mut self, host: &str, addr: SocketAddr) {
        if self.enabled && self.last != Some(addr) {
            config::save_last_lighthouse(&self.dir, host, addr);
            self.last = Some(addr);
        }
    }
}

/// Between two rounds of [`OwnLookup`], at least.
const OWN_LOOKUP_EVERY: Duration = Duration::from_secs(30);

/// The lookup of the lighthouse's name past the system's resolver (see
/// [`crate::dns`]), for when that resolver is only reachable through an exit
/// node that is dead because the lighthouse has moved.
#[derive(Default)]
struct OwnLookup {
    /// When the address was last changed or the name server asked.
    last: Option<Instant>,
    /// While due: the address that last worked (else the one there was at
    /// first). It is tried every second time, so no answer can lock the node
    /// out.
    anchor: Option<SocketAddr>,
}

impl OwnLookup {
    /// `ordinary` is what the system's resolver said; the answer is what the
    /// engine gets (`None`: stay).
    fn look(
        &mut self,
        sh: &Shared,
        host: &str,
        ordinary: Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        let now = Instant::now();
        let (due, current, worked) = {
            let e = lock(&sh.state);
            (e.own_lookup_due(now), e.lh.addr, e.lh.worked)
        };
        let named = host
            .rsplit_once(':')
            .filter(|_| host.parse::<SocketAddr>().is_err())
            .and_then(|(name, port)| Some((name, port.parse::<u16>().ok()?)));
        let Some((name, port)) = named.filter(|_| due) else {
            self.anchor = None;
            return ordinary;
        };
        self.step(now, current, worked, ordinary, || {
            let opts = SocketOpts {
                fwmark: sh.fwmark,
                bound: sh.bound(),
            };
            let servers: Vec<SocketAddr> = system_name_servers()
                .into_iter()
                .map(|ip| SocketAddr::new(ip, 53))
                .collect();
            let socket = |to: &SocketAddr| match to {
                SocketAddr::V4(_) => bind_marked(0, opts),
                SocketAddr::V6(_) => bind_marked6(0, opts),
            };
            let v4 = ask_name_servers(name, false, &servers, socket).filter(
                |(ip, _)| matches!(ip, IpAddr::V4(ip) if can_be_lighthouse(*ip)),
            );
            // one address of each family, where this node has both
            let ipv6 = lock(&sh.state).port6.is_some();
            let v6 = ipv6
                .then(|| ask_name_servers(name, true, &servers, socket))
                .flatten()
                .filter(|(ip, _)| matches!(ip, IpAddr::V6(ip) if can_be_lighthouse6(*ip)));
            let found = v4.or(v6);
            if let Some((_, server)) = found {
                let mut e = lock(&sh.state);
                if let Some((IpAddr::V6(ip), _)) = v6 {
                    e.lh.addr6 = Some(SocketAddrV6::new(ip, port, 0, 0));
                }
                if e.own_lookup.is_none() {
                    crate::errln!(
                        "meshd: the lighthouse does not answer and its name may not resolve through \
                         the exit node: asking {server} outside the tunnel"
                    );
                }
                e.own_lookup = Some(server);
            }
            found.map(|(ip, _)| SocketAddr::new(ip, port))
        })
    }

    /// What to try now, at most every 30 s: the anchor if something else was
    /// tried last; else another answer, the system's or (`ask`) our own.
    fn step(
        &mut self,
        now: Instant,
        current: Option<SocketAddr>,
        worked: Option<SocketAddr>,
        ordinary: Option<SocketAddr>,
        ask: impl FnOnce() -> Option<SocketAddr>,
    ) -> Option<SocketAddr> {
        self.anchor = worked.or(self.anchor).or(current);
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < OWN_LOOKUP_EVERY)
        {
            return None;
        }
        let other = |a: &SocketAddr| Some(*a) != current;
        let next = if current != self.anchor {
            self.anchor
        } else {
            ordinary.filter(other).or_else(|| ask().filter(other))
        };
        self.last = Some(now);
        next
    }
}

/// How long one name server has to answer meshd's own question.
const DNS_WAIT: Duration = Duration::from_secs(2);
/// Name servers asked in one round, at most.
const DNS_SERVERS: usize = 3;

/// Ask `servers` one after another for the A record of `name` (with `v6`,
/// the AAAA one), each through a socket made by `socket`. The first address
/// found, and who said it.
fn ask_name_servers(
    name: &str,
    v6: bool,
    servers: &[SocketAddr],
    socket: impl Fn(&SocketAddr) -> std::io::Result<UdpSocket>,
) -> Option<(IpAddr, IpAddr)> {
    servers
        .iter()
        // (one there is no way to, say over IPv6 where there is none, does
        // not count against the number asked)
        .filter_map(|server| {
            let sent = crate::dns::query(rand::random(), name, v6)?;
            let s = socket(server).ok()?;
            // connected: what another address sends is not received
            s.connect(server).ok()?;
            s.send(&sent).ok()?;
            Some((s, sent, server.ip()))
        })
        .take(DNS_SERVERS)
        .find_map(|(s, sent, server)| {
            let deadline = Instant::now() + DNS_WAIT;
            let mut buf = [0u8; 1500];
            loop {
                let left = deadline.checked_duration_since(Instant::now())?;
                s.set_read_timeout(Some(left.max(Duration::from_millis(1))))
                    .ok()?;
                let n = s.recv(&mut buf).ok()?;
                if let Some(a) = crate::dns::answer(&sent, &buf[..n]) {
                    return Some((a, server));
                }
            }
        })
}

/// The name servers the system is configured with, as far as a socket that
/// keeps off the tunnel can reach them. Never one that was not configured.
fn system_name_servers() -> Vec<IpAddr> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let resolv = read("/etc/resolv.conf");
    if cfg!(target_os = "macos") {
        let scutil = SystemRunner.run(&Cmd::new("scutil", &["--dns"]));
        name_servers_in(&[&resolv, &scutil.map(|o| o.stdout).unwrap_or_default()])
    } else {
        let mut all = name_servers_in(&[&resolv]);
        if all.is_empty() {
            all = name_servers_in(&[&read("/run/systemd/resolve/resolv.conf")]);
        }
        all
    }
}

/// The name servers named in `texts`, without local stubs (which would send
/// the question into the tunnel).
fn name_servers_in(texts: &[&str]) -> Vec<IpAddr> {
    let mut all: Vec<IpAddr> = Vec::new();
    for a in texts.iter().flat_map(|t| crate::dns::name_servers(t)) {
        if !all.contains(&a) && !a.is_loopback() && !a.is_unspecified() {
            all.push(a);
        }
    }
    all
}

/// Resolves the lighthouse name when asked and hands the answer to the
/// engine. Holds only a weak reference, and is never joined, so a lookup
/// stuck in the resolver cannot delay shutdown or keep the socket open.
fn resolver_loop(
    rx: Receiver<()>,
    sh: Weak<Shared>,
    host: String,
    tcp_host: Option<String>,
    resolver: Resolver,
    mut remember: Remember,
    v6: bool,
) {
    let mut own = OwnLookup::default();
    for () in rx {
        let mut addr = resolver(&host);
        if let Some(sh) = sh.upgrade() {
            addr = own.look(&sh, &host, addr);
        }
        if let Some(a) = addr.filter(|_| own.anchor.is_none()) {
            remember.update(&host, a);
        }
        // the TCP endpoint, when it is on another host than the lighthouse
        let tcp_addr = tcp_host.as_deref().and_then(|h| resolver(h));
        let addr6 = v6.then(|| resolve6(&host)).flatten();
        let Some(sh) = sh.upgrade() else {
            return;
        };
        // (all of them, for the platform's rules; asked only where those
        // exist)
        let named: BTreeSet<IpAddr> = [Some(host.as_str()), tcp_host.as_deref()]
            .into_iter()
            .flatten()
            .filter(|_| cfg!(target_os = "macos"))
            .flat_map(|h| h.to_socket_addrs().into_iter().flatten())
            .map(|a| a.ip())
            .collect();
        if !sh.stopping() {
            if !named.is_empty() {
                sh.with(|e, _, _| e.lh.named = named);
            }
            if tcp_addr.is_some() {
                sh.with(|e, _, _| e.lh_tcp_resolved(tcp_addr));
            }
            if addr6.is_some() {
                sh.with(|e, _, _| e.lh.addr6 = addr6);
            }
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
        let mut batch = Vec::new();
        let deadline = Instant::now() + debounce;
        let mut next = Some(first);
        loop {
            match next.take() {
                Some(HookEvent::Members(v)) => hooks.on_members_changed(&v),
                Some(HookEvent::Lighthouse(v)) => hooks.on_lighthouse_changed(&v),
                Some(ev) => batch.push(ev),
                None => {}
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(ev) => next = Some(ev),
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
                HookEvent::Members(_) | HookEvent::Lighthouse(_) => {}
                HookEvent::Routes(v) => r = Some(v),
                HookEvent::Exit(v) => x = Some(v),
                HookEvent::Endpoints(v) => e = Some(v),
            }
        }
        // the endpoints first: a route that covers one must not go in for a
        // moment
        if let Some(v) = e.filter(|v| *v != endpoints) {
            hooks.on_endpoints_changed(&v);
            endpoints = v;
        }
        if let Some(v) = r.filter(|v| *v != routes) {
            hooks.on_routes_changed(&v);
            routes = v;
        }
        if let Some(v) = x.filter(|v| *v != exit) {
            hooks.on_exit_changed(v.as_ref());
            exit = v;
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
            secrets,
            device,
            hooks,
            local_ips,
            local_ips6,
            ipv6_inner,
            local_subnets,
            network,
            timing,
            allow_loopback_endpoints: opts_allow_loopback,
            resolver,
            socket: socket_opts,
            bound_socket,
            lighthouse_hint,
            mode,
            wall_ahead,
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
        let now = now_unix();
        cert.verify(&ca_pub, now, crl.as_ref()).map_err(|e| {
            // nothing needs joining: a computer without a clock battery
            // starts before its clock is set
            if let Error::NotYetValid = e {
                return Error::state(format!(
                    "the clock of this computer is behind: it says {}, and this node's \
                     certificate begins {}. Set the clock (or turn on time synchronization); \
                     nothing needs joining again",
                    crate::cert::format_time(now),
                    crate::cert::format_time(cert.not_before),
                ));
            }
            Error::state(format!(
                "this node's certificate is not usable ({e}); re-run `meshd join` and have \
                 the operator approve it again"
            ))
        })?;

        let sock = match bound_socket {
            Some(s) => s,
            None => bind_node_socket(&engine_dir, config.listen_port, socket_opts)?,
        };
        sock.set_read_timeout(Some(timing.tick))?;
        let addr = sock.local_addr()?;
        let port = addr.port();
        let sock6 = bind_udp6(port, socket_opts).filter(|_| config.ipv6);
        if let Some(s) = &sock6 {
            s.set_read_timeout(Some(timing.tick))?;
        }
        let (tx, rx) = channel();
        let drops = Arc::new(Drops::default());
        // A previous secret whose time has passed is not used, and is taken
        // out of the file now (best effort: the node can run from a
        // read-only directory).
        let mut secrets = secrets;
        if secrets.expire(now_unix()) && mode == NodeMode::Normal {
            match config::save_secrets_guarded(&engine_dir, &secrets) {
                Ok(config::Saved::Written) => {}
                Ok(config::Saved::Newer(disk)) => secrets = disk.expired(now_unix()),
                Err(e) => crate::errln!(
                    "meshd: cannot remove the expired previous mesh secret from the file: {e}"
                ),
            }
        }
        let engine = Engine::new(EngineParams {
            cert: &cert,
            key,
            ca_pub,
            config: &config,
            local_ips: &local_ips,
            local_subnets: &local_subnets,
            network,
            crl,
            port,
            timing: timing.clone(),
            allow_loopback: opts_allow_loopback,
            events: Some(tx),
            drops: drops.clone(),
            secrets: secrets.clone(),
            mode,
            cached: read_cache(&engine_dir),
            profiles: std::fs::read_to_string(config::stealth_path(&engine_dir))
                .map(|t| Profiles::parse(&t))
                .unwrap_or_default(),
            now: Instant::now(),
        })?;
        let mut engine = engine;
        engine.policy.prefix6 = (ipv6_inner && config.ipv6).then(|| mesh6_prefix(&ca_pub));
        engine.lh.addr = lighthouse_hint;
        engine.port6 = sock6
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port());
        engine.local_endpoints6 = engine.endpoints6(&local_ips6);
        engine.own6 = local_ips6;
        engine.lh.addr6 = match lighthouse_hint {
            Some(SocketAddr::V6(a)) => Some(a),
            _ => None,
        };
        engine.update_tcp_addr();
        if let Some(a) = engine.tcp_name().and_then(|n| n.parse::<SocketAddr>().ok()) {
            engine.lh_tcp_resolved(Some(a));
        }
        let tcp_name = engine.tcp_name();
        let want_tcp = engine.tcp.is_some();
        let (resolve_tx, resolve_rx) = channel();
        let crl_version = engine.crl.as_ref().map_or(0, |c| c.version);
        let secrets_key = file_key(&secrets::path(&engine_dir));
        let mut engine = engine;
        engine.web_proven = engine
            .web
            .as_ref()
            .is_some_and(|w| Some(w.authority()) == config::https_worked(&engine_dir));
        let web_disk = (
            file_key(&config::config_path(&engine_dir)),
            engine.web.as_ref().map(WebAddr::to_string),
        );
        let tcp_timing = timing.tcp_client.clone();
        let fwmark = socket_opts.fwmark;
        let shared = Arc::new_cyclic(|weak: &Weak<Shared>| {
            let tcp = want_tcp
                .then(|| start_tcp_client(weak.clone(), tcp_timing, fwmark, socket_opts.bound))
                .flatten();
            Shared {
                tcp,
                fwmark,
                bound4: AtomicU32::new(socket_opts.bound.v4.unwrap_or(0)),
                bound6: AtomicU32::new(socket_opts.bound.v6.unwrap_or(0)),
                probes: Mutex::new(HashMap::new()),
                me: weak.clone(),
                dir: engine_dir,
                crl_saved: Mutex::new(crl_version),
                peers_unsaved: AtomicBool::new(false),
                secrets_key: Mutex::new(secrets_key),
                web_disk: Mutex::new(web_disk),
                resolve_tx,
                resolving: AtomicBool::new(false),
                state: Mutex::new(engine),
                repair_wake: Condvar::new(),
                sock,
                sock6,
                obfs: {
                    let obfs = Obfs::with_secrets(&secrets);
                    // (a relayed first message comes inside the lighthouse
                    // session, not as a datagram of this layer: it is never
                    // remembered here, and has a limit of its own per peer)
                    obfs.limit_sources(timing.hs1_direct_per_ip);
                    obfs.set_me(Addressee::Node(cert.ip));
                    obfs
                },
                drops,
                device,
                hooks: hooks.clone(),
                stop: AtomicBool::new(false),
                fatal: Mutex::new(None),
                net_error: AtomicBool::new(false),
                lh_send_error: Mutex::new(None),
                dev_read_log: LogLimit::new(Duration::from_secs(5)),
                dev_write_log: LogLimit::new(Duration::from_secs(5)),
                runtime_dir: config.runtime_dir.clone(),
                timing,
                ephemeral: mode == NodeMode::Rekey,
                wall_ahead,
            }
        });
        let spawn = |name: &str, f: Box<dyn FnOnce() + Send>| {
            thread::Builder::new().name(name.into()).spawn(f)
        };
        let mut threads = Vec::new();
        let s = shared.clone();
        threads.push(spawn("meshd-udp", Box::new(move || udp_loop(s, false)))?);
        if shared.sock6.is_some() {
            let s = shared.clone();
            threads.push(spawn("meshd-udp6", Box::new(move || udp_loop(s, true)))?);
        }
        let s = shared.clone();
        threads.push(spawn("meshd-device", Box::new(move || device_loop(s)))?);
        let s = shared.clone();
        threads.push(spawn("meshd-timer", Box::new(move || timer_loop(s)))?);
        if config.repair != RepairMode::Off && mode == NodeMode::Normal {
            let s = shared.clone();
            threads.push(spawn("meshd-repair", Box::new(move || repair_loop(s)))?);
        }
        // not in `threads`: a lookup stuck in the resolver must not hold up
        // shutdown (see `resolver_loop`)
        let weak = Arc::downgrade(&shared);
        let host = config.lighthouse.clone();
        // (only the system's resolver is asked for AAAA records)
        let v6 = resolver.is_none() && shared.sock6.is_some();
        let resolver: Resolver = resolver.unwrap_or_else(|| Arc::new(resolve));
        let remember = Remember {
            dir: shared.dir.clone(),
            last: lighthouse_hint,
            enabled: mode == NodeMode::Normal,
        };
        let resolver_thread = spawn(
            "meshd-resolver",
            Box::new(move || {
                resolver_loop(resolve_rx, weak, host, tcp_name, resolver, remember, v6)
            }),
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
            resolver_thread: Some(resolver_thread),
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
            crate::errln!("meshd: ignoring {}: {e}", path.display());
            None
        }
    }
}

pub struct NodeHandle {
    shared: Arc<Shared>,
    addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
    hook_thread: Option<JoinHandle<()>>,
    /// Never joined (see `resolver_loop`); kept to notice that it died.
    resolver_thread: Option<JoinHandle<()>>,
}

impl NodeHandle {
    /// The computers of the mesh that are known, this one included, by mesh
    /// address and name.
    pub fn names(&self) -> Vec<(IpAddr, String)> {
        lock(&self.shared.state).names()
    }

    /// See [`Hooks::on_members_changed`]: for the start, before the engine has
    /// said anything.
    pub fn members(&self) -> Vec<(Ipv4Addr, String)> {
        lock(&self.shared.state).members()
    }

    /// A snapshot of the node's state.
    pub fn status(&self) -> Status {
        self.shared.status()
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

    /// The IPv6 addresses of our interfaces, reported like those of
    /// [`NodeHandle::set_local`].
    pub fn set_local6(&self, ips: &[Ipv6Addr]) {
        self.shared.with(|e, now, out| e.set_local6(now, ips, out));
    }

    /// Which network the default route is on (its subnet and next hop, see
    /// [`NodeOpts::network`]).
    pub fn set_network(&self, network: &[(Ipv4Addr, u8)]) {
        self.shared
            .with(|e, now, out| e.set_network(now, network.to_vec(), out));
    }

    /// We are an exit node, and the system now carries (or no longer carries)
    /// IPv6 to the internet for the mesh.
    pub fn set_carries6(&self, on: bool) {
        self.shared.with(|e, now, out| e.set_carries6(now, on, out));
    }

    /// [`NodeMode::Rekey`]: the secrets the lighthouse answered with, once it
    /// has (its epoch, its secret, and the join string's secret as the
    /// previous one if the lighthouse still accepts that). `None` until then.
    pub fn rekeyed(&self) -> Option<SecretSet> {
        lock(&self.shared.state).rekeyed.clone()
    }

    /// Is a session to the lighthouse up (it has been heard)?
    pub fn lighthouse_connected(&self) -> bool {
        lock(&self.shared.state).lh.sess.is_some()
    }

    /// How the lighthouse is reached now (UDP or TCP), once it has been
    /// heard.
    pub fn lighthouse_transport(&self) -> Option<Transport> {
        let e = lock(&self.shared.state);
        e.ctl.active().filter(|_| e.lh_usable())
    }

    /// The port of the IPv6 UDP socket, if there is one.
    pub fn local_port6(&self) -> Option<u16> {
        lock(&self.shared.state).port6
    }

    /// The UDP address the node listens on (port is the bound one).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Why the node can no longer work, if it cannot: its packet device
    /// failed for good, or one of its worker threads panicked or ended
    /// (a node with a dead thread would sit there looking alive and do
    /// nothing). The owner should shut down and exit with an error, so that
    /// a service manager starts a fresh one.
    pub fn fatal_error(&self) -> Option<String> {
        let device = self
            .shared
            .fatal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        device.or_else(|| self.worker_failure())
    }

    /// The first worker thread that has ended although the node was not
    /// asked to stop.
    fn worker_failure(&self) -> Option<String> {
        if self.shared.stop.load(Ordering::Relaxed) {
            return None;
        }
        self.threads
            .iter()
            .chain(self.hook_thread.iter())
            .chain(self.resolver_thread.iter())
            .find(|t| t.is_finished())
            .map(|t| {
                format!(
                    "the {} thread ended unexpectedly",
                    t.thread().name().unwrap_or("worker")
                )
            })
    }

    /// Whether a send failed with "network unreachable" (or similar) since
    /// the last call.
    pub fn take_network_error(&self) -> bool {
        self.shared.net_error.swap(false, Ordering::Relaxed)
    }

    /// macOS: bind the sockets to these interfaces (`None`: to no interface
    /// in particular). A no-op elsewhere.
    pub fn bind_interfaces(&self, bound: Bound) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            // the TCP connection (if any) is made again on the new interface
            self.shared
                .bound4
                .store(bound.v4.unwrap_or(0), Ordering::Relaxed);
            self.shared
                .bound6
                .store(bound.v6.unwrap_or(0), Ordering::Relaxed);
            if let Some(c) = &self.shared.tcp {
                c.set_socket_opts(self.shared.fwmark, bound);
            }
            if let Some(s) = &self.shared.sock6 {
                let index = bound.v6.and_then(std::num::NonZeroU32::new);
                if let Err(e) = socket2::SockRef::from(s).bind_device_by_index_v6(index) {
                    crate::errln!("meshd: cannot bind the IPv6 socket to the interface: {e}");
                }
            }
            let index = bound.v4.and_then(std::num::NonZeroU32::new);
            socket2::SockRef::from(&self.shared.sock).bind_device_by_index_v4(index)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = bound;
            Ok(())
        }
    }

    /// Stop all threads and release the socket.
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        // (taking the lock: the thread is asleep or has yet to look)
        drop(lock(&self.shared.state));
        self.shared.repair_wake.notify_all();
        self.shared.device.close();
        let probes = std::mem::take(
            &mut *self
                .shared
                .probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for stop in probes.values() {
            stop.store(true, Ordering::Relaxed);
        }
        if let Some(c) = &self.shared.tcp {
            c.shutdown();
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        if !self.shared.ephemeral {
            let text = {
                let mut e = lock(&self.shared.state);
                (e.mode == NodeMode::Normal)
                    .then(|| e.cache_changed(Instant::now()))
                    .flatten()
            };
            if let Some(text) = text {
                self.shared.save_peers(&text);
            }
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
    //! Deterministic engine tests: no sockets, no threads, time is an argument.
    //! A [`World`] holds a CA; engines are driven by feeding them packets and
    //! reading their [`Out`]; test-controlled "remote" parties and a fake
    //! lighthouse speak the real handshake and session code.

    use super::*;

    #[test]
    fn log_limit_prints_the_first_message_then_counts() {
        let l = LogLimit::new(Duration::from_secs(3600));
        let shown = std::cell::Cell::new(0);
        for _ in 0..5 {
            l.log(|| {
                shown.set(shown.get() + 1);
                "x".into()
            });
        }
        // the message is only built when it is shown
        assert_eq!(shown.get(), 1);
        assert_eq!(l.st.lock().unwrap().1, 4);
        let l = LogLimit::new(Duration::ZERO);
        for _ in 0..3 {
            l.log(|| {
                shown.set(shown.get() + 1);
                "y".into()
            });
        }
        assert_eq!(shown.get(), 4);
    }

    #[test]
    fn an_active_exit_says_when_the_lighthouse_is_out_of_reach() {
        let mut s = Status {
            web: None,
            tcp_used: false,
            web_error: None,
            web_proven: false,
            on_https: false,
            cert: crate::cert::Cert {
                version: 1,
                kind: crate::cert::Kind::Node,
                serial: 2,
                name: "n".into(),
                ip: Ipv4Addr::new(10, 77, 0, 2),
                prefix: 24,
                pubkey: [0; 32],
                exit: false,
                not_before: 0,
                not_after: 0,
                routes: Vec::new(),
                signature: [0; 64],
            },
            name: "n".into(),
            ip: Ipv4Addr::new(10, 77, 0, 2),
            prefix: 24,
            ip6: None,
            relay_only: false,
            lighthouse_addr: None,
            lighthouse_transport: Some(Transport::Udp),
            lighthouse: LighthouseState::Up,
            lighthouse_heard_secs: None,
            stealth: None,
            repair: RepairMode::Auto,
            peers: Vec::new(),
            routes: Vec::new(),
            exit: None,
            exit_silent: false,
            own_lookup: None,
            counters: Default::default(),
            own_astray: None,
            pad_data: PadData::Off,
            pad_source: PadSource::Off,
            secret_epoch: 1,
            secret_previous_until: None,
            updated: 0,
            pid: 1,
            started: 0,
        };
        let line = |s: &Status, l: &str, e| exit_status_line(l.to_owned(), s, e);
        const ON: &str = "exit: ACTIVE (all IPv4 traffic goes through gw)";
        assert_eq!(line(&s, ON, None), ON);
        let l = line(&s, ON, Some("Network is unreachable"));
        assert!(l.starts_with(ON) && l.contains("BUT sends to the lighthouse fail: Network"));
        s.lighthouse_transport = Some(Transport::Tcp);
        assert_eq!(line(&s, ON, Some("x")), ON, "UDP does not matter on TCP");
        s.lighthouse = LighthouseState::Connecting;
        s.lighthouse_transport = None;
        assert!(line(&s, ON, None).contains("BUT the lighthouse is not answering;"));
        assert!(line(&s, ON, Some("x")).contains("not answering, sends to it fail: x"));
        const OFF: &str = "exit: NOT ACTIVE (traffic is going out directly)";
        assert_eq!(line(&s, OFF, Some("x")), OFF);
    }

    #[test]
    fn network_errors_are_recognised() {
        for c in [
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ENETDOWN,
            libc::EADDRNOTAVAIL,
        ] {
            assert!(is_network_error(&io::Error::from_raw_os_error(c)));
        }
        assert!(!is_network_error(&io::Error::from_raw_os_error(
            libc::EPERM
        )));
        assert!(!is_network_error(&io::Error::other("x")));
    }

    #[test]
    fn the_socket_can_be_marked_when_privileged_and_binds_either_way() {
        // unprivileged: SO_MARK is refused with a clear error; no mark: fine
        let s = bind_udp(0, SocketOpts::default()).unwrap();
        assert!(s.local_addr().unwrap().port() != 0);
        #[cfg(target_os = "linux")]
        {
            let r = bind_udp(
                0,
                SocketOpts {
                    fwmark: Some(51900),
                    bound: Bound::default(),
                },
            );
            match r {
                Ok(_) => {} // root
                Err(e) => assert!(e.to_string().contains("SO_MARK"), "{e}"),
            }
        }
    }
    use crate::session::generate_static_keypair;
    use ed25519_dalek::SigningKey;
    use rand::rngs::OsRng;

    // ----- fixtures -----

    pub(super) const LH_ADDR: SocketAddr =
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 1), 51820));

    pub(super) struct World {
        pub(super) ca: SigningKey,
        pub(super) ca_pub: [u8; 32],
        pub(super) t0: Instant,
    }

    impl World {
        pub(super) fn new() -> World {
            let ca = SigningKey::generate(&mut OsRng);
            let ca_pub = ca.verifying_key().to_bytes();
            World {
                ca,
                ca_pub,
                t0: Instant::now(),
            }
        }

        pub(super) fn at(&self, ms: u64) -> Instant {
            self.t0 + Duration::from_millis(ms)
        }

        pub(super) fn party(&self, name: &str, last: u8) -> Party {
            self.party_kind(name, last, Kind::Node, |_| {})
        }

        pub(super) fn party_kind(
            &self,
            name: &str,
            last: u8,
            kind: Kind,
            edit: impl FnOnce(&mut Cert),
        ) -> Party {
            let kp = generate_static_keypair().unwrap();
            let mut cert = Cert {
                version: 1,
                kind,
                serial: u64::from(last),
                name: name.into(),
                ip: Ipv4Addr::new(10, 77, 0, last),
                prefix: 24,
                pubkey: kp.public,
                exit: false,
                not_before: 0,
                not_after: u64::MAX,
                routes: vec![],
                signature: [0; 64],
            };
            edit(&mut cert);
            cert.sign(&self.ca).unwrap();
            Party {
                cert,
                key: kp.private,
            }
        }

        fn crl(&self, version: u64, serials: &[u64], signer: &SigningKey) -> Vec<u8> {
            let mut c = Crl::new(version, serials.to_vec());
            c.sign(signer).unwrap();
            c.encode().unwrap()
        }

        pub(super) fn anchor(&self) -> TrustAnchor<'_> {
            TrustAnchor {
                ca_pub: &self.ca_pub,
                crl: None,
                now: now_unix(),
            }
        }
    }

    pub(super) struct Party {
        pub(super) cert: Cert,
        pub(super) key: [u8; 32],
    }

    impl Party {
        pub(super) fn ip(&self) -> Ipv4Addr {
            self.cert.ip
        }
    }

    pub(super) struct Fixture {
        pub(super) e: Engine,
        pub(super) events: Receiver<HookEvent>,
    }

    pub(super) fn engine_with(
        w: &World,
        me: &Party,
        edit_cfg: impl FnOnce(&mut Config),
        edit_timing: impl FnOnce(&mut Timing),
    ) -> Fixture {
        engine_cached(w, me, String::new(), edit_cfg, edit_timing)
    }

    /// [`engine_with`], started with `cached` in `peers.cache`.
    fn engine_cached(
        w: &World,
        me: &Party,
        cached: String,
        edit_cfg: impl FnOnce(&mut Config),
        edit_timing: impl FnOnce(&mut Timing),
    ) -> Fixture {
        let mut cfg = Config::new("lighthouse.example:51820", &w.ca_pub);
        edit_cfg(&mut cfg);
        // no jitter unless a test asks for it: the engine tests pin timers
        let mut timing = Timing {
            jitter: 0.0,
            ..Timing::default()
        };
        edit_timing(&mut timing);
        let (tx, events) = channel();
        let e = Engine::new(EngineParams {
            cert: &me.cert,
            key: me.key,
            ca_pub: w.ca_pub,
            config: &cfg,
            local_ips: &[],
            local_subnets: &[],
            network: None,
            crl: None,
            port: 4000,
            timing,
            allow_loopback: false,
            events: Some(tx),
            drops: Arc::default(),
            secrets: SecretSet::initial([7u8; 32]),
            mode: NodeMode::Normal,
            profiles: Profiles::default(),
            cached,
            now: w.t0,
        })
        .unwrap();
        Fixture { e, events }
    }

    fn engine(w: &World, me: &Party) -> Fixture {
        engine_with(w, me, |_| {}, |_| {})
    }

    /// Feed one packet that arrived on `path`; do the queued handshake math
    /// inline; return what the engine wants to send.
    pub(super) fn feed(e: &mut Engine, now: Instant, path: NetPath, pkt: &[u8]) -> Out {
        let mut out = Out::default();
        e.on_wire(now, path, pkt, &mut out);
        e.run_jobs(now, &mut out);
        e.finish(now);
        out
    }

    pub(super) fn tick(e: &mut Engine, now: Instant) -> Out {
        let mut out = Out::default();
        e.tick(now, &mut out);
        e.run_jobs(now, &mut out);
        e.finish(now);
        out
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// An address as the wire messages hold it.
    fn sa4(s: &str) -> SocketAddrV4 {
        s.parse().unwrap()
    }

    fn direct(s: &str) -> NetPath {
        NetPath::Direct(sa(s))
    }

    /// The lighthouse, played by the test: a real responder session with the
    /// engine, able to seal anything to it and to read what it sends.
    pub(super) struct FakeLh {
        pub(super) sess: Session,
        pub(super) remote_idx: u32,
        pub(super) local_idx: u32,
    }

    impl FakeLh {
        /// The engine's HS1 to the lighthouse, answered and completed.
        pub(super) fn connect(w: &World, e: &mut Engine, now: Instant) -> FakeLh {
            let mut out = Out::default();
            e.lh_resolved(now, Some(LH_ADDR), &mut out);
            let mut f = FakeLh::answer(w, e, now, &out, 7777);
            // the first packet from the lighthouse confirms the session
            let ping = f.seal(&Message::Ping(7));
            feed(e, now, NetPath::Direct(LH_ADDR), &ping);
            assert!(e.lh_usable(), "lighthouse session is up");
            f
        }

        /// The HS1 in `out` answered and the handshake completed; nothing
        /// has been sent on the session yet.
        pub(super) fn answer(
            w: &World,
            e: &mut Engine,
            now: Instant,
            out: &Out,
            resp_idx: u32,
        ) -> FakeLh {
            let lh = w.party_kind("lh", 1, Kind::Lighthouse, |_| {});
            let (init_idx, msg1) = out
                .udp
                .iter()
                .find_map(|(to, w, _)| match Packet::decode(w) {
                    Ok(Packet::Hs1 { init_idx, msg }) if *to == LH_ADDR => Some((init_idx, msg)),
                    _ => None,
                })
                .expect("HS1 to the lighthouse");
            let mut r = Responder::new(&lh.key, lh.cert.encode().unwrap()).unwrap();
            r.read_msg1(&msg1).unwrap();
            let m2 = r.write_msg2().unwrap();
            let hs2 = Packet::Hs2 {
                resp_idx,
                init_idx,
                msg: m2,
            }
            .encode()
            .unwrap();
            let out = feed(e, now, NetPath::Direct(LH_ADDR), &hs2);
            let msg3 = out
                .udp
                .iter()
                .find_map(|(_, w, _)| match Packet::decode(w) {
                    Ok(Packet::Hs3 { msg, .. }) => Some(msg),
                    _ => None,
                })
                .expect("HS3 to the lighthouse");
            let (sess, _) = r
                .read_msg3(&msg3, &w.anchor(), |_| Ok(()))
                .map_err(ReadFailure::into_error)
                .unwrap();
            FakeLh {
                sess,
                remote_idx: init_idx,
                local_idx: resp_idx,
            }
        }

        pub(super) fn seal(&mut self, m: &Message) -> Vec<u8> {
            let (counter, ciphertext) = self.sess.seal(&m.encode().unwrap()).unwrap();
            Packet::Data {
                receiver_idx: self.remote_idx,
                counter,
                ciphertext,
            }
            .encode()
            .unwrap()
        }

        /// `inner` delivered to the engine as if `from` had sent it through
        /// the lighthouse.
        pub(super) fn relay_to_engine(&mut self, from: Ipv4Addr, inner: Vec<u8>) -> Vec<u8> {
            self.seal(&Message::Relay {
                ip: from,
                inner,
                pad: 0,
            })
        }

        /// What the engine addressed to the lighthouse.
        pub(super) fn read(&mut self, out: &Out) -> Vec<Message> {
            let mut v = Vec::new();
            for (to, w, _) in &out.udp {
                if *to != LH_ADDR {
                    continue;
                }
                if let Ok(Packet::Data {
                    receiver_idx,
                    counter,
                    ciphertext,
                }) = Packet::decode(w)
                {
                    assert_eq!(receiver_idx, self.local_idx);
                    if let Ok(plain) = self.sess.open(counter, &ciphertext) {
                        v.push(Message::decode(&plain).unwrap());
                    }
                }
            }
            v
        }
    }

    /// Everything an engine sent, with relayed packets unwrapped.
    #[derive(Debug)]
    pub(super) enum Sent {
        Direct(SocketAddr, Packet),
        Relayed(Ipv4Addr, Packet),
    }

    pub(super) fn sent(out: &Out, lh: Option<&mut FakeLh>) -> Vec<Sent> {
        let mut v = Vec::new();
        let mut lh = lh;
        for (to, wire, kind) in &out.udp {
            if *to == LH_ADDR {
                if let Some(lh) = lh.as_deref_mut() {
                    let one = Out {
                        udp: vec![(*to, wire.clone(), *kind)],
                        ..Out::default()
                    };
                    for m in lh.read(&one) {
                        if let Message::Relay { ip, inner, .. } = m {
                            v.push(Sent::Relayed(ip, Packet::decode(&inner).unwrap()));
                        }
                    }
                    continue;
                }
            }
            if let Ok(p) = Packet::decode(wire) {
                v.push(Sent::Direct(*to, p));
            }
        }
        v
    }

    pub(super) fn hs2_of(s: &[Sent]) -> Option<(u32, u32, Vec<u8>)> {
        s.iter().find_map(|x| match x {
            Sent::Direct(
                _,
                Packet::Hs2 {
                    resp_idx,
                    init_idx,
                    msg,
                },
            )
            | Sent::Relayed(
                _,
                Packet::Hs2 {
                    resp_idx,
                    init_idx,
                    msg,
                },
            ) => Some((*resp_idx, *init_idx, msg.clone())),
            _ => None,
        })
    }

    /// A test-controlled peer that initiates a handshake towards an engine.
    pub(super) struct Remote {
        pub(super) party: Party,
        pub(super) init: Option<Initiator>,
        pub(super) idx: u32,
    }

    pub(super) struct RemoteSess {
        pub(super) s: Session,
        pub(super) local_idx: u32,
        pub(super) remote_idx: u32,
    }

    impl RemoteSess {
        pub(super) fn seal(&mut self, m: &Message) -> Vec<u8> {
            let (counter, ciphertext) = self.s.seal(&m.encode().unwrap()).unwrap();
            Packet::Data {
                receiver_idx: self.remote_idx,
                counter,
                ciphertext,
            }
            .encode()
            .unwrap()
        }

        pub(super) fn open(&mut self, wire: &[u8]) -> Option<Message> {
            match Packet::decode(wire).ok()? {
                Packet::Data {
                    receiver_idx,
                    counter,
                    ciphertext,
                } if receiver_idx == self.local_idx => {
                    let plain = self.s.open(counter, &ciphertext).ok()?;
                    Message::decode(&plain).ok()
                }
                _ => None,
            }
        }
    }

    impl Remote {
        pub(super) fn new(party: Party, idx: u32) -> Remote {
            Remote {
                party,
                init: None,
                idx,
            }
        }

        pub(super) fn hs1(&mut self) -> Vec<u8> {
            let mut i = Initiator::new(&self.party.key, self.party.cert.encode().unwrap()).unwrap();
            let msg = i.write_msg1().unwrap();
            self.init = Some(i);
            Packet::Hs1 {
                init_idx: self.idx,
                msg,
            }
            .encode()
            .unwrap()
        }

        /// Process the engine's HS2; returns the HS3 packet and the session.
        pub(super) fn hs3(&mut self, w: &World, hs2: (u32, u32, Vec<u8>)) -> (Vec<u8>, RemoteSess) {
            let (resp_idx, init_idx, msg) = hs2;
            assert_eq!(init_idx, self.idx);
            let acc = self
                .init
                .take()
                .unwrap()
                .read_msg2(&msg, &w.anchor(), |_| Ok(()))
                .map_err(ReadFailure::into_error)
                .unwrap();
            let (m3, s, _) = acc.write_msg3().unwrap();
            (
                Packet::Hs3 { resp_idx, msg: m3 }.encode().unwrap(),
                RemoteSess {
                    s,
                    local_idx: self.idx,
                    remote_idx: resp_idx,
                },
            )
        }
    }

    /// A peer x with a session to the node, over the relay.
    pub(super) fn with_peer(n: &mut Net, now: Instant) -> (Remote, RemoteSess) {
        let cert = n.x.cert.encode().unwrap();
        n.f.e.on_peer_msg(now, vec![], &cert);
        let party = Party {
            cert: n.x.cert.clone(),
            key: n.x.key,
        };
        let mut x = Remote::new(party, 555);
        let w = n.lh.relay_to_engine(n.x.ip(), x.hs1());
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        let hs2 = hs2_of(&sent(&out, Some(&mut n.lh))).expect("HS2");
        let (hs3, sess) = x.hs3(&n.w, hs2);
        let w = n.lh.relay_to_engine(n.x.ip(), hs3);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        (x, sess)
    }

    // ----- a message of a newer release, first on a session -----

    /// A message of a type this program does not know, sealed for the engine.
    fn unknown(sess: &mut Session, receiver_idx: u32) -> Vec<u8> {
        let (counter, ciphertext) = sess.seal(&[200, 1, 2, 3]).unwrap();
        Packet::Data {
            receiver_idx,
            counter,
            ciphertext,
        }
        .encode()
        .unwrap()
    }

    /// What the engine sent to `x` through the relay.
    fn relayed(n: &mut Net, out: &Out) -> Vec<Vec<u8>> {
        let ip = n.x.cert.ip;
        sent(out, Some(&mut n.lh))
            .into_iter()
            .filter_map(|s| match s {
                Sent::Relayed(to, p) if to == ip => Some(p.encode().unwrap()),
                _ => None,
            })
            .collect()
    }

    /// `x` answers the HS1 in `out`; its session with `engine`, on which
    /// nothing has been sent.
    fn x_answers(n: &mut Net, now: Instant, out: &Out, idx: u32) -> RemoteSess {
        let mut x = Answerer::new(clone_party(&n.x), idx);
        let hs2 = x.hs2(&relayed(n, out)[0]);
        let w = n.lh.relay_to_engine(n.x.cert.ip, hs2);
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        let hs3 = relayed(n, &out).remove(0);
        x.accept(&n.w, &hs3)
    }

    #[test]
    fn a_session_is_taken_into_use_whatever_arrives_on_it_first() {
        let mut n = net();
        n.f.e.timing.rekey_after = Duration::from_secs(5);
        let x = n.x.cert.ip;
        let cert = n.x.cert.encode().unwrap();
        let start = n.w.at(100);
        n.f.e.on_peer_msg(start, vec![], &cert);
        let pkt = ip_packet(n.f.e.policy.ip, x);
        let mut out = Out::default();
        n.f.e.on_device_packet(start, &pkt, &mut out);
        let mut xs = x_answers(&mut n, start, &out, 900);
        assert_eq!(n.f.e.peers[&x].queue.len(), 1);
        // the PING that x sent first is lost
        let late = unknown(&mut xs.s, xs.remote_idx);
        let late = n.lh.relay_to_engine(x, late);
        let out = feed(&mut n.f.e, start, NetPath::Direct(LH_ADDR), &late);
        let want = Some(Message::Ip(pkt.clone()));
        assert!(relayed(&mut n, &out).iter().any(|w| xs.open(w) == want));

        // the same at a renewal: the new session is the one in use
        let later = n.w.at(9000);
        let ping = xs.seal(&Message::Ping(1));
        let ping = n.lh.relay_to_engine(x, ping);
        feed(&mut n.f.e, later, NetPath::Direct(LH_ADDR), &ping);
        let out = tick(&mut n.f.e, later);
        let mut ys = x_answers(&mut n, later, &out, 901);
        let late = unknown(&mut ys.s, ys.remote_idx);
        let late = n.lh.relay_to_engine(x, late);
        feed(&mut n.f.e, later, NetPath::Direct(LH_ADDR), &late);
        assert_eq!(n.f.e.best_session(x), Some(ys.remote_idx));
    }

    #[test]
    fn a_new_lighthouse_session_is_taken_whatever_arrives_on_it_first() {
        let mut n = net();
        n.f.e.timing.rekey_after = Duration::from_secs(5);
        let now = n.w.at(9000);
        let out = tick(&mut n.f.e, now);
        let mut new = FakeLh::answer(&n.w, &mut n.f.e, now, &out, 7778);
        let old = n.f.e.lh.sess;
        let late = unknown(&mut new.sess, new.remote_idx);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &late);
        assert_ne!(n.f.e.lh.sess, old);
    }

    // ----- certificates that end -----

    /// [`net_with`], where `x`'s certificate is as `edit` leaves it and ends
    /// in a while.
    fn net_ending(edit_cfg: impl FnOnce(&mut Config), edit: impl FnOnce(&mut Cert)) -> Net {
        let mut n = net_with(edit_cfg, |_| {});
        n.x.cert.not_after = now_unix() + 1000;
        edit(&mut n.x.cert);
        n.x.cert.sign(&n.w.ca).unwrap();
        n
    }

    /// The end of `x`'s certificate, with the clock just past it.
    fn past(n: &Net) -> u64 {
        n.x.cert.not_after + 1
    }

    fn certificates(n: &mut Net, unix: u64, now: Instant) {
        n.f.e.tick_certificates(unix, now);
        n.f.e.finish(now);
    }

    #[test]
    fn a_session_ends_with_the_certificate_and_a_right_clock_brings_the_peer_back() {
        let route = (Ipv4Addr::new(192, 168, 7, 0), 24);
        let mut n = net_ending(|_| {}, |c| c.routes = vec![route]);
        let now = n.w.at(100);
        with_peer(&mut n, now);
        n.f.e.finish(now);
        assert_eq!(n.f.e.table.routes.len(), 1);
        certificates(&mut n, now_unix(), now);
        assert_eq!(n.f.e.peers[&n.x.ip()].sessions.len(), 1);

        let end = past(&n);
        certificates(&mut n, end, now);
        let p = &n.f.e.peers[&n.x.ip()];
        assert!(p.sessions.is_empty() && p.direct.is_none() && p.queue.is_empty());
        assert!(n.f.e.table.routes.is_empty());

        // (the clock was wrong for a while)
        certificates(&mut n, now_unix(), now);
        assert_eq!(n.f.e.table.routes.len(), 1);
    }

    #[test]
    fn a_certificate_renewed_in_time_cuts_nothing() {
        let mut n = net_ending(|_| {}, |_| {});
        let now = n.w.at(100);
        with_peer(&mut n, now);
        let old_end = n.x.cert.not_after;
        n.x.cert.serial += 100;
        n.x.cert.not_after = old_end + 1000;
        n.x.cert.sign(&n.w.ca).unwrap();
        let renewed = n.x.cert.encode().unwrap();
        n.f.e.on_peer_msg(now, vec![], &renewed);
        certificates(&mut n, old_end + 1, now);
        assert_eq!(n.f.e.peers[&n.x.ip()].sessions.len(), 1);
    }

    #[test]
    fn the_exit_node_in_use_stays_when_its_certificate_ends() {
        let mut n = net_ending(|c| c.exit_node = Some("x".into()), |c| c.exit = true);
        let now = n.w.at(100);
        with_peer(&mut n, now);
        n.f.e.finish(now);
        assert!(n.f.e.table.exit.is_some());
        let end = past(&n);
        certificates(&mut n, end, now);
        assert!(n.f.e.peers[&n.x.ip()].sessions.is_empty());
        assert_eq!(n.f.e.table.exit.as_ref().map(|e| e.ip), Some(n.x.ip()));
    }

    #[test]
    fn the_lighthouse_session_ends_with_its_certificate() {
        let mut n = net();
        let now = n.w.at(100);
        // (noted at the handshake)
        assert_eq!(n.f.e.lh.ends, Some(u64::MAX));
        let end = now_unix() + 1000;
        n.f.e.lh.ends = Some(end);
        certificates(&mut n, end, now);
        assert!(n.f.e.lh_usable());
        certificates(&mut n, end + 1, now);
        assert!(!n.f.e.lh_usable() && n.f.e.lh.sess.is_none());
    }

    #[test]
    fn the_status_of_a_computer_says_that_its_certificate_has_ended() {
        let n = net();
        let mut status = n.f.e.status(n.w.at(100));
        assert!(!status.render().contains("cut off"));
        status.cert.not_after = status.updated - 1;
        assert!(status
            .render()
            .contains("cut off: this computer's certificate has ended"));
    }

    // ----- CRL -----

    #[test]
    fn a_crl_must_be_signed_by_the_ca_and_newer_than_the_one_held() {
        let w = World::new();
        let me = w.party("e", 2);
        let p = w.party("p", 3);
        let mut f = engine(&w, &me);
        let e = &mut f.e;
        let now = w.at(0);
        e.on_peer_msg(
            now,
            vec![sa4("198.51.100.3:4000")],
            &p.cert.encode().unwrap(),
        );
        assert!(e.peers.contains_key(&p.ip()));
        let mallory = SigningKey::generate(&mut OsRng);
        let crl = |e: &mut Engine, bytes: Vec<u8>| {
            let mut out = Out::default();
            e.on_crl(&bytes, &mut out);
            e.finish(now);
            out.persist_crl
        };

        // unsigned (all-zero signature) and signed by someone else: ignored,
        // although they would revoke the peer
        let mut unsigned = Crl::new(9, vec![p.cert.serial]);
        unsigned.signature = [0; 64];
        assert!(crl(e, unsigned.encode().unwrap()).is_none());
        assert!(crl(e, w.crl(9, &[p.cert.serial], &mallory)).is_none());
        assert!(crl(e, vec![1, 2, 3]).is_none(), "garbage");
        assert!(e.crl.is_none());
        assert!(e.peers.contains_key(&p.ip()), "nobody was evicted");

        // a genuine list that revokes nobody we know: accepted and saved
        let v5 = w.crl(5, &[42], &w.ca);
        assert_eq!(crl(e, v5.clone()), Some((5, v5)));
        assert_eq!(e.crl.as_ref().unwrap().version, 5);

        // rollback: an older, or equal, genuine list is refused
        assert!(crl(e, w.crl(4, &[p.cert.serial], &w.ca)).is_none());
        assert!(crl(e, w.crl(5, &[p.cert.serial], &w.ca)).is_none());
        assert_eq!(e.crl.as_ref().unwrap().version, 5);
        assert!(e.peers.contains_key(&p.ip()));

        // a newer one is taken and evicts the revoked peer
        let v6 = w.crl(6, &[42, p.cert.serial], &w.ca);
        assert_eq!(crl(e, v6.clone()), Some((6, v6)));
        assert!(!e.peers.contains_key(&p.ip()));
        // and the new list is used for what follows: the revoked certificate
        // is not introduced again
        e.on_peer_msg(now, vec![], &p.cert.encode().unwrap());
        assert!(!e.peers.contains_key(&p.ip()));
    }

    #[test]
    fn the_engine_does_not_touch_the_disk_for_a_crl() {
        // `Engine` has no directory at all: the bytes to save come back in
        // `Out` and the caller writes them once the lock is released.
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let mut out = Out::default();
        let bytes = w.crl(3, &[], &w.ca);
        f.e.on_crl(&bytes, &mut out);
        assert_eq!(out.persist_crl, Some((3, bytes)));
    }

    // ----- handshake: identity binding of relayed packets -----

    /// A node with a lighthouse session and peers X, Y and Z known.
    pub(super) struct Net {
        pub(super) w: World,
        pub(super) f: Fixture,
        pub(super) lh: FakeLh,
        pub(super) x: Party,
        pub(super) y: Party,
        pub(super) z: Party,
    }

    pub(super) fn net_with(
        edit_cfg: impl FnOnce(&mut Config),
        edit_timing: impl FnOnce(&mut Timing),
    ) -> Net {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine_with(&w, &me, edit_cfg, edit_timing);
        let lh = FakeLh::connect(&w, &mut f.e, w.at(0));
        let (x, y, z) = (w.party("x", 3), w.party("y", 4), w.party("z", 5));
        Net { w, f, lh, x, y, z }
    }

    pub(super) fn net() -> Net {
        net_with(|_| {}, |_| {})
    }

    #[test]
    fn a_register_is_followed_by_one_over_ipv6() {
        let lh6 = "[2001:db8::1]:51820".parse().unwrap();
        for (ipv6, known) in [(false, true), (true, true), (true, false)] {
            let mut n = net();
            n.f.e.port6 = ipv6.then_some(4000);
            n.f.e.lh.addr6 = known.then_some(lh6);
            n.f.e.lh.next_register = None;
            let out = tick(&mut n.f.e, n.w.at(100));
            let to: Vec<SocketAddr> = out.udp.iter().map(|(to, ..)| *to).collect();
            assert!(to.contains(&LH_ADDR), "{to:?}");
            // to the IPv6 address if there is one, else the usual way
            let six = SocketAddr::V6(lh6);
            assert_eq!(to.contains(&six), ipv6 && known, "{to:?}");
            assert_eq!(out.udp.len(), if ipv6 { 2 } else { 1 }, "{to:?}");
        }
    }

    #[test]
    fn each_family_of_a_peers_list_is_replaced_by_itself() {
        let mut n = net();
        let now = n.w.at(10);
        let (x_ip, cert) = (n.x.ip(), n.x.cert.encode().unwrap());
        let six = |s: &str| -> SocketAddrV6 { s.parse().unwrap() };
        let (one, two) = (six("[2001:db8::7]:1"), six("[2001:db8::8]:1"));
        let listed = |e: &Engine| e.peers[&x_ip].endpoints.clone();
        let (v4, v6) = (sa(X_ADDR), SocketAddr::V6(one));
        n.f.e.on_peer_msg(now, vec![sa4(X_ADDR)], &cert);
        // without an IPv6 socket there is nothing to try them from
        n.f.e.on_peer6_msg(now, x_ip, vec![one]);
        assert_eq!(listed(&n.f.e), [v4]);
        n.f.e.port6 = Some(4000);
        n.f.e.on_peer6_msg(now, x_ip, vec![one, six("[fe80::1]:1")]);
        assert_eq!(listed(&n.f.e), [v4, v6]);
        // proven over IPv6: a PEER, which holds IPv4 only, does not drop it
        let until = now + Duration::from_secs(60);
        n.f.e.peers.get_mut(&x_ip).unwrap().direct = Some((v6, until));
        n.f.e
            .on_peer_msg(now, vec![sa4("198.51.100.77:4000")], &cert);
        assert_eq!(listed(&n.f.e), [sa("198.51.100.77:4000"), v6]);
        assert_eq!(n.f.e.direct_endpoint(x_ip, now), Some(v6));
        // a PEER6 without it does
        n.f.e.on_peer6_msg(now, x_ip, vec![two]);
        assert_eq!(n.f.e.direct_endpoint(x_ip, now), None);
    }

    #[test]
    fn the_lighthouse_is_reached_over_ipv6_only_if_ipv4_cannot() {
        let a: SocketAddrV4 = sa4("203.0.113.1:51820");
        let b: SocketAddrV6 = "[2001:db8::1]:51820".parse().unwrap();
        let (four, six) = (SocketAddr::V4(a), SocketAddr::V6(b));
        assert_eq!(pick(Some(a), Some(b), |_| true), Some(four));
        assert_eq!(pick(Some(a), Some(b), |_| false), Some(four));
        assert_eq!(pick(Some(a), Some(b), |to| to == six), Some(six));
        assert_eq!(pick(None, Some(b), |_| false), Some(six));
        assert_eq!(pick(Some(a), None, |_| false), Some(four));
        assert_eq!(pick(None, None, |_| true), None);
        assert_eq!(resolve("[2001:db8::1]:51820"), Some(six));
    }

    #[test]
    fn a_secret_from_the_lighthouse_session_is_adopted_only_when_newer() {
        use crate::wire::SecretBytes;
        let mut n = net();
        let now = n.w.at(10);
        let far = now_unix() + 3600;
        let secret = |epoch: u32, byte: u8, until: u64| Message::Secret {
            epoch,
            current: SecretBytes([byte; 32]),
            previous_not_after: until,
        };
        let adopted = |n: &mut Net, m: &Message| {
            let w = n.lh.seal(m);
            feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w)
                .secrets
                .map(|(s, persist)| (s.epoch(), persist))
        };
        assert_eq!(n.f.e.secrets.epoch(), 1);
        // not newer: the same epoch, or an older one, changes nothing
        assert_eq!(adopted(&mut n, &secret(1, 9, far)), None);
        assert_eq!(n.f.e.secrets.epoch(), 1);
        // newer: adopted, persisted, the former secret is kept as previous
        assert_eq!(adopted(&mut n, &secret(2, 9, far)), Some((2, true)));
        assert_eq!(n.f.e.secrets.current(), &[9u8; 32]);
        assert!(n.f.e.secrets.previous().is_some());
        // a rollback or a replay of the same message is ignored
        assert_eq!(adopted(&mut n, &secret(1, 5, far)), None);
        assert_eq!(adopted(&mut n, &secret(2, 9, far)), None);
        assert_eq!(adopted(&mut n, &secret(2, 5, far)), None);
        assert_eq!(n.f.e.secrets.epoch(), 2);
        assert_eq!(n.f.e.secrets.current(), &[9u8; 32]);
        assert_eq!(n.f.e.ctr.secrets_adopted, 1);
        assert_eq!(n.f.e.ctr.secrets_ignored, 4);
        // the node's own REGISTER now names the new epoch
        let out = tick(&mut n.f.e, n.w.at(20));
        let regs: Vec<_> =
            n.lh.read(&out)
                .into_iter()
                .filter_map(|m| match m {
                    Message::Register { epoch, .. } => Some(epoch),
                    _ => None,
                })
                .collect();
        assert!(regs.iter().all(|e| *e == 2), "{regs:?}");
        // a secret from the file of `meshd rekey` is taken only if newer
        let mut out = Out::default();
        n.f.e
            .on_secrets_file(SecretSet::initial([4u8; 32]), &mut out);
        assert!(out.secrets.is_none());
        n.f.e
            .on_secrets_file(SecretSet::from_parts(5, [4u8; 32], None).unwrap(), &mut out);
        assert_eq!(
            out.secrets.as_ref().map(|(s, p)| (s.epoch(), *p)),
            Some((5, false))
        );
    }

    #[test]
    fn a_web_address_is_taken_only_if_it_is_one() {
        let mut n = net();
        let now = n.w.at(10);
        let good = format!("example.org/{}", "A".repeat(22));
        let told = |n: &mut Net, address: &str| {
            let w = n.lh.seal(&Message::Web(address.into()));
            let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
            // (one that has to be saved is acknowledged after that)
            let acked =
                out.web_ack.is_some() || n.lh.read(&out).contains(&Message::WebAck(address.into()));
            (out.persist_web.map(|w| w.map(|w| w.to_string())), acked)
        };
        assert_eq!(told(&mut n, &good), (Some(Some(good.clone())), true));
        // said again: acknowledged, nothing to write
        assert_eq!(told(&mut n, &good), (None, true));
        for bad in [
            "example.org",
            "example.org/short",
            "a b/AAAAAAAAAAAAAAAAAAAAAA",
            "http://example.org/AAAAAAAAAAAAAAAAAAAAAA",
            "example.org/AAAAAAAAAAAAAAAAAAAAAA\nexit_node = \"x\"",
        ] {
            assert_eq!(told(&mut n, bad), (None, false), "{bad:?}");
            assert_eq!(n.f.e.web.as_ref().unwrap().to_string(), good);
        }
        // empty: the lighthouse turned it off
        assert_eq!(told(&mut n, ""), (Some(None), true));
        assert_eq!(n.f.e.web, None);
    }

    #[test]
    fn a_relayed_hs3_must_carry_the_certificate_of_the_peer_it_is_relayed_from() {
        let mut n = net();
        let now = n.w.at(10);
        let x_ip = n.x.ip();
        // (the lighthouse handshake counts as one completed already)
        let base = n.f.e.ctr.handshakes_completed;

        // 1. HS1 and HS3 both relayed from X with X's certificate: accepted,
        //    and the confirming PING goes back through the relay to X
        let mut rx = Remote::new(
            Party {
                cert: n.x.cert.clone(),
                key: n.x.key,
            },
            100,
        );
        let hs1 = rx.hs1();
        let wire = n.lh.relay_to_engine(x_ip, hs1);
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        let s = sent(&out, Some(&mut n.lh));
        let (hs3, mut rs) = rx.hs3(&n.w, hs2_of(&s).expect("HS2 back to X"));
        assert!(matches!(&s[0], Sent::Relayed(ip, Packet::Hs2 { .. }) if *ip == x_ip));
        let wire = n.lh.relay_to_engine(x_ip, hs3);
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_completed, base + 1);
        let s = sent(&out, Some(&mut n.lh));
        let ping = s
            .iter()
            .find_map(|x| match x {
                Sent::Relayed(ip, Packet::Data { .. }) => Some(*ip),
                _ => None,
            })
            .expect("a PING through the relay");
        assert_eq!(ping, x_ip);
        let _ = rs.seal(&Message::Ping(7));

        // 2. HS1 relayed from Y, HS3 relayed from Y but built with Z's
        //    certificate and key: refused, nothing is created for Z
        let mut rz = Remote::new(
            Party {
                cert: n.z.cert.clone(),
                key: n.z.key,
            },
            200,
        );
        let wire = n.lh.relay_to_engine(n.y.ip(), rz.hs1());
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        let (hs3, _) = rz.hs3(&n.w, hs2_of(&sent(&out, Some(&mut n.lh))).unwrap());
        let wire = n.lh.relay_to_engine(n.y.ip(), hs3);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_rejected, 1);
        assert_eq!(n.f.e.ctr.handshakes_completed, base + 1);
        assert!(!n.f.e.peers.contains_key(&n.z.ip()));
        assert!(!n.f.e.peers.contains_key(&n.y.ip()));

        // 3. HS1 arrived *directly*, HS3 relayed from Y with Z's
        //    certificate: refused as well (the HS3 path counts too)
        let mut rz = Remote::new(
            Party {
                cert: n.z.cert.clone(),
                key: n.z.key,
            },
            300,
        );
        let z_addr = "198.51.100.5:4000";
        let out = feed(&mut n.f.e, now, direct(z_addr), &rz.hs1());
        let (hs3, _) = rz.hs3(&n.w, hs2_of(&sent(&out, None)).unwrap());
        let wire = n.lh.relay_to_engine(n.y.ip(), hs3);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_rejected, 2);
        assert!(!n.f.e.peers.contains_key(&n.z.ip()));

        // 4. HS1 direct from Z, HS3 relayed from Z with Z's certificate:
        //    accepted, and the confirming PING goes to where the HS1 came
        //    from, not through the relay the HS3 happened to use
        let mut rz = Remote::new(
            Party {
                cert: n.z.cert.clone(),
                key: n.z.key,
            },
            400,
        );
        let out = feed(&mut n.f.e, now, direct(z_addr), &rz.hs1());
        let (hs3, _) = rz.hs3(&n.w, hs2_of(&sent(&out, None)).unwrap());
        let wire = n.lh.relay_to_engine(n.z.ip(), hs3);
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_completed, base + 2);
        let s = sent(&out, Some(&mut n.lh));
        assert!(
            s.iter()
                .any(|x| matches!(x, Sent::Direct(a, Packet::Data { .. }) if *a == sa(z_addr))),
            "PING on the HS1 path: {s:?}"
        );
        assert!(!s.iter().any(|x| matches!(x, Sent::Relayed(..))));
    }

    // ----- helpers for the tests below -----

    /// A valid HS1 from a throwaway key (answering it costs the engine its
    /// handshake math).
    fn fresh_hs1(idx: u32) -> Vec<u8> {
        let kp = generate_static_keypair().unwrap();
        let mut i = Initiator::new(&kp.private, vec![0; 4]).unwrap();
        Packet::Hs1 {
            init_idx: idx,
            msg: i.write_msg1().unwrap(),
        }
        .encode()
        .unwrap()
    }

    /// A packet from `src` to `dst` that passes `parse_ipv4`.
    pub(super) fn ip_packet(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p
    }

    /// A test-controlled peer that answers the engine's handshake.
    pub(super) struct Answerer {
        pub(super) party: Party,
        pub(super) resp: Option<Responder>,
        pub(super) resp_idx: u32,
        pub(super) init_idx: u32,
    }

    impl Answerer {
        pub(super) fn new(party: Party, resp_idx: u32) -> Answerer {
            Answerer {
                party,
                resp: None,
                resp_idx,
                init_idx: 0,
            }
        }

        /// The HS2 wire packet for an HS1 wire packet.
        pub(super) fn hs2(&mut self, hs1: &[u8]) -> Vec<u8> {
            let Ok(Packet::Hs1 { init_idx, msg }) = Packet::decode(hs1) else {
                panic!("not an HS1");
            };
            let mut r = Responder::new(&self.party.key, self.party.cert.encode().unwrap()).unwrap();
            r.read_msg1(&msg).unwrap();
            let m2 = r.write_msg2().unwrap();
            self.resp = Some(r);
            self.init_idx = init_idx;
            Packet::Hs2 {
                resp_idx: self.resp_idx,
                init_idx,
                msg: m2,
            }
            .encode()
            .unwrap()
        }

        /// Read the engine's HS3 (msg only); returns the session.
        pub(super) fn accept(&mut self, w: &World, hs3: &[u8]) -> RemoteSess {
            let Ok(Packet::Hs3 { msg, .. }) = Packet::decode(hs3) else {
                panic!("not an HS3");
            };
            let (s, _) = self
                .resp
                .take()
                .unwrap()
                .read_msg3(&msg, &w.anchor(), |_| Ok(()))
                .map_err(ReadFailure::into_error)
                .unwrap();
            RemoteSess {
                s,
                local_idx: self.resp_idx,
                remote_idx: self.init_idx,
            }
        }
    }

    fn hs1_of(s: &[Sent]) -> Option<(SocketAddr, Vec<u8>)> {
        s.iter().find_map(|x| match x {
            Sent::Direct(a, p @ Packet::Hs1 { .. }) => Some((*a, p.encode().unwrap())),
            _ => None,
        })
    }

    fn hs3_copies(s: &[Sent]) -> usize {
        s.iter()
            .filter(|x| matches!(x, Sent::Direct(_, Packet::Hs3 { .. })))
            .count()
    }

    /// The newest `Endpoints` hook event since the last call.
    fn last_endpoints(rx: &Receiver<HookEvent>) -> Option<Vec<Ipv4Addr>> {
        rx.try_iter()
            .filter_map(|ev| match ev {
                HookEvent::Endpoints(v) => Some(v),
                _ => None,
            })
            .last()
    }

    const X_ADDR: &str = "198.51.100.3:4000";

    /// An engine with no lighthouse, knowing peer X at `X_ADDR`, plus X's
    /// party. Direct paths only.
    fn direct_net(edit_cfg: impl FnOnce(&mut Config)) -> (World, Fixture, Party, Party) {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine_with(&w, &me, edit_cfg, |_| {});
        let x = w.party("x", 3);
        f.e.on_peer_msg(w.at(0), vec![sa4(X_ADDR)], &x.cert.encode().unwrap());
        (w, f, me, x)
    }

    fn clone_party(p: &Party) -> Party {
        Party {
            cert: p.cert.clone(),
            key: p.key,
        }
    }

    // ----- rekey -----

    /// The HS1 packets for a peer in `out`.
    fn starts(out: &Out) -> usize {
        sent(out, None)
            .iter()
            .filter(|x| matches!(x, Sent::Direct(_, Packet::Hs1 { .. })))
            .count()
    }

    /// The end that did not start its newest session starts over as well, but
    /// later than the other would: two nodes that called each other at the
    /// same moment each send on the session of the other, and neither was due.
    #[test]
    fn the_other_end_of_the_newest_session_renews_it_later() {
        let (w, mut f, _, x) = direct_net(|_| {});
        let hour = Timing::default().rekey_after;
        let mut rx = Remote::new(clone_party(&x), 100);
        let out = feed(&mut f.e, w.at(0), direct(X_ADDR), &rx.hs1());
        let (hs3, mut xs) = rx.hs3(&w, hs2_of(&sent(&out, None)).unwrap());
        feed(&mut f.e, w.at(0), direct(X_ADDR), &hs3);
        // X is like meshd 0.8: it says it is there and never renews
        let mut step = |f: &mut Fixture, secs: u64| {
            let ping = xs.seal(&Message::Ping(secs));
            feed(&mut f.e, w.at(secs * 1000), direct(X_ADDR), &ping);
            starts(&tick(&mut f.e, w.at(secs * 1000)))
        };
        // not when the end that started it would
        for secs in (10..=hour.as_secs() + 60).step_by(10) {
            assert_eq!(step(&mut f, secs), 0, "at {secs} s");
        }
        // but by half an interval later
        let mut got = 0;
        for secs in (hour.as_secs() + 70..=hour.as_secs() * 3 / 2).step_by(10) {
            got += step(&mut f, secs);
        }
        assert!(got > 0, "never renewed");
    }

    /// A peer that fell silent (it rests) is not called to renew a session.
    #[test]
    fn a_silent_peer_is_not_called_to_renew() {
        let (w, mut f, _, x) = direct_net(|_| {});
        let hour = Timing::default().rekey_after.as_secs();
        let mut rx = Remote::new(clone_party(&x), 100);
        let out = feed(&mut f.e, w.at(0), direct(X_ADDR), &rx.hs1());
        let (hs3, _) = rx.hs3(&w, hs2_of(&sent(&out, None)).unwrap());
        feed(&mut f.e, w.at(0), direct(X_ADDR), &hs3);
        for secs in [hour * 3 / 2, hour * 2, hour * 3] {
            assert_eq!(starts(&tick(&mut f.e, w.at(secs * 1000))), 0, "at {secs} s");
        }
    }

    // ----- paths: `direct` moves only on a directly-arrived PONG -----

    /// The nonces of the PINGs an engine sent to `to` in `out`, read with the
    /// session of the peer that receives them.
    fn pings_to(xs: &mut RemoteSess, out: &Out, to: SocketAddr) -> Vec<u64> {
        out.udp
            .iter()
            .filter(|(a, _, _)| *a == to)
            .filter_map(|(_, w, _)| match xs.open(w) {
                Some(Message::Ping(n)) => Some(n),
                _ => None,
            })
            .collect()
    }

    fn pong_raw(xs: &mut RemoteSess, plain: &[u8]) -> Vec<u8> {
        let (counter, ciphertext) = xs.s.seal(plain).unwrap();
        Packet::Data {
            receiver_idx: xs.remote_idx,
            counter,
            ciphertext,
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn direct_moves_only_on_a_directly_arrived_authenticated_pong() {
        let mut n = net();
        let w = &n.w;
        let now = w.at(10);
        let x_ip = n.x.ip();
        let e_ip = Ipv4Addr::new(10, 77, 0, 2);
        n.f.e
            .on_peer_msg(now, vec![sa4(X_ADDR)], &n.x.cert.encode().unwrap());
        // X handshakes with us directly and the session is confirmed
        let mut rx = Remote::new(clone_party(&n.x), 100);
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &rx.hs1());
        let (hs3, mut xs) = rx.hs3(w, hs2_of(&sent(&out, None)).unwrap());
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &hs3);
        // the PING that confirms the session went to X's address with a nonce
        let n0 = pings_to(&mut xs, &out, sa(X_ADDR));
        assert_eq!(n0.len(), 1, "one PING to X's address");
        let n0 = n0[0];
        let dir = |e: &Engine, t: Instant| e.direct_endpoint(x_ip, t);
        let lh_only = vec![Ipv4Addr::new(203, 0, 113, 1)];
        assert_eq!(last_endpoints(&n.f.events), Some(lh_only.clone()));
        assert_eq!(dir(&n.f.e, now), None);

        // a direct PING (answered with a PONG that echoes its nonce) and
        // direct data do not make the peer direct: only a PONG proves the
        // return path
        let ping = xs.seal(&Message::Ping(0xABCD));
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &ping);
        assert_eq!(out.udp.len(), 2, "PONG, and a probe of the new source");
        assert_eq!(xs.open(&out.udp[0].1), Some(Message::Pong(0xABCD)));
        assert!(matches!(xs.open(&out.udp[1].1), Some(Message::Ping(_))));
        let data = xs.seal(&Message::Ip(ip_packet(x_ip, e_ip)));
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &data);
        assert_eq!(out.dev.len(), 1, "delivered to the device");
        assert_eq!(dir(&n.f.e, now), None);
        assert_eq!(
            n.f.e.status(now).peer("x").unwrap().path,
            PathState::Relayed
        );

        // a PONG with the right nonce that came through the lighthouse relay
        // is not direct
        let pong = xs.seal(&Message::Pong(n0));
        let wire = n.lh.relay_to_engine(x_ip, pong);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(dir(&n.f.e, now), None);

        // a direct PONG from an address that fails the endpoint rules is
        // not accepted either (loopback, link-local, the mesh itself)
        for bad in ["127.0.0.1:4000", "169.254.169.254:80", "10.77.0.9:4000"] {
            let pong = xs.seal(&Message::Pong(n0));
            feed(&mut n.f.e, now, direct(bad), &pong);
            assert_eq!(dir(&n.f.e, now), None, "{bad}");
        }
        assert_eq!(last_endpoints(&n.f.events), None, "nothing proven yet");

        // a PONG that does not echo a nonce we sent: a wrong one, one for
        // PING we never sent, zero, and one with no nonce at all
        for wrong in [n0 ^ 1, n0.wrapping_add(1), 0, 0xABCD] {
            let pong = xs.seal(&Message::Pong(wrong));
            feed(&mut n.f.e, now, direct(X_ADDR), &pong);
            assert_eq!(dir(&n.f.e, now), None, "nonce {wrong:#x}");
        }
        let bare = pong_raw(&mut xs, &[crate::wire::MSG_PONG]);
        feed(&mut n.f.e, now, direct(X_ADDR), &bare);
        assert_eq!(dir(&n.f.e, now), None, "a PONG without a nonce");
        // the right nonce from an address the PING did not go to
        for other in ["198.51.100.77:4000", "198.51.100.3:4001"] {
            let pong = xs.seal(&Message::Pong(n0));
            feed(&mut n.f.e, now, direct(other), &pong);
            assert_eq!(dir(&n.f.e, now), None, "{other}");
        }
        assert_eq!(last_endpoints(&n.f.events), None, "still nothing proven");

        // the right nonce from the right address does; and only now is the
        // address reported
        let pong = xs.seal(&Message::Pong(n0));
        feed(&mut n.f.e, now, direct(X_ADDR), &pong);
        assert_eq!(dir(&n.f.e, now), Some(sa(X_ADDR)));
        assert_eq!(n.f.e.status(now).peer("x").unwrap().path, PathState::Direct);
        assert_eq!(
            last_endpoints(&n.f.events),
            Some(vec![*sa4(X_ADDR).ip(), Ipv4Addr::new(203, 0, 113, 1)])
        );

        // a nonce is good once: the same PONG again proves nothing new
        let (_, until) = n.f.e.peers[&x_ip].direct.unwrap();
        let again = xs.seal(&Message::Pong(n0));
        feed(
            &mut n.f.e,
            now + Duration::from_secs(1),
            direct(X_ADDR),
            &again,
        );
        assert_eq!(n.f.e.peers[&x_ip].direct.unwrap().1, until);

        // the next PING round sends a fresh nonce to the direct endpoint;
        // its PONG refreshes the window and changes nothing else
        let later = now + Duration::from_secs(5);
        let out = tick(&mut n.f.e, later);
        let n1 = pings_to(&mut xs, &out, sa(X_ADDR));
        assert_eq!(n1.len(), 1);
        assert_ne!(n1[0], n0, "a fresh nonce every round");
        let pong = xs.seal(&Message::Pong(n1[0]));
        feed(&mut n.f.e, later, direct(X_ADDR), &pong);
        assert!(n.f.e.peers[&x_ip].direct.unwrap().1 > until);
        assert_eq!(last_endpoints(&n.f.events), None);

        // when the window passes without another PONG, the peer is no
        // longer direct and the address leaves the reported set
        let window = n.f.e.timing.direct_window;
        let expired = later + window + Duration::from_millis(1);
        assert_eq!(dir(&n.f.e, expired), None);
        tick(&mut n.f.e, expired);
        assert_eq!(last_endpoints(&n.f.events), Some(lh_only));
    }

    // ----- a new source address, or a new address of our own -----

    /// `net()` with a confirmed session with X, direct at `X_ADDR`, made at
    /// the returned time.
    fn direct_session() -> (Net, RemoteSess, Instant) {
        let mut n = net();
        let now = n.w.at(10);
        n.f.e
            .on_peer_msg(now, vec![sa4(X_ADDR)], &n.x.cert.encode().unwrap());
        let mut rx = Remote::new(clone_party(&n.x), 100);
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &rx.hs1());
        let (hs3, mut xs) = rx.hs3(&n.w, hs2_of(&sent(&out, None)).unwrap());
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &hs3);
        let nonce = pings_to(&mut xs, &out, sa(X_ADDR))[0];
        let pong = xs.seal(&Message::Pong(nonce));
        feed(&mut n.f.e, now, direct(X_ADDR), &pong);
        assert_eq!(n.f.e.direct_endpoint(n.x.ip(), now), Some(sa(X_ADDR)));
        (n, xs, now)
    }

    /// Two engines and the lighthouse between them, in steps of 1 ms.
    struct TwoNodes {
        w: World,
        nodes: [(Fixture, FakeLh, Party, SocketAddr); 2],
        /// (from, direct address it went to or `None` for the relay, packet)
        wire: Vec<(usize, Option<SocketAddr>, Vec<u8>)>,
        t: u64,
        /// What the lighthouse has to say back.
        answers: Vec<(usize, Message)>,
        /// Nothing gets through.
        lost: bool,
        /// When each node got an IP packet.
        got: [Vec<u64>; 2],
        /// How often each node sends while there is traffic (ms; 0: never).
        every: [u64; 2],
        seed: u64,
    }

    impl TwoNodes {
        fn new(seed: u64) -> TwoNodes {
            let w = World::new();
            let nodes = [(2, "a", "198.51.100.2:4000"), (3, "b", "198.51.100.3:4000")].map(
                |(host, name, addr)| {
                    let party = w.party(name, host);
                    let (f, lh) = Self::start(&w, &party, seed * 8 + u64::from(host), w.t0);
                    (f, lh, party, sa(addr))
                },
            );
            let mut p = TwoNodes {
                w,
                nodes,
                wire: Vec::new(),
                answers: Vec::new(),
                t: 0,
                lost: false,
                got: Default::default(),
                every: [1000, 1000],
                seed,
            };
            // the lighthouse tells each of the other
            for i in 0..2 {
                p.listed(i);
            }
            p
        }

        fn start(w: &World, party: &Party, jitter_seed: u64, now: Instant) -> (Fixture, FakeLh) {
            let patient = |t: &mut Timing| {
                t.lighthouse_dead_after = Duration::from_secs(86_400);
                t.jitter = DEFAULT_FRACTION;
                t.jitter_seed = Some(jitter_seed);
            };
            let mut f = engine_with(w, party, |_| {}, patient);
            let lh = FakeLh::connect(w, &mut f.e, now);
            (f, lh)
        }

        /// The lighthouse tells the other node where node `i` is.
        fn listed(&mut self, i: usize) {
            let (_, _, node, addr) = &self.nodes[i];
            let (addr, cert) = (*addr, node.cert.encode().unwrap());
            let now = self.w.at(self.t);
            self.nodes[1 - i]
                .0
                .e
                .on_peer_msg(now, vec![v4_of(addr).unwrap()], &cert);
        }

        /// Node `i` moves to another port, notices and registers.
        fn moved(&mut self, i: usize, port: u16) {
            self.nodes[i].3.set_port(port);
            let now = self.w.at(self.t);
            for p in self.nodes[i].0.e.peers.values_mut() {
                p.next_ping = Some(now);
            }
            self.listed(i);
        }

        /// Node `i` is killed, and started again on another port.
        fn restart(&mut self, i: usize, port: u16) {
            self.wire.retain(|(from, ..)| *from != i);
            self.answers.retain(|(to, _)| *to != i);
            let now = self.w.at(self.t);
            let jitter_seed = self.seed * 8 + u64::from(port);
            let (f, lh) = Self::start(&self.w, &self.nodes[i].2, jitter_seed, now);
            (self.nodes[i].0, self.nodes[i].1) = (f, lh);
            self.nodes[i].3.set_port(port);
            self.listed(i);
            self.listed(1 - i);
        }

        fn take(&mut self, from: usize, out: Out) {
            if !out.dev.is_empty() {
                self.got[from].push(self.t);
            }
            for (to, w, _) in out.udp {
                if to != LH_ADDR {
                    self.wire.push((from, Some(to), w));
                    continue;
                }
                let lh = &mut self.nodes[from].1;
                let Ok(Packet::Data {
                    counter,
                    ciphertext,
                    ..
                }) = Packet::decode(&w)
                else {
                    continue;
                };
                let Ok(plain) = lh.sess.open(counter, &ciphertext) else {
                    continue;
                };
                match Message::decode(&plain) {
                    Ok(Message::Relay { inner, .. }) => self.wire.push((from, None, inner)),
                    Ok(Message::Ping(n)) => self.answers.push((from, Message::Pong(n))),
                    Ok(Message::Register { .. }) => self.answers.push((from, Message::Pong(0))),
                    _ => {}
                }
            }
        }

        /// Node `i` sends the other a packet.
        fn send_from(&mut self, i: usize) {
            let dst = self.nodes[1 - i].2.cert.ip;
            let pkt = ip_packet(self.nodes[i].2.cert.ip, dst);
            let now = self.w.at(self.t);
            let mut out = Out::default();
            self.nodes[i].0.e.on_device_packet(now, &pkt, &mut out);
            self.take(i, out);
        }

        /// Both send each other a packet.
        fn send(&mut self) {
            for i in 0..2 {
                self.send_from(i);
            }
        }

        /// The longest node `i` heard nothing from `since` until now.
        fn silence(&self, i: usize, since: u64) -> u64 {
            let (mut last, mut longest) = (since, 0);
            for &t in self.got[i].iter().filter(|t| **t >= since) {
                longest = longest.max(t - last);
                last = t;
            }
            longest.max(self.t - last)
        }

        /// Run for `ms`, with packets as `every` says if `traffic`.
        fn run(&mut self, ms: u64, traffic: bool) {
            for _ in 0..ms {
                let now = self.w.at(self.t);
                // what is on the way takes 10 ms
                if self.t.is_multiple_of(10) {
                    for (i, m) in std::mem::take(&mut self.answers) {
                        if !self.lost {
                            let w = self.nodes[i].1.seal(&m);
                            let src = NetPath::Direct(LH_ADDR);
                            let out = feed(&mut self.nodes[i].0.e, now, src, &w);
                            self.take(i, out);
                        }
                    }
                    for (from, to, w) in std::mem::take(&mut self.wire) {
                        if self.lost {
                            continue;
                        }
                        let i = 1 - from;
                        let out = match to {
                            Some(a) if a == self.nodes[i].3 => {
                                let src = NetPath::Direct(self.nodes[from].3);
                                feed(&mut self.nodes[i].0.e, now, src, &w)
                            }
                            Some(_) => continue,
                            None => {
                                let ip = self.nodes[from].2.cert.ip;
                                let w = self.nodes[i].1.relay_to_engine(ip, w);
                                let src = NetPath::Direct(LH_ADDR);
                                feed(&mut self.nodes[i].0.e, now, src, &w)
                            }
                        };
                        self.take(i, out);
                    }
                }
                if self.t.is_multiple_of(100) {
                    for i in 0..2 {
                        let out = tick(&mut self.nodes[i].0.e, now);
                        self.take(i, out);
                    }
                }
                for i in 0..2 {
                    if traffic && self.every[i] > 0 && self.t.is_multiple_of(self.every[i]) {
                        self.send_from(i);
                    }
                }
                self.t += 1;
            }
        }

        /// Is what each sends on not the other's?
        fn newest_differ(&self) -> bool {
            let session = |i: usize| {
                let e = &self.nodes[i].0.e;
                let best = e.best_session(self.nodes[1 - i].2.cert.ip)?;
                Some((best, e.sessions[&best].remote_idx))
            };
            matches!((session(0), session(1)), (Some(a), Some(b)) if a.1 != b.0)
        }
    }

    #[test]
    fn a_packet_from_a_new_source_is_probed_at_once_and_its_pong_moves_the_peer() {
        let (mut n, mut xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let e_ip = Ipv4Addr::new(10, 77, 0, 2);
        let data = Message::Ip(ip_packet(x_ip, e_ip));
        // steady state: packets from the direct endpoint cause no PING
        for m in [&data, &Message::Ping(1)] {
            let w = xs.seal(m);
            let out = feed(&mut n.f.e, t0, direct(X_ADDR), &w);
            assert!(pings_to(&mut xs, &out, sa(X_ADDR)).is_empty());
        }
        // X moved: its data arrives from another address, between rounds
        let new = sa("198.51.100.77:4000");
        let t1 = t0 + Duration::from_secs(1);
        let w = xs.seal(&data);
        let out = feed(&mut n.f.e, t1, NetPath::Direct(new), &w);
        assert_eq!(out.dev.len(), 1, "delivered all the same");
        let probe = pings_to(&mut xs, &out, new);
        assert_eq!(probe.len(), 1, "one PING to the new source, at once");
        assert_eq!(
            n.f.e.direct_endpoint(x_ip, t1),
            Some(sa(X_ADDR)),
            "the packet alone moves nothing"
        );
        let rtt = t1 + Duration::from_millis(40);
        let pong = xs.seal(&Message::Pong(probe[0]));
        let out = feed(&mut n.f.e, rtt, NetPath::Direct(new), &pong);
        assert_eq!(n.f.e.direct_endpoint(x_ip, rtt), Some(new));
        assert!(
            pings_to(&mut xs, &out, new).is_empty(),
            "proven: nothing left to probe"
        );
    }

    /// Data for a session that is not ours.
    pub(super) fn stray_data() -> Vec<u8> {
        Packet::Data {
            receiver_idx: 0xdead_beef,
            counter: 1,
            ciphertext: vec![0; 32],
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn late_data_of_a_replaced_session_starts_no_handshake() {
        let (mut n, _xs, t0) = direct_session();
        let w = n.lh.relay_to_engine(n.x.ip(), stray_data());
        let out = feed(&mut n.f.e, t0, direct("203.0.113.1:51820"), &w);
        assert!(
            out.udp.is_empty() && out.tcp.is_empty(),
            "{}",
            out.udp.len()
        );
        assert!(n.f.e.peers[&n.x.ip()].hs.is_none());
    }

    /// An older session may be one only we still have.
    #[test]
    fn stray_data_starts_a_handshake_once_the_newest_session_is_old() {
        let (mut n, _xs, t0) = direct_session();
        let at = |s| t0 + Duration::from_secs(s);
        for (secs, starts) in [(14, false), (15, true)] {
            let w = n.lh.relay_to_engine(n.x.ip(), stray_data());
            feed(&mut n.f.e, at(secs), direct("203.0.113.1:51820"), &w);
            assert_eq!(n.f.e.peers[&n.x.ip()].hs.is_some(), starts, "{secs} s");
        }
    }

    /// Anyone who is a peer can cause this handshake: it goes where the data
    /// came from, through the relay, and to none of the addresses listed.
    #[test]
    fn the_handshake_for_stray_data_goes_through_the_relay_only() {
        let mut n = net();
        let now = n.w.at(10);
        let listed: Vec<SocketAddrV4> = (0..31)
            .map(|i| SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 1000 + i))
            .collect();
        let cert = n.x.cert.encode().unwrap();
        n.f.e.on_peer_msg(now, listed, &cert);
        let w = n.lh.relay_to_engine(n.x.ip(), stray_data());
        let out = feed(&mut n.f.e, now, direct("203.0.113.1:51820"), &w);
        assert!(out.udp.iter().all(|(to, ..)| *to == LH_ADDR));
        let hs1 = sent(&out, Some(&mut n.lh))
            .into_iter()
            .find_map(|s| match s {
                Sent::Relayed(_, p @ Packet::Hs1 { .. }) => p.encode().ok(),
                _ => None,
            })
            .expect("an HS1 through the relay");
        // sent again, the same way
        let out = tick(&mut n.f.e, now + Duration::from_millis(1500));
        assert!(out.udp.iter().all(|(to, ..)| *to == LH_ADDR));
        assert!(sent(&out, Some(&mut n.lh))
            .iter()
            .any(|s| matches!(s, Sent::Relayed(_, Packet::Hs1 { .. }))));
        // and the HS3 too
        let Ok(Packet::Hs1 { init_idx, msg }) = Packet::decode(&hs1) else {
            unreachable!();
        };
        let mut x = Responder::new(&n.x.key, n.x.cert.encode().unwrap()).unwrap();
        x.read_msg1(&msg).unwrap();
        let hs2 = Packet::Hs2 {
            resp_idx: 99,
            init_idx,
            msg: x.write_msg2().unwrap(),
        };
        let w = n.lh.relay_to_engine(n.x.ip(), hs2.encode().unwrap());
        let later = now + Duration::from_secs(2);
        let first = feed(&mut n.f.e, later, direct("203.0.113.1:51820"), &w);
        let again = tick(&mut n.f.e, later + Duration::from_millis(1500));
        for out in [first, again] {
            let hs3: Vec<Sent> = sent(&out, Some(&mut n.lh))
                .into_iter()
                .filter(|s| {
                    matches!(
                        s,
                        Sent::Relayed(_, Packet::Hs3 { .. }) | Sent::Direct(_, Packet::Hs3 { .. })
                    )
                })
                .collect();
            assert!(matches!(hs3[..], [Sent::Relayed(..)]), "{}", hs3.len());
        }
    }

    /// Stray data from `x` at `now`; the HS1 that answers it.
    fn stray_from_x(n: &mut Net, now: Instant) -> Vec<u8> {
        let cert = n.x.cert.encode().unwrap();
        n.f.e.on_peer_msg(now, vec![sa4(X_ADDR)], &cert);
        let w = n.lh.relay_to_engine(n.x.ip(), stray_data());
        let out = feed(&mut n.f.e, now, direct("203.0.113.1:51820"), &w);
        sent(&out, Some(&mut n.lh))
            .into_iter()
            .find_map(|s| match s {
                Sent::Relayed(_, p @ Packet::Hs1 { .. }) => p.encode().ok(),
                _ => None,
            })
            .expect("an HS1 through the relay")
    }

    /// A packet of our own for `x` at `now`; what the next tick sends straight
    /// to it.
    fn want_x(n: &mut Net, now: Instant) -> Vec<Packet> {
        let pkt = ip_packet(Ipv4Addr::new(10, 77, 0, 2), n.x.ip());
        let mut out = Out::default();
        n.f.e.on_device_packet(now, &pkt, &mut out);
        let out = tick(&mut n.f.e, now + Duration::from_millis(100));
        out.udp
            .iter()
            .filter(|(to, ..)| *to == sa(X_ADDR))
            .filter_map(|(_, w, _)| Packet::decode(w).ok())
            .collect()
    }

    #[test]
    fn a_relay_only_hs1_is_widened_when_we_want_a_session_ourselves() {
        let mut n = net();
        let now = n.w.at(10);
        stray_from_x(&mut n, now);
        let straight = want_x(&mut n, now);
        assert!(matches!(straight[..], [Packet::Hs1 { .. }]), "{straight:?}");
    }

    #[test]
    fn a_relay_only_hs3_is_widened_when_we_want_a_session_ourselves() {
        let mut n = net();
        let now = n.w.at(10);
        let hs1 = stray_from_x(&mut n, now);
        let Ok(Packet::Hs1 { init_idx, msg }) = Packet::decode(&hs1) else {
            unreachable!();
        };
        let mut x = Responder::new(&n.x.key, n.x.cert.encode().unwrap()).unwrap();
        x.read_msg1(&msg).unwrap();
        let hs2 = Packet::Hs2 {
            resp_idx: 99,
            init_idx,
            msg: x.write_msg2().unwrap(),
        };
        let w = n.lh.relay_to_engine(n.x.ip(), hs2.encode().unwrap());
        let out = feed(&mut n.f.e, now, direct("203.0.113.1:51820"), &w);
        assert!(out.udp.iter().all(|(to, ..)| *to == LH_ADDR));
        let straight = want_x(&mut n, now);
        assert!(matches!(straight[..], [Packet::Hs3 { .. }]), "{straight:?}");
    }

    /// Only the mesh could reach it.
    #[test]
    fn a_lighthouse_address_inside_the_mesh_is_not_taken() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine_with(&w, &me, |_| {}, |_| {});
        let inside = SocketAddr::from((me.ip(), 51820));
        let mut out = Out::default();
        f.e.lh_resolved(w.t0, Some(inside), &mut out);
        assert_eq!(f.e.lh.addr, None);
        f.e.lh_resolved(w.t0, Some(LH_ADDR), &mut out);
        f.e.lh_resolved(w.t0, Some(inside), &mut out);
        assert_eq!(f.e.lh.addr, Some(LH_ADDR));
    }

    #[test]
    fn without_an_exit_node_the_own_lookup_is_never_due() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine_with(&w, &me, |_| {}, |_| {});
        let late = w.at(3_600_000);
        assert!(f.e.lh.sess.is_none());
        assert!(!f.e.own_lookup_due(late));
        f.e.policy.exit_node = Some("x".into());
        assert!(f.e.own_lookup_due(late));
        f.e.lh.sess = Some(1);
        assert!(!f.e.own_lookup_due(late), "while the session lives");
    }

    #[test]
    fn the_lighthouse_address_that_worked_stays_in_the_rotation() {
        let worked = Some(sa("203.0.113.1:51820"));
        let wrong = |n: u8| Some(sa(&format!("203.0.113.{n}:51820")));
        let mut own = OwnLookup::default();
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut current = worked;
        let mut tried = Vec::new();
        // every answer another wrong one, from the system and from our own
        for round in 0..6u8 {
            let now = at(u64::from(round) * 30);
            let next = own.step(now, current, worked, wrong(10 + round), || None);
            current = next.or(current);
            tried.push(current);
        }
        let want = [wrong(10), worked, wrong(12), worked, wrong(14), worked];
        assert_eq!(tried, want);
        // and at most one change, or question, in 30 s
        let mut own = OwnLookup::default();
        let mut asked = 0;
        for s in 0..90 {
            own.step(at(s), worked, worked, worked, || {
                asked += 1;
                None
            });
        }
        assert_eq!(asked, 3);
        // without one that worked, the address at the start is kept
        let mut own = OwnLookup::default();
        assert_eq!(own.step(at(0), worked, None, None, || wrong(2)), wrong(2));
        assert_eq!(own.step(at(30), wrong(2), None, None, || wrong(3)), worked);
        // and nothing found meanwhile is to be written down
        assert!(own.anchor.is_some());
    }

    #[test]
    fn a_name_server_of_either_family_is_asked_for_either_kind() {
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(server) = UdpSocket::bind(at) else {
                crate::errln!("skipped: no IPv6 on this machine");
                continue;
            };
            let to = server.local_addr().unwrap();
            server.set_read_timeout(Some(DNS_WAIT)).unwrap();
            let answering = thread::spawn(move || {
                // the question comes back with one AAAA record
                let mut buf = [0u8; 600];
                let (n, from) = server.recv_from(&mut buf).unwrap();
                let mut r = buf[..n].to_vec();
                r[2..4].copy_from_slice(&[0x81, 0x80]);
                r[7] = 1;
                r.extend([0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                r.extend("2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
                server.send_to(&r, from).unwrap();
            });
            // (the first cannot even be sent to, and does not count)
            let none = SocketAddr::from(([127, 0, 0, 1], 0));
            let found = ask_name_servers("lh.example.com", true, &[none, to], |to| {
                UdpSocket::bind(SocketAddr::new(to.ip(), 0))
            });
            answering.join().unwrap();
            assert_eq!(found, Some(("2001:db8::7".parse().unwrap(), to.ip())));
        }
    }

    #[test]
    fn name_servers_are_those_configured_without_stubs() {
        let resolv = "nameserver 127.0.0.53\nnameserver 192.0.2.1\nnameserver 0.0.0.0\n\
                      nameserver ::1\n";
        let scutil = "  nameserver[0] : 192.0.2.1\n  nameserver[1] : 192.0.2.2\n";
        let got = name_servers_in(&[resolv, scutil]);
        assert_eq!(
            got,
            [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)]
        );
        assert!(name_servers_in(&["nameserver 127.0.0.1\n"]).is_empty());
    }

    #[test]
    fn answers_that_can_be_no_lighthouse_are_passed_over() {
        for bad in [
            "0.1.2.3",
            "127.0.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!can_be_lighthouse(bad.parse().unwrap()), "{bad}");
        }
        for good in ["203.0.113.1", "10.0.0.1", "223.255.255.254"] {
            assert!(can_be_lighthouse(good.parse().unwrap()), "{good}");
        }
    }

    /// No route leads to a remembered exit node or router before it has
    /// answered, so no traffic calls it: it is called again while the
    /// lighthouse is away. Another computer is not.
    #[test]
    fn a_remembered_exit_node_that_is_not_up_yet_is_called_again() {
        let w = World::new();
        let me = w.party("e", 2);
        let x = w.party_kind("x", 3, Kind::Node, |c| c.exit = true);
        let y = w.party("y", 4);
        let entry = |p: &Party, a: &str| crate::peers::Entry {
            cert: p.cert.clone(),
            endpoints: vec![sa4(a)],
            direct: None,
        };
        let entries = [
            entry(&x, "198.51.100.3:4000"),
            entry(&y, "198.51.100.4:4000"),
        ];
        let text = crate::peers::render(4000, &entries.iter().collect::<Vec<_>>());
        let mut f = engine_cached(&w, &me, text, |_| {}, |_| {});
        let mut out = Out::default();
        f.e.lh_resolved(w.t0, Some(LH_ADDR), &mut out);
        let mut calls = [Vec::new(), Vec::new()];
        for ms in (0..200_000).step_by(100) {
            let out = tick(&mut f.e, w.at(ms));
            for (calls, to) in calls
                .iter_mut()
                .zip(["198.51.100.3:4000", "198.51.100.4:4000"])
            {
                let hs1 =
                    |x: &Sent| matches!(x, Sent::Direct(a, Packet::Hs1 { .. }) if *a == sa(to));
                if sent(&out, None).iter().any(hs1) {
                    calls.push(ms);
                }
            }
        }
        let [exit, other] = calls;
        assert!(exit.iter().any(|ms| *ms > 180_000), "{exit:?}");
        assert!(other.is_empty(), "{other:?}");
    }

    /// An exit node is called without traffic, to hear whether it carries
    /// IPv6: one that never answers no more often than any other computer
    /// that is wanted all the time.
    #[test]
    fn a_silent_exit_node_is_called_no_more_often_than_another_computer() {
        let exit = |c: &mut Config| c.exit_node = Some("x".into());
        let mut n = net_ending(exit, |c| c.exit = true);
        n.f.e.policy.prefix6 = Some([0xfd, 1, 2, 3, 4, 5]);
        let at = n.w.at(10);
        let (x, y) = ("198.51.100.3:4000", "198.51.100.4:4000");
        for (party, addr) in [(&n.x, x), (&n.y, y)] {
            let cert = party.cert.encode().unwrap();
            n.f.e.on_peer_msg(at, vec![sa4(addr)], &cert);
        }
        n.f.e.finish(at);
        assert!(n.f.e.table.exit.is_some());
        let (me, to) = (n.f.e.policy.ip, n.y.ip());
        let mut calls = [0, 0];
        for ms in (100..200_000).step_by(100) {
            let mut wanted = Out::default();
            n.f.e
                .on_device_packet(n.w.at(ms), &ip_packet(me, to), &mut wanted);
            let ticked = tick(&mut n.f.e, n.w.at(ms));
            for out in [&wanted, &ticked] {
                for s in sent(out, None) {
                    if let Sent::Direct(a, Packet::Hs1 { .. }) = s {
                        calls[0] += u32::from(a == sa(x));
                        calls[1] += u32::from(a == sa(y));
                    }
                }
            }
        }
        let [exit, other] = calls;
        assert!(exit > 100 && exit <= other + 5, "{exit} {other}");
    }

    /// An address that now belongs to another computer keeps one name, though
    /// the old certificate is still in `peers.cache`.
    #[test]
    fn an_address_given_to_another_computer_has_its_new_name_only() {
        let w = World::new();
        let me = w.party("e", 2);
        let old = w.party_kind("old", 3, Kind::Node, |c| c.serial = 3);
        let new = w.party_kind("new", 3, Kind::Node, |c| c.serial = 30);
        let entry = crate::peers::Entry {
            cert: old.cert.clone(),
            endpoints: Vec::new(),
            direct: None,
        };
        let text = crate::peers::render(4000, &[&entry]);
        let mut f = engine_cached(&w, &me, text, |_| {}, |_| {});
        assert!(f.e.names().iter().any(|(_, n)| n == "old"));
        let cert = new.cert.encode().unwrap();
        f.e.on_peer_msg(w.at(10), Vec::new(), &cert);
        let there: Vec<String> =
            f.e.names()
                .into_iter()
                .filter(|(ip, _)| *ip == old.ip())
                .map(|(_, n)| n)
                .collect();
        assert_eq!(there, ["new"]);
    }

    fn entry_of(p: &Party) -> crate::peers::Entry {
        crate::peers::Entry {
            cert: p.cert.clone(),
            endpoints: Vec::new(),
            direct: None,
        }
    }

    /// Who sets this computer's clock must not get a known computer's address
    /// and name back: not while it runs, and not at its next start.
    #[test]
    fn a_known_computer_stays_known_whatever_the_clock_says() {
        let w = World::new();
        let me = w.party("e", 2);
        // as after the clock was set far ahead, and far back
        let ended = w.party_kind("ended", 3, Kind::Node, |c| c.not_after = c.not_before + 1);
        let early = w.party_kind("early", 4, Kind::Node, |c| c.not_before = u64::MAX - 1);
        let text = crate::peers::render(4000, &[&entry_of(&ended), &entry_of(&early)]);
        let mut f = engine_cached(&w, &me, text, |_| {}, |_| {});
        let written = f.e.cache_changed(w.at(10));
        f.e.recall(w.at(20));
        for p in [&ended, &early] {
            assert!(f.e.members().iter().any(|(ip, _)| *ip == p.ip()));
        }
        assert!(written.is_none_or(|t| crate::peers::parse(&t).unwrap().peers.len() == 2));
        assert_eq!(f.e.cache.len(), 2);
        // no connection is made with a certificate that is not good now
        assert!(f.e.peers.is_empty());
    }

    /// A revocation removes what is remembered for good: a later list that no
    /// longer holds the serial, the certificate having ended, brings nothing
    /// back.
    #[test]
    fn a_revoked_computer_does_not_come_back_when_the_list_drops_it() {
        let w = World::new();
        let me = w.party("e", 2);
        let p = w.party_kind("gone", 3, Kind::Node, |c| c.not_after = c.not_before + 1);
        let text = crate::peers::render(4000, &[&entry_of(&p)]);
        let mut f = engine_cached(&w, &me, text, |_| {}, |_| {});
        assert!(!f.e.members().is_empty());
        let mut out = Out::default();
        f.e.on_crl(&w.crl(1, &[p.cert.serial], &w.ca), &mut out);
        assert!(f.e.members().is_empty());
        f.e.on_crl(&w.crl(2, &[], &w.ca), &mut out);
        assert!(f.e.members().is_empty());
        let written = f.e.cache_changed(w.at(10)).expect("written again");
        assert!(crate::peers::parse(&written).unwrap().peers.is_empty());
        let f = engine_cached(&w, &me, written, |_| {}, |_| {});
        assert!(f.e.members().is_empty());
    }

    /// A list that is full of ended certificates still takes a new computer.
    #[test]
    fn ended_ones_give_way_when_the_remembered_list_is_full() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let old = w.party_kind("old", 3, Kind::Node, |c| c.not_after = 1);
        for n in 0..MAX_PEERS {
            let mut e = entry_of(&old);
            let [high, low] = u16::try_from(n).unwrap().to_be_bytes();
            e.cert.ip = Ipv4Addr::new(10, 78, high, low);
            e.cert.name = format!("old{n}");
            f.e.cache.insert(e.cert.ip, e);
        }
        let new = w.party("new", 9);
        f.e.on_peer_msg(w.at(10), Vec::new(), &new.cert.encode().unwrap());
        f.e.cache_changed(w.at(20));
        assert!(f.e.cache.contains_key(&new.ip()));
        assert_eq!(f.e.cache.len(), MAX_PEERS);
    }

    /// A source address is anyone's to write: nothing comes of data for an
    /// unknown session from one that no peer is listed with.
    #[test]
    fn data_for_an_unknown_session_from_an_unlisted_address_is_ignored() {
        let mut n = net();
        let now = n.w.at(10);
        let cert = n.x.cert.encode().unwrap();
        n.f.e.on_peer_msg(now, vec![sa4(X_ADDR)], &cert);
        let out = feed(&mut n.f.e, now, direct("198.51.100.66:4000"), &stray_data());
        assert!(out.udp.is_empty() && out.tcp.is_empty());
        assert!(n.f.e.peers[&n.x.ip()].hs.is_none());
    }

    /// From a peer's own address it may be that this node restarted and lost
    /// the session: a handshake, through the relay alone, and no more than one
    /// every 3 s.
    #[test]
    fn data_for_an_unknown_session_from_a_listed_address_starts_a_handshake() {
        let mut n = net();
        let cert = n.x.cert.encode().unwrap();
        n.f.e.on_peer_msg(n.w.at(10), vec![sa4(X_ADDR)], &cert);
        let mut calls = Vec::new();
        for ms in (10..8_000).step_by(100) {
            let now = n.w.at(ms);
            let out = feed(&mut n.f.e, now, direct(X_ADDR), &stray_data());
            // (nothing goes to the address itself)
            assert!(out.udp.iter().all(|(to, ..)| *to == LH_ADDR), "{ms} ms");
            if !out.udp.is_empty() {
                calls.push(ms);
            }
            // the handshake fails, so that another may follow
            n.f.e.peers.get_mut(&n.x.ip()).unwrap().hs = None;
        }
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(calls.windows(2).all(|w| w[1] - w[0] >= 3_000), "{calls:?}");
    }

    #[test]
    fn a_direct_address_the_lighthouse_no_longer_lists_is_dropped_at_once() {
        let (mut n, _xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let cert = n.x.cert.encode().unwrap();
        // a list with nothing in it, and one that still has it: it stays
        let kept = sa4(X_ADDR);
        let other = sa4("198.51.100.77:4000");
        for list in [vec![], vec![kept], vec![kept, other]] {
            n.f.e.on_peer_msg(t0, list, &cert);
            assert_eq!(n.f.e.direct_endpoint(x_ip, t0), Some(sa(X_ADDR)));
        }
        n.f.e
            .on_peer_msg(t0, vec![sa4("198.51.100.77:4000")], &cert);
        assert_eq!(n.f.e.direct_endpoint(x_ip, t0), None);
    }

    /// An address that only the list has lost is still the peer's: it is one
    /// of those learned, PINGed at the next tick, and direct again with the
    /// PONG.
    #[test]
    fn a_healthy_address_that_leaves_the_list_is_proven_again_at_once() {
        let (mut n, mut xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let cert = n.x.cert.encode().unwrap();
        n.f.e
            .on_peer_msg(t0, vec![sa4("198.51.100.77:4000")], &cert);
        assert_eq!(n.f.e.direct_endpoint(x_ip, t0), None);
        let t1 = t0 + Duration::from_millis(100);
        let out = tick(&mut n.f.e, t1);
        let nonce = pings_to(&mut xs, &out, sa(X_ADDR))[0];
        let pong = xs.seal(&Message::Pong(nonce));
        feed(&mut n.f.e, t1, direct(X_ADDR), &pong);
        assert_eq!(n.f.e.direct_endpoint(x_ip, t1), Some(sa(X_ADDR)));
    }

    #[test]
    fn a_late_pong_of_a_replaced_session_does_not_keep_a_peer_direct() {
        let (mut n, mut xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let at = |s| t0 + Duration::from_secs(s);
        let out = tick(&mut n.f.e, at(5));
        let nonce = pings_to(&mut xs, &out, sa(X_ADDR))[0];
        // a newer session, which the PING was not sent on
        let mut rx = Remote::new(clone_party(&n.x), 101);
        let out = feed(&mut n.f.e, at(5), direct(X_ADDR), &rx.hs1());
        let (hs3, _) = rx.hs3(&n.w, hs2_of(&sent(&out, None)).unwrap());
        feed(&mut n.f.e, at(5), direct(X_ADDR), &hs3);
        let pong = xs.seal(&Message::Pong(nonce));
        feed(&mut n.f.e, at(5), direct(X_ADDR), &pong);
        // the first PONG still counts, this one did not add to it
        let window = n.f.e.timing.direct_window;
        assert!(n.f.e.direct_endpoint(x_ip, at(14)).is_some());
        assert!(n.f.e.direct_endpoint(x_ip, t0 + window).is_none());
    }

    #[test]
    fn swapping_two_lists_drops_the_direct_address_once_a_ping_interval() {
        let (mut n, mut xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let cert = n.x.cert.encode().unwrap();
        let other = sa4("198.51.100.77:4000");
        let at = |ms| t0 + Duration::from_millis(ms);
        // drop, prove, list it again, drop: how long is it direct after?
        for (ms, dropped) in [(0, true), (1000, false), (4900, false), (5000, true)] {
            n.f.e.on_peer_msg(at(ms), vec![sa4(X_ADDR)], &cert);
            n.f.e.on_peer_msg(at(ms), vec![other], &cert);
            let direct_now = n.f.e.direct_endpoint(x_ip, at(ms)).is_some();
            assert_eq!(!direct_now, dropped, "at {ms} ms");
            let out = tick(&mut n.f.e, at(ms + 100));
            let nonce = pings_to(&mut xs, &out, sa(X_ADDR))[0];
            let pong = xs.seal(&Message::Pong(nonce));
            feed(&mut n.f.e, at(ms + 100), direct(X_ADDR), &pong);
            // it answered, so it stays
            assert_eq!(n.f.e.direct_endpoint(x_ip, at(ms + 2000)), Some(sa(X_ADDR)));
        }
        // one that does not answer is given a second
        n.f.e.on_peer_msg(at(6000), vec![sa4(X_ADDR)], &cert);
        n.f.e.on_peer_msg(at(6000), vec![other], &cert);
        assert!(n.f.e.direct_endpoint(x_ip, at(6900)).is_some());
        assert!(n.f.e.direct_endpoint(x_ip, at(7000)).is_none());
    }

    /// Two nodes that begin their handshakes at once send on different
    /// sessions; after an outage of just under `peer_dead_after` one of them
    /// has dropped the session the other goes on sending into.
    #[test]
    fn crossed_handshakes_and_an_outage_do_not_leave_one_direction_dead() {
        // (the seed fixes the PING times, on which it depends which session
        // is dropped)
        let mut p = TwoNodes::new(1);
        p.run(45, false);
        p.send();
        p.run(500, true);
        p.run(20_000, false);
        assert!(p.newest_differ(), "the handshakes did not cross");
        p.lost = true;
        p.run(56_000, false);
        p.lost = false;
        let back = p.t;
        p.run(30_000, true);
        for (i, got) in p.got.iter().enumerate() {
            let after = got.iter().find(|t| **t >= back);
            assert!(
                after.is_some_and(|t| *t - back < 10_000),
                "node {i} heard nothing until {after:?} ms (outage over at {back})"
            );
        }
    }

    #[test]
    fn a_session_lost_at_one_end_does_not_stay_dead_under_dense_traffic_the_other_way() {
        let waits: Vec<u64> = (0..12)
            .map(|seed| {
                let mut p = TwoNodes::new(seed);
                p.run(45, false);
                p.send();
                p.run(20_000, false);
                assert!(p.newest_differ(), "the handshakes did not cross");
                // node 1 loses the session node 0 sends on
                let ip = |i: usize| p.nodes[i].2.cert.ip;
                let (a, b) = (ip(0), ip(1));
                let best = p.nodes[0].0.e.best_session(b).unwrap();
                let theirs = p.nodes[0].0.e.sessions[&best].remote_idx;
                p.nodes[1].0.e.remove_session(theirs);
                assert!(p.nodes[1].0.e.best_session(a).is_some());
                p.every = [1000, 20];
                let lost = p.t;
                p.run(30_000, true);
                let first = p.got[1].iter().find(|t| **t >= lost);
                first.map_or(u64::MAX, |t| t - lost)
            })
            .collect();
        assert!(waits.iter().all(|w| *w < 20_000), "{waits:?}");
    }

    #[test]
    fn a_second_change_of_address_soon_after_the_first_is_followed() {
        let mut silences = Vec::new();
        for restart in [false, true] {
            for apart in [500, 1500, 3000, 4500] {
                let mut p = TwoNodes::new(1);
                p.every = [200, 0];
                p.run(45, false);
                p.run(8_000, true);
                let ip = p.nodes[1].2.cert.ip;
                let at = p.w.at(p.t);
                assert!(p.nodes[0].0.e.direct_endpoint(ip, at).is_some());
                let change = |p: &mut TwoNodes, port| match restart {
                    false => p.moved(1, port),
                    true => p.restart(1, port),
                };
                change(&mut p, 4001);
                p.run(apart, true);
                let second = p.t;
                change(&mut p, 4002);
                p.run(20_000, true);
                silences.push((restart, apart, p.silence(1, second)));
            }
        }
        assert!(silences.iter().all(|s| s.2 < 3_000), "{silences:?}");
    }

    #[test]
    fn a_direct_address_the_lighthouse_never_listed_is_not_dropped() {
        let (mut n, _xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let cert = n.x.cert.encode().unwrap();
        let other = sa("198.51.100.77:4000");
        // (as with a direct address that only its packets have shown)
        n.f.e.peers.get_mut(&x_ip).unwrap().endpoints = vec![other];
        n.f.e
            .on_peer_msg(t0, vec![sa4("198.51.100.78:4000")], &cert);
        assert_eq!(n.f.e.direct_endpoint(x_ip, t0), Some(sa(X_ADDR)));
    }

    #[test]
    fn probes_of_new_sources_are_limited_to_one_per_peer_and_interval() {
        let (mut n, mut xs, t0) = direct_session();
        let x_ip = n.x.ip();
        let e_ip = Ipv4Addr::new(10, 77, 0, 2);
        let interval = n.f.e.timing.ping_interval;
        let sources: Vec<SocketAddr> = (0..50)
            .map(|i| SocketAddr::from((Ipv4Addr::new(198, 51, 100, 100 + i), 4000)))
            .collect();
        let burst = |n: &mut Net, xs: &mut RemoteSess, at: Instant| -> usize {
            let mut pings = 0;
            // each address twice: neither a new one nor a repeat gets more
            for a in sources.iter().chain(&sources) {
                let w = xs.seal(&Message::Ip(ip_packet(x_ip, e_ip)));
                let out = feed(&mut n.f.e, at, NetPath::Direct(*a), &w);
                pings += pings_to(xs, &out, *a).len();
            }
            pings
        };
        assert_eq!(burst(&mut n, &mut xs, t0), 1);
        let almost = t0 + interval - Duration::from_millis(1);
        assert_eq!(burst(&mut n, &mut xs, almost), 0);
        assert_eq!(burst(&mut n, &mut xs, t0 + interval), 1);
        // an address that may not be an endpoint is never probed
        let bad = sa("224.0.0.1:7");
        let w = xs.seal(&Message::Ping(1));
        let out = feed(&mut n.f.e, t0 + interval * 3, NetPath::Direct(bad), &w);
        assert!(pings_to(&mut xs, &out, bad).is_empty());
    }

    #[test]
    fn a_change_of_our_addresses_makes_the_next_ping_due_at_once() {
        let (mut n, mut xs, t0) = direct_session();
        let x_ip = n.x.ip();
        tick(&mut n.f.e, t0);
        let t1 = t0 + Duration::from_secs(1);
        assert!(n.f.e.peers[&x_ip].next_ping.is_some_and(|t| t > t1));
        let ips = [Ipv4Addr::new(192, 0, 2, 10)];
        let mut out = Out::default();
        n.f.e.set_local(t1, &ips, vec![], &mut out);
        assert_eq!(n.f.e.peers[&x_ip].next_ping, Some(t1));
        let out = tick(&mut n.f.e, t1);
        assert_eq!(pings_to(&mut xs, &out, sa(X_ADDR)).len(), 1);
        // the same addresses again change nothing
        let later = n.f.e.peers[&x_ip].next_ping;
        let mut out = Out::default();
        n.f.e.set_local(t1, &ips, vec![], &mut out);
        assert_eq!(n.f.e.peers[&x_ip].next_ping, later);
    }

    #[test]
    fn timers_are_jittered_within_twenty_percent_and_reproducibly() {
        let n = net();
        let base = Duration::from_secs(10);
        let run = |seed: u64| -> Vec<Duration> {
            let mut f = engine_with(
                &n.w,
                &n.x,
                |_| {},
                |t| {
                    t.jitter = 0.2;
                    t.jitter_seed = Some(seed);
                },
            );
            (0..500).map(|_| f.e.jit(base)).collect()
        };
        let a = run(7);
        assert!(a
            .iter()
            .all(|d| *d >= Duration::from_secs(8) && *d <= Duration::from_secs(12)));
        let lo = a.iter().min().unwrap();
        let hi = a.iter().max().unwrap();
        assert!(*lo < Duration::from_millis(8300), "reaches the low end");
        assert!(*hi > Duration::from_millis(11700), "reaches the high end");
        assert_eq!(a, run(7), "a seed reproduces the sequence");
        assert_ne!(a, run(8));
        // the default is on; zero turns it off exactly
        assert!((Timing::default().jitter - 0.2).abs() < 1e-9);
        let mut f = engine(&n.w, &n.x);
        assert_eq!(f.e.jit(base), base);
    }

    #[test]
    fn a_pong_for_a_stale_nonce_does_not_make_the_peer_direct() {
        let mut n = net();
        let w = &n.w;
        let now = w.at(10);
        let x_ip = n.x.ip();
        n.f.e
            .on_peer_msg(now, vec![sa4(X_ADDR)], &n.x.cert.encode().unwrap());
        let mut rx = Remote::new(clone_party(&n.x), 100);
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &rx.hs1());
        let (hs3, mut xs) = rx.hs3(w, hs2_of(&sent(&out, None)).unwrap());
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &hs3);
        let n0 = pings_to(&mut xs, &out, sa(X_ADDR))[0];
        // a PONG a little later than the allowance (5 s) is refused...
        let ttl = n.f.e.timing.ping_nonce_ttl;
        let late = now + ttl + Duration::from_millis(1);
        let pong = xs.seal(&Message::Pong(n0));
        feed(&mut n.f.e, late, direct(X_ADDR), &pong);
        assert_eq!(n.f.e.direct_endpoint(x_ip, late), None);
        assert_eq!(n.f.e.peers[&x_ip].direct, None);
        // ...and the nonce is forgotten, not merely refused
        assert!(n.f.e.peers[&x_ip].pings.iter().all(|p| p.nonce != n0));
        // while one at the edge of the allowance is accepted
        let out = tick(&mut n.f.e, late);
        let n1 = pings_to(&mut xs, &out, sa(X_ADDR))[0];
        let on_time = late + ttl;
        let pong = xs.seal(&Message::Pong(n1));
        feed(&mut n.f.e, on_time, direct(X_ADDR), &pong);
        assert_eq!(n.f.e.direct_endpoint(x_ip, on_time), Some(sa(X_ADDR)));
    }

    #[test]
    fn each_candidate_gets_its_own_nonce_and_only_its_own_address_can_echo_it() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine_with(
            &w,
            &me,
            |_| {},
            |t| t.ping_interval = Duration::from_secs(1),
        );
        let x = w.party("x", 3);
        let cands = [sa("198.51.100.3:4000"), sa("198.51.100.4:4001")];
        let listed = cands.iter().copied().filter_map(v4_of).collect();
        f.e.on_peer_msg(w.at(0), listed, &x.cert.encode().unwrap());
        let mut rx = Remote::new(clone_party(&x), 100);
        let out = feed(&mut f.e, w.at(0), NetPath::Direct(cands[0]), &rx.hs1());
        let (hs3, mut xs) = rx.hs3(&w, hs2_of(&sent(&out, None)).unwrap());
        feed(&mut f.e, w.at(0), NetPath::Direct(cands[0]), &hs3);
        // not direct: the next round pings every candidate, one sealed PING
        // and one nonce per address
        let out = tick(&mut f.e, w.at(1000));
        let nonces: Vec<u64> = cands
            .iter()
            .map(|c| {
                let n = pings_to(&mut xs, &out, *c);
                assert_eq!(n.len(), 1, "exactly one PING to {c}");
                n[0]
            })
            .collect();
        assert_ne!(nonces[0], nonces[1], "a nonce per address");
        let wires: Vec<&Vec<u8>> = out
            .udp
            .iter()
            .filter(|(a, _, _)| cands.contains(a))
            .map(|(_, w, _)| w)
            .collect();
        assert_ne!(wires[0], wires[1], "not one packet sent twice");
        // the PONG that echoes B's nonce does not prove A, whoever sends it
        // from A, and the other way round: the attack in which a hostile
        // peer lists an address it does not control and answers from it
        for (nonce, wrong) in [(nonces[1], cands[0]), (nonces[0], cands[1])] {
            let pong = xs.seal(&Message::Pong(nonce));
            feed(&mut f.e, w.at(1010), NetPath::Direct(wrong), &pong);
            assert_eq!(f.e.direct_endpoint(x.ip(), w.at(1010)), None);
            assert_eq!(f.e.peers[&x.ip()].direct, None);
        }
        // from a third address either nonce is worthless as well
        let pong = xs.seal(&Message::Pong(nonces[0]));
        feed(&mut f.e, w.at(1010), direct("198.51.100.9:4000"), &pong);
        assert_eq!(f.e.direct_endpoint(x.ip(), w.at(1010)), None);
        // the right echo from the right address works, and only that one
        let pong = xs.seal(&Message::Pong(nonces[1]));
        feed(&mut f.e, w.at(1020), NetPath::Direct(cands[1]), &pong);
        assert_eq!(f.e.direct_endpoint(x.ip(), w.at(1020)), Some(cands[1]));
        // however many rounds go unanswered, only a bounded number of PINGs
        // is remembered, one address each
        let mut most = 0;
        for round in 0..400u64 {
            tick(&mut f.e, w.at(2000 + round * 1000));
            if let Some(p) = f.e.peers.get(&x.ip()) {
                most = most.max(p.pings.len());
            }
        }
        assert!(most > 0 && most <= MAX_PENDING_PINGS, "{most}");
    }

    #[test]
    fn unproven_candidates_are_probed_but_never_reported() {
        let mut n = net();
        let now = n.w.at(10);
        // a peer whose PEER message claims many addresses, good and bad
        let claimed = vec![
            sa4("198.51.100.3:4000"),
            sa4("203.0.113.77:1"),
            sa4("127.0.0.1:9"),
            sa4("169.254.169.254:80"),
            sa4("10.77.0.2:9"),
            sa4("0.0.0.0:7"),
            sa4("240.0.0.1:7"),
            sa4("224.0.0.1:7"),
            sa4("198.51.100.4:0"),
            sa4("203.0.113.1:22"), // the lighthouse's own address, other port
        ];
        n.f.e.on_peer_msg(now, claimed, &n.x.cert.encode().unwrap());
        n.f.e.finish(now);
        assert_eq!(
            n.f.e.peers[&n.x.ip()].endpoints,
            vec![sa("198.51.100.3:4000"), sa("203.0.113.77:1")],
            "only usable endpoints are kept"
        );
        // they are tried: a packet for X sends HS1 to both
        let mut out = Out::default();
        n.f.e.on_device_packet(
            now,
            &ip_packet(Ipv4Addr::new(10, 77, 0, 2), n.x.ip()),
            &mut out,
        );
        let s = sent(&out, Some(&mut n.lh));
        let tried: Vec<SocketAddr> = s
            .iter()
            .filter_map(|x| match x {
                Sent::Direct(a, Packet::Hs1 { .. }) => Some(*a),
                _ => None,
            })
            .collect();
        assert_eq!(tried, vec![sa("198.51.100.3:4000"), sa("203.0.113.77:1")]);
        // ...but the hook only ever hears about the lighthouse
        assert_eq!(
            last_endpoints(&n.f.events),
            Some(vec![Ipv4Addr::new(203, 0, 113, 1)]),
            "unproven candidates stay out of the host-route set"
        );
    }

    // ----- handshake loss and duplicates -----

    #[test]
    fn hs3_is_retransmitted_then_given_up_and_the_queue_is_dropped() {
        let (w, mut f, me, x) = direct_net(|_| {});
        let e_ip = me.ip();
        let mut t = 0u64;
        // a packet for X starts a handshake; HS1 goes to X's endpoint
        let mut out = Out::default();
        f.e.on_device_packet(w.at(t), &ip_packet(e_ip, x.ip()), &mut out);
        let (to, hs1) = hs1_of(&sent(&out, None)).expect("HS1");
        assert_eq!(to, sa(X_ADDR));
        let mut xa = Answerer::new(clone_party(&x), 900);
        let hs2 = xa.hs2(&hs1);
        // X answers; E's HS3 is lost, over and over
        let out = feed(&mut f.e, w.at(t), direct(X_ADDR), &hs2);
        let mut copies = hs3_copies(&sent(&out, None));
        assert_eq!(copies, 1);
        let retry = f.e.timing.handshake_retry;
        let step = retry.as_millis() as u64 + 10;
        for _ in 0..HS3_MAX_TRIES + 2 {
            t += step;
            let out = tick(&mut f.e, w.at(t));
            copies += hs3_copies(&sent(&out, None));
        }
        assert_eq!(
            copies, HS3_MAX_TRIES as usize,
            "the first HS3 plus resends, ten in all"
        );
        // then the session is dropped and what was queued behind it with it
        assert_eq!(f.e.peers[&x.ip()].sessions.len(), 0);
        assert!(
            f.e.sessions.is_empty()
                || f.e
                    .sessions
                    .values()
                    .all(|s| s.target != Target::Peer(x.ip()))
        );
        assert_eq!(f.e.peers[&x.ip()].queue.len(), 0);
        assert_eq!(f.e.ctr.drop_handshake_failed, 1);
    }

    #[test]
    fn a_retransmitted_hs3_that_gets_through_confirms_the_session() {
        let (w, mut f, me, x) = direct_net(|_| {});
        let pkt = ip_packet(me.ip(), x.ip());
        let mut out = Out::default();
        f.e.on_device_packet(w.at(0), &pkt, &mut out);
        let (_, hs1) = hs1_of(&sent(&out, None)).unwrap();
        let mut xa = Answerer::new(clone_party(&x), 900);
        let hs2 = xa.hs2(&hs1);
        // HS3 #1 and the data queued behind it go out together and are lost
        let first = feed(&mut f.e, w.at(0), direct(X_ADDR), &hs2);
        assert_eq!(first.udp.len(), 1, "HS3 only: the queue waits for X");
        assert_eq!(f.e.peers[&x.ip()].queue.len(), 1);
        let out = tick(&mut f.e, w.at(1100)); // HS3 #2: lost
        assert_eq!(hs3_copies(&sent(&out, None)), 1);
        let out = tick(&mut f.e, w.at(2200)); // HS3 #3: arrives
        let hs3 = out
            .udp
            .iter()
            .find_map(|(_, w, _)| {
                matches!(Packet::decode(w), Ok(Packet::Hs3 { .. })).then(|| w.clone())
            })
            .unwrap();
        let mut xs = xa.accept(&w, &hs3);
        // X's first message (a PONG echoing the nonce of a probe the engine
        // sent to X's address, which also proves the path) confirms the
        // session and releases the queue on it
        let ttl = f.e.timing.ping_nonce_ttl;
        f.e.peers
            .get_mut(&x.ip())
            .unwrap()
            .note_ping(7, sa(X_ADDR), w.at(2200), ttl);
        let pong = xs.seal(&Message::Pong(7));
        let out = feed(&mut f.e, w.at(2210), direct(X_ADDR), &pong);
        let got: Vec<_> = out
            .udp
            .iter()
            .filter_map(|(a, w, _)| xs.open(w).map(|m| (*a, m)))
            .collect();
        assert!(
            got.iter()
                .any(|(a, m)| *a == sa(X_ADDR) && matches!(m, Message::Ip(p) if *p == pkt)),
            "the queued packet went out once confirmed: {got:?}"
        );
        assert_eq!(f.e.peers[&x.ip()].queue.len(), 0);
        let out = tick(&mut f.e, w.at(5000));
        assert_eq!(
            hs3_copies(&sent(&out, None)),
            0,
            "no HS3 after confirmation"
        );
        assert_eq!(f.e.ctr.drop_handshake_failed, 0);
    }

    #[test]
    fn a_duplicate_hs3_is_answered_with_a_ping_on_the_hs1_path_only() {
        let (w, mut f, _me, x) = direct_net(|_| {});
        let mut rx = Remote::new(clone_party(&x), 100);
        let out = feed(&mut f.e, w.at(0), direct(X_ADDR), &rx.hs1());
        let (hs3, _) = rx.hs3(&w, hs2_of(&sent(&out, None)).unwrap());
        let out = feed(&mut f.e, w.at(0), direct(X_ADDR), &hs3);
        assert_eq!(out.udp.len(), 1, "confirming PING to X");
        assert_eq!(out.udp[0].0, sa(X_ADDR));

        // a repeat right away is ignored (rate limit)...
        let attacker = "192.0.2.66:9999";
        let out = feed(&mut f.e, w.at(50), direct(attacker), &hs3);
        assert!(out.udp.is_empty());
        // ...and later it is answered, but on the path the session was made
        // on, whoever sent the repeat
        let out = feed(&mut f.e, w.at(400), direct(attacker), &hs3);
        assert_eq!(out.udp.len(), 1, "one PING");
        assert_eq!(out.udp[0].0, sa(X_ADDR), "to X, not to the sender");
        // not twice in quick succession
        let out = feed(&mut f.e, w.at(450), direct(attacker), &hs3);
        assert!(out.udp.is_empty());
    }

    fn count_hs2(out: &Out) -> usize {
        out.udp
            .iter()
            .filter(|(_, w, _)| matches!(Packet::decode(w), Ok(Packet::Hs2 { .. })))
            .count()
    }

    // ----- half-open limits -----

    #[test]
    fn half_open_tables_are_capped_per_source_and_the_pools_are_separate() {
        let mut n = net();
        let now = n.w.at(10);
        let per = NODE_HALF_OPEN_PER_SOURCE;
        let base = n.f.e.ctr.handshakes_limited;

        // direct: one source address (any port) gets `per` slots
        let mut answered = 0;
        for i in 0..per + 6 {
            let src = format!("198.18.0.9:{}", 1000 + i);
            let out = feed(&mut n.f.e, now, direct(&src), &fresh_hs1(500 + i as u32));
            answered += count_hs2(&out);
        }
        assert_eq!(answered, per);
        assert_eq!(n.f.e.half_direct.len(), per);
        assert_eq!(n.f.e.ctr.handshakes_limited - base, 6);

        // another source is not affected
        let out = feed(&mut n.f.e, now, direct("198.18.0.10:1000"), &fresh_hs1(900));
        assert_eq!(count_hs2(&out), 1);

        // the relayed pool is another one: X, relayed, still gets its slots
        let x_ip = n.x.ip();
        let before = n.f.e.ctr.handshakes_limited;
        for i in 0..per + 2 {
            let wire = n.lh.relay_to_engine(x_ip, fresh_hs1(700 + i as u32));
            feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        }
        assert_eq!(n.f.e.half_relayed.len(), per);
        assert_eq!(n.f.e.ctr.handshakes_limited - before, 2);
        assert_eq!(n.f.e.half_direct.len(), per + 1, "direct pool untouched");
        // and so is a second relayed peer
        let wire = n.lh.relay_to_engine(n.y.ip(), fresh_hs1(800));
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.half_relayed.len(), per + 1);
    }

    #[test]
    fn a_full_direct_pool_does_not_stop_relayed_handshakes() {
        let mut n = net();
        let now = n.w.at(10);
        let per = NODE_HALF_OPEN_PER_SOURCE;
        // fill the direct pool from many sources
        let sources = NODE_HALF_OPEN_DIRECT / per;
        for i in 0..sources {
            let src = format!("198.18.1.{}:1000", i + 1);
            for j in 0..per {
                feed(
                    &mut n.f.e,
                    now,
                    direct(&src),
                    &fresh_hs1((i * 10 + j) as u32 + 1),
                );
            }
        }
        assert_eq!(n.f.e.half_direct.len(), NODE_HALF_OPEN_DIRECT);
        let before = n.f.e.ctr.handshakes_limited;
        let out = feed(&mut n.f.e, now, direct("198.18.2.1:1"), &fresh_hs1(9000));
        assert_eq!(
            count_hs2(&out),
            0,
            "a new direct source finds the pool full"
        );
        assert_eq!(n.f.e.ctr.handshakes_limited, before + 1);

        // a real peer still gets through the relay, completes, and is
        // known afterwards
        let x_ip = n.x.ip();
        let mut rx = Remote::new(clone_party(&n.x), 100);
        let wire = n.lh.relay_to_engine(x_ip, rx.hs1());
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        let s = sent(&out, Some(&mut n.lh));
        let (hs3, _) = rx.hs3(&n.w, hs2_of(&s).expect("HS2 through the relay"));
        let wire = n.lh.relay_to_engine(x_ip, hs3);
        let done = n.f.e.ctr.handshakes_completed;
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_completed, done + 1);
    }

    #[test]
    fn relayed_hs1s_are_limited_per_relaying_peer() {
        let mut n = net();
        let now = n.w.at(10);
        let burst = n.f.e.timing.hs1_relayed_per_peer.burst as usize;
        let before = n.f.e.ctr.handshakes_limited;
        for i in 0..burst + 20 {
            let wire = n.lh.relay_to_engine(n.x.ip(), fresh_hs1(i as u32 + 1));
            feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        }
        assert!(n.f.e.ctr.handshakes_limited - before >= 20);
        // another peer has its own budget
        let before = n.f.e.ctr.handshakes_limited;
        let wire = n.lh.relay_to_engine(n.z.ip(), fresh_hs1(9999));
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_limited, before);
        assert_eq!(n.f.e.half_relayed.len(), NODE_HALF_OPEN_PER_SOURCE + 1);
    }

    // ----- relay_only -----

    #[test]
    fn relay_only_ignores_direct_handshake_packets() {
        let mut n = net_with(|c| c.relay_only = true, |_| {});
        let now = n.w.at(10);
        let x_ip = n.x.ip();
        n.f.e
            .on_peer_msg(now, vec![sa4(X_ADDR)], &n.x.cert.encode().unwrap());

        // a direct HS1 is not even answered
        let mut rx = Remote::new(clone_party(&n.x), 100);
        let hs1 = rx.hs1();
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &hs1);
        assert!(out.udp.is_empty());
        assert_eq!(n.f.e.half_direct.len(), 0);

        // our own handshake to X goes through the relay only
        let mut out = Out::default();
        n.f.e
            .on_device_packet(now, &ip_packet(Ipv4Addr::new(10, 77, 0, 2), x_ip), &mut out);
        let s = sent(&out, Some(&mut n.lh));
        assert!(hs1_of(&s).is_none(), "no direct HS1: {s:?}");
        let relayed_hs1 = s
            .iter()
            .find_map(|x| match x {
                Sent::Relayed(_, Packet::Hs1 { init_idx, msg }) => Some((*init_idx, msg.clone())),
                _ => None,
            })
            .expect("HS1 via the relay");
        // a direct HS2 for it (right answer, right address) is ignored
        let mut xa = Answerer::new(clone_party(&n.x), 900);
        let wire = Packet::Hs1 {
            init_idx: relayed_hs1.0,
            msg: relayed_hs1.1,
        }
        .encode()
        .unwrap();
        let hs2 = xa.hs2(&wire);
        let base = n.f.e.ctr.handshakes_completed;
        let out = feed(&mut n.f.e, now, direct(X_ADDR), &hs2);
        assert!(out.udp.is_empty(), "no HS3 for a direct HS2");
        assert_eq!(n.f.e.ctr.handshakes_completed, base);
        // through the relay it is accepted
        let wire = n.lh.relay_to_engine(x_ip, hs2);
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_completed, base + 1);
        let s = sent(&out, Some(&mut n.lh));
        assert!(s
            .iter()
            .any(|x| matches!(x, Sent::Relayed(_, Packet::Hs3 { .. }))));
        assert!(!s
            .iter()
            .any(|x| matches!(x, Sent::Direct(_, Packet::Hs3 { .. }))));

        // and a direct HS3 for a relayed HS1 is ignored
        let mut ry = Remote::new(clone_party(&n.y), 101);
        let wire = n.lh.relay_to_engine(n.y.ip(), ry.hs1());
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        let s = sent(&out, Some(&mut n.lh));
        let (hs3, _) = ry.hs3(&n.w, hs2_of(&s).unwrap());
        let base = n.f.e.ctr.handshakes_completed;
        feed(&mut n.f.e, now, direct("198.51.100.8:4000"), &hs3);
        assert_eq!(n.f.e.ctr.handshakes_completed, base);
        let wire = n.lh.relay_to_engine(n.y.ip(), hs3);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &wire);
        assert_eq!(n.f.e.ctr.handshakes_completed, base + 1);
    }

    // ----- garbage and wrong answers -----

    #[test]
    fn garbage_and_misplaced_hs2_leave_the_pending_handshake_and_queue_alone() {
        let (w, mut f, me, x) = direct_net(|_| {});
        let pkt = ip_packet(me.ip(), x.ip());
        let mut out = Out::default();
        f.e.on_device_packet(w.at(0), &pkt, &mut out);
        let (_, wire) = hs1_of(&sent(&out, None)).unwrap();
        let Ok(Packet::Hs1 { init_idx, .. }) = Packet::decode(&wire) else {
            panic!()
        };
        let mut xa = Answerer::new(clone_party(&x), 900);
        let genuine = xa.hs2(&wire);
        let junk = Packet::Hs2 {
            resp_idx: 77,
            init_idx,
            msg: vec![7; 96],
        }
        .encode()
        .unwrap();
        // junk from the right address; the real thing from the wrong one
        feed(&mut f.e, w.at(5), direct(X_ADDR), &junk);
        feed(&mut f.e, w.at(6), direct("192.0.2.66:1"), &genuine);
        assert!(f.e.inits.contains_key(&init_idx), "still pending");
        assert_eq!(f.e.peers[&x.ip()].queue.len(), 1, "queue kept");
        assert_eq!(f.e.ctr.handshakes_completed, 0);
        // the real thing from the right one finishes it
        let out = feed(&mut f.e, w.at(7), direct(X_ADDR), &genuine);
        assert_eq!(hs3_copies(&sent(&out, None)), 1);
        assert_eq!(f.e.ctr.handshakes_completed, 1);
    }

    #[test]
    fn garbage_hs3_does_not_destroy_the_half_open_handshake() {
        let (w, mut f, _me, x) = direct_net(|_| {});
        let mut rx = Remote::new(clone_party(&x), 100);
        let out = feed(&mut f.e, w.at(0), direct(X_ADDR), &rx.hs1());
        let hs2 = hs2_of(&sent(&out, None)).unwrap();
        let resp_idx = hs2.0;
        assert_eq!(f.e.half_direct.len(), 1);
        let junk = Packet::Hs3 {
            resp_idx,
            msg: vec![9; 120],
        }
        .encode()
        .unwrap();
        feed(&mut f.e, w.at(1), direct(X_ADDR), &junk);
        assert_eq!(f.e.half_direct.len(), 1, "kept for the real HS3");
        let (hs3, _) = rx.hs3(&w, hs2);
        feed(&mut f.e, w.at(2), direct(X_ADDR), &hs3);
        assert_eq!(f.e.ctr.handshakes_completed, 1);
        assert_eq!(f.e.half_direct.len(), 0);
    }

    #[test]
    fn an_answer_from_the_wrong_party_restarts_a_few_times_then_fails() {
        let (w, mut f, me, x) = direct_net(|_| {});
        let other = w.party("other", 9);
        let mut out = Out::default();
        f.e.on_device_packet(w.at(0), &ip_packet(me.ip(), x.ip()), &mut out);
        let mut current = hs1_of(&sent(&out, None)).unwrap().1;
        let mut restarts = 0;
        for round in 0..=MAX_HS_RESTARTS {
            // whoever now owns that address answers with its own certificate
            let mut imp = Answerer::new(clone_party(&other), 600 + round as u32);
            let hs2 = imp.hs2(&current);
            let out = feed(&mut f.e, w.at(10 + round as u64), direct(X_ADDR), &hs2);
            match hs1_of(&sent(&out, None)) {
                Some((_, wire)) => {
                    restarts += 1;
                    current = wire;
                    assert_eq!(f.e.peers[&x.ip()].queue.len(), 1, "queue kept");
                }
                None => break,
            }
        }
        assert_eq!(restarts, MAX_HS_RESTARTS as usize);
        assert_eq!(f.e.ctr.handshakes_rejected, MAX_HS_RESTARTS as u64 + 1);
        assert_eq!(f.e.ctr.handshakes_completed, 0);
    }

    /// A liar with the join string answers every HS1 that goes to X's address at
    /// once; X answers what comes through the relay `rtt` ms later. How long until
    /// the node has a session, with a packet for X every `every` ms?
    fn session_beside_a_liar(rtt: u64, every: u64) -> (Option<u64>, u32) {
        let mut n = net();
        let start = n.w.at(10);
        n.f.e
            .on_peer_msg(start, vec![sa4(X_ADDR)], &n.x.cert.encode().unwrap());
        let other = World::new();
        let mut lies = 0;
        // (due, packet for the engine as relayed from X)
        let mut late: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut resp: HashMap<u32, (Responder, u32)> = HashMap::new();
        let mut idx = 1000u32;
        for t in (0..60_000u64).step_by(10) {
            let now = n.w.at(10 + t);
            let mut queue = Vec::new();
            if t % every == 0 {
                let mut out = Out::default();
                let pkt = ip_packet(n.f.e.policy.ip, n.x.ip());
                n.f.e.on_device_packet(now, &pkt, &mut out);
                queue.push(out);
            }
            if t % 100 == 50 {
                queue.push(tick(&mut n.f.e, now));
            }
            let (due, rest): (Vec<_>, Vec<_>) = late.drain(..).partition(|l| l.0 <= t);
            late = rest;
            for (_, inner) in due {
                let w = n.lh.relay_to_engine(n.x.ip(), inner);
                queue.push(feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w));
            }
            while let Some(out) = queue.pop() {
                for s in sent(&out, Some(&mut n.lh)) {
                    match s {
                        Sent::Direct(a, Packet::Hs1 { init_idx, msg }) if a == sa(X_ADDR) => {
                            lies += 1;
                            let liar = other.party("liar", 3);
                            let mut r =
                                Responder::new(&liar.key, liar.cert.encode().unwrap()).unwrap();
                            r.read_msg1(&msg).unwrap();
                            let msg = r.write_msg2().unwrap();
                            let hs2 = Packet::Hs2 {
                                resp_idx: 1,
                                init_idx,
                                msg,
                            };
                            let hs2 = hs2.encode().unwrap();
                            queue.push(feed(&mut n.f.e, now, direct(X_ADDR), &hs2));
                        }
                        Sent::Relayed(_, Packet::Hs1 { init_idx, msg }) => {
                            let mut r =
                                Responder::new(&n.x.key, n.x.cert.encode().unwrap()).unwrap();
                            r.read_msg1(&msg).unwrap();
                            idx += 1;
                            let msg = r.write_msg2().unwrap();
                            resp.insert(idx, (r, init_idx));
                            let hs2 = Packet::Hs2 {
                                resp_idx: idx,
                                init_idx,
                                msg,
                            };
                            late.push((t + rtt, hs2.encode().unwrap()));
                        }
                        Sent::Relayed(_, Packet::Hs3 { resp_idx, msg }) => {
                            if let Some((r, init_idx)) = resp.remove(&resp_idx) {
                                let (s, _) = r
                                    .read_msg3(&msg, &n.w.anchor(), |_| Ok(()))
                                    .map_err(ReadFailure::into_error)
                                    .unwrap();
                                let mut xs = RemoteSess {
                                    s,
                                    local_idx: resp_idx,
                                    remote_idx: init_idx,
                                };
                                late.push((t + rtt, xs.seal(&Message::Ping(1))));
                            }
                        }
                        _ => {}
                    }
                }
            }
            if n.f.e.best_session(n.x.ip()).is_some() {
                return (Some(t), lies);
            }
        }
        (None, lies)
    }

    #[test]
    fn a_waiting_packet_does_not_send_the_last_restart_to_the_liar_again() {
        for every in [100, 20] {
            let (up, lies) = session_beside_a_liar(250, every);
            assert!(
                up.is_some(),
                "a packet every {every} ms, {lies} false answers"
            );
        }
    }

    /// Whoever answers falsely from a listed address cannot end a handshake
    /// that the relay can carry: the last restart goes that way only.
    #[test]
    fn the_last_restart_after_false_answers_goes_through_the_relay_only() {
        let mut n = net();
        let now = n.w.at(0);
        n.f.e
            .on_peer_msg(now, vec![sa4(X_ADDR)], &n.x.cert.encode().unwrap());
        let other = n.w.party("other", 9);
        let mut out = Out::default();
        let pkt = ip_packet(n.f.e.cert.ip, n.x.ip());
        n.f.e.on_device_packet(now, &pkt, &mut out);
        let mut direct_restarts = 0;
        for round in 0..=MAX_HS_RESTARTS {
            let s = sent(&out, Some(&mut n.lh));
            let relayed = s
                .iter()
                .any(|x| matches!(x, Sent::Relayed(_, Packet::Hs1 { .. })));
            assert!(relayed, "round {round}");
            let Some((_, current)) = hs1_of(&s) else {
                break;
            };
            let mut imp = Answerer::new(clone_party(&other), 600 + u32::from(round));
            let hs2 = imp.hs2(&current);
            direct_restarts += 1;
            out = feed(&mut n.f.e, n.w.at(10), direct(X_ADDR), &hs2);
        }
        assert_eq!(direct_restarts, MAX_HS_RESTARTS);
        assert_eq!(n.f.e.inits.len(), 1, "it goes on through the relay");
    }

    /// Two certificates with one serial (a state directory put back by
    /// hand): the second key does not come in under the first one's entry.
    #[test]
    fn an_equal_serial_with_another_key_is_not_taken() {
        let (w, mut f, _me, x) = direct_net(|_| {});
        let twin = w.party("x", 3);
        assert_eq!(twin.cert.serial, x.cert.serial);
        let elsewhere = sa4("198.51.100.77:4000");
        f.e.on_peer_msg(w.at(1), vec![elsewhere], &twin.cert.encode().unwrap());
        assert_eq!(f.e.peers[&x.ip()].cert.pubkey, x.cert.pubkey);
        assert!(!f.e.peers[&x.ip()].candidates().contains(&elsewhere.into()));
        let mut rx = Remote::new(clone_party(&twin), 100);
        let out = feed(&mut f.e, w.at(2), direct(X_ADDR), &rx.hs1());
        let hs2 = hs2_of(&sent(&out, None)).unwrap();
        let (hs3, _) = rx.hs3(&w, hs2);
        feed(&mut f.e, w.at(3), direct(X_ADDR), &hs3);
        assert_eq!(f.e.ctr.handshakes_completed, 0);
        assert_eq!(f.e.ctr.handshakes_rejected, 1);
        // the very same certificate goes on as before
        f.e.on_peer_msg(w.at(4), vec![elsewhere], &x.cert.encode().unwrap());
        assert!(f.e.peers[&x.ip()].candidates().contains(&elsewhere.into()));
    }

    // ----- two engines and a bad network -----

    struct Late {
        due: u64,
        from: usize,
        to: Option<SocketAddr>,
        w: Vec<u8>,
    }

    /// What the network does to packets.
    #[derive(Clone, Copy)]
    struct Net2 {
        loss: f64,
        dup: f64,
        /// up to this much later (ms), each packet for itself
        delay: u64,
        direct: bool,
        relay: bool,
        /// handshakes do not get through
        no_hs: bool,
    }

    struct Sim {
        p: TwoNodes,
        rng: rand::rngs::StdRng,
        late: Vec<Late>,
        next_id: u32,
        got: [Vec<(u64, u32)>; 2],
    }

    impl Sim {
        fn new(seed: u64, rekey: Duration) -> Sim {
            use rand::SeedableRng;
            let mut p = TwoNodes::new(seed);
            for node in &mut p.nodes {
                node.0.e.timing.rekey_after = rekey;
            }
            Sim {
                p,
                rng: rand::rngs::StdRng::seed_from_u64(seed),
                late: Vec::new(),
                next_id: 1,
                got: Default::default(),
            }
        }

        fn take(&mut self, i: usize, out: Out) {
            for d in &out.dev {
                let id = u32::from_be_bytes(d[20..24].try_into().unwrap());
                assert_eq!(d[12..16], self.p.nodes[1 - i].2.cert.ip.octets());
                self.got[i].push((self.p.t, id));
            }
            self.p.take(i, out);
        }

        fn send(&mut self, i: usize) {
            let (a, b) = (self.p.nodes[i].2.cert.ip, self.p.nodes[1 - i].2.cert.ip);
            let mut pkt = ip_packet(a, b);
            pkt[20..24].copy_from_slice(&self.next_id.to_be_bytes());
            self.next_id += 1;
            let now = self.p.w.at(self.p.t);
            let mut out = Out::default();
            self.p.nodes[i].0.e.on_device_packet(now, &pkt, &mut out);
            self.take(i, out);
        }

        fn run(&mut self, ms: u64, n: Net2, every: [u64; 2]) {
            use rand::Rng;
            for _ in 0..ms {
                let t = self.p.t;
                let now = self.p.w.at(t);
                if t.is_multiple_of(10) {
                    for (i, m) in std::mem::take(&mut self.p.answers) {
                        if n.relay && !self.rng.gen_bool(n.loss) {
                            let w = self.p.nodes[i].1.seal(&m);
                            let out =
                                feed(&mut self.p.nodes[i].0.e, now, NetPath::Direct(LH_ADDR), &w);
                            self.take(i, out);
                        }
                    }
                    for (from, to, w) in std::mem::take(&mut self.p.wire) {
                        if n.no_hs && w[0] != 4 {
                            continue;
                        }
                        let copies = 1 + usize::from(self.rng.gen_bool(n.dup));
                        for _ in 0..copies {
                            if self.rng.gen_bool(n.loss) {
                                continue;
                            }
                            let due = t + 10 + self.rng.gen_range(0..=n.delay);
                            let w = w.clone();
                            self.late.push(Late { due, from, to, w });
                        }
                    }
                    let (now_due, rest): (Vec<Late>, Vec<Late>) = std::mem::take(&mut self.late)
                        .into_iter()
                        .partition(|l| l.due <= t);
                    self.late = rest;
                    for l in now_due {
                        let i = 1 - l.from;
                        let out = match l.to {
                            Some(a) if a == self.p.nodes[i].3 && n.direct => {
                                let src = NetPath::Direct(self.p.nodes[l.from].3);
                                feed(&mut self.p.nodes[i].0.e, now, src, &l.w)
                            }
                            None if n.relay => {
                                let ip = self.p.nodes[l.from].2.cert.ip;
                                let w = self.p.nodes[i].1.relay_to_engine(ip, l.w);
                                feed(&mut self.p.nodes[i].0.e, now, NetPath::Direct(LH_ADDR), &w)
                            }
                            _ => continue,
                        };
                        self.take(i, out);
                    }
                }
                if t.is_multiple_of(100) {
                    for i in 0..2 {
                        let out = tick(&mut self.p.nodes[i].0.e, now);
                        self.take(i, out);
                    }
                }
                for (i, every) in every.into_iter().enumerate() {
                    if every > 0 && t.is_multiple_of(every) {
                        self.send(i);
                    }
                }
                self.p.t += 1;
            }
        }

        fn silence(&self, i: usize, since: u64) -> u64 {
            let (mut last, mut longest) = (since, 0);
            for (t, _) in self.got[i].iter().filter(|(t, _)| *t >= since) {
                longest = longest.max(t - last);
                last = *t;
            }
            longest.max(self.p.t - last)
        }
    }

    const GOOD: Net2 = Net2 {
        loss: 0.0,
        dup: 0.0,
        delay: 0,
        direct: true,
        relay: true,
        no_hs: false,
    };

    /// Two engines under loss, delay, reordering, copies, outages of either
    /// path, handshakes that do not get through and restarts, with keys that
    /// change every 12 s: nothing is delivered twice or under the wrong
    /// address, and once the network is well again they are soon back.
    /// `MESHD_CHAOS_RUNS` and `MESHD_CHAOS_SEED` for a longer run.
    #[test]
    fn key_changes_under_loss_reordering_copies_and_outages() {
        use rand::Rng;
        let runs: u64 = std::env::var("MESHD_CHAOS_RUNS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(12);
        let first: u64 = std::env::var("MESHD_CHAOS_SEED")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(1);

        for seed in first..first + runs {
            let mut s = Sim::new(seed, Duration::from_secs(12));
            s.run(5_000, GOOD, [200, 200]);
            for _ in 0..8 {
                let n = Net2 {
                    loss: [0.0, 0.1, 0.3, 0.6][s.rng.gen_range(0..4)],
                    dup: [0.0, 0.3][s.rng.gen_range(0..2)],
                    delay: [0, 50, 400, 3000][s.rng.gen_range(0..4)],
                    direct: s.rng.gen_bool(0.7),
                    relay: s.rng.gen_bool(0.7),
                    no_hs: s.rng.gen_bool(0.1),
                };
                let every =
                    [[20, 20], [1000, 20], [0, 50], [700, 700], [0, 0]][s.rng.gen_range(0..5)];
                let ms = s.rng.gen_range(500..25_000);
                s.run(ms, n, every);
                if s.rng.gen_bool(0.15) {
                    let i = s.rng.gen_range(0..2);
                    let port = s.rng.gen_range(4001..9000);
                    let e = s.p.nodes[i].0.e.timing.rekey_after;
                    s.p.restart(i, port);
                    s.p.nodes[i].0.e.timing.rekey_after = e;
                    s.late.retain(|l| l.from != i);
                }
            }
            // the network is well again
            let back = s.p.t;
            s.run(60_000, GOOD, [100, 100]);
            let after = s.silence(0, back).max(s.silence(1, back));
            assert!(after <= 12_000, "seed {seed}: silent for {after} ms");
            // and stays well, over some key changes
            let calm = s.p.t - 30_000;
            let steady = s.silence(0, calm).max(s.silence(1, calm));
            assert!(steady <= 1_000, "seed {seed}: a gap of {steady} ms");
            for g in &s.got {
                let mut ids: Vec<u32> = g.iter().map(|(_, id)| *id).collect();
                ids.sort_unstable();
                let n = ids.len();
                ids.dedup();
                assert_eq!(n, ids.len(), "seed {seed}: delivered twice");
                assert!(n > 100, "seed {seed}: only {n} delivered");
            }
        }
    }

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

    pub(super) fn ip(d: u8) -> Ipv4Addr {
        Ipv4Addr::new(203, 0, 113, d)
    }

    #[test]
    fn the_members_are_not_held_back_with_the_rest() {
        let (tx, rx) = channel();
        let (seen_tx, seen) = channel();
        struct Told(Mutex<std::sync::mpsc::Sender<usize>>);
        impl Hooks for Told {
            fn on_members_changed(&self, m: &[(Ipv4Addr, String)]) {
                self.0.lock().unwrap().send(m.len()).unwrap();
            }
        }
        let hooks: Arc<dyn Hooks> = Arc::new(Told(Mutex::new(seen_tx)));
        let t = thread::spawn(move || hook_loop(rx, hooks, Duration::from_secs(3600)));
        // behind an event that is held for an hour
        tx.send(HookEvent::Endpoints(vec![ip(1)])).unwrap();
        tx.send(HookEvent::Members(vec![(ip(2), "b".to_owned())]))
            .unwrap();
        assert_eq!(seen.recv_timeout(Duration::from_secs(10)), Ok(1));
        drop(tx);
        t.join().unwrap();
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

    // ----- N2: the lighthouse address when the name cannot be resolved -----

    fn hs1_to_lighthouse(out: &Out) -> bool {
        out.udp
            .iter()
            .any(|(to, w, _)| *to == LH_ADDR && matches!(Packet::decode(w), Ok(Packet::Hs1 { .. })))
    }

    #[test]
    fn a_failed_lookup_goes_on_with_the_address_that_is_known() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        // nothing known: a failed lookup sends nothing and waits
        let mut out = Out::default();
        f.e.lh_resolved(w.at(1), None, &mut out);
        assert!(!hs1_to_lighthouse(&out));
        // known (from an earlier lookup or from the last run): the failed
        // lookup no longer holds up the handshake
        let mut f = engine(&w, &me);
        f.e.lh.addr = Some(LH_ADDR);
        let mut out = Out::default();
        f.e.lh_resolved(w.at(1), None, &mut out);
        assert!(hs1_to_lighthouse(&out), "{:?}", out.udp.len());
        // and not a second one while that one is pending
        let mut out = Out::default();
        f.e.lh_resolved(w.at(1), None, &mut out);
        assert!(!hs1_to_lighthouse(&out));
    }

    #[test]
    fn the_timer_starts_the_lighthouse_handshake_without_waiting_for_the_resolver() {
        let w = World::new();
        let me = w.party("e", 2);
        // no address: nothing until the resolver has answered
        let mut f = engine(&w, &me);
        assert!(!hs1_to_lighthouse(&tick(&mut f.e, w.at(100))));
        // an address from the start: the first tick handshakes
        let mut f = engine(&w, &me);
        f.e.lh.addr = Some(LH_ADDR);
        assert!(hs1_to_lighthouse(&tick(&mut f.e, w.at(100))));
    }

    #[test]
    fn after_a_silent_lighthouse_the_engine_reconnects_to_the_known_address() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let _lh = FakeLh::connect(&w, &mut f.e, w.at(0));
        assert!(f.e.lh_usable());
        // nothing is heard for longer than the dead interval: the sessions go
        // and the next tick (no resolver involved) sends a new HS1
        let late = w.at(120_000);
        let out = tick(&mut f.e, late);
        assert!(!f.e.lh_usable());
        assert!(hs1_to_lighthouse(&out), "reconnects to {LH_ADDR} by itself");
    }

    #[test]
    fn the_startup_lookup_remembers_its_answer_and_falls_back_to_it() {
        let d = std::env::temp_dir().join(format!("meshd-lh-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        let wait = Duration::from_secs(5);
        // a literal address needs no lookup and no file
        assert_eq!(
            initial_lighthouse(&d, "203.0.113.1:51820", wait),
            Some(LH_ADDR)
        );
        assert!(!config::last_lighthouse_path(&d).exists());
        // a name that resolves is remembered
        let got = initial_lighthouse(&d, "localhost:51820", wait).expect("localhost resolves");
        assert_eq!(got.port(), 51820);
        assert_eq!(
            config::load_last_lighthouse(&d, "localhost:51820"),
            Some(got)
        );
        // a name that does not resolve falls back to what was remembered
        config::save_last_lighthouse(&d, "no-such-host.invalid:51820", LH_ADDR);
        assert_eq!(
            initial_lighthouse(&d, "no-such-host.invalid:51820", wait),
            Some(LH_ADDR)
        );
        // ... but only for the same setting
        assert_eq!(initial_lighthouse(&d, "other.invalid:51820", wait), None);
    }

    #[test]
    fn the_no_reply_hint_comes_after_the_wait_and_is_repeated_sparingly() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let t0 = w.at(0);
        let (after, every) = (
            f.e.timing.no_reply_hint_after,
            f.e.timing.no_reply_hint_every,
        );
        assert_eq!(
            f.e.no_reply_hint(t0 + after - Duration::from_millis(1)),
            None
        );
        let hint = f.e.no_reply_hint(t0 + after).expect("the hint");
        for needle in [
            "address/port",
            "firewall",
            "clock",
            "two minutes",
            "join string",
        ] {
            assert!(hint.contains(needle), "{hint}");
        }
        // not again until `every` has passed
        assert_eq!(
            f.e.no_reply_hint(t0 + after + every - Duration::from_millis(1)),
            None
        );
        assert!(f.e.no_reply_hint(t0 + after + every).is_some());
    }

    // ----- meshd's own packets never go into the tunnel -----

    /// A UDP or TCP packet; `frag` is the flags and offset of the IPv4 header.
    fn l4(proto: u8, src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), frag: u16, id: u16) -> Vec<u8> {
        let mut p = ip_packet(src.0, dst.0);
        p[4..6].copy_from_slice(&id.to_be_bytes());
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[9] = proto;
        if frag & 0x1fff == 0 {
            p[20..22].copy_from_slice(&src.1.to_be_bytes());
            p[22..24].copy_from_slice(&dst.1.to_be_bytes());
        }
        p
    }

    fn dropped_as_own(e: &mut Engine, now: Instant, pkt: &[u8]) -> bool {
        let before = e.ctr.drop_own;
        let mut out = Out::default();
        e.on_device_packet(now, pkt, &mut out);
        if e.ctr.drop_own != before {
            assert!(out.udp.is_empty() && out.tcp.is_empty());
        }
        e.ctr.drop_own != before
    }

    #[test]
    fn a_packet_from_meshds_own_ports_is_not_sent_into_the_tunnel() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let (now, mesh) = (w.at(0), me.ip());
        let (lan, guest) = (Ipv4Addr::new(192, 0, 2, 5), Ipv4Addr::new(192, 0, 2, 9));
        f.e.set_local(now, &[lan], vec![], &mut Out::default());
        let to = (ip(1), 51820);
        let e = &mut f.e;
        // from the mesh address or any other of ours, and our port
        assert!(dropped_as_own(e, now, &l4(17, (mesh, 4000), to, 0, 1)));
        assert!(dropped_as_own(e, now, &l4(17, (lan, 4000), to, 0, 1)));
        // forwarded for somebody else, another program, another meshd
        assert!(!dropped_as_own(e, now, &l4(17, (guest, 4000), to, 0, 1)));
        assert!(!dropped_as_own(e, now, &l4(17, (mesh, 4001), to, 0, 1)));
        // counted, but not said: nothing has to be reached there
        assert_eq!(e.status(now).counters.drop_own, 2);
        assert_eq!(e.status(now).own_astray, None);
        assert!(!e.status(now).render().contains("meshd's own packets"));
        // TCP: only the connection to the lighthouse
        assert!(!dropped_as_own(e, now, &l4(6, (mesh, 5000), to, 0, 1)));
        e.tcp_ends = Some((5000, SocketAddr::from((to.0, to.1))));
        assert!(dropped_as_own(e, now, &l4(6, (mesh, 5000), to, 0, 1)));
        assert!(!dropped_as_own(
            e,
            now,
            &l4(6, (mesh, 5000), (to.0, 22), 0, 1)
        ));
        assert!(!dropped_as_own(e, now, &l4(6, (mesh, 4000), to, 0, 1)));
        // a datagram in fragments: all of them, and no others
        assert!(dropped_as_own(e, now, &l4(17, (mesh, 4000), to, 0x2000, 7)));
        assert!(dropped_as_own(e, now, &l4(17, (mesh, 4000), to, 100, 7)));
        assert!(!dropped_as_own(e, now, &l4(17, (mesh, 4000), to, 100, 8)));
        assert!(!dropped_as_own(
            e,
            now,
            &l4(17, (mesh, 4001), to, 0x2000, 7)
        ));
        assert!(!dropped_as_own(e, now, &l4(17, (mesh, 4001), to, 100, 7)));
        // IPv6, from our mesh address and the port of the IPv6 socket
        e.policy.prefix6 = Some([0xfd, 1, 2, 3, 4, 5]);
        let mine = e.policy.ip6().unwrap();
        e.port6 = Some(4002);
        let v6 = |sport: u16| {
            let mut p = vec![0u8; 48];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&8u16.to_be_bytes());
            p[6] = 17;
            p[8..24].copy_from_slice(&mine.octets());
            p[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
            p[40..42].copy_from_slice(&sport.to_be_bytes());
            p
        };
        assert!(dropped_as_own(e, now, &v6(4002)));
        assert!(!dropped_as_own(e, now, &v6(4000)));
        // it is said once that is the lighthouse's address
        e.lh.addr = Some(SocketAddr::from((to.0, to.1)));
        assert!(dropped_as_own(e, now, &l4(17, (mesh, 4000), to, 0, 1)));
        let status = e.status(now);
        assert_eq!(status.own_astray, Some(IpAddr::V4(to.0)));
        let text = status.render();
        assert!(
            text.contains("a route leads meshd's own packets to 203.0.113.1 into the tunnel"),
            "{text}"
        );
    }

    #[test]
    fn an_ipv6_address_of_the_lighthouse_is_warned_of_too() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let now = w.at(0);
        let e = &mut f.e;
        e.policy.prefix6 = Some([0xfd, 1, 2, 3, 4, 5]);
        e.port6 = Some(4002);
        let mine = e.policy.ip6().unwrap();
        let to: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&8u16.to_be_bytes());
        p[6] = 17;
        p[8..24].copy_from_slice(&mine.octets());
        p[24..40].copy_from_slice(&to.octets());
        p[40..42].copy_from_slice(&4002u16.to_be_bytes());
        assert!(dropped_as_own(e, now, &p));
        assert_eq!(e.own_astray, None);
        e.lh.addr6 = Some(SocketAddrV6::new(to, 51820, 0, 0));
        assert!(dropped_as_own(e, now, &p));
        assert_eq!(e.own_astray, Some(IpAddr::V6(to)));
    }

    #[test]
    fn the_platform_is_told_where_the_lighthouse_tcp_connection_may_go() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let told = |rx: &Receiver<HookEvent>| {
            rx.try_iter()
                .filter_map(|e| match e {
                    HookEvent::Lighthouse(at) => Some(at),
                    _ => None,
                })
                .last()
        };
        let now = w.at(0);
        f.e.lh.addr = Some(LH_ADDR);
        f.e.update_tcp_addr();
        f.e.finish(now);
        let tcp = f.e.lh.tcp_addr.expect("this configuration has TCP");
        assert_eq!(told(&f.events), Some(vec![tcp]));
        // nothing new, nothing said
        f.e.finish(now);
        assert_eq!(told(&f.events), None);
        // every address of the name, on the same port
        let other: IpAddr = "2001:db8::7".parse().unwrap();
        f.e.lh.named = BTreeSet::from([tcp.ip(), other]);
        f.e.finish(now);
        let mut all = vec![tcp, SocketAddr::new(other, tcp.port())];
        all.sort();
        assert_eq!(told(&f.events), Some(all));
    }

    #[test]
    fn the_platform_has_the_lighthouse_address_before_a_route() {
        let w = World::new();
        let me = w.party("e", 2);
        let mut f = engine(&w, &me);
        let now = w.at(0);
        f.e.finish(now);
        let _ = f.events.try_iter().count();
        // found: told at once, though nothing else changed
        f.e.lh.addr = Some(LH_ADDR);
        f.e.finish(now);
        let IpAddr::V4(first) = LH_ADDR.ip() else {
            unreachable!()
        };
        assert_eq!(last_endpoints(&f.events), Some(vec![first]));
        // moved, and a route comes with the same look: only the new address
        // (a sign-in page may have answered with one of the local network),
        // and the endpoints go out before the route
        f.e.lh_resolved(now, Some((ip(77), 51820).into()), &mut Out::default());
        f.e.table.routes = vec![RouteEntry {
            net: ip(0),
            prefix: 24,
            via: ip(9),
            peer: "r".into(),
        }];
        f.e.finish(now);
        let events: Vec<HookEvent> = f
            .events
            .try_iter()
            .filter(|e| !matches!(e, HookEvent::Members(_) | HookEvent::Lighthouse(_)))
            .collect();
        let [HookEvent::Endpoints(ips), HookEvent::Routes(_)] = &events[..] else {
            panic!(
                "the endpoints first, then the routes: {} events",
                events.len()
            );
        };
        assert_eq!(*ips, [ip(77)]);
    }

    #[test]
    fn hooks_get_the_endpoints_before_the_routes_and_the_exit() {
        struct Order(Mutex<Vec<&'static str>>);
        impl Hooks for Order {
            fn on_routes_changed(&self, _: &[RouteEntry]) {
                self.0.lock().unwrap().push("routes");
            }
            fn on_exit_changed(&self, _: Option<&ExitInfo>) {
                self.0.lock().unwrap().push("exit");
            }
            fn on_endpoints_changed(&self, _: &[Ipv4Addr]) {
                self.0.lock().unwrap().push("endpoints");
            }
        }
        let (tx, rx) = channel();
        let order = Arc::new(Order(Mutex::default()));
        tx.send(HookEvent::Routes(vec![RouteEntry {
            net: ip(0),
            prefix: 24,
            via: ip(9),
            peer: "r".into(),
        }]))
        .unwrap();
        tx.send(HookEvent::Exit(Some(ExitInfo {
            ip: ip(9),
            name: "r".into(),
            ipv6: false,
        })))
        .unwrap();
        tx.send(HookEvent::Endpoints(vec![ip(1)])).unwrap();
        drop(tx);
        hook_loop(rx, order.clone(), Duration::from_millis(10));
        assert_eq!(*order.0.lock().unwrap(), ["endpoints", "routes", "exit"]);
    }
}

#[cfg(test)]
mod stealth_tests {
    //! The engine at rest: the same World as above, with the lighthouse's
    //! doorbell played over `Out::tcp`.

    use super::tests::*;
    use super::*;
    use crate::stealth::{Profiles, Stealth};

    /// The fake lighthouse says nothing by itself.
    fn patient(t: &mut Timing) {
        t.lighthouse_dead_after = Duration::from_secs(86_400);
    }

    /// A node with stealth on and a saved measurement of 40 minutes.
    fn resting_net() -> Net {
        let mut n = net_with(|c| c.stealth = true, patient);
        let mut p = Profiles::default();
        let key = stealth::network_key(&[]);
        p.put(&key, Duration::from_secs(40 * 60), now_unix());
        let settings = stealth::Settings::default();
        n.f.e.stealth = Some(Box::new(Stealth::new(
            settings,
            stealth::Timing::default(),
            p,
            key,
            now_unix(),
            n.w.t0,
        )));
        n
    }

    fn at(n: &Net, secs: u64) -> Instant {
        n.w.at(secs * 1000)
    }

    /// Tick every second up to `to`, returning what went out.
    fn run(n: &mut Net, from: u64, to: u64) -> Vec<Out> {
        (from..to)
            .map(|s| {
                let now = at(n, s);
                tick(&mut n.f.e, now)
            })
            .collect()
    }

    fn tcp_msgs(bell: &mut FakeLh, out: &Out) -> Vec<Message> {
        let as_udp = Out {
            udp: out
                .tcp
                .iter()
                .map(|(w, k)| (LH_ADDR, w.clone(), *k))
                .collect(),
            ..Out::default()
        };
        bell.read(&as_udp)
    }

    fn from_bell(n: &mut Net, bell: &mut FakeLh, now: Instant, m: &Message) -> Out {
        let w = bell.seal(m);
        feed(&mut n.f.e, now, NetPath::LhTcp, &w)
    }

    /// From quiet to RESTING at about `t` seconds; returns the doorbell and
    /// the gap asked for.
    fn go_to_rest(n: &mut Net, t: u64) -> (FakeLh, u32, u64) {
        let now = at(n, t);
        let out = tick(&mut n.f.e, now);
        assert!(n.f.e.quiet(), "not going to rest");
        assert!(n.f.e.ctl.tcp_wanted());
        assert!(out.tcp.is_empty());
        // the connection comes up and the handshake goes over it alone
        let mut out = Out::default();
        n.f.e.on_tcp_up(None, now, &mut out);
        assert!(out.udp.is_empty(), "{:?}", out.udp.len());
        let lh = n.w.party_kind("lh", 1, Kind::Lighthouse, |_| {});
        let mut r = Responder::new(&lh.key, lh.cert.encode().unwrap()).unwrap();
        let Ok(Packet::Hs1 { init_idx, msg }) = Packet::decode(&out.tcp[0].0) else {
            panic!("no HS1 over TCP");
        };
        r.read_msg1(&msg).unwrap();
        let hs2 = Packet::Hs2 {
            resp_idx: 8888,
            init_idx,
            msg: r.write_msg2().unwrap(),
        };
        let out = feed(&mut n.f.e, now, NetPath::LhTcp, &hs2.encode().unwrap());
        let Ok(Packet::Hs3 { msg, .. }) = Packet::decode(&out.tcp[0].0) else {
            panic!("no HS3 over TCP");
        };
        let (sess, _) = r
            .read_msg3(&msg, &n.w.anchor(), |_| Ok(()))
            .map_err(ReadFailure::into_error)
            .unwrap();
        let mut bell = FakeLh {
            sess,
            remote_idx: init_idx,
            local_idx: 8888,
        };
        let out = from_bell(n, &mut bell, now, &Message::Ping(1));
        assert!(out.udp.is_empty());
        assert_eq!(tcp_msgs(&mut bell, &out), [Message::Pong(1)]);
        let now = at(n, t + 1);
        let out = tick(&mut n.f.e, now);
        assert!(out.udp.is_empty());
        let Some(Message::Rest {
            nonce,
            answers: 0,
            ring_in,
            ..
        }) = tcp_msgs(&mut bell, &out).pop()
        else {
            panic!("no Rest");
        };
        let now = at(n, t + 1);
        let out = from_bell(n, &mut bell, now, &Message::RestAck(nonce));
        assert_eq!(out.segments, Some(None));
        assert!(n.f.e.stealth.as_ref().unwrap().resting());
        (bell, ring_in, nonce)
    }

    /// A node at rest forgets whom the lighthouse no longer lists, at once,
    /// but not the exit node in use: its routes would go with it.
    #[test]
    fn a_resting_node_keeps_the_chosen_exit_that_is_no_longer_listed() {
        for chosen in [true, false] {
            let mut n = resting_net();
            let start = at(&n, 0);
            with_peer(&mut n, start);
            run(&mut n, 1, 59);
            let (mut bell, ..) = go_to_rest(&mut n, 60);
            let ip = n.x.ip();
            if chosen {
                // (chosen while at rest: a configured one forbids resting)
                n.f.e.table.exit = Some(crate::routing::ExitInfo {
                    name: "x".into(),
                    ip,
                    ipv6: false,
                });
            }
            let now = at(&n, 70);
            from_bell(&mut n, &mut bell, now, &Message::PeerList(Vec::new()));
            assert_eq!(n.f.e.peers.contains_key(&ip), chosen);
        }
    }

    #[test]
    fn a_node_rests_after_a_quiet_minute_and_then_says_nothing() {
        let mut n = resting_net();
        let start = at(&n, 0);
        with_peer(&mut n, start);
        assert!(!n.f.e.quiet());
        run(&mut n, 1, 59);
        assert!(!n.f.e.quiet(), "not yet");
        let (_bell, ring_in, _) = go_to_rest(&mut n, 60);
        assert!((60..=32 * 60).contains(&ring_in));
        for out in run(&mut n, 62, 62 + u64::from(ring_in)) {
            assert!(out.udp.is_empty(), "UDP from a resting node");
            assert!(out.tcp.is_empty(), "something on the doorbell");
        }
        // its peer sessions have lapsed: it is idle, not dead
        let status = n.f.e.status(at(&n, 200));
        assert_eq!(status.peer("x").unwrap().path, PathState::Idle);
        let line = status.stealth.as_deref().unwrap();
        assert!(line.starts_with("resting; next check-in within"), "{line}");
        assert!(line.ends_with("at least 40 min"), "{line}");
        let text = status.render();
        let lh = text
            .lines()
            .find(|l| l.starts_with("lighthouse: "))
            .unwrap();
        assert!(lh.contains(" up (tcp), heard "), "{lh}");
    }

    #[test]
    fn a_ring_is_answered_on_the_doorbell_alone() {
        let mut n = resting_net();
        let (mut bell, ring_in, nonce) = go_to_rest(&mut n, 60);
        let t = 61 + u64::from(ring_in);
        let now = at(&n, t);
        let out = from_bell(&mut n, &mut bell, now, &Message::Ring(nonce));
        assert!(out.udp.is_empty());
        // peers may still have been sending: counted from, not measured
        assert_eq!(out.segments, Some(None));
        let msgs = tcp_msgs(&mut bell, &out);
        assert!(
            matches!(msgs[..], [Message::Rest { answers, .. }] if answers == nonce),
            "{msgs:?}"
        );
    }

    #[test]
    fn a_silence_with_news_in_it_is_not_measured() {
        let mut n = resting_net();
        let (mut bell, ring_in, mut nonce) = go_to_rest(&mut n, 60);
        let mut t = 61 + u64::from(ring_in);
        // (long past what peers may still have been sending)
        t += 1000;
        let mut ring = |n: &mut Net, bell: &mut FakeLh, t| {
            let now = at(n, t);
            let out = from_bell(n, bell, now, &Message::Ring(nonce));
            let Some(Message::Rest {
                nonce: next,
                ring_in,
                ..
            }) = tcp_msgs(bell, &out).pop()
            else {
                panic!("no Rest");
            };
            nonce = next;
            from_bell(n, bell, now, &Message::RestAck(nonce));
            (out.segments.expect("a reading"), u64::from(ring_in))
        };
        let (_, gap) = ring(&mut n, &mut bell, t);
        t += gap;
        let (silence, gap) = ring(&mut n, &mut bell, t);
        assert!(silence.is_some(), "a quiet one is measured");
        let now = at(&n, t + 1);
        from_bell(
            &mut n,
            &mut bell,
            now,
            &Message::PadData(PadData::default()),
        );
        t += gap;
        let (silence, gap) = ring(&mut n, &mut bell, t);
        assert_eq!(silence, None);
        t += gap;
        assert!(
            ring(&mut n, &mut bell, t).0.is_some(),
            "and the next one is"
        );
    }

    #[test]
    fn a_ping_from_a_peer_does_not_wake_and_gets_no_answer() {
        let mut n = resting_net();
        let (mut sess, mut bell) = rest_beside_a_peer(&mut n);
        let now = at(&n, 65);
        let ping = sess.seal(&Message::Ping(3));
        let relay = Message::Relay {
            ip: n.x.ip(),
            inner: ping,
            pad: 0,
        };
        let out = from_bell(&mut n, &mut bell, now, &relay);
        assert!(n.f.e.quiet());
        assert!(out.udp.is_empty() && out.tcp.is_empty());
    }

    #[test]
    fn another_interface_on_the_same_network_keeps_the_measurement() {
        let mut n = resting_net();
        let home = vec![(Ipv4Addr::new(192, 168, 1, 0), 24)];
        let key = stealth::network_key(&home);
        let docker = (Ipv4Addr::new(172, 17, 0, 0), 16);
        let now = at(&n, 1);
        let mut out = Out::default();
        n.f.e.set_network(now, home.clone(), &mut out);
        let st = n.f.e.stealth.as_mut().unwrap();
        // (measured there)
        let mut saved = Profiles::default();
        saved.put(&key, Duration::from_secs(600), now_unix());
        let timing = st.timing();
        **st = Stealth::new(
            stealth::Settings::default(),
            timing,
            saved,
            key,
            now_unix(),
            now,
        );
        let range = st.range();
        assert!(range.is_some());
        let ips = [Ipv4Addr::new(192, 168, 1, 7), Ipv4Addr::new(172, 17, 0, 1)];
        n.f.e.local_endpoints = vec![SocketAddrV4::new(ips[0], n.f.e.port)];
        n.f.e.set_local(now, &ips, vec![docker, home[0]], &mut out);
        assert_eq!(n.f.e.stealth.as_ref().unwrap().range(), range);
        // another default route: not measured there
        n.f.e.set_network(now, vec![docker], &mut out);
        assert_eq!(n.f.e.stealth.as_ref().unwrap().range(), None);
    }

    #[test]
    fn the_end_of_the_check_probe_is_followed_by_a_ping() {
        let mut n = resting_net();
        let mut out = Out::default();
        // (step 3: nothing)
        n.f.e
            .on_probe(at(&n, 1), 0x103, &ProbeResult::Rang, &mut out);
        assert!(n.lh.read(&out).is_empty());
        n.f.e
            .on_probe(at(&n, 1), 0x100, &ProbeResult::Silent, &mut out);
        assert!(matches!(n.lh.read(&out)[..], [Message::Ping(_)]));
    }

    #[test]
    fn keepalives_that_stop_are_forgotten() {
        let mut n = resting_net();
        let secs = Duration::from_secs;
        n.f.e.on_segments(100, None);
        n.f.e.on_segments(143, Some(secs(600)));
        assert_eq!(n.f.e.keepalives, Some(secs(15)));
        // too short a silence to say
        n.f.e.on_segments(145, Some(secs(60)));
        assert!(n.f.e.keepalives.is_some() && !n.f.e.keepalives_stopped);
        n.f.e.on_segments(147, Some(secs(600)));
        assert!(n.f.e.keepalives.is_none() && n.f.e.keepalives_stopped);
    }

    #[test]
    fn a_direct_handshake_wakes_a_resting_node() {
        let mut n = resting_net();
        go_to_rest(&mut n, 60);
        let now = at(&n, 100);
        n.f.e.on_peer_msg(now, vec![], &n.x.cert.encode().unwrap());
        let party = Party {
            cert: n.x.cert.clone(),
            key: n.x.key,
        };
        let mut x = Remote::new(party, 555);
        let from = SocketAddr::from((ip(50), 4000));
        let hs1 = x.hs1();
        let out = feed(&mut n.f.e, now, NetPath::Direct(from), &hs1);
        assert!(!n.f.e.quiet());
        assert!(!out.udp.is_empty());
    }

    #[test]
    fn a_packet_for_an_address_not_known_yet_wakes() {
        let mut n = resting_net();
        let (mut bell, ..) = go_to_rest(&mut n, 60);
        let me = n.f.e.policy.ip;
        let [a, b, c, _] = me.octets();
        let now = at(&n, 62);
        let mut out = Out::default();
        // (the broadcast address is no peer anyone could add)
        let pkt = ip_packet(me, Ipv4Addr::new(a, b, c, 255));
        n.f.e.on_device_packet(now, &pkt, &mut out);
        assert!(n.f.e.quiet());
        let pkt = ip_packet(me, Ipv4Addr::new(a, b, c, 77));
        n.f.e.on_device_packet(now, &pkt, &mut out);
        assert!(!n.f.e.quiet());
        assert_eq!(n.f.e.ctr.drop_unknown_peer, 2);
        assert!(bell
            .read(&out)
            .iter()
            .any(|m| matches!(m, Message::Register { .. })));
    }

    #[test]
    fn a_packet_for_a_peer_wakes_and_is_delivered() {
        let mut n = resting_net();
        let start = at(&n, 0);
        with_peer(&mut n, start);
        // what the node sends from now on is in the doorbell's session
        let (bell, ..) = go_to_rest(&mut n, 60);
        n.lh = bell;
        // the session has lapsed (and no ring is overdue yet, however short
        // the gap drawn)
        run(&mut n, 62, 125);
        let pkt = ip_packet(n.f.e.policy.ip, n.x.ip());
        let now = at(&n, 125);
        let mut out = Out::default();
        n.f.e.on_device_packet(now, &pkt, &mut out);
        assert!(!n.f.e.quiet());
        let msgs = n.lh.read(&out);
        assert!(
            msgs.iter().any(|m| matches!(m, Message::Register { .. })),
            "{msgs:?}"
        );
        // and on the doorbell too, until UDP is heard again
        assert!(!out.tcp.is_empty());
        let hs1 = msgs
            .into_iter()
            .find_map(|m| match m {
                Message::Relay { inner, .. } => Some(inner),
                _ => None,
            })
            .expect("no handshake with the peer");
        let mut x = Answerer::new(
            Party {
                cert: n.x.cert.clone(),
                key: n.x.key,
            },
            556,
        );
        let w = n.lh.relay_to_engine(n.x.ip(), x.hs2(&hs1));
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        let mut inner: Vec<Vec<u8>> =
            n.lh.read(&out)
                .into_iter()
                .filter_map(|m| match m {
                    Message::Relay { inner, .. } => Some(inner),
                    _ => None,
                })
                .collect();
        let mut sess = x.accept(&n.w, &inner.remove(0));
        let w = n.lh.relay_to_engine(n.x.ip(), sess.seal(&Message::Ping(9)));
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        let got = n.lh.read(&out).into_iter().any(|m| {
            matches!(m, Message::Relay { inner, .. }
                if sess.open(&inner) == Some(Message::Ip(pkt.clone())))
        });
        assert!(got, "the packet that woke the node was lost");
        // over UDP alone again; the doorbell is kept 2 s more, and nothing
        // goes on it
        assert!(out.tcp.is_empty());
        for ms in [125_100, 126_000, 126_999] {
            let now = n.w.at(ms);
            let out = tick(&mut n.f.e, now);
            assert!(out.tcp.is_empty(), "something on the doorbell at {ms}");
            assert!(n.f.e.ctl.tcp_wanted(), "gone at {ms}");
        }
        let now = n.w.at(127_001);
        let out = tick(&mut n.f.e, now);
        assert!(out.tcp.is_empty());
        assert!(!n.f.e.ctl.tcp_wanted());
    }

    #[test]
    fn a_relayed_handshake_on_the_doorbell_wakes() {
        let mut n = resting_net();
        let (mut bell, ..) = go_to_rest(&mut n, 60);
        let cert = n.x.cert.encode().unwrap();
        let now = at(&n, 100);
        n.f.e.on_peer_msg(now, vec![], &cert);
        let party = Party {
            cert: n.x.cert.clone(),
            key: n.x.key,
        };
        let mut x = Remote::new(party, 555);
        let relay = Message::Relay {
            ip: n.x.ip(),
            inner: x.hs1(),
            pad: 0,
        };
        let out = from_bell(&mut n, &mut bell, now, &relay);
        assert!(!n.f.e.quiet());
        assert!(hs2_of(&sent(&out, Some(&mut bell))).is_some(), "no HS2");
    }

    #[test]
    fn a_ring_that_does_not_come_wakes_the_node_and_drops_the_doorbell() {
        let mut n = resting_net();
        let (bell, ring_in, _) = go_to_rest(&mut n, 60);
        n.lh = bell;
        let due = 61 + u64::from(ring_in);
        run(&mut n, 62, due + 9);
        assert!(n.f.e.quiet());
        let now = at(&n, due + 10);
        let out = tick(&mut n.f.e, now);
        assert!(!n.f.e.quiet());
        assert!(out.tcp_reset);
        assert!(n
            .lh
            .read(&out)
            .iter()
            .any(|m| matches!(m, Message::Register { .. })));
        // the range it rests with from now on is smaller
        let (_, hi) = n.f.e.stealth.as_ref().unwrap().range().unwrap();
        assert!(hi < Duration::from_secs(15 * 60), "{hi:?}");
    }

    #[test]
    fn only_our_own_hs1_may_open_a_tcp_connection() {
        let mut n = resting_net();
        go_to_rest(&mut n, 60);
        // a new connection to the lighthouse
        let now = at(&n, 70);
        let mut out = Out::default();
        n.f.e.on_tcp_up(None, now, &mut out);
        let (hs1, _) = out.tcp.first().expect("no HS1 on the new connection");
        assert!(opens_connection(hs1), "{hs1:?}");
        // a handshake with a peer, retried before that HS1 was queued
        let peers = hs1.clone();
        let mut out = Out::default();
        n.f.e
            .relay_wire(n.x.ip(), peers, PacketKind::Handshake, &mut out);
        let (relayed, kind) = out.tcp.first().expect("not relayed over TCP");
        assert_eq!(*kind, PacketKind::Handshake);
        assert!(!opens_connection(relayed), "{relayed:?}");
    }

    #[test]
    fn without_a_rest_ack_the_node_stays_active_and_says_why() {
        let mut n = resting_net();
        let now = at(&n, 60);
        tick(&mut n.f.e, now);
        let mut out = Out::default();
        n.f.e.on_tcp_up(None, now, &mut out);
        // no TCP handshake ever completes
        run(&mut n, 61, 81);
        assert!(!n.f.e.quiet());
        let now = at(&n, 82);
        assert_eq!(
            n.f.e.status(now).stealth.unwrap(),
            "unavailable: no TCP way to the lighthouse"
        );
        assert!(run(&mut n, 82, 300).iter().any(|o| !o.udp.is_empty()));
        assert!(!n.f.e.quiet());
    }

    #[test]
    fn another_network_or_a_sleep_wakes_at_once() {
        let mut n = resting_net();
        go_to_rest(&mut n, 60);
        let mut out = Out::default();
        n.f.e.on_slept(at(&n, 70), &mut out);
        assert!(!n.f.e.quiet() && out.tcp_reset);
        let (bell, ..) = go_to_rest(&mut n, 80);
        n.lh = bell;
        let mut out = Out::default();
        n.f.e.set_local(
            at(&n, 90),
            &[Ipv4Addr::new(192, 168, 9, 9)],
            vec![],
            &mut out,
        );
        assert!(!n.f.e.quiet() && out.tcp_reset);
        assert!(n
            .lh
            .read(&out)
            .iter()
            .any(|m| matches!(m, Message::Register { .. })));
    }

    /// A session with the peer "x" that it last used at 50 s; at rest at
    /// 60 s.
    fn rest_beside_a_peer(n: &mut Net) -> (RemoteSess, FakeLh) {
        let start = at(n, 0);
        let (_x, mut sess) = with_peer(n, start);
        let w = n.lh.relay_to_engine(n.x.ip(), sess.seal(&Message::Ping(1)));
        let now = at(n, 50);
        feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        let (bell, ..) = go_to_rest(n, 60);
        (sess, bell)
    }

    fn relayed(n: &Net, inner: Vec<u8>) -> Message {
        Message::Relay {
            ip: n.x.ip(),
            inner,
            pad: 0,
        }
    }

    /// The handshakes and data for the peer that `out` sends over the
    /// doorbell.
    fn to_peer(bell: &mut FakeLh, out: &Out) -> Vec<Packet> {
        tcp_msgs(bell, out)
            .into_iter()
            .filter_map(|m| match m {
                Message::Relay { inner, .. } => Packet::decode(&inner).ok(),
                _ => None,
            })
            .collect()
    }

    fn starts_a_handshake(p: &[Packet]) -> bool {
        p.iter().any(|p| matches!(p, Packet::Hs1 { .. }))
    }

    #[test]
    fn a_lapsed_session_still_receives_and_what_comes_wakes() {
        let mut n = resting_net();
        let (mut sess, mut bell) = rest_beside_a_peer(&mut n);
        // 5/6 of 60 s after going quiet: nothing is sent on it any more
        run(&mut n, 62, 116);
        assert_eq!(
            n.f.e.status(at(&n, 116)).peer("x").unwrap().path,
            PathState::Idle
        );
        // the peer, which may use it for 60 s, still does
        let pkt = ip_packet(n.x.ip(), n.f.e.policy.ip);
        let w = sess.seal(&Message::Ip(pkt.clone()));
        let now = at(&n, 118);
        let msg = relayed(&n, w);
        let out = from_bell(&mut n, &mut bell, now, &msg);
        assert!(!n.f.e.quiet());
        assert_eq!(out.dev, vec![pkt]);
        let sent = to_peer(&mut bell, &out);
        assert!(starts_a_handshake(&sent), "{}", sent.len());
        assert!(
            !sent.iter().any(|p| matches!(p, Packet::Data { .. })),
            "sent on the lapsed session"
        );
    }

    #[test]
    fn a_lapsed_session_goes_well_after_the_peer_gave_it_up() {
        let mut n = resting_net();
        rest_beside_a_peer(&mut n);
        run(&mut n, 62, 130);
        assert!(!n.f.e.peers[&n.x.ip()].sessions.is_empty());
        run(&mut n, 131, 137);
        assert!(n.f.e.peers[&n.x.ip()].sessions.is_empty());
    }

    #[test]
    fn data_for_an_unknown_session_starts_a_handshake_now_and_then() {
        let mut n = resting_net();
        let cert = n.x.cert.encode().unwrap();
        let now = at(&n, 1);
        n.f.e.on_peer_msg(now, vec![], &cert);
        let (mut bell, ..) = go_to_rest(&mut n, 60);
        let stray = Packet::Data {
            receiver_idx: 0xdead_beef,
            counter: 1,
            ciphertext: vec![0; 32],
        }
        .encode()
        .unwrap();
        let msg = relayed(&n, stray);
        let now = at(&n, 100);
        let out = from_bell(&mut n, &mut bell, now, &msg);
        assert!(!n.f.e.quiet());
        assert!(starts_a_handshake(&to_peer(&mut bell, &out)));
        // one at a time, and not at once again after a failure
        let hs = n.f.e.peers.get_mut(&n.x.ip()).unwrap().hs.take().unwrap();
        n.f.e.inits.remove(&hs);
        let now = at(&n, 101);
        let out = from_bell(&mut n, &mut bell, now, &msg);
        assert!(!starts_a_handshake(&to_peer(&mut bell, &out)));
        let now = at(&n, 104);
        let out = from_bell(&mut n, &mut bell, now, &msg);
        assert!(starts_a_handshake(&to_peer(&mut bell, &out)));
    }

    /// The stray data, relayed as from `x`; does a handshake start?
    fn stray_from_x(n: &mut Net, secs: u64) -> bool {
        let now = at(n, secs);
        let w = n.lh.relay_to_engine(n.x.ip(), super::tests::stray_data());
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &w);
        sent(&out, Some(&mut n.lh)).iter().any(|s| {
            matches!(
                s,
                Sent::Direct(_, Packet::Hs1 { .. }) | Sent::Relayed(_, Packet::Hs1 { .. })
            )
        })
    }

    #[test]
    fn without_stealth_too_relayed_data_for_an_unknown_session_starts_a_handshake() {
        let mut n = net_with(|_| {}, patient);
        let cert = n.x.cert.encode().unwrap();
        // not a peer we know of
        assert!(!stray_from_x(&mut n, 1));
        n.f.e.on_peer_msg(at(&n, 2), vec![], &cert);
        assert!(stray_from_x(&mut n, 2));
        // as when both ends restarted: one handshake, however many strays,
        // and none while it is under way
        assert!(!stray_from_x(&mut n, 3));
        assert!(!stray_from_x(&mut n, 6));
        // given up: again, 3 s after the last one started and not before (the
        // strays that started nothing have not put that off)
        let give_up = |n: &mut Net| {
            let hs = n.f.e.peers.get_mut(&n.x.ip()).unwrap().hs.take().unwrap();
            n.f.e.inits.remove(&hs);
        };
        give_up(&mut n);
        assert!(stray_from_x(&mut n, 7));
        give_up(&mut n);
        assert!(!stray_from_x(&mut n, 9));
        assert!(stray_from_x(&mut n, 10));
    }

    #[test]
    fn a_doorbell_that_stays_silent_after_a_wake_is_replaced() {
        let mut n = resting_net();
        let cert = n.x.cert.encode().unwrap();
        let now = at(&n, 1);
        n.f.e.on_peer_msg(now, vec![], &cert);
        let (mut bell, ..) = go_to_rest(&mut n, 60);
        let pkt = ip_packet(n.f.e.policy.ip, n.x.ip());
        let woke = at(&n, 100);
        let mut out = Out::default();
        n.f.e.on_device_packet(woke, &pkt, &mut out);
        assert!(!out.tcp_reset && !out.tcp_replace);
        // asked over the doorbell alone after 1 s, replaced after 2
        let out = tick(&mut n.f.e, woke + Duration::from_secs(101 - 100));
        assert!(tcp_msgs(&mut bell, &out)
            .iter()
            .any(|m| matches!(m, Message::Ping(_))));
        assert!(!out.tcp_replace);
        assert!(tick(&mut n.f.e, woke + Duration::from_secs(102 - 100)).tcp_replace);
        assert!(!tick(&mut n.f.e, woke + Duration::from_secs(103 - 100)).tcp_replace);
        // what was to go through the lighthouse is still here
        assert!(!n.f.e.peers[&n.x.ip()].queue.is_empty());
    }

    #[test]
    fn a_doorbell_that_answers_after_a_wake_is_kept() {
        let mut n = resting_net();
        let cert = n.x.cert.encode().unwrap();
        let now = at(&n, 1);
        n.f.e.on_peer_msg(now, vec![], &cert);
        let (mut bell, ..) = go_to_rest(&mut n, 60);
        let pkt = ip_packet(n.f.e.policy.ip, n.x.ip());
        let woke = at(&n, 100);
        let mut out = Out::default();
        n.f.e.on_device_packet(woke, &pkt, &mut out);
        let now = woke + Duration::from_millis(50);
        from_bell(&mut n, &mut bell, now, &Message::Pong(1));
        assert!(n.f.e.doubt.is_none());
        assert!(!tick(&mut n.f.e, woke + Duration::from_secs(102 - 100)).tcp_replace);
    }

    /// Woken, and then heard over UDP: returns the doorbell and what went out.
    fn wake_onto_udp(n: &mut Net) -> (FakeLh, Out) {
        let cert = n.x.cert.encode().unwrap();
        let now = at(n, 1);
        n.f.e.on_peer_msg(now, vec![], &cert);
        let (mut bell, ..) = go_to_rest(n, 60);
        let pkt = ip_packet(n.f.e.policy.ip, n.x.ip());
        let now = at(n, 100);
        n.f.e.on_device_packet(now, &pkt, &mut Out::default());
        let answer = bell.seal(&Message::Pong(1));
        let out = feed(&mut n.f.e, now, NetPath::Direct(LH_ADDR), &answer);
        (bell, out)
    }

    #[test]
    fn when_udp_takes_over_the_doorbell_is_kept_only_to_receive() {
        let mut n = resting_net();
        let (mut bell, out) = wake_onto_udp(&mut n);
        assert!(out.tcp.is_empty());
        assert!(
            bell.read(&out)
                .iter()
                .any(|m| matches!(m, Message::Ping(_))),
            "nothing over UDP alone"
        );
        assert!(n.f.e.ctl.lingering() && n.f.e.ctl.tcp_wanted());
        // what was on its way is received, and answered over UDP
        let now = at(&n, 101);
        let out = from_bell(&mut n, &mut bell, now, &Message::Ping(7));
        assert!(out.tcp.is_empty(), "something on the doorbell");
        assert!(bell.read(&out).contains(&Message::Pong(7)));
        let now = at(&n, 103);
        let out = tick(&mut n.f.e, now);
        assert!(out.tcp.is_empty());
        assert!(!n.f.e.ctl.lingering() && !n.f.e.ctl.tcp_wanted());
    }

    #[test]
    fn a_doorbell_that_dies_while_it_lingers_is_not_made_again() {
        let mut n = resting_net();
        wake_onto_udp(&mut n);
        let now = at(&n, 101);
        n.f.e.on_tcp_down(now, &mut Out::default());
        assert!(!n.f.e.ctl.lingering() && !n.f.e.ctl.tcp_wanted());
        assert!(!n.f.e.quiet());
    }

    /// The digest a node sends is of the list as it was sent to it, whatever
    /// it made of it.
    #[test]
    fn what_is_refused_counts_as_had() {
        let mut n = resting_net();
        let now = at(&n, 1);
        let peer = |n: &Net, name: &str, last, edit: fn(&mut Cert)| {
            let cert = n.w.party_kind(name, last, Kind::Node, edit).cert;
            (cert.ip, cert.encode().unwrap())
        };
        // an endpoint that is the lighthouse's own address
        let good = peer(&n, "p", 10, |_| {});
        let refused_ep = vec![v4_of(LH_ADDR).unwrap()];
        // a certificate that has run out
        let expired = peer(&n, "q", 11, |c| c.not_after = c.not_before + 1);
        // an older certificate of a peer already held, as after a restart of
        // the lighthouse
        let newer = peer(&n, "r", 12, |c| c.serial = 9);
        let older = peer(&n, "r", 12, |c| c.serial = 8);
        n.f.e.on_peer_msg(now, vec![], &newer.1);
        n.f.e.on_peer_msg(now, refused_ep.clone(), &good.1);
        n.f.e.on_peer_msg(now, vec![], &expired.1);
        n.f.e.on_peer_msg(now, vec![], &older.1);
        assert!(!n.f.e.peers.contains_key(&expired.0));
        let sent = vec![
            (good.0, good.1, refused_ep),
            (expired.0, expired.1, vec![]),
            (older.0, older.1, vec![]),
        ];
        assert_eq!(n.f.e.have().nodes, list_digest(sent));
    }

    /// Packets that lead nowhere, injected at a resting node.
    #[test]
    fn a_packet_without_an_owner_wakes_but_not_again_and_again() {
        let mut n = resting_net();
        go_to_rest(&mut n, 60);
        let me = n.f.e.policy.ip;
        let now = at(&n, 100);
        let send = |n: &mut Net, dst: [u8; 4]| {
            let pkt = ip_packet(me, Ipv4Addr::from(dst));
            n.f.e.on_device_packet(now, &pkt, &mut Out::default());
        };
        // what a system sends out of every interface on its own
        for dst in [[224, 0, 0, 251], [255, 255, 255, 255], [169, 254, 1, 1]] {
            send(&mut n, dst);
            assert!(n.f.e.quiet(), "woken by {dst:?}");
        }
        send(&mut n, [198, 51, 100, 7]);
        assert!(!n.f.e.quiet(), "no route: not woken");
        // going to rest again, and the same address again
        let now = at(&n, 200);
        tick(&mut n.f.e, now);
        assert!(n.f.e.quiet(), "not going to rest");
        let now = at(&n, 201);
        let pkt = ip_packet(me, Ipv4Addr::from([198, 51, 100, 7]));
        n.f.e.on_device_packet(now, &pkt, &mut Out::default());
        assert!(n.f.e.quiet(), "woken again within 5 minutes");
        let now = at(&n, 401);
        n.f.e.on_device_packet(now, &pkt, &mut Out::default());
        assert!(!n.f.e.quiet());
    }

    #[test]
    fn with_stealth_off_a_quiet_node_keeps_pinging_and_registering() {
        let mut n = net_with(|_| {}, patient);
        assert!(n.f.e.stealth.is_none());
        let start = at(&n, 0);
        with_peer(&mut n, start);
        let outs = run(&mut n, 1, 120);
        assert!(!n.f.e.quiet() && !n.f.e.ctl.tcp_wanted());
        assert!(outs.iter().all(|o| o.tcp.is_empty() && o.probes.is_empty()));
        assert!(outs.iter().filter(|o| !o.udp.is_empty()).count() > 20);
        assert_eq!(n.f.e.status(at(&n, 120)).stealth, None);
    }
}
