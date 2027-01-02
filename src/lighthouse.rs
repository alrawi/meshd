//! The lighthouse daemon: enrollment endpoint, introducer and relay on one
//! UDP socket.
//!
//! The lighthouse reads `ca.pub`, `lighthouse.key`, `lighthouse.cert` and
//! `crl`, and writes `pending/` through [`ca::write_pending`]. It also reads
//! `mesh.secrets`, the keys of the obfuscation layer (the mesh secret and, in
//! the grace window of a rotation, the previous one), watches it for a
//! rotation and rewrites it when a previous secret expires. It never opens
//! `ca.key`.
//!
//! Every datagram goes through [`crate::obfs`] on the way in and out: one that
//! does not carry a valid tag is dropped before anything else sees it (no
//! rate limiter, no half-open table, no parsing) and is only counted.
//!
//! Threads: one runs the socket loop (handshakes, sessions, REGISTER, RELAY,
//! CRL reload); a second does the enrollment disk work so a slow disk or a
//! busy `ca.lock` can never stall relaying. State lives in the socket thread
//! alone, so there is no locking; [`Stats`] are atomics.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, ToSocketAddrs, UdpSocket,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::ca::{self, EnrollStatus};
use crate::cert::{net_contains, now_unix, Cert, Crl, Kind};
use crate::config::public_from_private;
use crate::endpoint::{endpoint6_allowed, endpoint_allowed};
use crate::error::{Error, Result};
use crate::hs::{hs1_key, HalfOpenTable, HALF_OPEN_CAP, HALF_OPEN_EXPIRY, LH_HALF_OPEN_PER_SOURCE};
use crate::limiter::{IpLimiter, Limit, TokenBucket};
use crate::obfs::{
    kind_of_message, now_ts, Addressee, Drops, Obfs, PacketKind, PadPolicy, MAX_DATAGRAM6, OVERHEAD,
};
use crate::pad::{relay_pad_within, Link, PadData};
use crate::platform::sys;
use crate::secrets::{self, SecretSet};
use crate::session::{ReadFailure, Responder, Session, TrustAnchor};
use crate::stealth::{TurnTiming, Turns};
use crate::tcp::{Bind, TcpEvent, TcpHub, TcpLimits, TcpServer};
use crate::web::WebConfig;
use crate::wire::{
    list_digest, Have, Message, Packet, SecretBytes, MAX_ENDPOINTS, MAX_PEER_LIST, MAX_RING_IN,
    PKT_DATA,
};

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
/// Probe connections one node may hold at once; the oldest are closed.
const MAX_PROBES_PER_NODE: usize = 12;

/// Where a packet came from, and so where its answer goes: a UDP address,
/// or one TCP connection (`conn` is not 0 then, and `addr` is the peer's
/// address on it). Everything the lighthouse keeps about a node's path (its
/// observed address, the path its handshake arrived on, half-open handshakes)
/// is one of these, so TCP nodes get sessions, relaying and replies by the
/// same code as UDP nodes. A TCP connection is never advertised to other
/// nodes as an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PathId {
    addr: SocketAddr,
    conn: u64,
}

impl PathId {
    /// Does it go in datagrams of its own over IPv6?
    fn over_ipv6(&self) -> bool {
        !self.is_tcp() && self.addr.is_ipv6()
    }

    fn udp(addr: impl Into<SocketAddr>) -> PathId {
        PathId {
            addr: addr.into(),
            conn: 0,
        }
    }

    fn tcp(addr: impl Into<SocketAddr>, conn: u64) -> PathId {
        PathId {
            addr: addr.into(),
            conn,
        }
    }

    fn ip(&self) -> IpAddr {
        self.addr.ip()
    }

    fn is_tcp(&self) -> bool {
        self.conn != 0
    }
}

/// What the lighthouse's packet thread is fed: datagrams that already
/// opened (by the UDP reader and the TCP connections' readers) and the end
/// of TCP connections.
enum Event {
    Datagram {
        path: PathId,
        packet: Vec<u8>,
        datagram_len: usize,
        epoch: u32,
    },
    TcpClosed(u64),
}

#[derive(Clone, Debug)]
pub struct Timing {
    /// A node counts as online (and is introduced to others) this long after
    /// its last authenticated packet.
    pub peer_fresh: Duration,
    pub half_open_expiry: Duration,
    /// How often the `crl` file is checked for changes.
    pub crl_check: Duration,
    /// How often `mesh.secrets` is checked for a rotation, and the previous
    /// secret for expiry.
    pub secrets_check: Duration,
    /// A rotation's SECRET goes to each online node after a random delay of
    /// up to this long, so that the burst of one datagram per node is
    /// spread out. (A rotation is still visible as a burst to anyone
    /// watching the lighthouse's port; see DESIGN.md.)
    pub rotation_stagger: Duration,
    /// When the copies of a `--grace 0` rotation's SECRET go out, counted from
    /// the first one: a loss burst takes out one copy, not all three.
    pub secret_copies: [Duration; 3],
    /// A packet of an older session that arrives within this long after a
    /// newer session of the same node sent one is taken for a reordered
    /// straggler: it does not move the session (and path) the lighthouse
    /// sends the node on back. After it, the latest speaker wins.
    pub reorder_slack: Duration,
    /// A UDP path the node was on before counts as live for the fallback
    /// when its closed TCP connection was the node's path (see
    /// `Route::conn_closed`) if it carried a packet this recently.
    pub alt_fresh: Duration,
    /// A REGISTER naming an old secret epoch is not answered with SECRET
    /// again this soon after one went to the same session.
    pub secret_resend_gap: Duration,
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
    /// A resting node has this long past its ring to answer; so long its
    /// session, its connection and its place among the online nodes are kept.
    pub rest_grace: Duration,
    /// How long a probe connection stays open after its ring.
    pub probe_linger: Duration,
    /// Probing is by turns (see [`Turns`]): the longest one lasts, how often
    /// a waiting node asks again, and how late it may be.
    pub probe_slot: Duration,
    pub probe_ask: Duration,
    pub probe_queue_grace: Duration,
    /// A turn without a probe connection this long is over. Longer than a
    /// node leaves between probes: a lost one is made again after 3 min.
    pub probe_idle: Duration,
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
            secrets_check: Duration::from_secs(1),
            rotation_stagger: Duration::from_secs(1),
            secret_copies: [
                Duration::ZERO,
                Duration::from_secs(1),
                Duration::from_secs(3),
            ],
            reorder_slack: Duration::from_millis(250),
            alt_fresh: Duration::from_secs(10),
            secret_resend_gap: Duration::from_secs(1),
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
            rest_grace: Duration::from_secs(30),
            probe_linger: Duration::from_secs(5),
            probe_slot: Duration::from_secs(65 * 60),
            probe_ask: Duration::from_secs(5 * 60),
            probe_queue_grace: Duration::from_secs(3 * 60),
            probe_idle: Duration::from_secs(5 * 60),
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
    /// The IPv6 UDP address. `None`: every IPv6 address at the port of
    /// `listen`, if that one is every IPv4 address; without IPv6 on the
    /// machine there is none.
    pub listen6: Option<SocketAddrV6>,
    /// TCP addresses to listen on for the TCP fallback (`--listen-tcp`,
    /// `listen_tcp` in `mesh.toml`). Empty: no TCP.
    pub listen_tcp: Vec<SocketAddrV4>,
    /// The HTTPS fallback's loopback listener (`[web]` in `mesh.toml`, which
    /// is read again while running for a changed path or domain).
    pub web: Option<WebConfig>,
    /// Caps and times of the TCP side.
    pub tcp: TcpLimits,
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
    /// Test-only (not read from any file or flag): while the flag is set, do
    /// not send SECRET messages, so that a test can look at a node that has
    /// not learned a rotation yet. The test clears the flag when it is done
    /// looking (no clock involved).
    pub hold_secret_for_test: Option<Arc<AtomicBool>>,
    /// Test-only (not read from any file or flag): while the flag is set,
    /// the packet thread takes nothing from its input queue, so that a test
    /// can fill the queue and see who gets in.
    pub pause_for_test: Option<Arc<AtomicBool>>,
    /// Test-only (not read from any file or flag): seconds added to the
    /// clock that decides whether a node's certificate is still good for a
    /// SECRET, so that a test can expire one without waiting for it.
    pub cert_clock_skew_for_test: Option<Arc<AtomicU64>>,
    /// How often a TCP listener that could not be bound is tried again.
    pub tcp_bind_retry: Duration,
    /// How many TCP datagrams may wait for the packet thread at once; the
    /// rest of the input queue is for UDP.
    pub tcp_queue: usize,
}

impl LighthouseOpts {
    pub fn new(dir: PathBuf, listen: SocketAddrV4) -> Self {
        LighthouseOpts {
            dir,
            listen,
            listen6: None,
            listen_tcp: Vec::new(),
            web: None,
            tcp: TcpLimits::default(),
            timing: Timing::default(),
            allow_loopback_endpoints: false,
            pad_data: None,
            panic_worker_for_test: false,
            hold_secret_for_test: None,
            pause_for_test: None,
            cert_clock_skew_for_test: None,
            tcp_bind_retry: Duration::from_secs(30),
            tcp_queue: TCP_EVENT_QUEUE,
        }
    }
}

#[derive(Default)]
struct Counters {
    web_nodes: Mutex<BTreeSet<String>>,
    /// The announcement is that the fallback is off.
    web_off: AtomicBool,
    /// Who is connected now, and who of them by the plain TCP stream.
    connected_names: Mutex<Vec<String>>,
    plain_tcp_names: Mutex<Vec<String>>,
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
    /// SECRET messages sent (pushes after a rotation and REGISTER replies).
    secrets_sent: AtomicU64,
    /// The same, by the mesh address of the node sent to.
    secrets_by_node: Mutex<HashMap<Ipv4Addr, u64>>,
    /// Rotations picked up from `mesh.secrets` while running.
    rotations: AtomicU64,
    /// REGISTERs from a node that claims a secret epoch above this
    /// lighthouse's (a wrong file on the node, or a restored-from-backup
    /// lighthouse).
    registers_ahead: AtomicU64,
    /// The epoch of the current secret, and the end of the previous one's
    /// grace (0: none).
    secret_epoch: AtomicU32,
    previous_until: AtomicU64,
    nodes_online: AtomicUsize,
    web_names: Mutex<Vec<String>>,
    /// The nodes measuring their router, and how many wait to.
    measuring: Mutex<(Vec<String>, usize)>,
    /// The resting nodes, and how long until each is rung.
    resting: Mutex<Vec<(String, u64)>>,
    /// When this run began.
    since: std::sync::OnceLock<Instant>,
    /// Online nodes whose last REGISTER named the current epoch.
    nodes_current_epoch: AtomicUsize,
    /// Datagrams that opened but found the packet thread's queue full.
    rx_queue_full: AtomicU64,
    /// TCP connections closed because their node was revoked or expired, or
    /// replaced by a newer one over the per-node cap.
    tcp_closed_revoked: AtomicU64,
    tcp_closed_over_cap: AtomicU64,
    /// TCP datagrams refused because TCP's share of the input queue was
    /// full.
    tcp_queue_full: AtomicU64,
    tcp_fell_back_to_alt: AtomicU64,
    /// Gauges, refreshed every housekeeping tick.
    half_open: AtomicUsize,
    limiter_entries: AtomicUsize,
}

fn names(list: &[String]) -> String {
    match list {
        [] => "none".to_owned(),
        l => l.join(", "),
    }
}

fn measuring_line((names, waiting): &(Vec<String>, usize)) -> String {
    if names.is_empty() && *waiting == 0 {
        return String::new();
    }
    format!(
        "\x20 measuring their router: {} ({waiting} waiting)\n",
        names.join(", ")
    )
}

fn resting_line(list: &[(String, u64)]) -> String {
    if list.is_empty() {
        return String::new();
    }
    let each: Vec<String> = list
        .iter()
        .map(|(name, secs)| {
            format!(
                "{name} (resting, next check-in in {} min)",
                secs.div_ceil(60)
            )
        })
        .collect();
    format!("\x20 resting nodes: {}\n", each.join(", "))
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
             \x20 nodes connected now: {}; by plain TCP: {}; by HTTPS: {}; up {} s\n\
             \x20 handshakes ok {} rejected {} limited {}\n\
             \x20 enrollment accepted {} limited {} queue full {} errors {}\n\
             \x20 relayed {} (data {}, handshake {}), dropped {}, limited {}, relayed without the lighthouse's own padding (budget used up) {}\n\
             \x20 obfuscation drops: {} without a valid tag, {} from another meshd wire version, {} stale (clock more than 2 min off or an old recording), {} replayed, {} refused (replay cache full)\n\
             \x20 packets too large for one datagram, not sent: {}; datagrams dropped for a full input queue: {}\n\
             {}{}{}\
             \x20 tcp: {} connections ({} not yet authenticated); accepted {}, refused over a cap {}, authenticated {}, ended without authenticating {}, violations {}, queue drops {} data / {} control, write stalls {}, idle closed {}, closed unbound at the deadline {}, enrollment connections expired {}, closed for a retired stream key {}, closed for revocation {}, over the per-node cap {}, datagrams refused for TCP's share of the input queue {}\n\
             \x20 mesh secret: epoch {}{}; {} of {} online nodes on the current epoch; {} datagrams accepted under the previous secret; {} SECRET messages sent, {} rotations picked up",
            self.nodes_online,
            self.half_open,
            self.limiter_entries,
            names(&self.connected_names),
            names(&self.plain_tcp_names),
            names(&self.web_tcp_names),
            self.up_secs,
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
            self.oversize,
            self.rx_queue_full,
            match &self.tcp_error {
                Some(e) => format!(
                    "\x20 tcp: NOT LISTENING: {e} (UDP is unaffected; the bind is retried)\n"
                ),
                None => String::new(),
            },
            match (&self.web_error, self.web_addr) {
                (Some(e), _) => format!(
                    "\x20 https: NOT LISTENING: {e} (UDP is unaffected)\n"
                ),
                (None, Some(a)) => format!(
                    "\x20 https: listening on {a} for the web server; requests refused {}, \
                     connections closed to make room {}; {}: {}\n",
                    self.web_refused,
                    self.web_evicted,
                    if self.web_off {
                        "nodes told that it is off"
                    } else {
                        "nodes that have the address"
                    },
                    if self.web_nodes.is_empty() {
                        "none yet".to_owned()
                    } else {
                        self.web_nodes.join(", ")
                    }
                ),
                (None, None) => String::new(),
            },
            measuring_line(&self.measuring) + &resting_line(&self.resting),
            self.tcp_connections,
            self.tcp_unauthenticated,
            self.tcp_accepted,
            self.tcp_rejected_cap,
            self.tcp_authenticated,
            self.tcp_unauthenticated_closed,
            self.tcp_violations,
            self.tcp_queue_dropped_data,
            self.tcp_queue_dropped_control,
            self.tcp_write_stalls,
            self.tcp_idle_closed,
            self.tcp_unbound_closed,
            self.tcp_enroll_expired,
            self.tcp_stale_key_closed,
            self.tcp_closed_revoked,
            self.tcp_closed_over_cap,
            self.tcp_queue_full,
            self.secret_epoch,
            match self.secret_previous_until {
                Some(t) => format!(
                    " (previous secret accepted until {})",
                    crate::cert::format_time(t)
                ),
                None => String::new(),
            },
            self.nodes_current_epoch,
            self.nodes_online,
            self.obfs_previous_key,
            self.secrets_sent,
            self.rotations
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
    /// The epoch of the current mesh secret, and, in a rotation's grace
    /// window, when the previous one stops being accepted (Unix time).
    pub secret_epoch: u32,
    pub secret_previous_until: Option<u64>,
    /// Online nodes whose last REGISTER named the current epoch (the rest
    /// are on an older secret and have not been updated yet, or never will).
    pub nodes_current_epoch: usize,
    /// Datagrams accepted under the previous secret.
    pub obfs_previous_key: u64,
    /// SECRET messages sent, and rotations picked up while running.
    pub secrets_sent: u64,
    pub rotations: u64,
    /// REGISTERs that claimed a secret epoch above the lighthouse's.
    pub registers_ahead: u64,
    /// Half-open handshakes held now.
    pub half_open: usize,
    /// Source addresses tracked by the rate limiters now.
    pub limiter_entries: usize,
    /// Datagrams dropped because the packet thread's queue was full.
    pub rx_queue_full: u64,
    /// TCP: authenticated connections and ones still unauthenticated now;
    /// connections accepted, refused over a cap, authenticated, ended
    /// without ever authenticating, and protocol violations (nothing is
    /// ever answered to one).
    pub tcp_connections: usize,
    pub tcp_unauthenticated: usize,
    pub tcp_accepted: u64,
    pub tcp_rejected_cap: u64,
    pub tcp_authenticated: u64,
    pub tcp_unauthenticated_closed: u64,
    pub tcp_violations: u64,
    /// DATA and control datagrams dropped from the send queue of a slow
    /// connection, writes that stalled, idle connections closed.
    pub tcp_queue_dropped_data: u64,
    pub tcp_queue_dropped_control: u64,
    pub tcp_write_stalls: u64,
    pub tcp_idle_closed: u64,
    pub tcp_unbound_closed: u64,
    pub tcp_enroll_expired: u64,
    pub tcp_stale_key_closed: u64,
    /// Why the TCP listener is not up although it should be (the bind
    /// failed; it is retried).
    pub tcp_error: Option<String>,
    /// The HTTPS fallback's listener: where it is, or why it is not there.
    pub web_addr: Option<SocketAddr>,
    pub web_error: Option<String>,
    pub web_refused: u64,
    pub web_evicted: u64,
    /// The names of the nodes that have the announced HTTPS address (or,
    /// with `web_off`, that heard it is off). Having it says nothing about
    /// whether HTTPS works from where they are.
    pub web_nodes: Vec<String>,
    pub web_off: bool,
    /// The nodes connected now, and those of them on the plain TCP stream.
    pub connected_names: Vec<String>,
    pub plain_tcp_names: Vec<String>,
    pub web_tcp_names: Vec<String>,
    /// The nodes that measure their router now, and how many wait to.
    pub measuring: (Vec<String>, usize),
    /// The resting nodes (silent until rung; they count as online), with
    /// the seconds until each one's ring.
    pub resting: Vec<(String, u64)>,
    /// Seconds since this run of the lighthouse began.
    pub up_secs: u64,
    /// Connections closed because their node was revoked (or timed out), and
    /// because a node opened more than its share.
    pub tcp_closed_revoked: u64,
    pub tcp_closed_over_cap: u64,
    pub tcp_queue_full: u64,
    /// Nodes moved to their previous path when their TCP connection closed.
    pub tcp_fell_back_to_alt: u64,
}

/// The TCP hub, once there is one: the packet thread and the enrollment
/// worker send through it, and it can appear after start (a TCP bind that
/// failed is retried).
#[derive(Clone, Default)]
struct HubCell(Arc<Mutex<Option<TcpHub>>>);

impl HubCell {
    fn get(&self) -> Option<TcpHub> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, hub: TcpHub) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(hub);
    }
}

fn set_error(cell: &Mutex<Option<String>>, error: Option<String>) {
    *cell.lock().unwrap_or_else(PoisonError::into_inner) = error;
}

/// The plain stream over IPv6 too: on every entry of `listen` that is for
/// all addresses, or for the one UDP is on, the same port at the address UDP
/// has over IPv6 (`udp`: the two). Failing this takes nothing from IPv4.
fn listen_tcp6(server: &TcpServer, listen: &[SocketAddrV4], udp: (Ipv4Addr, Ipv6Addr)) {
    // (they were bound in order, and the port may have been left to us)
    for (a, bound) in listen.iter().zip(server.local_addrs()) {
        if !a.ip().is_unspecified() && *a.ip() != udp.0 {
            continue;
        }
        let a6 = SocketAddrV6::new(udp.1, bound.port(), 0, 0);
        if let Err(e) = server.listen6(a6) {
            crate::errln!(
                "meshd: lighthouse: the TCP fallback is not available over IPv6: cannot listen \
                 on TCP {a6}: {e}"
            );
        }
    }
}

/// Bind whichever of the two listeners is still wanted; what is left in
/// `plain` and `web` failed. `first` tries say so.
fn bind_missing(
    server: &TcpServer,
    side: &TcpSide,
    plain: &mut Option<Vec<SocketAddrV4>>,
    web: &mut Option<SocketAddrV4>,
    udp6: Option<(Ipv4Addr, Ipv6Addr)>,
    every: Duration,
    first: bool,
) {
    if let Some(listen) = plain.as_deref() {
        match server.listen(listen) {
            Ok(()) => {
                if let Some(udp) = udp6 {
                    listen_tcp6(server, listen, udp);
                }
                if !first {
                    crate::errln!(
                        "meshd: lighthouse: the TCP fallback is available now: listening on {:?}",
                        server.local_addrs()
                    );
                }
                set_error(&side.error, None);
                *plain = None;
            }
            Err(e) => {
                if first {
                    crate::errln!(
                        "meshd: lighthouse: ERROR: the TCP fallback is NOT available: {e}. UDP is \
                         served as usual; the TCP bind is retried every {every:?}"
                    );
                }
                set_error(&side.error, Some(e.to_string()));
            }
        }
    }
    if let Some(listen) = *web {
        match server.listen_web(listen) {
            Ok(()) => {
                if !first {
                    crate::errln!(
                        "meshd: lighthouse: the HTTPS fallback is available now: listening on \
                         {listen}"
                    );
                }
                set_error(&side.web_error, None);
                *web = None;
            }
            Err(e) => {
                if first {
                    crate::errln!(
                        "meshd: lighthouse: ERROR: the HTTPS fallback is NOT available: {e}. UDP \
                         is served as usual; the bind is retried every {every:?}"
                    );
                }
                set_error(&side.web_error, Some(e.to_string()));
            }
        }
    }
}

/// The listeners of a running lighthouse: the server, and why one of its ways
/// in is missing while it is.
#[derive(Default)]
struct TcpSide {
    server: Mutex<Option<Arc<TcpServer>>>,
    error: Mutex<Option<String>>,
    web_error: Mutex<Option<String>>,
    /// The thread that retries a failed bind.
    retry: Mutex<Option<JoinHandle<()>>>,
}

pub struct LighthouseHandle {
    addr: SocketAddr,
    addr6: Option<SocketAddr>,
    tcp: Arc<TcpSide>,
    hub: HubCell,
    pad: PadData,
    counters: Arc<Counters>,
    drops: Arc<Drops>,
    stop: Arc<AtomicBool>,
    refused: Arc<OnceLock<String>>,
    threads: Vec<JoinHandle<()>>,
}

impl LighthouseHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// The IPv6 UDP address, if there is one.
    pub fn local_addr6(&self) -> Option<SocketAddr> {
        self.addr6
    }

    /// The TCP addresses the lighthouse listens on (empty: no TCP).
    pub fn tcp_addrs(&self) -> Vec<SocketAddr> {
        self.tcp
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|t| t.local_addrs())
            .unwrap_or_default()
    }

    /// Where the HTTPS fallback's loopback listener is, if it is up.
    pub fn web_addr(&self) -> Option<SocketAddr> {
        self.tcp
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(|t| t.web_addr())
    }

    /// How many SECRET messages have gone to the node with mesh address `ip`.
    pub fn secrets_sent_to(&self, ip: Ipv4Addr) -> u64 {
        self.counters
            .secrets_by_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&ip)
            .copied()
            .unwrap_or(0)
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
            enroll_limited: get(&c.enroll_limited) + self.drops.limited().1,
            enroll_queue_full: get(&c.enroll_queue_full),
            enroll_errors: get(&c.enroll_errors),
            handshakes_ok: get(&c.handshakes_ok),
            handshakes_rejected: get(&c.handshakes_rejected),
            handshakes_limited: get(&c.handshakes_limited) + self.drops.limited().0,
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
            secret_epoch: c.secret_epoch.load(Ordering::Relaxed),
            secret_previous_until: Some(c.previous_until.load(Ordering::Relaxed))
                .filter(|t| *t > 0),
            nodes_current_epoch: c.nodes_current_epoch.load(Ordering::Relaxed),
            obfs_previous_key: self.drops.previous_key(),
            secrets_sent: get(&c.secrets_sent),
            rotations: get(&c.rotations),
            registers_ahead: get(&c.registers_ahead),
            half_open: c.half_open.load(Ordering::Relaxed),
            limiter_entries: c.limiter_entries.load(Ordering::Relaxed),
            rx_queue_full: get(&c.rx_queue_full),
            tcp_closed_revoked: get(&c.tcp_closed_revoked),
            tcp_closed_over_cap: get(&c.tcp_closed_over_cap),
            tcp_queue_full: get(&c.tcp_queue_full),
            tcp_fell_back_to_alt: get(&c.tcp_fell_back_to_alt),
            web_nodes: c
                .web_nodes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .cloned()
                .collect(),
            web_off: c.web_off.load(Ordering::Relaxed),
            connected_names: c
                .connected_names
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            web_tcp_names: c
                .web_names
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            up_secs: c.since.get().map_or(0, |t| t.elapsed().as_secs()),
            measuring: c
                .measuring
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            resting: c
                .resting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            plain_tcp_names: c
                .plain_tcp_names
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..self.tcp_stats()
        }
    }

    fn tcp_stats(&self) -> Stats {
        let mut s = Stats {
            tcp_error: self
                .tcp
                .error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            ..Stats::default()
        };
        s.web_error = self
            .tcp
            .web_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        s.web_addr = self.web_addr();
        if let Some(h) = &self.hub.get() {
            let t = h.stats();
            let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
            s.tcp_connections = h.connections();
            s.tcp_unauthenticated = h.unauthenticated();
            s.tcp_accepted = get(&t.accepted);
            s.tcp_rejected_cap = get(&t.rejected_cap);
            s.tcp_authenticated = get(&t.authenticated);
            s.tcp_unauthenticated_closed = get(&t.unauthenticated_closed);
            s.tcp_violations = get(&t.violations);
            s.tcp_queue_dropped_data = get(&t.queue_dropped_data);
            s.tcp_queue_dropped_control = get(&t.queue_dropped_control);
            s.tcp_write_stalls = get(&t.write_stalls);
            s.tcp_idle_closed = get(&t.idle_closed);
            s.tcp_unbound_closed = get(&t.unbound_closed);
            s.tcp_enroll_expired = get(&t.enroll_expired);
            s.tcp_stale_key_closed = get(&t.stale_key_closed);
            s.web_refused = get(&t.web_refused);
            s.web_evicted = get(&t.web_evicted);
        }
        s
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

    /// Why the daemon has given up its state directory: the `format` file
    /// now says that a newer release owns it. To be asked before
    /// [`Self::worker_failure`], because the thread that noticed has ended.
    pub fn refusal(&self) -> Option<&str> {
        self.refused.get().map(String::as_str)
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
        let retry = self
            .tcp
            .retry
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = retry {
            let _ = t.join();
        }
        if let Some(t) = self
            .tcp
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            t.shutdown();
        }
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
    /// The epoch of the key the request came under: the reply is sealed
    /// under it, so a machine with an older join string can read it.
    epoch: u32,
    src: PathId,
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
    /// The last authenticated transport packet (the handshake does not
    /// count): what says a session is being used, not just established.
    last_data: Option<Instant>,
    /// The first one: with `last_data`, how long the session has been in use.
    first_data: Option<Instant>,
    heard: bool,
    last_dup_ping: Option<Instant>,
    /// REGISTER budget of this session.
    reg: TokenBucket,
    reg6: TokenBucket,
    /// The same budget for what a `Rest` has us work out and send.
    catch_up: TokenBucket,
    /// Where the node's authenticated HS3 came from: the only path a
    /// repeated HS3 may be answered on.
    hs_src: PathId,
    /// The epoch of the key the node's last authenticated datagram came
    /// under. What the lighthouse sends on this session is sealed under it
    /// while that key is still held: a node that has not learned a new mesh
    /// secret yet can read the answer that brings it.
    rx_epoch: Option<u32>,
    /// When the certificate stops being valid (checked again before a
    /// SECRET is sent).
    not_after: u64,
    /// Silent on purpose until then: not dropped as idle.
    hold_until: Option<Instant>,
    /// The session of a probe connection: nothing is ever sent the node on
    /// it but the probe's ring.
    probe: bool,
}

/// A node that said it will be silent until it is rung.
struct Rest {
    /// The doorbell connection.
    path: PathId,
    /// The session of the `Rest` and its packet counter: what the node sent
    /// before it (and only arrives now) does not end the rest.
    idx: u32,
    counter: u64,
    created: Instant,
    nonce: u64,
    ring_at: Instant,
    deadline: Instant,
    rung: bool,
}

/// The node list last sent to a quiet node. One that still says it has another
/// at its next check-in is not sent the same one again: the two may never
/// agree (more nodes than it holds, more than a `PeerList` names). It goes
/// again when this side's list changes, or after [`LIST_AGAIN`].
struct SentList {
    /// The digest of what was sent.
    digest: [u8; 16],
    at: Instant,
}

const LIST_AGAIN: Duration = Duration::from_secs(3600);
/// How often at most a resting node is sent news of a node with routes.
const ROUTE_NEWS_GAP: Duration = Duration::from_secs(60);
/// A node that just woke says where it is over UDP and TCP at once: for this
/// long, TCP first is not news that it has no address.
const WAKE_SETTLE: Duration = Duration::from_secs(5);

/// REGISTERs without a REGISTER6 after which what the last one said is
/// dropped. A node sends one with each, so this many were lost in a row.
const V6_MISSED: u8 = 5;

/// A probe connection: one silence to try.
struct Probe {
    ip: Ipv4Addr,
    idx: u32,
    path: PathId,
    nonce: u64,
    ring_at: Instant,
    rung: bool,
}

/// One SECRET message of a rotation that is waiting for its time.
struct SecretPush {
    due: Instant,
    ip: Ipv4Addr,
}

/// What a node's latest REGISTER6 said.
struct Register6 {
    /// REGISTERs taken since this came. An age would run out while a node
    /// rests; a node that goes on registering and no longer speaks over IPv6
    /// is found by this instead.
    missed: u8,
    /// The source address, when it came over IPv6 UDP.
    observed: Option<SocketAddrV6>,
    reported: Vec<SocketAddrV6>,
}

struct NodeRec {
    cert: Cert,
    cert_bytes: Vec<u8>,
    /// Session used to send to this node.
    route: Route,
    reported: Vec<SocketAddrV4>,
    /// Set by REGISTER6: this node takes PEER6, and these are its addresses.
    v6: Option<Register6>,
    /// Endpoint lists last pushed to the other nodes (`None`: never pushed).
    advertised: Option<(Vec<SocketAddrV4>, Vec<SocketAddrV6>)>,
    /// The node's endpoints changed since the last push.
    push_pending: bool,
    pushed_at: Option<Instant>,
    last_seen: Instant,
    /// Length of the REGISTER that made the pending push necessary: the
    /// push is padded no further than that (see [`Bound::Reply`]).
    push_trigger: usize,
    /// The mesh secret epoch this node named in its last REGISTER.
    epoch: Option<u32>,
    /// The last SECRET sent to the node: its epoch, the session, and when.
    secret_sent: Option<(u32, u32, Instant)>,
    rest: Option<Rest>,
    sent_list: Option<SentList>,
    /// When its latest rest ended.
    woke: Option<Instant>,
    /// It has registered since it was last found gone. A node with routes
    /// that comes (back) is told to resting nodes at once.
    up: bool,
    /// When this resting node was last told of one.
    route_news_at: Option<Instant>,
}

/// Where a node is sent to: the path its latest authenticated packet came
/// on, the session of that packet, and what they replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Route {
    observed: PathId,
    current: u32,
    /// The path and session before the last change of either: where the
    /// node's packets go when the connection it is on closes.
    alt: Option<(PathId, u32)>,
}

impl Route {
    /// Send on `path`, in session `idx` from now on, remembering what that
    /// replaces.
    fn to(&mut self, path: PathId, idx: u32) {
        if (self.observed, self.current) != (path, idx) {
            self.alt = Some((self.observed, self.current));
        }
        self.observed = path;
        self.current = idx;
    }

    /// The TCP connection `conn` is gone. If the node was on it, the path it
    /// was on before comes back at once when `usable` says so (an open TCP
    /// connection of the node's, or a UDP path with a session in use), so
    /// what is relayed to the node does not go into a closed connection
    /// until the node's next packet says where it is. `true`: moved.
    fn conn_closed(&mut self, conn: u64, usable: impl Fn(&PathId, u32) -> bool) -> bool {
        if self.alt.is_some_and(|(p, _)| p.conn == conn) {
            self.alt = None;
        }
        if self.observed.conn != conn {
            return false;
        }
        match self.alt.take() {
            Some((p, i)) if usable(&p, i) => {
                self.observed = p;
                self.current = i;
                true
            }
            _ => false,
        }
    }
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

use crate::fsutil::{file_key, FileKey};

struct Core {
    /// `lighthouse.cert` as last looked at.
    cert_key: Option<FileKey>,
    next_renewal_check: Instant,
    sock: Arc<UdpSocket>,
    sock6: Option<Arc<UdpSocket>>,
    /// The TCP side, if any listens: how to send on, and close, connections.
    tcp: HubCell,
    /// Which node each TCP connection belongs to (set when a packet of the
    /// node's session arrives on it), for the per-node cap and for closing
    /// a revoked node's connections.
    conn_nodes: HashMap<u64, Ipv4Addr>,
    per_node_conns: usize,
    started: Instant,
    /// Whose turn it is to probe.
    turns: Turns,
    /// Probe connections (not in `conn_nodes`), by connection.
    probes: HashMap<u64, Probe>,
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
    /// The mesh secrets in use (the same as the key ring of `obfs`), the
    /// state of `mesh.secrets` last looked at, and when to look again.
    secrets: SecretSet,
    secrets_key: Option<FileKey>,
    secrets_err_key: Option<FileKey>,
    next_secrets_check: Instant,
    /// `mesh.toml` and the web listener as last looked at, and what nodes are
    /// told about the HTTPS fallback.
    mesh_key: Option<FileKey>,
    web_listening: bool,
    web_msg: Option<String>,
    /// An expired previous secret must still be removed from the file (the
    /// CA lock was busy).
    scrub_pending: bool,
    /// Do not send SECRET while set (test-only).
    hold_secret: Option<Arc<AtomicBool>>,
    cert_skew: Option<Arc<AtomicU64>>,
    /// SECRET messages of the last rotation that are still to go out, and
    /// when the short bridge of a `--grace 0` rotation ends.
    secret_pushes: Vec<SecretPush>,
    bridge_ends: Option<Instant>,
    /// When a node was last reported to be ahead of this lighthouse's epoch
    /// (rate limits that line, per node).
    ahead_logged: HashMap<Ipv4Addr, Instant>,
    /// The last forced CRL reload (before a rotation is taken up) failed.
    crl_failed: bool,
    /// Set once: see [`LighthouseHandle::refusal`].
    refused: Arc<OnceLock<String>>,
    /// The epoch of the key the datagram being handled came under, and the
    /// epoch to seal the next datagram under (see [`LhSess::rx_epoch`]).
    cur_epoch: Option<u32>,
    send_epoch: Option<u32>,
    timing: Timing,
    /// Test-only, see [`LighthouseOpts::panic_worker_for_test`].
    panic_worker: bool,
    ctr: Arc<Counters>,
    half: HalfOpenTable<PathId>,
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
    /// Held while this daemon runs: how `rotate-secret` tells that there is
    /// one (see [`ca::lighthouse_running`]).
    _run_lock: Option<crate::fsutil::FileLock>,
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

/// The lighthouse cannot work without its UDP socket: say what to do about the
/// two usual reasons why it cannot have one.
/// The second socket: IPv6 only, so that IPv4 stays with the first.
fn bind_v6(addr: SocketAddrV6) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_only_v6(true)?;
    s.bind(&SocketAddr::V6(addr).into())?;
    let s: UdpSocket = s.into();
    sys::enlarge_udp_buffers(&s);
    Ok(s)
}

fn udp_bind_error(addr: SocketAddrV4, e: &io::Error) -> Error {
    let port = addr.port();
    let hint = match e.kind() {
        io::ErrorKind::PermissionDenied => format!(
            ". UDP port {port} needs root or CAP_NET_BIND_SERVICE (in the service file: \
             CapabilityBoundingSet=CAP_NET_BIND_SERVICE)"
        ),
        io::ErrorKind::AddrInUse if port == 443 => ". UDP port 443 is already in use, likely \
             by a web server's HTTP/3 (QUIC on udp/443): turn off the web server's HTTP/3 to \
             free udp/443, or choose another port"
            .to_string(),
        io::ErrorKind::AddrInUse => format!(". UDP port {port} is already in use"),
        _ => String::new(),
    };
    io::Error::new(e.kind(), format!("cannot listen on UDP {addr}: {e}{hint}")).into()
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
    let secrets = ca::load_secrets(&dir)?;
    let run_lock = match crate::fsutil::try_lock_exclusive(&ca::daemon_lock_path(&dir)) {
        Ok(Some(l)) => Some(l),
        Ok(None) => {
            return Err(Error::state(format!(
                "another lighthouse is running on {}: stop it first (`sudo systemctl stop \
                 meshd-lighthouse`)",
                dir.display()
            )));
        }
        Err(e) => {
            crate::errln!(
                "meshd: lighthouse: warning: cannot take {} ({e}); `rotate-secret` will not \
                 be able to tell that this lighthouse is running",
                ca::daemon_lock_path(&dir).display()
            );
            None
        }
    };
    let pad = opts
        .pad_data
        .or(ca::load_mesh(&dir)?.pad_data)
        .unwrap_or_default();
    let obfs = Arc::new(Obfs::with_secrets(&secrets));
    // before a datagram is remembered against replay, not after
    obfs.limit_sources(opts.timing.handshake_per_ip);
    obfs.set_me(Addressee::Lighthouse);
    let drops = Arc::new(Drops::default());
    let crl = ca::load_crl(&dir)?;
    let crl_msg = crl.as_ref().map(Crl::encode).transpose()?;
    let sock = UdpSocket::bind(opts.listen).map_err(|e| udp_bind_error(opts.listen, &e))?;
    sys::enlarge_udp_buffers(&sock);
    sock.set_read_timeout(Some(opts.timing.tick))?;
    let addr = sock.local_addr()?;
    let sock = Arc::new(sock);
    let listen6 = opts.listen6.or_else(|| {
        let all = opts.listen.ip().is_unspecified();
        all.then(|| SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, addr.port(), 0, 0))
    });
    let sock6 = match listen6.map(bind_v6) {
        Some(Ok(s)) => {
            s.set_read_timeout(Some(opts.timing.tick))?;
            Some(Arc::new(s))
        }
        // (a machine without IPv6 is as before; one that was asked for says so)
        Some(Err(e)) => {
            if opts.listen6.is_some() || sys::has_ipv6() {
                crate::errln!("meshd: lighthouse: no IPv6: {e}");
            }
            None
        }
        None => None,
    };
    let udp6 = sock6.as_ref().and_then(|s| match s.local_addr() {
        Ok(SocketAddr::V6(a)) => Some((*opts.listen.ip(), *a.ip())),
        _ => None,
    });
    let ctr = Arc::new(Counters::default());
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = sync_channel::<EnrollJob>(64);
    // the packet thread's input: datagrams that already opened, from the UDP
    // reader and from the TCP connections' readers
    let (ev_tx, ev_rx) = sync_channel::<Event>(EVENT_QUEUE);
    let hub = HubCell::default();
    let tcp_side = Arc::new(TcpSide::default());
    let tcp_queued = Arc::new(AtomicUsize::new(0));
    // one server for both ways in, so that there is one table of connections
    let server = (!opts.listen_tcp.is_empty() || opts.web.is_some()).then(|| {
        let (etx, ctr, obfs, drops) = (ev_tx.clone(), ctr.clone(), obfs.clone(), drops.clone());
        let (limits, quota) = (opts.tcp.clone(), opts.tcp_queue);
        let queued = tcp_queued.clone();
        Arc::new(TcpServer::new(obfs, drops, limits, move |ev| match ev {
            TcpEvent::Datagram {
                conn,
                peer,
                packet,
                datagram_len,
                epoch,
                previous: _,
            } => {
                // TCP datagrams have a quota of the input queue of
                // their own: whoever floods a connection with
                // valid datagrams loses its own, and takes no
                // place from the UDP nodes
                if queued.fetch_add(1, Ordering::Relaxed) >= quota {
                    queued.fetch_sub(1, Ordering::Relaxed);
                    bump(&ctr.tcp_queue_full);
                    return;
                }
                let e = Event::Datagram {
                    path: PathId::tcp(peer, conn),
                    packet,
                    datagram_len,
                    epoch,
                };
                if etx.try_send(e).is_err() {
                    queued.fetch_sub(1, Ordering::Relaxed);
                    bump(&ctr.tcp_queue_full);
                }
            }
            TcpEvent::Closed { conn } => {
                // never lost: it says nothing can be sent there any more
                let _ = etx.send(Event::TcpClosed(conn));
            }
        }))
    });
    // what is still to be bound
    let mut plain = (!opts.listen_tcp.is_empty()).then(|| opts.listen_tcp.clone());
    let mut web = None;
    if let (Some(server), Some(w)) = (&server, &opts.web) {
        hub.set(server.hub());
        match w.check() {
            Ok(listen) => {
                if let Some(p) = &w.previous_path {
                    server.hub().set_web_path(p);
                }
                server.hub().set_web_path(&w.path);
                web = Some(listen);
            }
            Err(e) => {
                crate::errln!(
                    "meshd: lighthouse: ERROR: the HTTPS fallback is NOT available: [web] in \
                     mesh.toml: {e}. UDP is served as usual"
                );
                set_error(&tcp_side.web_error, Some(e.to_string()));
            }
        }
    }
    if let Some(server) = &server {
        hub.set(server.hub());
        *tcp_side
            .server
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(server.clone());
        // Both fallbacks are additions: a lighthouse that cannot bind a port
        // (no CAP_NET_BIND_SERVICE, the port taken) goes on serving UDP, says
        // so loudly, and tries again.
        bind_missing(
            server,
            &tcp_side,
            &mut plain,
            &mut web,
            udp6,
            opts.tcp_bind_retry,
            true,
        );
        if plain.is_some() || web.is_some() {
            let (server, side, stop2) = (server.clone(), tcp_side.clone(), stop.clone());
            let every = opts.tcp_bind_retry.max(Duration::from_millis(50));
            let handle = thread::Builder::new()
                .name("meshd-tcp-bind".into())
                .spawn(move || {
                    let mut last = Instant::now();
                    while (plain.is_some() || web.is_some()) && !stop2.load(Ordering::Relaxed) {
                        thread::sleep(Duration::from_millis(50).min(every));
                        if last.elapsed() < every {
                            continue;
                        }
                        last = Instant::now();
                        bind_missing(&server, &side, &mut plain, &mut web, udp6, every, false);
                    }
                })?;
            *tcp_side
                .retry
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(handle);
        }
    }
    let now = Instant::now();
    let t = &opts.timing;
    let (cert_ip, cert_prefix) = (cert.ip, cert.prefix);
    ctr.secret_epoch.store(secrets.epoch(), Ordering::Relaxed);
    ctr.previous_until
        .store(secrets.previous_not_after().unwrap_or(0), Ordering::Relaxed);
    let refused = Arc::new(OnceLock::new());
    let core = Core {
        tcp: hub.clone(),
        conn_nodes: HashMap::new(),
        started: now,
        turns: Turns::default(),
        probes: HashMap::new(),
        per_node_conns: opts.tcp.per_node.max(1),
        mesh_key: None,
        web_listening: false,
        web_msg: None,
        secrets_key: file_key(&secrets::path(&dir)),
        secrets_err_key: None,
        next_secrets_check: now + t.secrets_check,
        // an expired previous secret left in the file by an earlier run goes
        // now (or as soon as the CA lock is free)
        scrub_pending: true,
        hold_secret: opts.hold_secret_for_test.clone(),
        cert_skew: opts.cert_clock_skew_for_test.clone(),
        secret_pushes: Vec::new(),
        bridge_ends: None,
        ahead_logged: HashMap::new(),
        crl_failed: false,
        refused: refused.clone(),
        cur_epoch: None,
        send_epoch: None,
        secrets,
        sock: sock.clone(),
        sock6: sock6.clone(),
        obfs: obfs.clone(),
        drops: drops.clone(),
        key,
        cert_bytes: cert.encode()?,
        cert_key: file_key(&dir.join("lighthouse.cert")),
        next_renewal_check: now,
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
        _run_lock: run_lock,
        timing: opts.timing.clone(),
        ctr: ctr.clone(),
        dir: dir.clone(),
    };
    let mut core = core;
    core.check_web();
    let worker_sock = sock.try_clone()?;
    let worker_sock6 = sock6.as_ref().map(|s| s.try_clone()).transpose()?;
    let worker_ctr = ctr.clone();
    let worker_obfs = obfs.clone();
    let worker_tcp = hub.clone();
    let worker = thread::Builder::new()
        .name("meshd-enroll".into())
        .spawn(move || {
            let socks = (worker_sock, worker_sock6);
            enroll_worker(rx, socks, worker_tcp, worker_obfs, dir, worker_ctr)
        })?;
    let stop2 = stop.clone();
    let pause = opts.pause_for_test.clone();
    let main = thread::Builder::new()
        .name("meshd-lighthouse".into())
        .spawn(move || run(core, ev_rx, stop2, tcp_queued, pause))?;
    let mut threads = vec![main, worker];
    for (name, sock) in [
        ("meshd-udp-in", Some(sock)),
        ("meshd-udp6-in", sock6.clone()),
    ] {
        let Some(sock) = sock else { continue };
        let (reader_obfs, reader_drops, reader_stop, reader_ctr) =
            (obfs.clone(), drops.clone(), stop.clone(), ctr.clone());
        let ev_tx = ev_tx.clone();
        let reader = thread::Builder::new().name(name.into()).spawn(move || {
            udp_reader(
                &sock,
                &reader_obfs,
                &reader_drops,
                &ev_tx,
                &reader_stop,
                &reader_ctr,
            );
        })?;
        threads.push(reader);
    }
    Ok(LighthouseHandle {
        refused,
        addr,
        tcp: tcp_side,
        hub,
        pad,
        counters: ctr,
        drops,
        stop,
        addr6: sock6.and_then(|s| s.local_addr().ok()),
        threads,
    })
}

/// Datagrams waiting for the packet thread (one per UDP datagram or TCP
/// frame that opened); when it is full, more are dropped and counted.
const EVENT_QUEUE: usize = 4096;

/// How many of those places TCP datagrams may hold at once. A holder of the
/// mesh secret can stream valid datagrams over a few connections as fast as
/// the reader threads can open them; with their own quota they cannot fill
/// the queue the UDP nodes share.
const TCP_EVENT_QUEUE: usize = 1024;

/// Reads the UDP socket. The tag is checked here, before anything else
/// looks at the datagram: a stranger's packet reaches no limiter, no table
/// and no parser, and is not answered. What opens is handed to the packet
/// thread.
fn udp_reader(
    sock: &UdpSocket,
    obfs: &Obfs,
    drops: &Drops,
    tx: &SyncSender<Event>,
    stop: &AtomicBool,
    ctr: &Counters,
) {
    let mut buf = vec![0u8; 4096];
    while !stop.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => match obfs.open_from(&buf[..n], now_unix(), src.ip()) {
                Ok(o) => {
                    if o.previous {
                        drops.count_previous_key();
                    }
                    let ev = Event::Datagram {
                        path: PathId::udp(src),
                        packet: o.packet,
                        datagram_len: n,
                        epoch: o.epoch,
                    };
                    if tx.try_send(ev).is_err() {
                        bump(&ctr.rx_queue_full);
                    }
                }
                Err(r) => {
                    if let Some(line) = drops.reject(r, src.ip(), "lighthouse") {
                        crate::errln!("{line}");
                    }
                }
            },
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

fn run(
    mut core: Core,
    rx: Receiver<Event>,
    stop: Arc<AtomicBool>,
    tcp_queued: Arc<AtomicUsize>,
    pause: Option<Arc<AtomicBool>>,
) {
    assert!(!core.panic_worker, "test-only worker panic");
    let mut next_housekeeping = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        if pause.as_ref().is_some_and(|p| p.load(Ordering::SeqCst)) {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        match rx.recv_timeout(core.timing.tick) {
            Ok(Event::Datagram {
                path,
                packet,
                datagram_len,
                epoch,
            }) => {
                if path.is_tcp() {
                    tcp_queued.fetch_sub(1, Ordering::Relaxed);
                }
                core.handle(Instant::now(), path, &packet, datagram_len, epoch);
            }
            Ok(Event::TcpClosed(conn)) => core.on_tcp_closed(conn),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        // once per tick, not once per datagram: it scans every session
        let now = Instant::now();
        if now >= next_housekeeping {
            next_housekeeping = now + core.timing.tick;
            core.housekeeping(now);
            if core.refused.get().is_some() {
                break;
            }
        }
    }
    // `core` drops here, closing the enrollment channel and so ending the
    // worker; the socket closes once all threads let go of it.
}

fn enroll_worker(
    rx: Receiver<EnrollJob>,
    socks: (UdpSocket, Option<UdpSocket>),
    tcp: HubCell,
    obfs: Arc<Obfs>,
    dir: PathBuf,
    ctr: Arc<Counters>,
) {
    let mut last_log: Option<Instant> = None;
    for job in rx {
        let reply = match ca::write_pending(&dir, &job.name, &job.pubkey, job.src.addr) {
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
                    crate::errln!("meshd: lighthouse: enrollment from {}: {e}", job.src.addr);
                }
                continue;
            }
        };
        if let Some(datagram) = reply.encode().ok().and_then(|bytes| {
            obfs.seal_under(
                Some(job.epoch),
                PacketKind::Handshake,
                &bytes,
                PadPolicy::Auto { pad_data: 0 },
                now_ts(),
            )
        }) {
            let socks = (&socks.0, socks.1.as_ref());
            transmit(socks, tcp.get().as_ref(), job.src, datagram, false);
        }
    }
}

/// Put a sealed datagram on the path it is for: the UDP socket, or the
/// bounded queue of a TCP connection (never blocking either way).
fn transmit(
    socks: (&UdpSocket, Option<&UdpSocket>),
    tcp: Option<&TcpHub>,
    to: PathId,
    datagram: Vec<u8>,
    data: bool,
) {
    if to.is_tcp() {
        if let Some(h) = tcp {
            h.send(to.conn, datagram, data);
        }
    } else {
        let sock = if to.addr.is_ipv6() {
            socks.1
        } else {
            Some(socks.0)
        };
        if let Some(sock) = sock {
            let _ = sock.send_to(&datagram, to.addr);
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
        // a TCP connection is no endpoint: nobody can send UDP to it
        let observed = match rec.route.observed.addr {
            SocketAddr::V4(a) if !rec.route.observed.is_tcp() => Some(a),
            _ => None,
        };
        for e in observed.iter().chain(&rec.reported) {
            if self.endpoint_ok(e) && !v.contains(e) {
                v.push(*e);
            }
        }
        v.truncate(MAX_ENDPOINTS);
        v
    }

    /// The same for IPv6, from the last REGISTER6 (see [`V6_MISSED`]). A
    /// REGISTER, over whichever family or over TCP, leaves it be.
    fn endpoints6_of(&self, rec: &NodeRec) -> Vec<SocketAddrV6> {
        let Some(said) = rec.v6.as_ref().filter(|r| r.missed < V6_MISSED) else {
            return Vec::new();
        };
        let mut v: Vec<SocketAddrV6> = Vec::new();
        for e in said.observed.iter().chain(&said.reported) {
            if endpoint6_allowed(e, &[], self.allow_loopback) && !v.contains(e) {
                v.push(*e);
            }
        }
        v.truncate(MAX_ENDPOINTS);
        v
    }

    fn lists_of(&self, rec: &NodeRec) -> (Vec<SocketAddrV4>, Vec<SocketAddrV6>) {
        (self.endpoints_of(rec), self.endpoints6_of(rec))
    }

    /// What node `to` is told about `rec`: PEER, and PEER6 after it if `to`
    /// has shown that it takes one (also an empty one, so that addresses that
    /// are gone go there too).
    fn peer_messages(&self, to: Ipv4Addr, rec: &NodeRec) -> Vec<Message> {
        let mut v = vec![self.peer_message(rec)];
        if self.nodes.get(&to).is_some_and(|r| r.v6.is_some()) {
            v.push(Message::Peer6 {
                ip: rec.cert.ip,
                endpoints: self.endpoints6_of(rec),
            });
        }
        v
    }

    fn on_register6(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        idx: u32,
        src: PathId,
        endpoints: Vec<SocketAddrV6>,
        datagram_len: usize,
    ) {
        let limit = self.timing.register_per_session;
        let allowed = self
            .sessions
            .get_mut(&idx)
            .is_some_and(|s| s.reg6.allow(limit, now));
        if !allowed {
            bump(&self.ctr.registers_limited);
            return;
        }
        let observed = match src.addr {
            SocketAddr::V6(a) if !src.is_tcp() => Some(a),
            _ => None,
        };
        let mut reported = endpoints;
        reported.truncate(MAX_ENDPOINTS - 1);
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        if rec.rest.is_some() {
            return;
        }
        let first = rec.v6.is_none();
        rec.v6 = Some(Register6 {
            missed: 0,
            observed,
            reported,
        });
        // Only a change of the IPv6 list is this message's news: it does not
        // move the node, so what the IPv4 list would be now may be only half
        // of a waking node's REGISTER (and see `WAKE_SETTLE`).
        let changed = self.nodes.get(&ip).is_some_and(|rec| {
            let settling = rec.route.observed.is_tcp()
                && rec
                    .woke
                    .is_some_and(|t| now.saturating_duration_since(t) < WAKE_SETTLE);
            !settling
                && rec
                    .advertised
                    .as_ref()
                    .is_none_or(|(_, six)| *six != self.endpoints6_of(rec))
        });
        if let Some(rec) = self.nodes.get_mut(&ip) {
            if changed && !rec.push_pending {
                rec.push_pending = true;
                rec.push_trigger = datagram_len;
            }
        }
        // The REGISTER before this one was answered without any PEER6, and a
        // change pushed meanwhile passed this node by: what the others have
        // now is told at once.
        if first {
            let known: Vec<Message> = self
                .nodes
                .iter()
                .filter(|(other, rec)| **other != ip && self.is_fresh(rec, now))
                .filter_map(|(other, rec)| {
                    let endpoints = self.endpoints6_of(rec);
                    (!endpoints.is_empty()).then_some(Message::Peer6 {
                        ip: *other,
                        endpoints,
                    })
                })
                .collect();
            let outer = std::mem::replace(&mut self.bound, Bound::Reply(datagram_len));
            for m in &known {
                self.send_msg(ip, m);
            }
            self.bound = outer;
        }
    }

    /// Wrap a packet of class `kind` in the obfuscation layer and send it,
    /// padded as `pad_data` says and as far as the current [`Bound`] allows.
    fn send(&mut self, to: PathId, packet: &[u8], kind: PacketKind) {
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
        let pad = if to.over_ipv6() {
            pad.within(kind, base, MAX_DATAGRAM6)
        } else {
            pad
        };
        let epoch = self.send_epoch.or(self.cur_epoch);
        if let Some(datagram) = self.obfs.seal_under(epoch, kind, packet, pad, now_ts()) {
            transmit(
                (&self.sock, self.sock6.as_deref()),
                self.tcp.get().as_ref(),
                to,
                datagram,
                kind == PacketKind::Data,
            );
        } else if let Some(line) = self.drops.oversize(packet.len()) {
            crate::errln!("{line}");
        }
    }

    /// A TCP connection ended.
    fn on_tcp_closed(&mut self, conn: u64) {
        if let Some(probe) = self.probes.remove(&conn) {
            self.sessions.remove(&probe.idx);
            return;
        }
        let Some(ip) = self.conn_nodes.remove(&conn) else {
            return;
        };
        let now = Instant::now();
        let fresh = self.timing.alt_fresh;
        let resting = self
            .nodes
            .get(&ip)
            .and_then(|r| r.rest.as_ref())
            .filter(|r| r.path.conn == conn)
            .map(|r| now < r.deadline);
        if let Some(in_time) = resting {
            self.end_rest(now, ip);
            // silent on purpose until now, so not gone yet: it has the usual
            // time to make another connection
            if let Some(rec) = self.nodes.get_mut(&ip).filter(|_| in_time) {
                rec.last_seen = now;
            }
        }
        let (conns, sessions) = (&self.conn_nodes, &self.sessions);
        if let Some(rec) = self.nodes.get_mut(&ip) {
            if rec.route.conn_closed(conn, |p, i| {
                sessions.get(&i).is_some_and(|s| {
                    (if p.is_tcp() {
                        conns.get(&p.conn) == Some(&ip)
                    } else {
                        s.last_data
                            .is_some_and(|t| now.saturating_duration_since(t) < fresh)
                    }) && s.ip == ip
                })
            }) {
                bump(&self.ctr.tcp_fell_back_to_alt);
            }
        }
    }

    /// A packet of node `ip`'s session arrived on `src`: if that is a TCP
    /// connection, it belongs to the node. A node holds at most
    /// `per_node_conns`; the oldest others are closed.
    fn bind_conn(&mut self, ip: Ipv4Addr, src: PathId) {
        if !src.is_tcp() || self.conn_nodes.get(&src.conn) == Some(&ip) {
            return;
        }
        // From here the connection counts as authenticated (an authenticated
        // cap may refuse it: it is closed then) and has no deadline.
        if let Some(h) = self.tcp.get() {
            if !h.bind(src.conn, Bind::Node) {
                return;
            }
        }
        self.conn_nodes.insert(src.conn, ip);
        let mut mine: Vec<u64> = self
            .conn_nodes
            .iter()
            .filter(|(_, n)| **n == ip)
            .map(|(c, _)| *c)
            .collect();
        if mine.len() <= self.per_node_conns {
            return;
        }
        mine.sort_unstable();
        let excess = mine.len() - self.per_node_conns;
        let doorbell = self
            .nodes
            .get(&ip)
            .and_then(|r| r.rest.as_ref())
            .map(|r| r.path.conn);
        for c in mine
            .into_iter()
            .filter(|c| *c != src.conn && Some(*c) != doorbell)
            .take(excess)
        {
            self.conn_nodes.remove(&c);
            if let Some(h) = self.tcp.get() {
                h.close(c);
                bump(&self.ctr.tcp_closed_over_cap);
            }
        }
    }

    /// Close every TCP connection that belongs to node `ip` (it was revoked,
    /// or timed out).
    fn close_conns_of(&mut self, ip: Ipv4Addr) {
        self.turns.done(ip);
        let conns: Vec<u64> = self
            .conn_nodes
            .iter()
            .filter(|(_, n)| **n == ip)
            .map(|(c, _)| *c)
            .collect();
        for c in conns {
            self.conn_nodes.remove(&c);
            if let Some(h) = self.tcp.get() {
                h.close(c);
                bump(&self.ctr.tcp_closed_revoked);
            }
        }
        let probes: Vec<u64> = self
            .probes
            .iter()
            .filter(|(_, p)| p.ip == ip)
            .map(|(c, _)| *c)
            .collect();
        for c in probes {
            self.close_probe(c);
        }
    }

    fn close_probe(&mut self, conn: u64) {
        let Some(probe) = self.probes.remove(&conn) else {
            return;
        };
        self.sessions.remove(&probe.idx);
        if let Some(h) = self.tcp.get() {
            h.close(conn);
        }
    }

    // ---------- stealth: resting nodes and probes ----------

    /// The node `ip` is not resting any more (if it was): whoever sends it
    /// something now does so as usual.
    fn end_rest(&mut self, now: Instant, ip: Ipv4Addr) {
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        let Some(rest) = rec.rest.take() else {
            return;
        };
        rec.woke = Some(now);
        if let Some(s) = self.sessions.get_mut(&rest.idx) {
            s.hold_until = None;
            s.last_rx = now;
        }
        if let Some(h) = self.tcp.get() {
            h.rest(rest.path.conn, None);
        }
    }

    /// Should a packet of session `idx` be handled without moving the node's
    /// route, because the node is resting and this is not the end of it?
    /// (Ends the rest if it is.) `msg`: what the packet carries.
    fn rest_holds(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        src: PathId,
        idx: u32,
        counter: u64,
        msg: Option<&Message>,
    ) -> bool {
        let Some(rest) = self.nodes.get(&ip).and_then(|r| r.rest.as_ref()) else {
            return false;
        };
        // sent after the `Rest`, so not a straggler
        let after = idx == rest.idx && counter > rest.counter;
        let newer = idx != rest.idx
            && self
                .sessions
                .get(&idx)
                .is_some_and(|s| s.created > rest.created);
        match msg {
            // the next rest: `on_rest` replaces this one
            Some(Message::Rest { .. }) if src.is_tcp() && (after || newer) => false,
            _ => {
                let woke = (after
                    && (src != rest.path
                        || matches!(
                            msg,
                            Some(Message::Register { .. } | Message::Relay { .. })
                        )))
                    // (epoch 0: `meshd rekey` beside the daemon)
                    || (newer
                        && match msg {
                            Some(Message::Register { epoch, .. }) => *epoch != 0,
                            // only the daemon itself sends for its peers
                            Some(Message::Relay { .. }) => true,
                            _ => false,
                        });
                if woke {
                    self.end_rest(now, ip);
                }
                !woke
            }
        }
    }

    /// A resting node said what it has: send it, down its doorbell, what it
    /// lacks, however it came to lack it. The next check-in says whether it
    /// arrived (see [`SentList`] for a list that never does).
    fn bring_up_to_date(&mut self, now: Instant, ip: Ipv4Addr, idx: u32, src: PathId, have: Have) {
        // the limit first: what follows costs, however often it is asked for
        // (no more often than a REGISTER is answered)
        let limit = self.timing.register_per_session;
        if !self
            .sessions
            .get_mut(&idx)
            .is_some_and(|s| s.catch_up.allow(limit, now))
        {
            bump(&self.ctr.registers_limited);
            return;
        }
        if let Some(rec) = self.nodes.get_mut(&ip) {
            rec.epoch = Some(have.epoch);
        }
        let others: Vec<&NodeRec> = self
            .nodes
            .iter()
            .filter(|(other, rec)| **other != ip && self.is_fresh(rec, now))
            .map(|(_, rec)| rec)
            .collect();
        let list = others
            .iter()
            .map(|r| (r.cert.ip, r.cert_bytes.clone(), self.endpoints_of(r)))
            .collect();
        let mut news: Vec<Message> = Vec::new();
        let digest = list_digest(list);
        let differs = digest != have.nodes;
        let sent = self.nodes.get(&ip).and_then(|r| r.sent_list.as_ref());
        let send = differs
            && !sent.is_some_and(|l| {
                l.digest == digest && now.saturating_duration_since(l.at) < LIST_AGAIN
            });
        if send {
            news.extend(others.iter().flat_map(|r| self.peer_messages(ip, r)));
            // (a lighthouse that has just started has not heard from all
            // nodes yet: it cannot say who is gone)
            if now.saturating_duration_since(self.started) >= self.timing.peer_fresh
                && others.len() <= MAX_PEER_LIST
            {
                news.push(Message::PeerList(
                    others.iter().map(|r| r.cert.ip).collect(),
                ));
            }
        }
        let peers = news.len();
        let newer_crl = self.crl.as_ref().is_some_and(|c| c.version > have.crl);
        if let (true, Some(crl)) = (newer_crl, &self.crl_msg) {
            news.push(Message::Crl(crl.clone()));
        }
        let secret = (have.epoch < self.secrets.epoch() && !self.secret_just_sent(ip, idx, now))
            .then(|| self.secret_message_for(ip, idx))
            .flatten();
        if let Some(rec) = self.nodes.get_mut(&ip) {
            if send {
                rec.sent_list = Some(SentList { digest, at: now });
            } else if !differs {
                rec.sent_list = None;
            }
        }
        if news.is_empty() && secret.is_none() {
            return;
        }
        // over a TCP connection, whose request set no size to hold to
        let outer = std::mem::replace(&mut self.bound, Bound::Free);
        for m in &news {
            self.send_on(idx, src, m);
        }
        for _ in 0..peers.min(1) {
            bump(&self.ctr.peer_pushes);
        }
        // the secret last, as in the answer to a REGISTER
        if let Some(m) = secret {
            self.send_on(idx, src, &m);
            self.note_secret_sent(ip, idx, now);
        }
        self.bound = outer;
    }

    #[allow(clippy::too_many_arguments)]
    fn on_rest(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        src: PathId,
        idx: u32,
        counter: u64,
        nonce: u64,
        answers: u64,
        ring_in: u32,
    ) {
        if !src.is_tcp() || !(1..=MAX_RING_IN).contains(&ring_in) {
            return;
        }
        let Some(created) = self.sessions.get(&idx).map(|s| s.created) else {
            return;
        };
        let ring_at = now + Duration::from_secs(ring_in.into());
        let deadline = ring_at + self.timing.rest_grace;
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        let old = rec.rest.replace(Rest {
            path: src,
            idx,
            counter,
            created,
            nonce,
            ring_at,
            deadline,
            rung: false,
        });
        if let Some(old) = old {
            if let Some(s) = self.sessions.get_mut(&old.idx) {
                s.hold_until = None;
            }
            if let (true, Some(h)) = (old.path.conn != src.conn, self.tcp.get()) {
                h.rest(old.path.conn, None);
            }
        }
        if let Some(s) = self.sessions.get_mut(&idx) {
            s.hold_until = Some(deadline);
        }
        if let Some(h) = self.tcp.get() {
            h.rest(src.conn, Some(deadline));
        }
        if answers == 0 {
            self.send_on(idx, src, &Message::RestAck(nonce));
        }
    }

    fn turn_timing(&self) -> TurnTiming {
        TurnTiming {
            slot: self.timing.probe_slot,
            ask: self.timing.probe_ask,
            grace: self.timing.probe_queue_grace,
            idle: self.timing.probe_idle,
        }
    }

    fn on_rest_probe(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        src: PathId,
        idx: u32,
        nonce: u64,
        ring_in: u32,
    ) {
        if !src.is_tcp() || !(1..=MAX_RING_IN).contains(&ring_in) {
            return;
        }
        let Some(h) = self.tcp.get() else {
            return;
        };
        // not one of the node's connections: it takes no place among them
        self.conn_nodes.remove(&src.conn);
        if !h.bind(src.conn, Bind::Probe) {
            return;
        }
        let turns = self.turn_timing();
        // (a node that has to wait is told so, and the connection goes like
        // one that has rung)
        let wait = self.turns.ask(ip, now, &turns);
        let ring_at = match wait {
            None => now + Duration::from_secs(ring_in.into()),
            Some(_) => now,
        };
        let until = ring_at + self.timing.rest_grace;
        if let Some(s) = self.sessions.get_mut(&idx) {
            s.probe = true;
            s.hold_until = Some(until);
        }
        h.rest(src.conn, Some(until));
        // Never the node's route, which the handshake made it if the node had
        // none (this lighthouse has just started): back to the other one, or
        // the node is not known until it speaks properly.
        if let Some(rec) = self.nodes.get_mut(&ip) {
            rec.route.alt = rec.route.alt.filter(|(p, i)| *p != src && *i != idx);
            if rec.route.observed == src || rec.route.current == idx {
                match rec
                    .route
                    .alt
                    .take()
                    .filter(|(_, i)| self.sessions.contains_key(i))
                {
                    Some((p, i)) => (rec.route.observed, rec.route.current) = (p, i),
                    None => {
                        self.nodes.remove(&ip);
                    }
                }
            }
        }
        // one session a connection: another probe on it ends the one before
        if let Some(old) = self.probes.remove(&src.conn).filter(|p| p.idx != idx) {
            self.sessions.remove(&old.idx);
        }
        self.probes.insert(
            src.conn,
            Probe {
                ip,
                idx,
                path: src,
                nonce,
                ring_at,
                rung: wait.is_some(),
            },
        );
        if let Some((ask_in, about)) = wait {
            let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
            let msg = Message::ProbeWait {
                nonce,
                ask_in: secs(ask_in),
                about: secs(about),
            };
            self.send_on(idx, src, &msg);
        }
        let mut mine: Vec<u64> = self
            .probes
            .iter()
            .filter(|(_, p)| p.ip == ip)
            .map(|(c, _)| *c)
            .collect();
        mine.sort_unstable();
        for c in mine
            .iter()
            .take(mine.len().saturating_sub(MAX_PROBES_PER_NODE))
        {
            self.close_probe(*c);
        }
    }

    /// Ring what is due, and give up on nodes that did not answer.
    fn ring(&mut self, now: Instant) {
        let due: Vec<Ipv4Addr> = self
            .nodes
            .iter()
            .filter(|(_, r)| {
                r.rest
                    .as_ref()
                    .is_some_and(|x| now >= x.deadline || (!x.rung && now >= x.ring_at))
            })
            .map(|(ip, _)| *ip)
            .collect();
        for ip in due {
            let Some(rec) = self.nodes.get_mut(&ip) else {
                continue;
            };
            let Some(rest) = rec.rest.as_mut() else {
                continue;
            };
            let (idx, path) = (rest.idx, rest.path);
            if now >= rest.deadline {
                self.end_rest(now, ip);
                if let Some(h) = self.tcp.get() {
                    h.close(path.conn);
                }
                continue;
            }
            rest.rung = true;
            let nonce = rest.nonce;
            self.send_on(idx, path, &Message::Ring(nonce));
        }
        for p in self.probes.values() {
            self.turns.seen(p.ip, now);
        }
        let due: Vec<u64> = self
            .probes
            .iter()
            .filter(|(_, p)| now >= p.ring_at)
            .map(|(c, _)| *c)
            .collect();
        for conn in due {
            let Some(p) = self.probes.get_mut(&conn) else {
                continue;
            };
            if !p.rung {
                p.rung = true;
                let (idx, path, nonce) = (p.idx, p.path, p.nonce);
                self.send_on(idx, path, &Message::ProbeRing(nonce));
            } else if now >= p.ring_at + self.timing.probe_linger {
                self.close_probe(conn);
            }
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
    fn handle(&mut self, now: Instant, src: PathId, buf: &[u8], datagram_len: usize, epoch: u32) {
        let Ok(pkt) = Packet::decode(buf) else {
            return;
        };
        self.bound = Bound::Reply(datagram_len);
        // what is sent while answering goes out under the key the request
        // came under (a session's own key takes over once it is known)
        self.cur_epoch = Some(epoch);
        self.dispatch(now, src, pkt, datagram_len);
        self.cur_epoch = None;
        self.bound = Bound::Free;
    }

    fn dispatch(&mut self, now: Instant, src: PathId, pkt: Packet, datagram_len: usize) {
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

    fn on_enroll(&mut self, now: Instant, src: PathId, pubkey: [u8; 32], name: String) {
        let limit = self.timing.enroll_global;
        if !self.enroll_ip.allow(src.ip(), now) || !self.enroll_global.allow(limit, now) {
            bump(&self.ctr.enroll_limited);
            return;
        }
        let epoch = self.cur_epoch.unwrap_or_else(|| self.secrets.epoch());
        match self.enroll_tx.try_send(EnrollJob {
            epoch,
            src,
            name,
            pubkey,
        }) {
            Ok(()) => {
                bump(&self.ctr.enroll_accepted);
                // an accepted exchange makes the connection an enrollment
                // client's: authenticated, but with a bounded life
                if let (true, Some(h)) = (src.is_tcp(), self.tcp.get()) {
                    h.bind(src.conn, Bind::Enroll);
                }
            }
            Err(TrySendError::Full(_)) => bump(&self.ctr.enroll_queue_full),
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    // ---------- handshake (responder only) ----------

    fn on_hs1(&mut self, now: Instant, src: PathId, init_idx: u32, msg: &[u8]) {
        if !self.hs_limiter.allow(src.ip(), now) {
            bump(&self.ctr.handshakes_limited);
            return;
        }
        let key = hs1_key(init_idx, msg);
        if let Some(hs2) = self.half.cached_hs2(&key).map(<[u8]>::to_vec) {
            self.send(src, &hs2, PacketKind::Handshake);
            return;
        }
        self.half.purge(now);
        if !self.half.has_room(src.ip()) {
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
            .insert(resp_idx, key, src.ip(), r, wire.clone(), now, src)
        {
            self.send(src, &wire, PacketKind::Handshake);
        }
    }

    fn on_hs3(&mut self, now: Instant, src: PathId, resp_idx: u32, msg: &[u8]) {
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
        // It has proved its key with this certificate: have it renewed when
        // that is due (by `meshd lighthouse renew`; this daemon cannot sign).
        if ident.cert.renewal_due(now_unix()) {
            if let Err(e) = ca::mark_renewal(&self.dir, &ident.cert.name) {
                crate::errln!(
                    "meshd: lighthouse: cannot ask for the certificate of {} to be renewed: {e}",
                    ident.cert.name
                );
            }
        }
        if let Err(e) = ca::note_unrecorded(&self.dir, &ident.cert) {
            crate::errln!(
                "meshd: lighthouse: cannot note a certificate that is not on record: {e}"
            );
        }
        if let Some(rec) = self.nodes.get(&ip) {
            // An older certificate for the same address, with another key,
            // or one with the same serial, is a stale identity.
            if rec.cert.serial >= ident.cert.serial && rec.cert.pubkey != ident.cert.pubkey {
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
            self.end_rest(now, ip);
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
                last_data: None,
                first_data: None,
                heard: false,
                last_dup_ping: None,
                reg: TokenBucket::new(self.timing.register_per_session, now),
                reg6: TokenBucket::new(self.timing.register_per_session, now),
                catch_up: TokenBucket::new(self.timing.register_per_session, now),
                hs_src: src,
                rx_epoch: self.cur_epoch,
                not_after: ident.cert.not_after,
                hold_until: None,
                probe: false,
            },
        );
        // Does the handshake alone move the node? Not a resting one (a
        // packet of the session says whether that ends), and not, over TCP,
        // one with a session in use: the connection may turn out to be a
        // probe, which nothing must be sent down. The first packet on it
        // moves the node otherwise, a round trip later.
        let moves = self.nodes.get(&ip).is_none_or(|r| {
            r.rest.is_none()
                && !(src.is_tcp() && self.sessions.get(&r.route.current).is_some_and(|s| s.heard))
        });
        match self.nodes.get_mut(&ip) {
            Some(rec) => {
                if ident.cert.serial >= rec.cert.serial {
                    rec.cert = ident.cert;
                    rec.cert_bytes = ident.cert_bytes;
                }
                if moves {
                    rec.route.to(src, idx);
                }
                rec.last_seen = now;
            }
            None => {
                self.nodes.insert(
                    ip,
                    NodeRec {
                        cert: ident.cert,
                        cert_bytes: ident.cert_bytes,
                        sent_list: None,
                        woke: None,
                        up: false,
                        route_news_at: None,
                        route: Route {
                            observed: src,
                            current: idx,
                            alt: None,
                        },
                        reported: Vec::new(),
                        v6: None,
                        advertised: None,
                        push_pending: false,
                        pushed_at: None,
                        last_seen: now,
                        push_trigger: 0,
                        epoch: None,
                        secret_sent: None,
                        rest: None,
                    },
                );
            }
        }
        self.trim_sessions(ip, idx);
        if moves {
            self.bind_conn(ip, src);
        }
        self.update_online(now);
        // Confirms the session to the initiator (which resends HS3 until it
        // hears from us).
        self.send_on(idx, src, &Message::Ping(rand::random()));
    }

    /// Keep at most [`MAX_SESSIONS_PER_NODE`] sessions per node. Besides the
    /// current one, what goes first is what has been in use for the shortest
    /// time: `meshd rekey` next to a daemon opens a session per run, which
    /// lives for a moment, and the daemon's own must survive any number of
    /// them in a row. (A count of packets would not do: a dead earlier run
    /// has sent more than a daemon that has just started.) A session not
    /// heard for `peer_fresh` counts as never used.
    fn trim_sessions(&mut self, ip: Ipv4Addr, new: u32) {
        let current = self.nodes.get(&ip).map(|r| r.route.current);
        let fresh = self.timing.peer_fresh;
        let now = Instant::now();
        let used_for = |s: &LhSess| match (s.first_data, s.last_data) {
            (Some(first), Some(last)) if now.saturating_duration_since(last) <= fresh => {
                last.saturating_duration_since(first)
            }
            _ => Duration::ZERO,
        };
        // (probe sessions have their own limit and end with their probe)
        let others = self.sessions.iter().filter(|(_, s)| s.ip == ip && !s.probe);
        let kept = |i: u32| Some(i) == current || i == new;
        let mut mine: Vec<(Duration, Instant, u32)> = others
            .clone()
            .filter(|(i, _)| !kept(**i))
            .map(|(i, s)| (used_for(s), s.created, *i))
            .collect();
        mine.sort();
        let excess = others.count().saturating_sub(MAX_SESSIONS_PER_NODE);
        for (_, _, i) in mine.into_iter().take(excess) {
            self.sessions.remove(&i);
        }
    }

    // ---------- transport ----------

    /// Seal `msg` on session `idx` and send it to `to`.
    fn send_on(&mut self, idx: u32, to: PathId, msg: &Message) -> bool {
        let Some(s) = self.sessions.get_mut(&idx) else {
            return false;
        };
        let Ok(mut plain) = msg.encode() else {
            return false;
        };
        let sealed = s.s.seal(&plain);
        // the encoded SECRET message is the mesh secret in the clear: do not
        // leave it in freed memory (the message itself wipes its own copy)
        if matches!(msg, Message::Secret { .. }) {
            zeroize::Zeroize::zeroize(&mut plain);
        }
        let Ok((counter, ct)) = sealed else {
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
        let rx_epoch = s.rx_epoch;
        let outer = std::mem::replace(&mut self.send_epoch, rx_epoch);
        self.send(to, &wire, kind_of_message(msg));
        self.send_epoch = outer;
        true
    }

    /// Send to a node's current session at its observed address.
    fn send_msg(&mut self, ip: Ipv4Addr, msg: &Message) -> bool {
        let Some(rec) = self.nodes.get(&ip) else {
            return false;
        };
        let (mut idx, mut to) = (rec.route.current, rec.route.observed);
        // Nothing from type 29 on goes over a session before a packet of the
        // node has arrived on it: 0.8 and 0.9 would not take it into use.
        // (The session before it still carries what the node is to hear.)
        let heard = |i: u32| self.sessions.get(&i).is_some_and(|s| s.heard);
        if matches!(msg, Message::Peer6 { .. }) && !heard(idx) {
            match rec.route.alt {
                Some((path, before)) if heard(before) => (idx, to) = (before, path),
                _ => return false,
            }
        }
        self.send_on(idx, to, msg)
    }

    fn is_fresh(&self, rec: &NodeRec, now: Instant) -> bool {
        rec.rest.as_ref().is_some_and(|r| now < r.deadline)
            || now.saturating_duration_since(rec.last_seen) <= self.timing.peer_fresh
    }

    fn on_data(
        &mut self,
        now: Instant,
        src: PathId,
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
        s.last_data = Some(now);
        s.first_data.get_or_insert(now);
        s.heard = true;
        s.rx_epoch = self.cur_epoch.or(s.rx_epoch);
        let ip = s.ip;
        let created = s.created;
        let probe = s.probe;
        let msg = Message::decode(&plain).ok();
        if let Some(Message::RestProbe { nonce, ring_in }) = msg {
            self.on_rest_probe(now, ip, src, idx, nonce, ring_in);
            return;
        }
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        // a probe connection says nothing else
        if probe {
            return;
        }
        rec.last_seen = now;
        // Is this packet a reordered straggler of an older session? The
        // session the lighthouse sends on is then still the one that spoke
        // a moment ago.
        let slack = self.timing.reorder_slack;
        let straggler = rec.route.current != idx
            && self.sessions.get(&rec.route.current).is_some_and(|c| {
                c.created > created
                    && c.last_data
                        .is_some_and(|t| now.saturating_duration_since(t) < slack)
            });
        if straggler {
            self.bind_conn(ip, src);
            // What it carries for another node is as good as ever: after a
            // renewal the last packets on the old session and the first on
            // the new one can change places.
            if let Some(Message::Relay {
                ip: dst,
                inner,
                pad,
            }) = msg
            {
                self.on_relay(now, ip, dst, inner, pad);
            }
            return;
        }
        let held = self.rest_holds(now, ip, src, idx, counter, msg.as_ref());
        // Every authenticated packet refreshes the node's address (or its
        // TCP connection: the latest authenticated path wins).
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        // (REGISTER6 comes over IPv6 whatever the session is on: it says
        // where the node also is, not where to send)
        if !held && !matches!(msg, Some(Message::Register6(_))) {
            rec.route.to(src, idx);
        }
        // ... and its session: another process with the same identity (a
        // `meshd rekey` next to the daemon, an earlier run that was killed)
        // may have completed a handshake after this one; what the lighthouse
        // sends the node (relayed packets, PEER pushes) must be sealed in a
        // session somebody is still using, or the node hears nothing until
        // the dead one times out.
        self.bind_conn(ip, src);
        let Some(msg) = msg else {
            return;
        };
        match msg {
            Message::Rest {
                nonce,
                answers,
                ring_in,
                have,
            } if !held => {
                if src.is_tcp() {
                    self.bring_up_to_date(now, ip, idx, src, have);
                }
                self.on_rest(now, ip, src, idx, counter, nonce, answers, ring_in);
            }
            Message::Ping(nonce) => {
                self.send_on(idx, src, &Message::Pong(nonce));
            }
            Message::Register6(endpoints) => {
                self.on_register6(now, ip, idx, src, endpoints, datagram_len);
            }
            Message::Register { epoch, endpoints } => {
                self.on_register(now, ip, idx, src, epoch, endpoints, datagram_len);
            }
            Message::Relay {
                ip: dst,
                inner,
                pad,
            } => self.on_relay(now, ip, dst, inner, pad),
            Message::WebAck(address) => self.on_web_ack(ip, &address),
            Message::ProbeDone => self.turns.done(ip),
            // PONG just proves liveness; nodes may not send anything else.
            _ => {}
        }
    }

    // ---------- the HTTPS fallback's address ----------

    /// What nodes are to be told: the address, the empty string when the
    /// fallback is off, or nothing (not yet announced, not listening, or a
    /// `mesh.toml` that cannot be read: a node keeps what it has then).
    fn web_announcement(&self) -> Option<String> {
        match ca::load_mesh(&self.dir).ok()?.web {
            None => None,
            Some(w) if w.off => Some(String::new()),
            Some(w) => {
                let listening = self.tcp.get().is_some_and(|h| h.web_listening());
                (w.announce && listening && w.check().is_ok()).then(|| w.address().to_string())
            }
        }
    }

    /// Follow `mesh.toml`: a new web path (`meshd lighthouse web --new-path`)
    /// takes effect without a restart, and online nodes are told at once.
    fn check_web(&mut self) {
        let key = file_key(&self.dir.join("mesh.toml"));
        let listening = self.tcp.get().is_some_and(|h| h.web_listening());
        if key == self.mesh_key && listening == self.web_listening {
            return;
        }
        (self.mesh_key, self.web_listening) = (key, listening);
        let web = ca::load_mesh(&self.dir).ok().and_then(|m| m.web);
        if let (Some(w), Some(h)) = (web.filter(|w| !w.off && w.check().is_ok()), self.tcp.get()) {
            if let Some(p) = &w.previous_path {
                h.set_web_path(p);
            }
            h.set_web_path(&w.path);
        }
        let now = self.web_announcement();
        if now == self.web_msg {
            return;
        }
        self.web_msg = now;
        let off = self.web_msg.as_deref() == Some("");
        self.ctr.web_off.store(off, Ordering::Relaxed);
        self.ctr
            .web_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        let Some(address) = self.web_msg.clone() else {
            return;
        };
        let msg = Message::Web(address);
        let nodes: Vec<Ipv4Addr> = self.nodes.keys().copied().collect();
        for ip in nodes {
            self.send_msg(ip, &msg);
        }
    }

    /// Node `ip` has the announced address: say so once, so that whoever set
    /// this up knows which nodes still run an older meshd.
    fn on_web_ack(&mut self, ip: Ipv4Addr, address: &str) {
        // (not one for a setting that has changed since)
        if self.web_msg.as_deref() != Some(address) {
            return;
        }
        let off = address.is_empty();
        let Some(name) = self.nodes.get(&ip).map(|r| r.cert.name.clone()) else {
            return;
        };
        if self
            .ctr
            .web_nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.clone())
        {
            if off {
                crate::errln!("meshd: lighthouse: node {name} heard that HTTPS is off");
            } else {
                crate::errln!("meshd: lighthouse: node {name} has the HTTPS address now");
            }
        }
    }

    // ---------- REGISTER / PEER ----------

    fn peer_message(&self, rec: &NodeRec) -> Message {
        Message::Peer {
            endpoints: self.endpoints_of(rec),
            cert: rec.cert_bytes.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn on_register(
        &mut self,
        now: Instant,
        ip: Ipv4Addr,
        idx: u32,
        src: PathId,
        node_epoch: u32,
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
        // (a resting node's state is not rewritten by another process of
        // the same identity)
        if rec.rest.is_none() {
            rec.reported = reported;
            rec.epoch = Some(node_epoch);
            if let Some(six) = &mut rec.v6 {
                six.missed = six.missed.saturating_add(1);
            }
        }
        let name = rec.cert.name.clone();
        if node_epoch > self.secrets.epoch() {
            bump(&self.ctr.registers_ahead);
            self.log_node_ahead(now, ip, &name, node_epoch);
        }
        // Other nodes hear about a change by a push (below, or from
        // housekeeping), at most once per `peer_push_gap` per node.
        let changed = self.nodes.get(&ip).is_some_and(|rec| {
            let settling = src.is_tcp()
                && rec
                    .woke
                    .is_some_and(|t| now.saturating_duration_since(t) < WAKE_SETTLE);
            rec.rest.is_none() && !settling && Some(self.lists_of(rec)) != rec.advertised
        });
        let mut came = false;
        if let Some(rec) = self.nodes.get_mut(&ip) {
            rec.push_pending = changed;
            if changed {
                rec.push_trigger = datagram_len;
            }
            if rec.rest.is_none() && !rec.up {
                rec.up = true;
                came = !rec.cert.routes.is_empty();
            }
        }
        if came {
            self.tell_resting(now, ip);
        }
        // Reply: one PEER per other node seen recently, the CRL if there is
        // one, and a PONG so a node with no peers and no CRL still hears us.
        let mut replies: Vec<Message> = self
            .nodes
            .iter()
            .filter(|(other, rec)| **other != ip && self.is_fresh(rec, now))
            .flat_map(|(_, rec)| self.peer_messages(ip, rec))
            .collect();
        if let Some(crl) = &self.crl_msg {
            replies.push(Message::Crl(crl.clone()));
        }
        replies.push(Message::PadData(self.pad));
        if let Some(address) = &self.web_msg {
            replies.push(Message::Web(address.clone()));
        }
        replies.push(Message::Pong(0));
        // The new mesh secret goes last: a node that has not got it yet
        // reads everything above under the key it still has, and once it
        // has switched, what is still in flight need not be readable.
        if node_epoch < self.secrets.epoch() && !self.secret_just_sent(ip, idx, now) {
            if let Some(m) = self.secret_message_for(ip, idx) {
                replies.push(m);
                self.note_secret_sent(ip, idx, now);
                // the reply carries what the push that is still waiting would
                // (not with `--grace 0`, whose copies are there against loss)
                if self.bridge_ends.is_none() {
                    self.secret_pushes.retain(|p| p.ip != ip);
                }
            }
        }
        for m in &replies {
            self.send_on(idx, src, m);
        }
        self.flush_pushes(now);
    }

    // ---------- mesh secret rotation ----------

    /// A node authenticated (so it knows a secret this lighthouse accepts)
    /// and says its mesh secret is at an epoch above this lighthouse's. The
    /// lighthouse sends such a node nothing, and the node cannot tell; this
    /// line is how the operator finds out. At most once per node per ten
    /// minutes.
    fn log_node_ahead(&mut self, now: Instant, ip: Ipv4Addr, name: &str, epoch: u32) {
        const GAP: Duration = Duration::from_secs(600);
        if self.ahead_logged.len() > 1024 {
            self.ahead_logged.clear();
        }
        if self
            .ahead_logged
            .get(&ip)
            .is_some_and(|t| now.saturating_duration_since(*t) < GAP)
        {
            return;
        }
        self.ahead_logged.insert(ip, now);
        crate::errln!(
            "meshd: lighthouse: node {name} ({ip}) reports mesh secret epoch {epoch}, above this \
             lighthouse's epoch {} and it will be sent nothing: its mesh.secrets is wrong, or this \
             lighthouse was restored from an older backup. Run `meshd rekey` on that node (it \
             replaces the file with the lighthouse's secret); if the lighthouse is the one that \
             is behind, restore its secrets/mesh.secrets from a newer backup instead",
            self.secrets.epoch()
        );
    }

    /// The SECRET message for the node behind session `idx`, if it may have
    /// it: its certificate must be valid now (not expired, not revoked) and
    /// the session must be the one of the node `ip`. Never for anyone else:
    /// the secret is what a revoked machine must lose, and a session that
    /// has not proved a certificate does not exist here at all (sessions
    /// are only created after the certificate verified at HS3).
    fn secret_message_for(&self, ip: Ipv4Addr, idx: u32) -> Option<Message> {
        if self
            .hold_secret
            .as_ref()
            .is_some_and(|h| h.load(Ordering::SeqCst))
        {
            return None;
        }
        let s = self.sessions.get(&idx)?;
        if s.ip != ip {
            return None;
        }
        let rec = self.nodes.get(&ip)?;
        let unix = now_unix();
        let skew = self.cert_skew.as_ref();
        let cert_now = unix + skew.map_or(0, |s| s.load(Ordering::SeqCst));
        let valid = rec.cert.not_before <= unix
            && cert_now <= s.not_after
            && cert_now <= rec.cert.not_after
            && !self.crl.as_ref().is_some_and(|c| c.contains(s.serial))
            && !self
                .crl
                .as_ref()
                .is_some_and(|c| c.contains(rec.cert.serial));
        if !valid {
            return None;
        }
        Some(Message::Secret {
            epoch: self.secrets.epoch(),
            current: SecretBytes(*self.secrets.current()),
            previous_not_after: self
                .secrets
                .live_previous(unix)
                .map_or(0, |(_, until)| until),
        })
    }

    /// Was the SECRET of the current epoch sent to `ip` in session `idx` a
    /// moment ago? A REGISTER that still names the old epoch then most likely
    /// crossed it on the way; after `secret_resend_gap` it is taken for lost.
    fn secret_just_sent(&self, ip: Ipv4Addr, idx: u32, now: Instant) -> bool {
        self.nodes
            .get(&ip)
            .and_then(|r| r.secret_sent)
            .is_some_and(|(epoch, sess, at)| {
                epoch == self.secrets.epoch()
                    && sess == idx
                    && now.saturating_duration_since(at) < self.timing.secret_resend_gap
            })
    }

    fn note_secret_sent(&mut self, ip: Ipv4Addr, idx: u32, now: Instant) {
        let epoch = self.secrets.epoch();
        if let Some(rec) = self.nodes.get_mut(&ip) {
            rec.secret_sent = Some((epoch, idx, now));
        }
        bump(&self.ctr.secrets_sent);
        *self
            .ctr
            .secrets_by_node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(ip)
            .or_insert(0) += 1;
    }

    /// Switch to a rotated set of secrets and tell the online nodes that are
    /// behind. Each node gets its SECRET after its own small random delay
    /// (`rotation_stagger`), so the pushes are not one burst. With a grace
    /// period one copy goes to each node and the old key stays for whoever
    /// misses it. With none (`--grace 0`) the push is all they get, so three
    /// copies go out, spaced (`secret_copies`: a loss burst takes out one,
    /// not all), and for that time this lighthouse keeps the old key as well
    /// as the new one (a bridge, never written anywhere): it still answers
    /// the nodes that have not switched under the key they know, and hears
    /// the ones that have. When the last copy has gone only the new key is
    /// left ([`Core::flush_secret_pushes`]).
    fn apply_rotation(&mut self, now: Instant, new: SecretSet) {
        let unix = now_unix();
        let no_grace = new.live_previous(unix).is_none();
        let offsets: Vec<Duration> = if no_grace {
            self.timing.secret_copies.to_vec()
        } else {
            vec![Duration::ZERO]
        };
        let stagger = self.timing.rotation_stagger;
        let mut pushes = Vec::new();
        let mut last = now;
        for (ip, rec) in &self.nodes {
            if !self.is_fresh(rec, now) {
                continue;
            }
            let delay = if stagger.is_zero() {
                Duration::ZERO
            } else {
                stagger.mul_f64(rand::random::<f64>())
            };
            for off in &offsets {
                let due = now + delay + *off;
                last = last.max(due);
                pushes.push(SecretPush { due, ip: *ip });
            }
        }
        pushes.sort_by_key(|p| p.due);
        let old = std::mem::replace(&mut self.secrets, new);
        if no_grace {
            // until the last copy has gone, and a little longer for the
            // answers to it; the receiver's clock decides on the key ring
            let hold = last.saturating_duration_since(now) + Duration::from_secs(2);
            self.obfs.install_bridge(
                &self.secrets,
                old.epoch(),
                old.current(),
                unix.saturating_add(hold.as_secs() + 1),
            );
            self.bridge_ends = Some(last + Duration::from_secs(1));
        } else {
            self.obfs.install(&self.secrets);
            self.bridge_ends = None;
        }
        drop(old);
        self.secret_pushes = pushes;
        self.publish_secret_gauges(now);
        bump(&self.ctr.rotations);
        crate::errln!(
            "meshd: lighthouse: mesh secret rotated: now epoch {}{}",
            self.secrets.epoch(),
            match self.secrets.previous_not_after() {
                Some(t) => format!(
                    "; the previous secret is accepted until {}",
                    crate::cert::format_time(t)
                ),
                None => "; the previous secret is not accepted any more".to_owned(),
            }
        );
    }

    /// Send the SECRET messages that are due, and end the bridge of a
    /// `--grace 0` rotation when the last one has gone. Each message is built
    /// when it is sent, so a node that was revoked or whose certificate
    /// expired since gets nothing, and one that already reported the new epoch
    /// is not sent another copy.
    fn flush_secret_pushes(&mut self, now: Instant) {
        if !self.secret_pushes.is_empty() {
            let (due, later): (Vec<SecretPush>, Vec<SecretPush>) =
                std::mem::take(&mut self.secret_pushes)
                    .into_iter()
                    .partition(|p| p.due <= now);
            self.secret_pushes = later;
            let outer = std::mem::replace(&mut self.bound, Bound::Free);
            for p in due {
                let Some(rec) = self.nodes.get(&p.ip) else {
                    continue;
                };
                if rec.epoch.is_some_and(|e| e >= self.secrets.epoch()) {
                    continue;
                }
                let (idx, to) = (rec.route.current, rec.route.observed);
                let Some(msg) = self.secret_message_for(p.ip, idx) else {
                    continue;
                };
                if self.send_on(idx, to, &msg) {
                    self.note_secret_sent(p.ip, idx, now);
                }
            }
            self.bound = outer;
        }
        if self.secret_pushes.is_empty() && self.bridge_ends.is_some_and(|t| now >= t) {
            self.bridge_ends = None;
            self.obfs.install(&self.secrets);
            self.close_stale_streams();
        }
    }

    fn publish_secret_gauges(&mut self, now: Instant) {
        self.ctr
            .secret_epoch
            .store(self.secrets.epoch(), Ordering::Relaxed);
        self.ctr.previous_until.store(
            self.secrets.previous_not_after().unwrap_or(0),
            Ordering::Relaxed,
        );
        self.update_online(now);
    }

    /// Take up a renewed `lighthouse.cert` (`meshd lighthouse renew`): the
    /// same key and address, signed by the CA, ending later.
    fn check_cert(&mut self) {
        let key = file_key(&self.dir.join("lighthouse.cert"));
        if key.is_none() || key == self.cert_key {
            return;
        }
        self.cert_key = key;
        let new = ca::load_lighthouse_cert(&self.dir).and_then(|c| {
            c.verify(&self.ca_pub, now_unix(), None)?;
            let bytes = c.encode()?;
            Ok((c, bytes))
        });
        match new {
            Ok((c, bytes))
                if c.kind == Kind::Lighthouse
                    && c.pubkey == self.cert.pubkey
                    && (c.ip, c.prefix) == (self.cert.ip, self.cert.prefix)
                    && c.not_after > self.cert.not_after =>
            {
                crate::errln!(
                    "meshd: lighthouse: its certificate has been renewed: valid until {}",
                    crate::cert::format_date(c.not_after)
                );
                (self.cert, self.cert_bytes) = (c, bytes);
            }
            Ok(_) => {}
            Err(e) => crate::errln!("meshd: lighthouse: cannot take up lighthouse.cert: {e}"),
        }
    }

    /// Look for a rotation in `mesh.secrets`, retire an expired previous
    /// secret (memory first, then the file).
    fn check_secrets(&mut self, now: Instant) {
        if now < self.next_secrets_check {
            return;
        }
        self.next_secrets_check = now + self.timing.secrets_check;
        self.check_web();
        self.check_cert();
        if now >= self.next_renewal_check {
            self.next_renewal_check = now + Duration::from_secs(24 * 60 * 60);
            if let Some(warning) = ca::renewal_overdue(&self.dir, now_unix()) {
                crate::errln!("meshd: lighthouse: {warning}");
            }
        }
        let path = secrets::path(&self.dir);
        let key = file_key(&path);
        if key != self.secrets_key && key != self.secrets_err_key {
            // `meshd revoke --rotate-secret` writes the revocation list
            // before the secrets; read it now, whatever the CRL timer says,
            // so that a node revoked in the same command is dropped before
            // anything is sent about the new secret
            self.next_crl_check = now;
            if self.check_crl(now) {
                self.crl_failed = false;
                self.take_up_secrets(now, key);
            } else if self.refused.get().is_none() {
                // The list that says who must not get the secret cannot be
                // read: nobody gets it (and this lighthouse keeps the one it
                // has) until a load succeeds. Tried again at the next check.
                if !self.crl_failed {
                    crate::errln!(
                        "meshd: lighthouse: mesh.secrets changed, but the revocation list \
                         cannot be read: the new secret is not distributed until it can be"
                    );
                }
                self.crl_failed = true;
            }
        }
        let unix = now_unix();
        if self.secrets.expire(unix) {
            self.obfs.expire(unix);
            self.scrub_pending = true;
            self.publish_secret_gauges(now);
            crate::errln!(
                "meshd: lighthouse: the previous mesh secret has expired and is no longer accepted"
            );
        }
        if self.scrub_pending {
            self.scrub_secrets_file(unix);
        }
        self.close_stale_streams();
    }

    /// Close the TCP connections whose stream keys derive from a secret
    /// that is no longer current or in grace. Not while a bridge is up: a
    /// computer connected under the secret before the bridge's (two changes
    /// close together) has its copies coming on that connection.
    fn close_stale_streams(&self) {
        if self.bridge_ends.is_some() {
            return;
        }
        if let Some(h) = self.tcp.get() {
            let n = h.close_stale_keys();
            if n > 0 {
                crate::errln!(
                    "meshd: lighthouse: closed {n} TCP connection(s) opened under a retired mesh secret"
                );
            }
        }
    }

    /// Read `mesh.secrets` (it changed, and the CRL is known to be current)
    /// and switch to what it holds if that is a newer epoch.
    fn take_up_secrets(&mut self, now: Instant, key: Option<FileKey>) {
        match ca::load_secrets(&self.dir) {
            Ok(new) if new.epoch() > self.secrets.epoch() => {
                self.secrets_key = key;
                self.apply_rotation(now, new);
            }
            Ok(new) => {
                self.secrets_key = key;
                if new.epoch() < self.secrets.epoch() {
                    crate::errln!(
                        "meshd: lighthouse: ignoring mesh.secrets: it is at epoch {}, this \
                         lighthouse is already at epoch {} (a restored backup?)",
                        new.epoch(),
                        self.secrets.epoch()
                    );
                }
            }
            Err(e) => {
                self.secrets_err_key = key;
                crate::errln!(
                    "meshd: lighthouse: cannot read mesh.secrets, keeping the secrets in use: {e}"
                );
            }
        }
    }

    /// Take an expired previous secret out of `mesh.secrets`, if the CA lock
    /// is free right now (a `rotate-secret` or `revoke` holds it while it
    /// works; the socket thread never waits for it).
    fn scrub_secrets_file(&mut self, unix: u64) {
        match crate::fsutil::try_lock_exclusive(&self.dir.join("ca.lock")) {
            // (marked as a newer release's since the last look: not ours)
            Ok(Some(_lock)) if ca::check_format(&self.dir).is_err() => {}
            Ok(Some(_lock)) => match secrets::scrub_expired(&self.dir, unix) {
                Ok(_) => self.scrub_pending = false,
                Err(e) => {
                    self.scrub_pending = false;
                    crate::errln!("meshd: lighthouse: cannot rewrite mesh.secrets: {e}");
                }
            },
            // busy: try again at the next check
            Ok(None) => {}
            Err(e) => {
                self.scrub_pending = false;
                crate::errln!(
                    "meshd: lighthouse: cannot lock ca.lock to rewrite mesh.secrets: {e}"
                );
            }
        }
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
            let eps = self.lists_of(rec);
            let unchanged = rec.advertised.as_ref() == Some(&eps);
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
                // a resting node is not woken for this: its next check-in
                // says what it has, and gets what differs
                let rests = self.nodes.get(&o).is_some_and(|r| r.rest.is_some());
                if rests {
                    continue;
                }
                let Some(msgs) = self.nodes.get(&ip).map(|r| self.peer_messages(o, r)) else {
                    continue;
                };
                for (i, msg) in msgs.iter().enumerate() {
                    if self.send_msg(o, msg) && i == 0 {
                        bump(&self.ctr.peer_pushes);
                    }
                }
            }
            self.bound = outer;
        }
    }

    /// Other changes wait for a resting node's next check-in. Not a subnet
    /// router that is back: its route is gone from the resting node's system
    /// meanwhile, so no packet would wake it.
    fn tell_resting(&mut self, now: Instant, ip: Ipv4Addr) {
        if !self.nodes.contains_key(&ip) {
            return;
        }
        let mut told = Vec::new();
        for (other, rec) in &mut self.nodes {
            let due = rec
                .route_news_at
                .is_none_or(|t| now.saturating_duration_since(t) >= ROUTE_NEWS_GAP);
            if *other != ip && rec.rest.as_ref().is_some_and(|r| now < r.deadline) && due {
                rec.route_news_at = Some(now);
                told.push(*other);
            }
        }
        // down a TCP connection: no datagram sets a size to hold to
        let outer = std::mem::replace(&mut self.bound, Bound::Free);
        for other in told {
            let Some(msgs) = self.nodes.get(&ip).map(|r| self.peer_messages(other, r)) else {
                break;
            };
            let mut sent = false;
            for msg in &msgs {
                sent |= self.send_msg(other, msg);
            }
            if sent {
                bump(&self.ctr.peer_pushes);
            }
        }
        self.bound = outer;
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
        // (as far as the leg to the destination carries it)
        let over_ipv6 = |rec: &NodeRec| rec.route.observed.over_ipv6();
        let pad = if self.nodes.get(&dst).is_some_and(over_ipv6) {
            relay_pad_within(pad, inner.len(), MAX_DATAGRAM6)
        } else {
            pad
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
    fn update_online(&mut self, now: Instant) {
        let gone: Vec<Ipv4Addr> = self
            .nodes
            .iter()
            .filter(|(_, r)| r.up && !self.is_fresh(r, now))
            .map(|(ip, _)| *ip)
            .collect();
        for ip in gone {
            if let Some(rec) = self.nodes.get_mut(&ip) {
                rec.up = false;
                // (off the lists: whoever started since has not heard of it,
                // so its return is news even at the same address)
                rec.advertised = None;
            }
        }
        let n = self
            .nodes
            .values()
            .filter(|r| self.is_fresh(r, now))
            .count();
        self.ctr.nodes_online.store(n, Ordering::Relaxed);
        self.ctr.since.get_or_init(Instant::now);
        let (mut names, mut plain, mut web) = (Vec::new(), Vec::new(), Vec::new());
        let mut resting = Vec::new();
        for rec in self.nodes.values().filter(|r| self.is_fresh(r, now)) {
            names.push(rec.cert.name.clone());
            if let Some(rest) = &rec.rest {
                let left = rest.ring_at.saturating_duration_since(now).as_secs();
                resting.push((rec.cert.name.clone(), left));
                continue;
            }
            let path = rec.route.observed;
            if let (true, Some(h)) = (path.is_tcp(), self.tcp.get()) {
                let list = if h.is_web(path.conn) {
                    &mut web
                } else {
                    &mut plain
                };
                list.push(rec.cert.name.clone());
            }
        }
        names.sort();
        resting.sort();
        let (held, waiting) = self.turns.report(now, &self.turn_timing());
        let mut measuring: Vec<String> = held
            .iter()
            .filter_map(|ip| self.nodes.get(ip))
            .map(|r| r.cert.name.clone())
            .collect();
        measuring.sort();
        *self
            .ctr
            .measuring
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = (measuring, waiting);
        *self
            .ctr
            .resting
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = resting;
        plain.sort();
        web.sort();
        *self
            .ctr
            .web_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = web;
        *self
            .ctr
            .connected_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = names;
        *self
            .ctr
            .plain_tcp_names
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = plain;
        let current = self
            .nodes
            .values()
            .filter(|r| self.is_fresh(r, now) && r.epoch == Some(self.secrets.epoch()))
            .count();
        self.ctr
            .nodes_current_epoch
            .store(current, Ordering::Relaxed);
    }

    fn remove_session(&mut self, idx: u32) {
        let Some(s) = self.sessions.remove(&idx) else {
            return;
        };
        let ip = s.ip;
        if s.probe {
            let conn = self.probes.iter().find(|(_, p)| p.idx == idx);
            if let Some(conn) = conn.map(|(c, _)| *c) {
                self.close_probe(conn);
            }
            return;
        }
        if self
            .nodes
            .get(&ip)
            .and_then(|r| r.rest.as_ref())
            .is_some_and(|r| r.idx == idx)
        {
            self.end_rest(Instant::now(), ip);
        }
        let Some(rec) = self.nodes.get_mut(&ip) else {
            return;
        };
        if rec.route.current != idx {
            return;
        }
        // Fall back to the newest session that is left, if any.
        let next = self
            .sessions
            .iter()
            .filter(|(_, s)| s.ip == ip && !s.probe)
            .max_by_key(|(_, s)| s.created)
            .map(|(i, _)| *i);
        match next {
            Some(i) => rec.route.current = i,
            None => {
                self.nodes.remove(&ip);
                self.close_conns_of(ip);
            }
        }
    }

    fn housekeeping(&mut self, now: Instant) {
        self.half.purge(now);
        let idle = self.timing.session_idle;
        let dead: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, s)| {
                now.saturating_duration_since(s.last_rx) >= idle
                    && s.hold_until.is_none_or(|t| now >= t)
            })
            .map(|(i, _)| *i)
            .collect();
        for i in dead {
            self.remove_session(i);
        }
        self.ring(now);
        self.drop_ended(now);
        self.check_crl(now);
        if self.refused.get().is_some() {
            return;
        }
        self.check_secrets(now);
        self.flush_secret_pushes(now);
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

    /// Look at the `crl` file if it is time (or the caller made it so) and
    /// load a changed one. False only when a changed file could not be
    /// loaded: the old list is kept, and the caller that needs a current one
    /// must not go on.
    fn check_crl(&mut self, now: Instant) -> bool {
        if now < self.next_crl_check {
            return true;
        }
        self.next_crl_check = now + self.timing.crl_check;
        // (the other errors are the business of whatever reads next)
        if let Err(Error::DirFormat(why)) = ca::check_format(&self.dir) {
            let _ = self.refused.set(why);
            return false;
        }
        let key = file_key(&self.dir.join("crl"));
        if key == self.crl_key {
            return true;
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
                    return true;
                }
                let Ok(bytes) = crl.encode() else {
                    return false;
                };
                bump(&self.ctr.crl_reloads);
                self.crl = Some(crl);
                self.crl_msg = Some(bytes.clone());
                self.drop_revoked(now);
                let all: Vec<Ipv4Addr> = self.nodes.keys().copied().collect();
                for ip in all {
                    self.send_msg(ip, &Message::Crl(bytes.clone()));
                }
                true
            }
            Ok(None) => {
                self.crl_key = key;
                true
            }
            // keep the old list and try again at the next check
            Err(e) => {
                crate::errln!("meshd: lighthouse: cannot load crl: {e}");
                false
            }
        }
    }

    /// A session ends with the certificate: a node whose newest certificate
    /// has ended is gone, like a revoked one, until it shows a new one.
    fn drop_ended(&mut self, now: Instant) {
        let skew = self.cert_skew.as_ref();
        let unix = now_unix() + skew.map_or(0, |s| s.load(Ordering::SeqCst));
        let ended: Vec<(Ipv4Addr, String, u64)> = self
            .nodes
            .iter()
            .filter(|(_, r)| r.cert.not_after < unix)
            .map(|(ip, r)| (*ip, r.cert.name.clone(), r.cert.not_after))
            .collect();
        if ended.is_empty() {
            return;
        }
        for (ip, name, end) in ended {
            crate::errln!(
                "meshd: lighthouse: the certificate of {name} ({ip}) ended on {}: its sessions \
                 are closed",
                crate::cert::format_date(end)
            );
            self.sessions.retain(|_, s| s.ip != ip);
            self.nodes.remove(&ip);
            self.close_conns_of(ip);
        }
        self.update_online(now);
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
        // (a node left with no session is gone and loses its connections;
        // one that still has a session under a good certificate keeps them)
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
            self.close_conns_of(ip);
        }
        self.update_online(now);
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    fn udp(port: u16) -> PathId {
        PathId::udp(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    }

    fn tcp(conn: u64) -> PathId {
        PathId::tcp(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5000 + conn as u16),
            conn,
        )
    }

    #[test]
    fn a_node_goes_back_to_its_other_live_path_when_its_connection_closes() {
        // the node spoke on connection 7 (session 1), then on connection 9
        // (session 2, the rekey): connection 7 closes after the node's last
        // packet came on it
        let mut r = Route {
            observed: tcp(7),
            current: 1,
            alt: None,
        };
        r.to(tcp(9), 2);
        r.to(tcp(7), 1); // a late packet of the old connection
        assert_eq!((r.observed, r.current), (tcp(7), 1));
        assert_eq!(r.alt, Some((tcp(9), 2)));
        assert!(r.conn_closed(7, |p, i| p.conn == 9 && i == 2));
        assert_eq!((r.observed, r.current), (tcp(9), 2));
        assert_eq!(r.alt, None);
    }

    #[test]
    fn nothing_moves_when_the_closed_connection_is_not_the_nodes_path_or_the_other_is_dead() {
        let mut r = Route {
            observed: udp(1),
            current: 3,
            alt: Some((tcp(7), 2)),
        };
        // another connection closes: the node stays, but the dead path is forgotten
        assert!(!r.conn_closed(7, |_, _| true));
        assert_eq!((r.observed, r.current, r.alt), (udp(1), 3, None));
        // the path it was on closes, and the one before is not usable
        let mut r = Route {
            observed: tcp(7),
            current: 2,
            alt: Some((udp(1), 3)),
        };
        assert!(!r.conn_closed(7, |_, _| false));
        assert_eq!((r.observed, r.current), (tcp(7), 2));
        // no previous path at all
        let mut r = Route {
            observed: tcp(7),
            current: 2,
            alt: None,
        };
        assert!(!r.conn_closed(7, |_, _| true));
    }
}

#[cfg(test)]
mod bind_tests {
    use super::*;

    #[test]
    fn udp_bind_errors_say_what_to_do() {
        let say = |addr: &str, kind: io::ErrorKind| {
            udp_bind_error(addr.parse().unwrap(), &io::Error::from(kind)).to_string()
        };
        let m = say("0.0.0.0:443", io::ErrorKind::PermissionDenied);
        assert!(m.contains("cannot listen on UDP 0.0.0.0:443"), "{m}");
        assert!(m.contains("needs root or CAP_NET_BIND_SERVICE"), "{m}");
        let m = say("0.0.0.0:443", io::ErrorKind::AddrInUse);
        assert!(m.contains("already in use") && m.contains("HTTP/3"), "{m}");
        let m = say("127.0.0.1:51820", io::ErrorKind::AddrInUse);
        assert!(m.contains("UDP port 51820 is already in use"), "{m}");
        assert!(!m.contains("HTTP/3"), "{m}");
    }
}
