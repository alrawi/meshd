//! The lighthouse side of the TCP fallback: a listener that treats every
//! connection as a pipe for sealed datagrams. See DESIGN.md, "TCP fallback".
//!
//! Threading: one accept thread per listening address, and one reader thread
//! per connection (plus a writer thread once it has authenticated). A reader
//! thread parks in a blocking read with a short timeout, so memory and
//! threads are bounded by the connection caps ([`TcpLimits`]) rather than by
//! a readiness multiplexer; an unauthenticated connection costs one thread
//! with a few KiB. The lighthouse's own packet thread never touches a
//! socket: readers hand datagrams over through the `deliver` callback (a
//! channel), and replies go into a bounded per-connection queue ([`SendQueue`]) that
//! the connection's writer drains, so a stalled peer fills (and loses from)
//! its own queue and nothing else.
//!
//! Probe resistance: the server sends nothing to a peer until that peer has
//! sent a first frame whose datagram is a validly tagged, fresh (`ts` window
//! and replay cache) HS1 or enrollment request. Anything else, before or after
//! authentication, is a violation: nothing is ever sent, the connection is
//! read and discarded until a randomized deadline, and only then closed.
//!
//! A valid first frame does not make a node (anyone with the mesh secret can
//! send one): the connection counts as unauthenticated, and is closed at its
//! deadline, until the lighthouse binds it ([`TcpHub::bind`]) to a node
//! session or an accepted enrollment exchange.

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{
    IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener,
    TcpStream,
};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::cert::now_unix;
use crate::limiter::{source_key, wide_key, NET_SHARES};
use crate::obfs::{is_ts_checked, Drops, Obfs, Reject, StreamKey, NONCE_LEN};
use crate::stream::{
    first_frame_candidates, Dir, FrameError, FrameReader, FrameWriter, LenMask, LEN_BYTES,
};
use crate::web;

/// Everything the server limits. The defaults are DESIGN.md's; tests shorten
/// the times and lower the caps.
#[derive(Clone, Debug)]
pub struct TcpLimits {
    /// Connections that have not authenticated yet, in all and per source IP.
    pub max_unauth: usize,
    pub unauth_per_ip: usize,
    /// Authenticated connections, in all and per source IP (a campus or
    /// hotel NAT puts many nodes behind one address).
    pub max_auth: usize,
    pub auth_per_ip: usize,
    /// Connections that only did an enrollment exchange, in all and per
    /// source, within the two above: anybody with the join string can make
    /// them, and each lives for `enroll_lifetime`.
    pub max_enroll: usize,
    pub enroll_per_ip: usize,
    /// Connections one node (one certificate) may hold at a time; a newer one
    /// replaces the oldest.
    pub per_node: usize,
    /// A connection that has not become a node's (see [`Bind`]) by a random
    /// time in this range after it was accepted is closed, silently: that
    /// covers a first frame that never comes or is not valid, and a valid
    /// HS1 whose handshake never completes with a certificate. A violation
    /// before that time does not close it any sooner. Until then the
    /// connection counts against the unauthenticated caps.
    pub handshake_deadline: (Duration, Duration),
    /// A connection that only did an enrollment exchange lives this long at
    /// most (counted from the first accepted request): `join` keeps one
    /// connection and the manager reconnects when it ends, so a client
    /// waiting for approval holds a slot for at most this long at a time.
    pub enroll_lifetime: Duration,
    /// After a violation on an authenticated connection: read and discard
    /// for a random time in this range, then close.
    pub violation_linger: (Duration, Duration),
    /// An authenticated connection that sends nothing for this long is
    /// closed (nodes send something every 5 to 10 seconds).
    pub idle_timeout: Duration,
    /// A write that makes no progress for this long ends the connection.
    pub write_stall: Duration,
    /// Bytes of datagrams queued for one connection.
    pub queue_bytes: usize,
    /// `SO_SNDBUF` of accepted connections. `None` (the default): the
    /// kernel's own, which autotunes up to megabytes: on a link that stalls,
    /// that much old data sits in the kernel before the queue above starts
    /// dropping. A smaller value drops sooner and also caps the throughput
    /// of a long, fast path (about `buffer / round-trip time`).
    pub send_buffer: Option<usize>,
    /// Web listener only: how long the HTTP request head may take to arrive.
    pub head_deadline: Duration,
    /// Web listener only: connections whose request has not arrived yet.
    pub web_head_slots: usize,
}

impl Default for TcpLimits {
    fn default() -> Self {
        TcpLimits {
            max_unauth: 256,
            unauth_per_ip: 8,
            max_auth: 1024,
            auth_per_ip: 32,
            max_enroll: 64,
            enroll_per_ip: 8,
            per_node: 2,
            handshake_deadline: (Duration::from_secs(10), Duration::from_secs(15)),
            enroll_lifetime: Duration::from_secs(60),
            violation_linger: (Duration::from_secs(5), Duration::from_secs(15)),
            idle_timeout: Duration::from_secs(90),
            write_stall: Duration::from_secs(15),
            queue_bytes: DEFAULT_QUEUE_BYTES,
            send_buffer: None,
            head_deadline: Duration::from_secs(5),
            web_head_slots: 64,
        }
    }
}

/// Default bound of a connection's send queue: about 45 full datagrams. Small
/// on purpose: a tunnelled TCP flow should see loss, not a growing delay.
pub const DEFAULT_QUEUE_BYTES: usize = 64 * 1024;

fn rand_between(range: (Duration, Duration)) -> Duration {
    let (lo, hi) = (range.0.as_millis() as u64, range.1.as_millis() as u64);
    Duration::from_millis(if hi > lo {
        rand::thread_rng().gen_range(lo..=hi)
    } else {
        lo
    })
}

// ---------------------------------------------------------------------------
// the send queue
// ---------------------------------------------------------------------------

struct Item {
    datagram: Vec<u8>,
    data: bool,
}

#[derive(Default)]
struct QueueState {
    items: VecDeque<Item>,
    bytes: usize,
    closed: bool,
}

/// What a push did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pushed {
    /// The new datagram was queued.
    pub queued: bool,
    /// DATA datagrams (the new one included) and control datagrams dropped
    /// to make it fit.
    pub dropped_data: u32,
    pub dropped_control: u32,
}

/// A bounded queue of datagrams for one connection. When it is full the
/// oldest DATA goes first (the tunnelled flows see loss, which is what they
/// need to slow down, instead of seconds of delay); control datagrams
/// (handshakes, keepalives, REGISTER) are only dropped when there is no DATA
/// left to drop. Pushing never blocks.
pub struct SendQueue {
    cap: usize,
    st: Mutex<QueueState>,
    cv: Condvar,
}

impl SendQueue {
    pub fn new(cap_bytes: usize) -> SendQueue {
        SendQueue {
            cap: cap_bytes,
            st: Mutex::new(QueueState::default()),
            cv: Condvar::new(),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, QueueState> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn push(&self, datagram: Vec<u8>, data: bool) -> Pushed {
        let mut p = Pushed::default();
        let mut st = self.lock();
        if st.closed {
            return p;
        }
        let len = datagram.len();
        if len > self.cap {
            if data {
                p.dropped_data += 1;
            } else {
                p.dropped_control += 1;
            }
            return p;
        }
        while st.bytes + len > self.cap {
            // the oldest DATA first
            if let Some(i) = st.items.iter().position(|it| it.data) {
                let gone = st.items.remove(i).expect("position is in range");
                st.bytes -= gone.datagram.len();
                p.dropped_data += 1;
                continue;
            }
            if data {
                // nothing but control queued: the new DATA is the one to lose
                p.dropped_data += 1;
                return p;
            }
            match st.items.pop_front() {
                Some(gone) => {
                    st.bytes -= gone.datagram.len();
                    p.dropped_control += 1;
                }
                None => break,
            }
        }
        st.bytes += len;
        st.items.push_back(Item { datagram, data });
        p.queued = true;
        drop(st);
        self.cv.notify_one();
        p
    }

    /// Wait up to `timeout` for something to send and take everything that
    /// is queued. `None`: the queue was closed. An empty batch: timed out.
    pub fn take_batch(&self, timeout: Duration) -> Option<Vec<Vec<u8>>> {
        let mut st = self.lock();
        if st.items.is_empty() && !st.closed {
            st = self
                .cv
                .wait_timeout(st, timeout)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        if st.closed {
            return None;
        }
        st.bytes = 0;
        Some(st.items.drain(..).map(|i| i.datagram).collect())
    }

    pub fn close(&self) {
        let mut st = self.lock();
        st.closed = true;
        st.items.clear();
        st.bytes = 0;
        drop(st);
        self.cv.notify_all();
    }

    pub fn len(&self) -> usize {
        self.lock().items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn bytes(&self) -> usize {
        self.lock().bytes
    }
}

// ---------------------------------------------------------------------------
// connection accounting
// ---------------------------------------------------------------------------

/// Which cap refused a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapKind {
    UnauthTotal,
    UnauthPerIp,
    AuthTotal,
    AuthPerIp,
}

/// The connection caps: unauthenticated and authenticated connections are
/// counted separately, in all and per source IP.
#[derive(Debug)]
pub struct Caps {
    limits: TcpLimits,
    unauth: HashMap<IpAddr, usize>,
    auth: HashMap<IpAddr, usize>,
    /// The waiting connections of each IPv6 /48.
    unauth_net: HashMap<IpAddr, usize>,
    enroll: HashMap<IpAddr, usize>,
    /// The enrollment connections of each IPv6 /48.
    enroll_net: HashMap<IpAddr, usize>,
    enroll_total: usize,
    unauth_total: usize,
    auth_total: usize,
}

impl Caps {
    pub fn new(limits: TcpLimits) -> Caps {
        Caps {
            limits,
            unauth: HashMap::new(),
            auth: HashMap::new(),
            unauth_net: HashMap::new(),
            enroll: HashMap::new(),
            enroll_net: HashMap::new(),
            enroll_total: 0,
            unauth_total: 0,
            auth_total: 0,
        }
    }

    pub fn admit(&mut self, ip: impl Into<IpAddr>) -> Result<(), CapKind> {
        let ip = source_key(ip);
        if self.unauth_total >= self.limits.max_unauth {
            return Err(CapKind::UnauthTotal);
        }
        if self.unauth.get(&ip).copied().unwrap_or(0) >= self.limits.unauth_per_ip {
            return Err(CapKind::UnauthPerIp);
        }
        if let Some(net) = wide_key(ip) {
            let share = self.limits.unauth_per_ip.saturating_mul(NET_SHARES);
            let held = self.unauth_net.entry(net).or_insert(0);
            if *held >= share {
                return Err(CapKind::UnauthPerIp);
            }
            *held += 1;
        }
        *self.unauth.entry(ip).or_insert(0) += 1;
        self.unauth_total += 1;
        Ok(())
    }

    /// An unauthenticated connection authenticated.
    pub fn promote(&mut self, ip: impl Into<IpAddr>) -> Result<(), CapKind> {
        let ip = source_key(ip);
        if self.auth_total >= self.limits.max_auth {
            return Err(CapKind::AuthTotal);
        }
        if self.auth.get(&ip).copied().unwrap_or(0) >= self.limits.auth_per_ip {
            return Err(CapKind::AuthPerIp);
        }
        self.release_unauth(ip);
        *self.auth.entry(ip).or_insert(0) += 1;
        self.auth_total += 1;
        Ok(())
    }

    /// An authenticated connection that is an enrollment's.
    pub fn admit_enroll(&mut self, ip: impl Into<IpAddr>) -> Result<(), CapKind> {
        let ip = source_key(ip);
        if self.enroll_total >= self.limits.max_enroll {
            return Err(CapKind::AuthTotal);
        }
        if self.enroll.get(&ip).copied().unwrap_or(0) >= self.limits.enroll_per_ip {
            return Err(CapKind::AuthPerIp);
        }
        if let Some(net) = wide_key(ip) {
            let share = self.limits.enroll_per_ip.saturating_mul(NET_SHARES);
            let held = self.enroll_net.entry(net).or_insert(0);
            if *held >= share {
                return Err(CapKind::AuthPerIp);
            }
            *held += 1;
        }
        *self.enroll.entry(ip).or_insert(0) += 1;
        self.enroll_total += 1;
        Ok(())
    }

    pub fn release_enroll(&mut self, ip: impl Into<IpAddr>) {
        let ip = source_key(ip);
        if let Some(n) = self.enroll.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                self.enroll.remove(&ip);
            }
            self.enroll_total -= 1;
            if let Some(net) = wide_key(ip) {
                if let Some(held) = self.enroll_net.get_mut(&net) {
                    *held -= 1;
                    if *held == 0 {
                        self.enroll_net.remove(&net);
                    }
                }
            }
        }
    }

    pub fn release_unauth(&mut self, ip: impl Into<IpAddr>) {
        let ip = source_key(ip);
        if let Some(n) = self.unauth.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                self.unauth.remove(&ip);
            }
            self.unauth_total -= 1;
            if let Some(net) = wide_key(ip) {
                if let Some(held) = self.unauth_net.get_mut(&net) {
                    *held -= 1;
                    if *held == 0 {
                        self.unauth_net.remove(&net);
                    }
                }
            }
        }
    }

    pub fn release_auth(&mut self, ip: impl Into<IpAddr>) {
        let ip = source_key(ip);
        if let Some(n) = self.auth.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                self.auth.remove(&ip);
            }
            self.auth_total -= 1;
        }
    }

    pub fn unauth_total(&self) -> usize {
        self.unauth_total
    }

    pub fn auth_total(&self) -> usize {
        self.auth_total
    }
}

// ---------------------------------------------------------------------------
// the web listener's waiting room
// ---------------------------------------------------------------------------

/// The web listener's connections that have not authenticated. Every one of
/// them comes from the loopback interface, so who it is for is only what the
/// request says, and any local user can say anything. A full room therefore
/// makes space by closing its oldest connection instead of refusing the new
/// one: claiming somebody's address, or many addresses, keeps nobody out.
#[derive(Default)]
struct Waiting {
    list: VecDeque<Waiter>,
}

struct Waiter {
    seq: u64,
    /// `None` until the request has been read.
    client: Option<IpAddr>,
    stream: TcpStream,
}

impl Waiting {
    /// Close the oldest connections `which` matches until fewer than `cap`
    /// are left, and say how many were closed.
    fn make_room(&mut self, cap: usize, which: impl Fn(&Waiter) -> bool) -> u64 {
        let mut over = (self.list.iter().filter(|w| which(w)).count() + 1).saturating_sub(cap);
        let mut closed = 0;
        self.list.retain(|w| {
            if over == 0 || !which(w) {
                return true;
            }
            over -= 1;
            closed += 1;
            let _ = w.stream.shutdown(Shutdown::Both);
            false
        });
        closed
    }

    /// A new connection, its request unread.
    fn enter(&mut self, seq: u64, stream: TcpStream, limits: &TcpLimits) -> u64 {
        let closed = self.make_room(limits.web_head_slots, |w| w.client.is_none());
        self.list.push_back(Waiter {
            seq,
            client: None,
            stream,
        });
        closed
    }

    /// Its request named `client`. False if it was closed meanwhile.
    fn identify(&mut self, seq: u64, client: IpAddr, limits: &TcpLimits) -> (bool, u64) {
        let client = source_key(client);
        let Some(at) = self.list.iter().position(|w| w.seq == seq) else {
            return (false, 0);
        };
        let Some(mut me) = self.list.remove(at) else {
            return (false, 0);
        };
        let closed = self.make_room(limits.unauth_per_ip, |w| w.client == Some(client))
            + self.make_room(limits.max_unauth, |w| w.client.is_some());
        me.client = Some(client);
        self.list.push_back(me);
        (true, closed)
    }

    fn leave(&mut self, seq: u64) {
        self.list.retain(|w| w.seq != seq);
    }

    fn identified(&self) -> usize {
        self.list.iter().filter(|w| w.client.is_some()).count()
    }
}

// ---------------------------------------------------------------------------
// the hub: what the lighthouse's packet thread sees
// ---------------------------------------------------------------------------

/// Counters of the TCP side.
#[derive(Default)]
pub struct TcpStats {
    pub accepted: AtomicU64,
    pub rejected_cap: AtomicU64,
    pub authenticated: AtomicU64,
    /// Connections that ended without a valid first frame (timeout or
    /// violation): probes, scans, other protocols.
    pub unauthenticated_closed: AtomicU64,
    pub violations: AtomicU64,
    pub queue_dropped_data: AtomicU64,
    pub queue_dropped_control: AtomicU64,
    pub write_stalls: AtomicU64,
    pub idle_closed: AtomicU64,
    /// Connections with a valid first frame that were closed at the
    /// deadline without having become a node's or an enrollment's.
    pub unbound_closed: AtomicU64,
    /// Enrollment connections closed at the end of their lifetime.
    pub enroll_expired: AtomicU64,
    /// Connections closed because the secret their stream key derives from
    /// is no longer current or in its grace.
    pub stale_key_closed: AtomicU64,
    /// Datagrams delivered to the lighthouse (all frames, not only first).
    pub frames_in: AtomicU64,
    pub frames_out: AtomicU64,
    /// Web listener: requests that were not the expected one (or never
    /// finished arriving).
    pub web_refused: AtomicU64,
    /// Web listener: connections closed to make room for newer ones.
    pub web_evicted: AtomicU64,
}

/// One authenticated connection, as the lighthouse's packet thread sees it.
pub struct Conn {
    pub id: u64,
    pub peer: SocketAddr,
    q: SendQueue,
    closed: AtomicBool,
    stream: TcpStream,
    /// Counted against the authenticated caps (set under the `caps` lock).
    bound: AtomicBool,
    /// By when it must be bound, or it is closed.
    deadline: Instant,
    /// The end of the connection's life when it only did enrollment.
    life: Mutex<Option<Instant>>,
    /// It was bound as a node's (never has a bounded life again).
    node: AtomicBool,
    /// It is counted among the enrollment connections (under the `caps` lock).
    enrolling: AtomicBool,
    /// It was bound as a probe's: counted against no authenticated cap.
    probe: AtomicBool,
    /// [`TcpEvent::Closed`] has been sent.
    told: AtomicBool,
    /// The epoch of the mesh secret the connection's stream key derives from.
    key_epoch: u32,
    /// Until when its silence is expected (a resting node's doorbell, or a
    /// probe of one): not idle, and no TCP keepalives.
    rest_until: Mutex<Option<Instant>>,
    /// Its place in the web listener's waiting room, if it came that way.
    web: Option<u64>,
}

/// What a connection became, as far as the lighthouse can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind {
    /// A node's: a handshake with a valid certificate completed on it (or a
    /// session's packet arrived).
    Node,
    /// An enrollment request was accepted on it (not rate limited, queued).
    Enroll,
    /// A node's probe (`stealth`): there are a dozen per node that measures,
    /// so they take no place among its, or its address's, other connections.
    /// The lighthouse bounds how many nodes measure at a time.
    Probe,
}

impl Conn {
    fn shut(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.q.close();
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// What a connection's reader hands to the lighthouse.
pub enum TcpEvent {
    /// A datagram that opened and passed the replay rules, from the
    /// connection `conn` of `peer`.
    Datagram {
        conn: u64,
        peer: SocketAddr,
        packet: Vec<u8>,
        datagram_len: usize,
        epoch: u32,
        previous: bool,
    },
    /// The connection is gone: nothing can be sent on it any more.
    Closed { conn: u64 },
}

type Deliver = Arc<dyn Fn(TcpEvent) + Send + Sync>;

struct Inner {
    obfs: Arc<Obfs>,
    drops: Arc<Drops>,
    limits: TcpLimits,
    caps: Mutex<Caps>,
    conns: Mutex<HashMap<u64, Arc<Conn>>>,
    next_id: AtomicU64,
    stop: AtomicBool,
    stats: TcpStats,
    deliver: Deliver,
    waiting: Mutex<Waiting>,
    /// The authenticated connections of the web listener, counted apart from
    /// the plain listener's (whose addresses cannot be forged).
    web_caps: Mutex<Caps>,
    /// The web listener's path, and the one before it.
    web_paths: Mutex<Vec<String>>,
    web_listening: AtomicBool,
}

/// How long [`TcpServer::shutdown`] waits for its accept threads.
const STOP_WAIT: Duration = Duration::from_secs(1);

/// The listeners and the table of connections.
pub struct TcpServer {
    inner: Arc<Inner>,
    addrs: Mutex<Vec<SocketAddr>>,
    web_addr: Mutex<Option<SocketAddr>>,
    accept_threads: Mutex<Vec<JoinHandle<()>>>,
}

/// The pieces a lighthouse keeps: how to send, close and count.
#[derive(Clone)]
pub struct TcpHub {
    inner: Arc<Inner>,
}

/// The same port over IPv6, IPv6 only: the IPv4 listener stays its own.
fn bind6(a: &SocketAddrV6) -> io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    s.set_only_v6(true)?;
    // (as `TcpListener::bind` does, so that a restart can bind again)
    s.set_reuse_address(true)?;
    s.bind(&SocketAddr::V6(*a).into())?;
    s.listen(128)?;
    Ok(s.into())
}

fn bind(a: &SocketAddrV4) -> io::Result<TcpListener> {
    TcpListener::bind(a).map_err(|e| {
        let hint = if e.kind() == io::ErrorKind::PermissionDenied && a.port() < 1024 {
            " (a port below 1024 needs root or CAP_NET_BIND_SERVICE; see the systemd unit)"
        } else {
            ""
        };
        io::Error::new(e.kind(), format!("cannot listen on TCP {a}: {e}{hint}"))
    })
}

impl TcpServer {
    /// Bind `listen` and start accepting. Datagrams (and closings) go to
    /// `deliver`, which must not block for long.
    pub fn start(
        listen: &[SocketAddrV4],
        obfs: Arc<Obfs>,
        drops: Arc<Drops>,
        limits: TcpLimits,
        deliver: impl Fn(TcpEvent) + Send + Sync + 'static,
    ) -> io::Result<TcpServer> {
        let server = TcpServer::new(obfs, drops, limits, deliver);
        server.listen(listen)?;
        Ok(server)
    }

    /// A server that listens nowhere yet.
    pub fn new(
        obfs: Arc<Obfs>,
        drops: Arc<Drops>,
        limits: TcpLimits,
        deliver: impl Fn(TcpEvent) + Send + Sync + 'static,
    ) -> TcpServer {
        let inner = Arc::new(Inner {
            obfs,
            drops,
            caps: Mutex::new(Caps::new(limits.clone())),
            web_caps: Mutex::new(Caps::new(limits.clone())),
            limits,
            conns: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            stop: AtomicBool::new(false),
            stats: TcpStats::default(),
            deliver: Arc::new(deliver),
            waiting: Mutex::default(),
            web_paths: Mutex::default(),
            web_listening: AtomicBool::new(false),
        });
        TcpServer {
            inner,
            addrs: Mutex::new(Vec::new()),
            web_addr: Mutex::new(None),
            accept_threads: Mutex::new(Vec::new()),
        }
    }

    /// Accept the plain stream on every address of `listen`, or on none.
    pub fn listen(&self, listen: &[SocketAddrV4]) -> io::Result<()> {
        let listeners: Vec<TcpListener> = listen.iter().map(bind).collect::<io::Result<_>>()?;
        for l in listeners {
            let addr = l.local_addr()?;
            self.spawn_accept(l, accept_loop)?;
            lock(&self.addrs).push(addr);
        }
        Ok(())
    }

    /// Accept the plain stream on an IPv6 address too.
    pub fn listen6(&self, listen: SocketAddrV6) -> io::Result<()> {
        let l = bind6(&listen)?;
        let addr = l.local_addr()?;
        self.spawn_accept(l, accept_loop)?;
        lock(&self.addrs).push(addr);
        Ok(())
    }

    /// Accept the web server's connections on the loopback address `listen`:
    /// an upgrade of the path set by [`TcpHub::set_web_path`], then the
    /// stream.
    pub fn listen_web(&self, listen: SocketAddrV4) -> io::Result<()> {
        if !listen.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("the web listener takes a loopback address, not {listen}"),
            ));
        }
        let l = bind(&listen)?;
        let addr = l.local_addr()?;
        self.spawn_accept(l, accept_web_loop)?;
        *lock(&self.web_addr) = Some(addr);
        self.inner.web_listening.store(true, Ordering::Relaxed);
        Ok(())
    }

    fn spawn_accept(&self, l: TcpListener, run: fn(&Arc<Inner>, &TcpListener)) -> io::Result<()> {
        let inner = self.inner.clone();
        let thread = thread::Builder::new()
            .name("meshd-tcp-accept".into())
            .spawn(move || run(&inner, &l))?;
        lock(&self.accept_threads).push(thread);
        Ok(())
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        lock(&self.addrs).clone()
    }

    pub fn web_addr(&self) -> Option<SocketAddr> {
        *lock(&self.web_addr)
    }

    pub fn hub(&self) -> TcpHub {
        TcpHub {
            inner: self.inner.clone(),
        }
    }

    /// Stop accepting, close every connection and join the accept threads.
    pub fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        // wake each accept(2) with a connection of our own
        let mut addrs = self.local_addrs();
        addrs.extend(self.web_addr());
        for a in &addrs {
            // (an IPv6 listener takes IPv6 only: each is woken on its own)
            let ip: IpAddr = match a.ip() {
                IpAddr::V4(v4) if v4.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
                IpAddr::V6(v6) if v6.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
                ip => ip,
            };
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from((ip, a.port())),
                Duration::from_millis(500),
            );
        }
        let conns: Vec<Arc<Conn>> = lock(&self.inner.conns).values().cloned().collect();
        for c in conns {
            c.shut();
        }
        // The connection of our own does not arrive when the listen address
        // has gone from the machine, and accept(2) then never returns: such a
        // thread is left behind, and ends with the process.
        let threads: Vec<_> = lock(&self.accept_threads).drain(..).collect();
        let deadline = Instant::now() + STOP_WAIT;
        while !threads.iter().all(thread::JoinHandle::is_finished) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        for t in threads {
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for TcpServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl TcpHub {
    /// Queue `datagram` for connection `conn`. Never blocks. False if the
    /// connection is gone.
    pub fn send(&self, conn: u64, datagram: Vec<u8>, data: bool) -> bool {
        let Some(c) = lock(&self.inner.conns).get(&conn).cloned() else {
            return false;
        };
        let p = c.q.push(datagram, data);
        let st = &self.inner.stats;
        if p.dropped_data > 0 {
            st.queue_dropped_data
                .fetch_add(u64::from(p.dropped_data), Ordering::Relaxed);
        }
        if p.dropped_control > 0 {
            st.queue_dropped_control
                .fetch_add(u64::from(p.dropped_control), Ordering::Relaxed);
        }
        p.queued
    }

    /// The lighthouse says what connection `conn` is (see [`Bind`]): it now
    /// counts against the authenticated caps instead of the unauthenticated
    /// ones, and is not closed at the handshake deadline. An enrollment
    /// connection gets a bounded life; a node's has none. False when the
    /// connection is gone, or an authenticated cap refused it (it is closed
    /// then).
    pub fn bind(&self, conn: u64, what: Bind) -> bool {
        let Some(c) = lock(&self.inner.conns).get(&conn).cloned() else {
            return false;
        };
        let mut caps = lock(&self.inner.caps);
        if c.closed.load(Ordering::Relaxed) {
            return false;
        }
        // (one count for both listeners, under `caps`)
        if what != Bind::Enroll {
            if c.enrolling.swap(false, Ordering::Relaxed) {
                caps.release_enroll(c.peer.ip());
            }
        } else if !c.bound.load(Ordering::Relaxed) && !c.enrolling.load(Ordering::Relaxed) {
            if caps.admit_enroll(c.peer.ip()).is_err() {
                drop(caps);
                self.inner
                    .stats
                    .rejected_cap
                    .fetch_add(1, Ordering::Relaxed);
                c.shut();
                return false;
            }
            c.enrolling.store(true, Ordering::Relaxed);
        }
        if what == Bind::Probe {
            if !c.probe.swap(true, Ordering::Relaxed) {
                let ip = c.peer.ip();
                if c.bound.load(Ordering::Relaxed) {
                    match c.web {
                        Some(_) => lock(&self.inner.web_caps).release_auth(ip),
                        None => caps.release_auth(ip),
                    }
                } else {
                    match c.web {
                        Some(seq) => lock(&self.inner.waiting).leave(seq),
                        None => caps.release_unauth(ip),
                    }
                    c.bound.store(true, Ordering::Relaxed);
                    self.inner
                        .stats
                        .authenticated
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        } else if !c.bound.load(Ordering::Relaxed) {
            let promoted = match c.web {
                Some(seq) => {
                    let promoted = lock(&self.inner.web_caps).promote(c.peer.ip());
                    lock(&self.inner.waiting).leave(seq);
                    promoted
                }
                None => caps.promote(c.peer.ip()),
            };
            if promoted.is_err() {
                drop(caps);
                self.inner
                    .stats
                    .rejected_cap
                    .fetch_add(1, Ordering::Relaxed);
                c.shut();
                return false;
            }
            c.bound.store(true, Ordering::Relaxed);
            self.inner
                .stats
                .authenticated
                .fetch_add(1, Ordering::Relaxed);
        }
        drop(caps);
        let mut life = c.life.lock().unwrap_or_else(PoisonError::into_inner);
        match what {
            Bind::Node | Bind::Probe => {
                c.node.store(true, Ordering::Relaxed);
                *life = None;
            }
            Bind::Enroll => {
                if life.is_none() && !c.node.load(Ordering::Relaxed) {
                    *life = Some(Instant::now() + self.inner.limits.enroll_lifetime);
                }
            }
        }
        true
    }

    /// Close every connection whose stream key derives from a secret the
    /// lighthouse no longer accepts (neither the current one nor the
    /// previous one within its grace): a connection keeps its stream key for
    /// its whole life, so without this a retired, possibly leaked, secret
    /// would go on unmasking the lengths of long-lived streams. The node
    /// reconnects under the new secret long before (see
    /// `TcpClient::rekey_stream`). Returns how many were closed.
    pub fn close_stale_keys(&self) -> usize {
        let live: Vec<u32> = self
            .inner
            .obfs
            .stream_keys(now_unix())
            .iter()
            .map(|k| k.epoch)
            .collect();
        let stale: Vec<Arc<Conn>> = lock(&self.inner.conns)
            .values()
            .filter(|c| !live.contains(&c.key_epoch) && !c.closed.load(Ordering::Relaxed))
            .cloned()
            .collect();
        for c in &stale {
            c.shut();
        }
        self.inner
            .stats
            .stale_key_closed
            .fetch_add(stale.len() as u64, Ordering::Relaxed);
        stale.len()
    }

    /// Connection `conn` will be silent until `until` (`None`: no longer):
    /// it is not closed as idle meanwhile, and no TCP keepalive is sent on
    /// it, which would defeat what the silence is for.
    pub fn rest(&self, conn: u64, until: Option<Instant>) {
        let Some(c) = lock(&self.inner.conns).get(&conn).cloned() else {
            return;
        };
        let was = std::mem::replace(&mut *lock(&c.rest_until), until);
        match (was.is_some(), until.is_some()) {
            (false, true) => {
                let _ = socket2::SockRef::from(&c.stream).set_keepalive(false);
            }
            (true, false) => keepalive(&c.stream),
            _ => {}
        }
    }

    /// Close connection `conn` (it ends its threads and says so through
    /// [`TcpEvent::Closed`]).
    pub fn close(&self, conn: u64) {
        let c = lock(&self.inner.conns).get(&conn).cloned();
        if let Some(c) = c {
            c.shut();
        }
    }

    /// The path the web listener upgrades. The one it replaces stays good
    /// until the next change (or the next start, unless `mesh.toml` names it
    /// as `previous_path`): the web server is moved after the lighthouse.
    pub fn set_web_path(&self, path: &str) {
        let mut paths = lock(&self.inner.web_paths);
        if paths.first().map(String::as_str) != Some(path) {
            paths.insert(0, path.to_owned());
            paths.truncate(2);
        }
    }

    /// Whether connection `conn` came through the web listener.
    pub fn is_web(&self, conn: u64) -> bool {
        lock(&self.inner.conns)
            .get(&conn)
            .is_some_and(|c| c.web.is_some())
    }

    pub fn web_listening(&self) -> bool {
        self.inner.web_listening.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> &TcpStats {
        &self.inner.stats
    }

    /// Authenticated connections now.
    pub fn connections(&self) -> usize {
        lock(&self.inner.conns).len()
    }

    /// Connections that have not authenticated yet.
    pub fn unauthenticated(&self) -> usize {
        let web = lock(&self.inner.waiting).identified();
        web + lock(&self.inner.caps).unauth_total()
    }

    /// The datagrams queued for `conn` (tests).
    pub fn queued(&self, conn: u64) -> Option<(usize, usize)> {
        lock(&self.inner.conns)
            .get(&conn)
            .map(|c| (c.q.len(), c.q.bytes()))
    }
}

// ---------------------------------------------------------------------------
// accepting and serving
// ---------------------------------------------------------------------------

/// The next connection, or `None` when the server is stopping.
fn accept_next(inner: &Inner, l: &TcpListener) -> Option<(TcpStream, SocketAddr)> {
    loop {
        if inner.stop.load(Ordering::Relaxed) {
            return None;
        }
        match l.accept() {
            Ok((stream, peer)) => {
                return (!inner.stop.load(Ordering::Relaxed)).then_some((stream, peer));
            }
            Err(e) => {
                if e.kind() != io::ErrorKind::Interrupted {
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }
}

fn spawn_conn(serve: impl FnOnce() + Send + 'static) -> bool {
    thread::Builder::new()
        .name("meshd-tcp-conn".into())
        .stack_size(256 * 1024)
        .spawn(serve)
        .is_ok()
}

fn accept_loop(inner: &Arc<Inner>, l: &TcpListener) {
    while let Some((stream, peer)) = accept_next(inner, l) {
        if lock(&inner.caps).admit(peer.ip()).is_err() {
            // over a cap: not even a thread; the connection just goes away
            inner.stats.rejected_cap.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        inner.stats.accepted.fetch_add(1, Ordering::Relaxed);
        let inner2 = inner.clone();
        if !spawn_conn(move || serve(&inner2, stream, peer)) {
            lock(&inner.caps).release_unauth(peer.ip());
        }
    }
}

fn accept_web_loop(inner: &Arc<Inner>, l: &TcpListener) {
    while let Some((stream, _)) = accept_next(inner, l) {
        let Ok(kept) = stream.try_clone() else {
            continue;
        };
        let seq = inner.next_id.fetch_add(1, Ordering::Relaxed);
        let evicted = lock(&inner.waiting).enter(seq, kept, &inner.limits);
        inner
            .stats
            .web_evicted
            .fetch_add(evicted, Ordering::Relaxed);
        inner.stats.accepted.fetch_add(1, Ordering::Relaxed);
        let inner2 = inner.clone();
        if !spawn_conn(move || serve_web(&inner2, stream, seq)) {
            lock(&inner.waiting).leave(seq);
        }
    }
}

/// Read the one HTTP request and answer it. `Some`: it was upgraded; who it
/// is for, and whatever came after the request.
fn upgrade(inner: &Inner, stream: &mut TcpStream) -> Option<(IpAddr, Vec<u8>)> {
    let deadline = Instant::now() + inner.limits.head_deadline;
    let mut buf = Vec::new();
    let end = loop {
        if let Some(end) = web::head_end(&buf) {
            break Some(end);
        }
        if buf.len() >= web::MAX_HEAD {
            break None;
        }
        let need = buf.len() + 1;
        match read_to(inner, stream, &mut buf, need, deadline, None) {
            Ok(()) => {}
            Err(Stop::Gone | Stop::Shutdown) => return None,
            Err(Stop::Deadline) => break None,
        }
    };
    let paths = lock(&inner.web_paths).clone();
    let head = end.and_then(|end| Some((web::parse_request(&buf[..end], &paths)?, end)));
    let _ = stream.set_write_timeout(Some(inner.limits.head_deadline));
    let Some((head, end)) = head else {
        inner.stats.web_refused.fetch_add(1, Ordering::Relaxed);
        let _ = stream.write_all(web::NOT_FOUND);
        let _ = stream.shutdown(Shutdown::Write);
        return None;
    };
    stream
        .write_all(web::switching_protocols(&head.key).as_bytes())
        .ok()?;
    Some((head.client, buf.split_off(end)))
}

fn serve_web(inner: &Arc<Inner>, mut stream: TcpStream, seq: u64) {
    tune(&stream, inner.limits.send_buffer);
    if let Some((client, early)) = upgrade(inner, &mut stream) {
        let (ok, evicted) = lock(&inner.waiting).identify(seq, client, &inner.limits);
        inner
            .stats
            .web_evicted
            .fetch_add(evicted, Ordering::Relaxed);
        if ok {
            // the web server does not say which port the client uses
            serve_stream(inner, stream, SocketAddr::new(client, 0), Some(seq), early);
        }
    }
    lock(&inner.waiting).leave(seq);
}

/// Why reading a connection stopped.
enum Stop {
    /// The peer closed, or an I/O error.
    Gone,
    /// The deadline passed.
    Deadline,
    /// The daemon is stopping, or the connection was closed from here.
    Shutdown,
}

/// Read until `buf` holds `need` bytes.
fn read_to(
    inner: &Inner,
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    need: usize,
    deadline: Instant,
    closed: Option<&AtomicBool>,
) -> Result<(), Stop> {
    let mut chunk = [0u8; 2048];
    while buf.len() < need {
        if inner.stop.load(Ordering::Relaxed) || closed.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(Stop::Shutdown);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Stop::Deadline);
        }
        let _ = stream.set_read_timeout(Some(left.min(Duration::from_millis(250))));
        match stream.read(&mut chunk) {
            Ok(0) => return Err(Stop::Gone),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => {}
                _ => return Err(Stop::Gone),
            },
        }
    }
    Ok(())
}

/// A violation (or a connection that never authenticated): send nothing,
/// keep reading and throwing away until `deadline` or until the peer closes.
fn linger(inner: &Inner, stream: &mut TcpStream, deadline: Instant, closed: Option<&AtomicBool>) {
    let mut sink = [0u8; 2048];
    loop {
        if inner.stop.load(Ordering::Relaxed) || closed.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        let _ = stream.set_read_timeout(Some(left.min(Duration::from_millis(250))));
        match stream.read(&mut sink) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => {}
                _ => return,
            },
        }
    }
}

fn tune(stream: &TcpStream, send_buffer: Option<usize>) {
    let _ = stream.set_nodelay(true);
    if let Some(n) = send_buffer {
        let _ = socket2::SockRef::from(stream).set_send_buffer_size(n);
    }
    keepalive(stream);
}

fn keepalive(stream: &TcpStream) {
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
}

struct Authed {
    key: StreamKey,
    mask: LenMask,
    rest: Vec<u8>,
    packet: Vec<u8>,
    datagram_len: usize,
    epoch: u32,
    previous: bool,
}

/// Read the client's nonce and first frame. `Ok` only for a first frame
/// whose datagram is a fresh HS1 or enrollment request.
fn first_frame(
    inner: &Inner,
    stream: &mut TcpStream,
    peer: SocketAddr,
    deadline: Instant,
    mut buf: Vec<u8>,
) -> Result<Authed, FirstFailure> {
    read_to(
        inner,
        stream,
        &mut buf,
        NONCE_LEN + LEN_BYTES,
        deadline,
        None,
    )
    .map_err(|_: Stop| FirstFailure::Stopped)?;
    let nonce: [u8; NONCE_LEN] = buf[..NONCE_LEN].try_into().expect("length checked");
    let raw = [buf[NONCE_LEN], buf[NONCE_LEN + 1]];
    let keys = inner.obfs.stream_keys(now_unix());
    let cands = first_frame_candidates(&keys, &nonce, raw);
    if cands.is_empty() {
        return Err(FirstFailure::Violation);
    }
    let mut last: Option<Reject> = None;
    let head = NONCE_LEN + LEN_BYTES;
    for c in cands {
        read_to(inner, stream, &mut buf, head + c.len, deadline, None)
            .map_err(|_: Stop| FirstFailure::Stopped)?;
        let frame = &buf[head..head + c.len];
        match inner.obfs.open_from(frame, now_unix(), peer.ip()) {
            Ok(o) if is_ts_checked(&o.packet) => {
                if o.previous {
                    inner.drops.count_previous_key();
                }
                return Ok(Authed {
                    key: c.key,
                    mask: c.mask,
                    rest: buf[head + c.len..].to_vec(),
                    datagram_len: c.len,
                    epoch: o.epoch,
                    previous: o.previous,
                    packet: o.packet,
                });
            }
            // valid, but not something a fresh connection may open with
            // (a recorded DATA datagram): no other key makes it better
            Ok(_) => return Err(FirstFailure::Violation),
            Err(r) => last = Some(r),
        }
    }
    if let Some(r) = last {
        if let Some(line) = inner.drops.reject(r, peer.ip(), "lighthouse (tcp)") {
            crate::errln!("{line}");
        }
    }
    Err(FirstFailure::Violation)
}

enum FirstFailure {
    /// The peer left, the deadline passed or the daemon is stopping.
    Stopped,
    Violation,
}

fn serve(inner: &Arc<Inner>, stream: TcpStream, peer: SocketAddr) {
    tune(&stream, inner.limits.send_buffer);
    serve_stream(inner, stream, peer, None, Vec::new());
    // whatever it became, its slot was released there
}

/// Give back the slot of a connection that never authenticated. A web
/// connection's is its place in the waiting room, given back by `serve_web`.
fn release_unauth(inner: &Inner, ip: IpAddr, web: Option<u64>) {
    if web.is_none() {
        lock(&inner.caps).release_unauth(ip);
    }
}

/// The stream itself, from the client's nonce on. `early` is what has been
/// read of it already.
fn serve_stream(
    inner: &Arc<Inner>,
    mut stream: TcpStream,
    peer: SocketAddr,
    web: Option<u64>,
    early: Vec<u8>,
) {
    let ip = peer.ip();
    let deadline = Instant::now() + rand_between(inner.limits.handshake_deadline);
    let authed = match first_frame(inner, &mut stream, peer, deadline, early) {
        Ok(a) => a,
        Err(failure) => {
            inner
                .stats
                .unauthenticated_closed
                .fetch_add(1, Ordering::Relaxed);
            // whatever went wrong, the connection is held (and read) until
            // its deadline: no early close tells a prober anything
            // (a peer that left, or a daemon that is stopping, has nothing
            // to hold)
            if matches!(failure, FirstFailure::Violation) {
                inner.stats.violations.fetch_add(1, Ordering::Relaxed);
                linger(inner, &mut stream, deadline, None);
            }
            release_unauth(inner, ip, web);
            return;
        }
    };
    // A valid first frame is not yet a node: anyone who holds the mesh
    // secret can make one with a key of their own. The connection goes on
    // counting against the unauthenticated caps, and is closed at its
    // deadline, until the lighthouse binds it (`TcpHub::bind`: a handshake
    // with a valid certificate completed, or an enrollment was accepted).
    let id = inner.next_id.fetch_add(1, Ordering::Relaxed);
    let Ok(wstream) = stream.try_clone() else {
        release_unauth(inner, ip, web);
        return;
    };
    let conn = Arc::new(Conn {
        id,
        peer,
        q: SendQueue::new(inner.limits.queue_bytes),
        closed: AtomicBool::new(false),
        stream: wstream,
        bound: AtomicBool::new(false),
        deadline,
        life: Mutex::new(None),
        node: AtomicBool::new(false),
        enrolling: AtomicBool::new(false),
        probe: AtomicBool::new(false),
        told: AtomicBool::new(false),
        key_epoch: authed.key.epoch,
        rest_until: Mutex::new(None),
        web,
    });
    lock(&inner.conns).insert(id, conn.clone());
    // the writer starts the server's half of the stream: its nonce goes out
    // with the first frame the lighthouse queues. Nothing was sent before
    // this point.
    let writer = {
        let (inner, conn) = (inner.clone(), conn.clone());
        let key = authed.key.clone();
        thread::Builder::new()
            .name("meshd-tcp-write".into())
            .stack_size(256 * 1024)
            .spawn(move || write_loop(&inner, &conn, &key))
    };
    if writer.is_err() {
        conn.shut();
    }
    (inner.deliver)(TcpEvent::Datagram {
        conn: id,
        peer,
        packet: authed.packet,
        datagram_len: authed.datagram_len,
        epoch: authed.epoch,
        previous: authed.previous,
    });
    inner.stats.frames_in.fetch_add(1, Ordering::Relaxed);
    let reader = FrameReader::resume(authed.mask, &authed.rest);
    read_loop(inner, &conn, &mut stream, reader);
    // gone: no more sends, tell the lighthouse (once)
    conn.shut();
    lock(&inner.conns).remove(&id);
    {
        // `TcpHub::bind` holds this one while it promotes either kind
        let mut caps = lock(&inner.caps);
        let bound = conn.bound.load(Ordering::Relaxed);
        if conn.enrolling.swap(false, Ordering::Relaxed) {
            caps.release_enroll(ip);
        }
        match web {
            _ if conn.probe.load(Ordering::Relaxed) => {}
            Some(_) if bound => lock(&inner.web_caps).release_auth(ip),
            Some(_) => {}
            None if bound => caps.release_auth(ip),
            None => caps.release_unauth(ip),
        }
    }
    announce_closed(inner, &conn);
}

/// Is the stream key of secret epoch `epoch` still current or in grace?
fn key_is_live(inner: &Inner, epoch: u32) -> bool {
    inner
        .obfs
        .stream_keys(now_unix())
        .iter()
        .any(|k| k.epoch == epoch)
}

/// Tell the lighthouse the connection is gone: once, whichever of the
/// violation and the end of the connection gets here first.
fn announce_closed(inner: &Inner, conn: &Conn) {
    if !conn.told.swap(true, Ordering::Relaxed) {
        (inner.deliver)(TcpEvent::Closed { conn: conn.id });
    }
}

fn read_loop(
    inner: &Arc<Inner>,
    conn: &Arc<Conn>,
    stream: &mut TcpStream,
    mut reader: FrameReader,
) {
    let mut chunk = [0u8; 4096];
    let mut last_rx = Instant::now();
    let mut pending: Vec<u8> = Vec::new();
    loop {
        // frames first: `resume` may hold some already
        loop {
            match reader.next_frame() {
                Ok(Some(frame)) => {
                    let n = frame.len();
                    match inner.obfs.open_from(&frame, now_unix(), conn.peer.ip()) {
                        Ok(o) => {
                            if o.previous {
                                inner.drops.count_previous_key();
                            }
                            last_rx = Instant::now();
                            inner.stats.frames_in.fetch_add(1, Ordering::Relaxed);
                            (inner.deliver)(TcpEvent::Datagram {
                                conn: conn.id,
                                peer: conn.peer,
                                packet: o.packet,
                                datagram_len: n,
                                epoch: o.epoch,
                                previous: o.previous,
                            });
                        }
                        // no fault of this connection: its source is past
                        // its limit, there is no room, or the request is not
                        // for this side. It is dropped, as over UDP, and the
                        // session on the connection goes on.
                        Err(
                            r @ (Reject::Limited { .. } | Reject::ReplayFull | Reject::NotForUs),
                        ) => {
                            last_rx = Instant::now();
                            inner.drops.count(r);
                        }
                        Err(r) => {
                            // the secret this stream was opened under has
                            // just been retired: what no longer opens is the
                            // node's own traffic, not a stranger's, and
                            // `close_stale_keys` has not come round yet
                            if !key_is_live(inner, conn.key_epoch) {
                                inner.stats.stale_key_closed.fetch_add(1, Ordering::Relaxed);
                                conn.shut();
                                return;
                            }
                            if let Some(line) = inner.drops.reject(
                                r,
                                conn.peer.ip(),
                                if conn.web.is_some() {
                                    "lighthouse (https)"
                                } else {
                                    "lighthouse (tcp)"
                                },
                            ) {
                                crate::errln!("{line}");
                            }
                            violation(inner, conn, stream);
                            return;
                        }
                    }
                }
                Ok(None) => break,
                Err(FrameError::CounterExhausted) => return,
                Err(_) => {
                    violation(inner, conn, stream);
                    return;
                }
            }
        }
        if inner.stop.load(Ordering::Relaxed) || conn.closed.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        if !conn.bound.load(Ordering::Relaxed) && now >= conn.deadline {
            // a valid first frame, but never a node or an enrollment
            inner.stats.unbound_closed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let life = *conn.life.lock().unwrap_or_else(PoisonError::into_inner);
        if life.is_some_and(|t| now >= t) {
            inner.stats.enroll_expired.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if last_rx.elapsed() >= inner.limits.idle_timeout
            && !lock(&conn.rest_until).is_some_and(|t| now < t)
        {
            inner.stats.idle_closed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
        match stream.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                pending.clear();
                pending.extend_from_slice(&chunk[..n]);
                reader.push(&pending);
            }
            Err(e) => match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => {}
                _ => return,
            },
        }
    }
}

/// A violation on an authenticated connection: stop sending and processing,
/// read and discard for a random time, then close.
fn violation(inner: &Arc<Inner>, conn: &Arc<Conn>, stream: &mut TcpStream) {
    inner.stats.violations.fetch_add(1, Ordering::Relaxed);
    // take it out of the table first: the lighthouse can send it no more
    lock(&inner.conns).remove(&conn.id);
    conn.q.close();
    conn.closed.store(true, Ordering::Relaxed);
    announce_closed(inner, conn);
    let deadline = Instant::now() + rand_between(inner.limits.violation_linger);
    // `closed` is set, which would end `linger` at once; the linger of a
    // violation ignores it and runs to its deadline
    linger(inner, stream, deadline, None);
}

fn write_loop(inner: &Arc<Inner>, conn: &Arc<Conn>, key: &StreamKey) {
    let mut w = conn.stream.try_clone().ok();
    let Some(stream) = w.as_mut() else {
        conn.shut();
        return;
    };
    let _ = stream.set_write_timeout(Some(inner.limits.write_stall));
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill(&mut nonce[..]);
    let mut frames = FrameWriter::new(LenMask::new(key, Dir::ServerToClient, &nonce));
    let mut out: Vec<u8> = Vec::new();
    let mut first = true;
    loop {
        let Some(batch) = conn.q.take_batch(Duration::from_millis(250)) else {
            return;
        };
        if inner.stop.load(Ordering::Relaxed) || conn.closed.load(Ordering::Relaxed) {
            return;
        }
        if batch.is_empty() {
            continue;
        }
        if first {
            // the server's nonce goes out with its first reply frame, in
            // one write: never as a segment of its own
            out.extend_from_slice(&nonce);
            first = false;
        }
        for d in batch {
            if frames.encode(&d, &mut out).is_err() {
                conn.shut();
                return;
            }
            inner.stats.frames_out.fetch_add(1, Ordering::Relaxed);
        }
        if let Err(e) = stream.write_all(&out) {
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) {
                inner.stats.write_stalls.fetch_add(1, Ordering::Relaxed);
            }
            conn.shut();
            return;
        }
        out.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: usize, fill: u8) -> Vec<u8> {
        vec![fill; n]
    }

    #[test]
    fn both_listeners_of_a_port_stop_at_once() {
        if std::net::UdpSocket::bind("[::1]:0").is_err() {
            crate::errln!("skipped: no IPv6 on this machine");
            return;
        }
        let server = TcpServer::start(
            &["0.0.0.0:0".parse().unwrap()],
            Arc::new(Obfs::new(&[7; 32])),
            Arc::default(),
            TcpLimits::default(),
            |_| {},
        )
        .unwrap();
        let port = server.local_addrs()[0].port();
        // (IPv6 only, or the two could not share the port)
        server
            .listen6(format!("[::]:{port}").parse().unwrap())
            .unwrap();
        // (both threads in accept(2) first: one still starting would see the
        // stop flag and leave without being woken)
        thread::sleep(Duration::from_millis(200));
        // a listener left unwoken is waited for until that deadline; anything
        // sooner is a woken one, however busy the machine
        let started = Instant::now();
        server.shutdown();
        assert!(started.elapsed() < STOP_WAIT);
        for a in ["127.0.0.1", "::1"] {
            let a = SocketAddr::new(a.parse().unwrap(), port);
            assert!(TcpStream::connect(a).is_err(), "{a}");
        }
    }

    #[test]
    fn the_addresses_of_one_ipv6_network_count_as_one() {
        let limits = TcpLimits {
            unauth_per_ip: 2,
            ..TcpLimits::default()
        };
        let mut caps = Caps::new(limits);
        let at = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(caps.admit(at("2001:db8::1")).is_ok());
        assert!(caps.admit(at("2001:db8::2:3:4:5")).is_ok());
        assert_eq!(caps.admit(at("2001:db8::6")), Err(CapKind::UnauthPerIp));
        assert!(caps.admit(at("2001:db8:0:1::1")).is_ok());
        caps.release_unauth(at("2001:db8::ffff"));
        assert!(caps.admit(at("2001:db8::6")).is_ok());
    }

    #[test]
    fn a_listen_address_that_has_gone_does_not_hold_up_the_stop() {
        let server = TcpServer::start(
            &["127.0.0.1:0".parse().unwrap()],
            Arc::new(Obfs::new(&[7; 32])),
            Arc::default(),
            TcpLimits::default(),
            |_| {},
        )
        .unwrap();
        // as after the address has gone: the wake-up connection reaches nobody
        *lock(&server.addrs) = vec!["127.0.0.1:9".parse().unwrap()];
        // (the accept thread is in accept(2) by then)
        thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        server.shutdown();
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn a_full_queue_drops_the_oldest_data_first() {
        let q = SendQueue::new(1000);
        for i in 0..4u8 {
            assert!(q.push(d(250, i), true).queued);
        }
        assert_eq!(q.bytes(), 1000);
        let p = q.push(d(250, 9), true);
        assert_eq!(
            p,
            Pushed {
                queued: true,
                dropped_data: 1,
                dropped_control: 0
            }
        );
        let batch = q.take_batch(Duration::from_millis(1)).unwrap();
        let first: Vec<u8> = batch.iter().map(|b| b[0]).collect();
        assert_eq!(first, [1, 2, 3, 9], "the oldest (0) went");
    }

    #[test]
    fn control_datagrams_outlive_data_and_are_dropped_last() {
        let q = SendQueue::new(1000);
        assert!(q.push(d(100, 100), false).queued); // control, oldest
        for i in 0..3u8 {
            q.push(d(300, i), true);
        }
        // a control datagram arrives: DATA makes room, the old control stays
        let p = q.push(d(300, 101), false);
        assert!(p.queued);
        assert_eq!(p.dropped_data, 1);
        assert_eq!(p.dropped_control, 0);
        let batch = q.take_batch(Duration::from_millis(1)).unwrap();
        assert_eq!(batch.first().map(|b| b[0]), Some(100));
        assert_eq!(batch.last().map(|b| b[0]), Some(101));
        // a queue of nothing but control: more control pushes the oldest out,
        // and new DATA is the one dropped
        let q = SendQueue::new(300);
        q.push(d(150, 1), false);
        q.push(d(150, 2), false);
        let p = q.push(d(100, 3), true);
        assert!(!p.queued);
        assert_eq!(p.dropped_data, 1);
        assert_eq!(q.len(), 2);
        let p = q.push(d(150, 4), false);
        assert!(p.queued);
        assert_eq!(p.dropped_control, 1);
        let batch = q.take_batch(Duration::from_millis(1)).unwrap();
        assert_eq!(
            batch.iter().map(|b| b[0]).collect::<Vec<_>>(),
            [2, 4],
            "oldest control first"
        );
    }

    #[test]
    fn the_queue_never_exceeds_its_bound_and_never_blocks() {
        let q = SendQueue::new(5000);
        let start = Instant::now();
        for i in 0..10_000u32 {
            q.push(d(1000 + (i % 400) as usize, i as u8), i % 7 != 0);
            assert!(q.bytes() <= 5000);
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        // an item larger than the whole queue is refused, not stored
        let p = q.push(d(6000, 0), true);
        assert!(!p.queued);
        assert!(q.bytes() <= 5000);
    }

    #[test]
    fn a_closed_queue_takes_nothing_and_wakes_its_reader() {
        let q = Arc::new(SendQueue::new(1000));
        let q2 = q.clone();
        let t = thread::spawn(move || q2.take_batch(Duration::from_secs(30)));
        thread::sleep(Duration::from_millis(50));
        q.close();
        assert!(t.join().unwrap().is_none());
        assert!(!q.push(d(10, 1), true).queued);
        assert!(q.is_empty());
    }

    #[test]
    fn enrollment_connections_have_a_cap_of_their_own() {
        let mut c = Caps::new(TcpLimits {
            max_enroll: 3,
            enroll_per_ip: 2,
            ..TcpLimits::default()
        });
        let ip = |n: u8| IpAddr::from([198, 51, 100, n]);
        assert!(c.admit_enroll(ip(1)).is_ok());
        assert!(c.admit_enroll(ip(1)).is_ok());
        assert_eq!(c.admit_enroll(ip(1)), Err(CapKind::AuthPerIp));
        assert!(c.admit_enroll(ip(2)).is_ok());
        assert_eq!(c.admit_enroll(ip(3)), Err(CapKind::AuthTotal));
        c.release_enroll(ip(1));
        assert!(c.admit_enroll(ip(3)).is_ok());
        // nodes are not counted here
        assert!(c.admit(ip(1)).is_ok() && c.promote(ip(1)).is_ok());
    }

    #[test]
    fn the_sources_of_one_ipv6_48_share_a_cap() {
        let mut c = Caps::new(TcpLimits {
            unauth_per_ip: 2,
            ..TcpLimits::default()
        });
        let in48 = |net: u16| IpAddr::from([0x2001, 0xdb8, 1, net, 0, 0, 0, 1]);
        for i in 0..8 {
            assert!(c.admit(in48(i / 2)).is_ok(), "{i}");
        }
        assert_eq!(c.admit(in48(9)), Err(CapKind::UnauthPerIp));
        assert!(c
            .admit(IpAddr::from([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]))
            .is_ok());
        c.release_unauth(in48(0));
        assert!(c.admit(in48(9)).is_ok());
    }

    #[test]
    fn the_sources_of_one_ipv6_48_share_the_enrollment_places() {
        let mut c = Caps::new(TcpLimits {
            enroll_per_ip: 2,
            ..TcpLimits::default()
        });
        let in48 = |net: u16| IpAddr::from([0x2001, 0xdb8, 1, net, 0, 0, 0, 1]);
        for i in 0..8 {
            assert!(c.admit_enroll(in48(i / 2)).is_ok(), "{i}");
        }
        assert_eq!(c.admit_enroll(in48(9)), Err(CapKind::AuthPerIp));
        assert!(c
            .admit_enroll(IpAddr::from([0x2001, 0xdb8, 2, 0, 0, 0, 0, 1]))
            .is_ok());
        c.release_enroll(in48(0));
        assert!(c.admit_enroll(in48(9)).is_ok());
    }

    #[test]
    fn caps_count_unauthenticated_and_authenticated_separately() {
        let limits = TcpLimits {
            max_unauth: 5,
            unauth_per_ip: 2,
            max_auth: 3,
            auth_per_ip: 2,
            ..TcpLimits::default()
        };
        let mut c = Caps::new(limits);
        let (a, b) = (Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(2, 2, 2, 2));
        assert!(c.admit(a).is_ok());
        assert!(c.admit(a).is_ok());
        assert_eq!(c.admit(a), Err(CapKind::UnauthPerIp));
        assert!(c.admit(b).is_ok());
        assert!(c.admit(b).is_ok());
        assert!(c.admit(Ipv4Addr::new(3, 3, 3, 3)).is_ok());
        assert_eq!(c.unauth_total(), 5);
        assert_eq!(
            c.admit(Ipv4Addr::new(4, 4, 4, 4)),
            Err(CapKind::UnauthTotal)
        );
        // promoting frees an unauthenticated slot
        assert!(c.promote(a).is_ok());
        assert_eq!(c.unauth_total(), 4);
        assert_eq!(c.auth_total(), 1);
        assert!(c.admit(Ipv4Addr::new(4, 4, 4, 4)).is_ok());
        assert!(c.promote(a).is_ok());
        assert_eq!(c.promote(a), Err(CapKind::AuthPerIp));
        assert!(c.promote(b).is_ok());
        assert_eq!(
            c.promote(Ipv4Addr::new(3, 3, 3, 3)),
            Err(CapKind::AuthTotal)
        );
        c.release_auth(a);
        assert_eq!(c.auth_total(), 2);
        c.release_unauth(Ipv4Addr::new(3, 3, 3, 3));
        c.release_unauth(Ipv4Addr::new(4, 4, 4, 4));
        // releasing something not held changes nothing
        c.release_unauth(Ipv4Addr::new(9, 9, 9, 9));
        assert_eq!(c.unauth_total(), 1);
    }

    #[test]
    fn randomized_deadlines_stay_in_their_range() {
        let r = (Duration::from_secs(5), Duration::from_secs(15));
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            let d = rand_between(r);
            assert!(d >= r.0 && d <= r.1);
            seen.insert(d.as_millis());
        }
        assert!(seen.len() > 100);
        assert_eq!(
            rand_between((Duration::from_secs(2), Duration::from_secs(2))),
            Duration::from_secs(2)
        );
    }
}
