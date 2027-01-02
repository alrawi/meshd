//! The node's end of the TCP fallback: one connection to the lighthouse,
//! carrying the same obfuscated datagrams as UDP in the frames of
//! [`crate::stream`].
//!
//! The client speaks first: its nonce, then frames, the first of which the
//! engine makes an HS1 (the lighthouse says nothing until a first frame
//! authenticates, and accepts only a fresh HS1 or enrollment request as
//! that frame). The server's nonce and frames come back afterwards.
//!
//! Nothing is written until there is a first frame: the nonce goes out in
//! the same write (one buffer, one `write_all`, so one segment with
//! `TCP_NODELAY`) as the first frame and a cover frame of random length
//! (see [`TcpClient::set_cover`]). A 24-byte segment on its own, in either
//! direction, would be a size-only signature of the protocol.
//!
//! Threads: one manager thread connects, reads and reconnects (with a
//! jittered backoff), and one writer thread per connection drains a bounded
//! [`SendQueue`] (the oldest DATA goes first when it is full), so that a
//! stalled connection never blocks the engine or the UDP path: `send` never
//! blocks.
//!
//! The socket keeps off the tunnel like the UDP socket does: `SO_MARK` on
//! Linux, `IP_BOUND_IF` on macOS, both set before `connect`.
//!
//! With the HTTPS fallback ([`TcpClient::set_web`]) the same stream runs
//! inside [`crate::weblink`]: TLS and a WebSocket upgrade first.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::node::Bound;
use crate::obfs::StreamKey;
use crate::platform::sys;
use crate::stream::{Dir, FrameReader, FrameWriter, LenMask};
use crate::tcp::{SendQueue, DEFAULT_QUEUE_BYTES};
use crate::transport::Backoff;
use crate::web::WebAddr;
use crate::weblink::{self, WebLink};
use crate::webtls::Connector;

const NONCE_LEN: usize = 24;
/// How often the threads look at the stop and reconnect flags.
const POLL: Duration = Duration::from_millis(50);

/// Tunables; the defaults are what a node uses, tests shorten them.
#[derive(Clone, Debug)]
pub struct ClientTiming {
    pub connect_timeout: Duration,
    /// The server must have answered (its nonce arrived) this long after the
    /// connection was made, or the connection is dropped.
    pub hello_timeout: Duration,
    pub write_stall: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
    /// A connection that lived this long resets the backoff.
    pub healthy: Duration,
    pub queue_bytes: usize,
    /// After the node adopted a new mesh secret, its connection (whose
    /// stream key derives from the old one) is replaced after a random delay
    /// in this range, so that a mesh does not reconnect all at once.
    pub rekey_delay: (Duration, Duration),
    /// How long a connection that is being replaced is given to write out
    /// what is queued.
    pub drain: Duration,
    /// While there is a plain stream to fall back to, an HTTPS connection
    /// on which the lighthouse has not been heard this long is given up.
    pub web_proof_timeout: Duration,
    /// While on the plain stream because HTTPS has never worked: how long
    /// until HTTPS is tried again. Doubles with every failure up to
    /// `web_retry_max`, and starts over on a network change.
    pub web_retry: Duration,
    pub web_retry_max: Duration,
    /// For tests: trust these root certificates (DER) for the HTTPS
    /// fallback instead of the web's.
    pub web_roots: Option<Arc<Vec<Vec<u8>>>>,
}

impl Default for ClientTiming {
    fn default() -> Self {
        ClientTiming {
            connect_timeout: Duration::from_secs(5),
            hello_timeout: Duration::from_secs(20),
            write_stall: Duration::from_secs(15),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            healthy: Duration::from_secs(30),
            queue_bytes: DEFAULT_QUEUE_BYTES,
            rekey_delay: (Duration::from_millis(500), Duration::from_secs(5)),
            drain: Duration::from_secs(2),
            web_proof_timeout: Duration::from_secs(5),
            web_retry: Duration::from_secs(60),
            web_retry_max: Duration::from_secs(3600),
            web_roots: None,
        }
    }
}

/// What the connection tells its owner.
#[derive(Debug)]
pub enum ClientEvent {
    /// Connected; the caller starts a fresh lighthouse handshake, whose HS1
    /// is the first frame. Over HTTPS, with the address's
    /// [`WebAddr::authority`].
    Up(Option<String>),
    /// The connection ended.
    Down,
    /// A sealed datagram from the lighthouse (not opened yet).
    Datagram(Vec<u8>),
}

/// Counters, for tests and `meshd status`.
#[derive(Default)]
pub struct ClientStats {
    pub connects: AtomicU64,
    pub connect_failures: AtomicU64,
    pub frames_in: AtomicU64,
    pub frames_out: AtomicU64,
    pub queue_dropped: AtomicU64,
}

#[derive(Default)]
struct State {
    wanted: bool,
    target: Option<SocketAddr>,
    /// The second way to one of the two: see [`TcpClient::set_other`].
    other: Option<(Ipv4Addr, Ipv6Addr)>,
    /// The next connection goes that way.
    use_other: bool,
    fwmark: Option<u32>,
    bound: Bound,
    /// The HTTPS fallback: connections are TLS and an upgrade of this.
    web: Option<WebRoute>,
    /// Why the last attempt by HTTPS failed; cleared when one works.
    web_error: Option<String>,
    /// The last attempt by HTTPS failed and there is a plain stream to use:
    /// the next connection is that.
    web_failed: bool,
    /// An HTTPS connection made while the plain one was in use, waiting to
    /// take over, and the authority it was made for.
    ready: Option<(Dialled, Option<String>)>,
    /// When to try HTTPS next, and whether a try is under way.
    next_trial: Option<Instant>,
    trying: bool,
    /// Failures of HTTPS in a row, for the wait until the next try.
    web_fails: u32,
    /// Bumped when the machine is on another network: what happens to a
    /// connection made before says nothing about this one.
    networks: u64,
    /// Bumped by every change of settings: ends the wait between attempts.
    changed: u64,
    /// Why the last attempt to connect failed; cleared by a connection.
    last_error: Option<String>,
    /// The socket of an attempt in progress, so that it can be cut short.
    connecting: Option<TcpStream>,
    /// See [`TcpClient::set_silent`].
    silent: bool,
    /// The socket of the current connection, for its options.
    sock: Option<TcpStream>,
    /// Bumped by `reconnect` and by changes the current connection cannot
    /// keep (interface).
    generation: u64,
    queue: Option<Arc<SendQueue>>,
    /// The first frame of the current connection was queued.
    started: bool,
    /// When to replace the connection because the node's mesh secret
    /// changed under it (see [`TcpClient::rekey_stream`]).
    rekey_at: Option<Instant>,
    /// The next connection is made without waiting out the backoff (it
    /// replaces one that was closed on purpose).
    no_backoff: bool,
    up: bool,
}

struct Inner {
    st: Mutex<State>,
    cv: Condvar,
    stop: AtomicBool,
    timing: ClientTiming,
    stats: ClientStats,
    key: Box<dyn Fn() -> Option<StreamKey> + Send + Sync>,
    on_event: Box<dyn Fn(ClientEvent) + Send + Sync>,
    cover: Mutex<Option<Cover>>,
    connector: OnceLock<Result<Connector, String>>,
}

/// The HTTPS fallback as the client is to use it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebRoute {
    pub addr: WebAddr,
    /// It has worked before: there is no way back to the plain stream.
    pub proven: bool,
    /// The plain stream, if the lighthouse has one somewhere else than
    /// `addr`: what is used for as long as HTTPS has never worked.
    pub plain: Option<SocketAddr>,
}

impl WebRoute {
    fn fallback(&self) -> Option<SocketAddr> {
        self.plain.filter(|_| !self.proven)
    }
}

/// What one connection was made to.
#[derive(Clone, Debug)]
struct Made {
    addr: SocketAddr,
    web: Option<WebAddr>,
}

impl Made {
    /// Is this still a connection that the settings ask for?
    fn fits(&self, st: &State) -> bool {
        match (&self.web, &st.web) {
            (None, None) => st.target.is_some_and(|t| st.reaches(t, self.addr)),
            // (a working plain stream is kept until HTTPS works)
            (None, Some(w)) => w.fallback().is_some_and(|f| st.reaches(f, self.addr)),
            (Some(a), Some(w)) => {
                st.target.is_some_and(|t| st.reaches(t, self.addr))
                    && a.authority() == w.addr.authority()
            }
            (Some(_), None) => false,
        }
    }
}

/// Makes a sealed datagram that carries nothing (see
/// [`TcpClient::set_cover`]).
pub type Cover = Arc<dyn Fn() -> Option<Vec<u8>> + Send + Sync>;

impl State {
    /// `addr` by its second way, if it has one.
    fn other_way(&self, addr: SocketAddr) -> Option<SocketAddr> {
        self.other
            .filter(|(v4, _)| addr.ip() == *v4)
            .map(|(_, v6)| SocketAddr::new(v6.into(), addr.port()))
    }

    /// Where to connect to for `addr` next.
    fn at(&self, addr: SocketAddr) -> SocketAddr {
        self.other_way(addr)
            .filter(|_| self.use_other)
            .unwrap_or(addr)
    }

    /// Is `made` a way to `addr`?
    fn reaches(&self, addr: SocketAddr, made: SocketAddr) -> bool {
        addr == made || self.other_way(addr) == Some(made)
    }

    /// The attempt `made` led nowhere: the next goes the second way, or
    /// back. Not before the plain stream, where there is one beside HTTPS,
    /// has had its try the same way.
    fn try_other(&mut self, made: &Made) {
        let plain = self.web.as_ref().and_then(WebRoute::fallback);
        if self.other.is_some() && (made.web.is_none() || plain.is_none()) {
            self.use_other = !self.use_other;
        }
    }

    fn new_network(&mut self) {
        self.use_other = false;
        self.networks += 1;
        self.web_fails = 0;
        self.next_trial = None;
    }

    /// HTTPS did not work: the next try is further off.
    fn web_try_failed(&mut self, timing: &ClientTiming) {
        let doubled = timing.web_retry.saturating_mul(1 << self.web_fails.min(16));
        self.web_fails = self.web_fails.saturating_add(1);
        self.next_trial = Some(Instant::now() + jittered(doubled.min(timing.web_retry_max)));
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait(&self, dur: Duration) {
        let st = self.lock();
        let _ = self.cv.wait_timeout(st, dur);
    }
}

pub struct TcpClient {
    inner: Arc<Inner>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl TcpClient {
    /// Start the manager thread. Nothing connects until `set_wanted(true)`
    /// and `set_target(Some(..))`.
    pub fn start(
        timing: ClientTiming,
        key: impl Fn() -> Option<StreamKey> + Send + Sync + 'static,
        on_event: impl Fn(ClientEvent) + Send + Sync + 'static,
    ) -> io::Result<TcpClient> {
        let inner = Arc::new(Inner {
            st: Mutex::new(State::default()),
            cv: Condvar::new(),
            stop: AtomicBool::new(false),
            timing,
            stats: ClientStats::default(),
            key: Box::new(key),
            on_event: Box::new(on_event),
            cover: Mutex::new(None),
            connector: OnceLock::new(),
        });
        let t = {
            let inner = inner.clone();
            thread::Builder::new()
                .name("meshd-tcp".into())
                .spawn(move || manager(&inner))?
        };
        Ok(TcpClient {
            inner,
            thread: Mutex::new(Some(t)),
        })
    }

    pub fn stats(&self) -> &ClientStats {
        &self.inner.stats
    }

    /// The machine is on another network: what did not work on the old one
    /// is tried again from the start.
    pub fn network_changed(&self) {
        self.inner.lock().new_network();
    }

    /// Socket options for the next connection (and a reconnect if they
    /// changed).
    pub fn set_socket_opts(&self, fwmark: Option<u32>, bound: Bound) {
        let mut st = self.inner.lock();
        if st.fwmark != fwmark || st.bound != bound {
            st.fwmark = fwmark;
            st.bound = bound;
            st.generation += 1;
            st.changed += 1;
            st.ready = None;
            st.new_network();
        }
        drop(st);
        self.inner.cv.notify_all();
    }

    /// How to make a cover datagram: a validly sealed datagram of random
    /// length whose packet the lighthouse cannot parse and ignores. The
    /// first write of each connection carries one behind the first frame, so
    /// the size of the first flight is not just the size of the HS1.
    pub fn set_cover(&self, cover: impl Fn() -> Option<Vec<u8>> + Send + Sync + 'static) {
        *self
            .inner
            .cover
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(cover));
    }

    /// Where to connect. A change drops the current connection.
    pub fn set_target(&self, target: Option<SocketAddr>) {
        let mut st = self.inner.lock();
        if st.target != target {
            st.target = target;
            st.changed += 1;
        }
        drop(st);
        self.inner.cv.notify_all();
    }

    /// The lighthouse's IPv4 and IPv6 address: a connection to the first
    /// that leads nowhere is tried at the second (same port) instead, and
    /// back, until one of them is heard through.
    pub fn set_other(&self, other: Option<(Ipv4Addr, Ipv6Addr)>) {
        self.inner.lock().other = other;
    }

    /// Where to connect, and by HTTPS to `web` if given (its address and
    /// port are `target`'s; both change together here). A connection that no
    /// longer fits is replaced; a new path is used from the next one on.
    pub fn set_route(&self, target: Option<SocketAddr>, web: Option<WebRoute>) {
        let mut st = self.inner.lock();
        if st.target != target || st.web != web {
            let name = |w: &Option<WebRoute>| w.as_ref().map(|w| w.addr.authority());
            if name(&st.web) != name(&web) {
                st.web_failed = false;
                st.web_error = None;
                st.next_trial = None;
                st.web_fails = 0;
                st.ready = None;
            }
            // (it has just worked: what failed before is history)
            let proven = |w: &Option<WebRoute>| w.as_ref().is_some_and(|w| w.proven);
            if proven(&web) && !proven(&st.web) {
                st.web_error = None;
                st.web_fails = 0;
            }
            st.target = target;
            st.web = web;
            st.changed += 1;
        }
        drop(st);
        self.inner.cv.notify_all();
    }

    /// Why the last attempt by HTTPS failed, if it did and none has worked
    /// since.
    pub fn web_error(&self) -> Option<String> {
        self.inner.lock().web_error.clone()
    }

    /// Why the last attempt to connect failed, if it did.
    pub fn last_error(&self) -> Option<String> {
        self.inner.lock().last_error.clone()
    }

    /// Should there be a connection? `false` closes it.
    pub fn set_wanted(&self, wanted: bool) {
        let mut st = self.inner.lock();
        if st.wanted != wanted {
            st.wanted = wanted;
            st.generation += 1;
            st.changed += 1;
            st.ready = None;
        }
        drop(st);
        self.inner.cv.notify_all();
    }

    /// `true`: the connection is to carry nothing of its own accord: no TCP
    /// keepalives on it or on the next ones, and no try of HTTPS beside it.
    /// For a resting node, whose silence is the point.
    pub fn set_silent(&self, silent: bool) {
        let mut st = self.inner.lock();
        if st.silent != silent {
            st.silent = silent;
            if let Some(s) = &st.sock {
                if silent {
                    let _ = socket2::SockRef::from(s).set_keepalive(false);
                } else {
                    keepalive(s);
                }
            }
        }
    }

    /// Where the current connection goes: not always the address it was
    /// given (see [`TcpClient::set_other`]).
    pub fn peer(&self) -> Option<SocketAddr> {
        let st = self.inner.lock();
        st.sock.as_ref().and_then(|s| s.peer_addr().ok())
    }

    /// The local port of the current connection and where it goes.
    pub fn ends(&self) -> Option<(u16, SocketAddr)> {
        let st = self.inner.lock();
        let s = st.sock.as_ref()?;
        Some((s.local_addr().ok()?.port(), s.peer_addr().ok()?))
    }

    /// The TCP segments received on the current connection, where the system
    /// counts them (Linux).
    pub fn segments_in(&self) -> Option<u32> {
        let st = self.inner.lock();
        st.sock.as_ref().and_then(sys::tcp_segments_in)
    }

    /// The node adopted a new mesh secret: the connection's stream key still
    /// derives from the old one. After a random delay (`rekey_delay`) the
    /// connection is replaced, gracefully (what is queued is written first)
    /// and at once (no backoff), by one whose nonces and stream keys come
    /// from the new secret. A connection that already uses the newest key is
    /// left alone.
    pub fn rekey_stream(&self) {
        let (lo, hi) = self.inner.timing.rekey_delay;
        let delay = if hi > lo {
            rand::thread_rng().gen_range(lo..=hi)
        } else {
            lo
        };
        let mut st = self.inner.lock();
        if st.rekey_at.is_none() {
            st.rekey_at = Some(Instant::now() + delay);
        }
        drop(st);
        self.inner.cv.notify_all();
    }

    /// Drop the connection and connect again (after the delay of the
    /// backoff).
    pub fn reconnect(&self) {
        let mut st = self.inner.lock();
        st.generation += 1;
        st.changed += 1;
        drop(st);
        self.inner.cv.notify_all();
    }

    /// Make another connection beside the current one, which may be dead
    /// without showing it, and move to it as soon as it is made: no backoff,
    /// and nothing is closed before the new one is there (or has failed).
    pub fn replace(&self) {
        let inner = &self.inner;
        let (made, fwmark, bound, generation) = {
            let mut st = inner.lock();
            let (Some(target), true) = (st.target, st.wanted) else {
                return;
            };
            if st.trying {
                // (a try of HTTPS is under way: replace the plain way)
                st.generation += 1;
                st.no_backoff = true;
                st.changed += 1;
                drop(st);
                inner.cv.notify_all();
                return;
            }
            if !st.up {
                // it is being made already: do not wait out the backoff
                st.changed += 1;
                drop(st);
                inner.cv.notify_all();
                return;
            }
            let plain = st.web.as_ref().and_then(WebRoute::fallback);
            let made = match plain.filter(|_| st.web_failed) {
                Some(addr) => Made { addr, web: None },
                None => Made {
                    addr: target,
                    web: st.web.as_ref().map(|w| w.addr.clone()),
                },
            };
            st.trying = true;
            (made, st.fwmark, st.bound, st.generation)
        };
        let inner2 = inner.clone();
        let spawned = thread::Builder::new()
            .name("meshd-tcp-new".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                let res = dial(&inner2, &made, fwmark, bound);
                let mut st = inner2.lock();
                st.trying = false;
                // the settings or the connection may have moved on meanwhile
                if !made.fits(&st) || st.generation != generation {
                    return;
                }
                if let Ok(dialled) = res {
                    st.ready = Some((dialled, made.web.as_ref().map(WebAddr::authority)));
                }
                // (if it failed, the old one is given up all the same)
                st.generation += 1;
                st.changed += 1;
                st.no_backoff = true;
                drop(st);
                inner2.cv.notify_all();
            });
        if spawned.is_err() {
            inner.lock().trying = false;
            self.reconnect();
        }
    }

    /// Is a connection established?
    pub fn is_up(&self) -> bool {
        self.inner.lock().up
    }

    /// [`TcpClient::send`] for the engine, whose datagrams may have been
    /// decided on before the connection they now meet was made: nothing but
    /// a `hello` (an HS1) may be the first frame of a connection, as the
    /// lighthouse treats anything else as a violation, so anything else is
    /// refused until one was queued.
    pub fn send_checked(&self, datagram: Vec<u8>, data: bool, hello: bool) -> bool {
        {
            let mut st = self.inner.lock();
            if !st.started {
                if !hello {
                    return false;
                }
                st.started = true;
            }
        }
        self.send(datagram, data)
    }

    /// Queue a sealed datagram. Never blocks; `false` when there is no
    /// connection (or the datagram was dropped).
    pub fn send(&self, datagram: Vec<u8>, data: bool) -> bool {
        let q = self.inner.lock().queue.clone();
        let Some(q) = q else {
            return false;
        };
        let p = q.push(datagram, data);
        let dropped = u64::from(p.dropped_data) + u64::from(p.dropped_control);
        if dropped > 0 {
            self.inner
                .stats
                .queue_dropped
                .fetch_add(dropped, Ordering::Relaxed);
        }
        p.queued
    }

    pub fn shutdown(&self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        if let Some(s) = self.inner.lock().connecting.take() {
            let _ = s.shutdown(Shutdown::Both);
        }
        self.inner.cv.notify_all();
        let t = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = t {
            // the last reference to the node can be dropped by the thread
            // itself (inside a callback): it cannot wait for itself
            if t.thread().id() != thread::current().id() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for TcpClient {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn jittered(d: Duration) -> Duration {
    let f: f64 = rand::thread_rng().gen_range(0.75..1.25);
    d.mul_f64(f)
}

fn connect(
    addr: SocketAddr,
    fwmark: Option<u32>,
    bound: Bound,
    t: Duration,
) -> io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(mark) = fwmark {
        s.set_mark(mark)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot set SO_MARK {mark}: {e}")))?;
    }
    #[cfg(target_os = "macos")]
    if let Some(i) = bound.to(addr) {
        let i4 = std::num::NonZeroU32::new(i);
        match addr {
            SocketAddr::V4(_) => s.bind_device_by_index_v4(i4),
            SocketAddr::V6(_) => s.bind_device_by_index_v6(i4),
        }
        .map_err(|e| io::Error::new(e.kind(), format!("cannot bind to interface {i}: {e}")))?;
    }
    let _ = (fwmark, bound);
    s.connect_timeout(&addr.into(), t)?;
    let stream: TcpStream = s.into();
    let _ = stream.set_nodelay(true);
    keepalive(&stream);
    Ok(stream)
}

fn keepalive(stream: &TcpStream) {
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
}

fn manager(inner: &Arc<Inner>) {
    let mut backoff = Backoff::new(
        inner.timing.backoff_min,
        inner.timing.backoff_max,
        inner.timing.healthy,
    );
    let mut last_err_log: Option<Instant> = None;
    while !inner.stop.load(Ordering::Relaxed) {
        let (made, fwmark, bound, generation, changed, ready) = {
            let mut st = inner.lock();
            let ready = st.ready.take();
            let made = st.target.filter(|_| st.wanted).map(|target| {
                let plain = st.web.as_ref().and_then(WebRoute::fallback);
                let plain_next = ready.as_ref().is_none_or(|(_, a)| a.is_none());
                match plain.filter(|_| st.web_failed && plain_next) {
                    Some(addr) => Made {
                        addr: st.at(addr),
                        web: None,
                    },
                    None => Made {
                        addr: st.at(target),
                        web: st.web.as_ref().map(|w| w.addr.clone()),
                    },
                }
            });
            (made, st.fwmark, st.bound, st.generation, st.changed, ready)
        };
        let Some(made) = made else {
            inner.wait(POLL);
            continue;
        };
        let started = Instant::now();
        let networks = inner.lock().networks;
        let authority = made.web.as_ref().map(WebAddr::authority);
        let ready = ready.filter(|(_, a)| *a == authority);
        let res = match ready {
            Some((dialled, _)) => Ok(dialled),
            None => dial(inner, &made, fwmark, bound),
        };
        inner.lock().connecting = None;
        let (lived, mut at_once) = match res {
            Ok(dialled) => {
                inner.stats.connects.fetch_add(1, Ordering::Relaxed);
                {
                    let mut st = inner.lock();
                    st.last_error = None;
                    // (accepted is not working, while there is something to
                    // compare it with)
                    if made.web.is_some() && st.web.as_ref().and_then(WebRoute::fallback).is_none()
                    {
                        st.web_error = None;
                    }
                }
                let heard = inner.stats.frames_in.load(Ordering::Relaxed);
                session(inner, dialled, &made, generation);
                let heard = inner.stats.frames_in.load(Ordering::Relaxed) != heard;
                let mut st = inner.lock();
                if !heard && st.generation == generation {
                    st.try_other(&made);
                }
                let mut at_once = false;
                if made.web.is_none() {
                    st.web_failed = false;
                } else if st.web.as_ref().and_then(WebRoute::fallback).is_some()
                    // (dropped for silence counts too: that is a try that
                    // did not work)
                    && st.networks == networks
                    && made.fits(&st)
                {
                    // the website took the request, but the lighthouse was
                    // not heard through it
                    st.web_error = Some("no answer from the lighthouse".into());
                    st.web_failed = true;
                    st.web_try_failed(&inner.timing);
                    at_once = true;
                }
                drop(st);
                (started.elapsed(), at_once)
            }
            Err(e) => {
                inner.stats.connect_failures.fetch_add(1, Ordering::Relaxed);
                let mut st = inner.lock();
                st.last_error = Some(e.to_string());
                st.try_other(&made);
                let mut at_once = false;
                if made.web.is_some() {
                    st.web_error = Some(e.to_string());
                    if st.web.as_ref().and_then(WebRoute::fallback).is_some() {
                        st.web_failed = true;
                        st.web_try_failed(&inner.timing);
                        at_once = true;
                    }
                } else {
                    st.web_failed = false;
                }
                drop(st);
                if last_err_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    last_err_log = Some(Instant::now());
                    let how = match &made.web {
                        Some(w) => format!("HTTPS ({}, {})", made.addr, w.domain),
                        None => format!("TCP ({})", made.addr),
                    };
                    crate::errln!("meshd: cannot connect to the lighthouse over {how}: {e}");
                }
                (Duration::ZERO, at_once)
            }
        };
        // wait out the backoff, but a change of settings ends it at once
        // (and a connection closed to be replaced by one under a new secret,
        // or by the other way in, is not a failure: its replacement comes at
        // once)
        {
            let mut st = inner.lock();
            at_once |= std::mem::take(&mut st.no_backoff) || st.ready.is_some();
        }
        let delay = if at_once {
            Duration::ZERO
        } else {
            jittered(backoff.after(lived))
        };
        let until = Instant::now() + delay;
        loop {
            if inner.stop.load(Ordering::Relaxed) {
                return;
            }
            let now = Instant::now();
            // a deliberate change (a new interface, a new target) does not
            // wait for the backoff
            if now >= until || inner.lock().changed != changed {
                break;
            }
            inner.wait((until - now).min(POLL));
        }
    }
}

/// A connection just made: the stream, what the server already sent of it,
/// and its socket.
struct Dialled {
    link: Link,
    early: Vec<u8>,
    sock: Option<TcpStream>,
}

/// Connect to what `made` says: the TCP connection and, for HTTPS, the
/// handshake and the upgrade.
fn dial(inner: &Inner, made: &Made, fwmark: Option<u32>, bound: Bound) -> io::Result<Dialled> {
    let stream = connect(made.addr, fwmark, bound, inner.timing.connect_timeout)?;
    let sock = stream.try_clone().ok();
    let (link, early) = link(inner, stream, made.web.as_ref())?;
    Ok(Dialled { link, early, sock })
}

/// While the plain stream is in use and HTTPS has never worked: try HTTPS
/// beside it, now and then. What it makes takes over.
fn maybe_try_web(inner: &Arc<Inner>) {
    let (made, fwmark, bound) = {
        let mut st = inner.lock();
        let due = st.next_trial.is_none_or(|t| Instant::now() >= t);
        let (Some(w), Some(target)) = (&st.web, st.target) else {
            return;
        };
        if st.trying || !due || w.proven || st.ready.is_some() || st.silent {
            return;
        }
        let made = Made {
            addr: st.at(target),
            web: Some(w.addr.clone()),
        };
        st.trying = true;
        (made, st.fwmark, st.bound)
    };
    let inner2 = inner.clone();
    let spawned = thread::Builder::new()
        .name("meshd-tcp-try".into())
        .stack_size(512 * 1024)
        .spawn(move || {
            let res = dial(&inner2, &made, fwmark, bound);
            let mut st = inner2.lock();
            st.trying = false;
            st.next_trial = Some(Instant::now() + jittered(inner2.timing.web_retry));
            // the settings may have moved on meanwhile
            if !made.fits(&st) || st.fwmark != fwmark || st.bound != bound {
                return;
            }
            match (res, &made.web) {
                (Ok(dialled), Some(w)) => {
                    st.web_failed = false;
                    st.ready = Some((dialled, Some(w.authority())));
                }
                (Err(e), _) => {
                    st.web_error = Some(e.to_string());
                    st.web_try_failed(&inner2.timing);
                }
                (Ok(_), None) => {}
            }
        });
    if spawned.is_err() {
        inner.lock().trying = false;
    }
}

/// An established connection, plain or inside TLS.
#[derive(Clone)]
enum Link {
    Plain(Arc<TcpStream>),
    Web(WebLink),
}

impl Link {
    /// A read that waits [`POLL`] at most. For one thread only.
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Link::Plain(s) => (&**s).read(buf),
            Link::Web(w) => w.read(buf),
        }
    }

    fn write_all(&self, data: &[u8]) -> io::Result<()> {
        match self {
            Link::Plain(s) => (&**s).write_all(data),
            Link::Web(w) => w.write_all(data),
        }
    }

    fn shutdown(&self) {
        match self {
            Link::Plain(s) => {
                let _ = s.shutdown(Shutdown::Both);
            }
            Link::Web(w) => w.shutdown(),
        }
    }
}

/// Make a connected socket a [`Link`]; also returns what the server already
/// sent of the stream.
fn link(inner: &Inner, stream: TcpStream, web: Option<&WebAddr>) -> io::Result<(Link, Vec<u8>)> {
    let Some(web) = web else {
        stream.set_write_timeout(Some(inner.timing.write_stall))?;
        stream.set_read_timeout(Some(POLL))?;
        return Ok((Link::Plain(Arc::new(stream)), Vec::new()));
    };
    let connector = inner
        .connector
        .get_or_init(|| {
            match &inner.timing.web_roots {
                Some(roots) => {
                    let roots: Vec<&[u8]> = roots.iter().map(Vec::as_slice).collect();
                    Connector::with_roots(&roots)
                }
                None => Connector::web(),
            }
            .map_err(|e| e.to_string())
        })
        .as_ref()
        .map_err(|e| io::Error::other(e.clone()))?;
    inner.lock().connecting = stream.try_clone().ok();
    if inner.stop.load(Ordering::Relaxed) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let (link, early) = weblink::open(
        connector,
        web,
        stream,
        inner.timing.connect_timeout * 2,
        POLL,
        inner.timing.write_stall,
    )?;
    Ok((Link::Web(link), early))
}

/// One connection, until it ends.
fn session(inner: &Arc<Inner>, dialled: Dialled, made: &Made, generation: u64) {
    let Dialled {
        link: stream,
        early,
        sock,
    } = dialled;
    let Some(key) = (inner.key)() else {
        return;
    };
    let q = Arc::new(SendQueue::new(inner.timing.queue_bytes));
    let dead = Arc::new(AtomicBool::new(false));
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill(&mut nonce[..]);
    let writer = {
        let (inner, q, dead, key) = (inner.clone(), q.clone(), dead.clone(), key.clone());
        let w = stream.clone();
        thread::Builder::new()
            .name("meshd-tcp-write".into())
            .stack_size(256 * 1024)
            .spawn(move || write_loop(&inner, &q, w, &key, &nonce, &dead))
    };
    let Ok(writer) = writer else {
        return;
    };
    {
        let mut st = inner.lock();
        st.queue = Some(q.clone());
        st.started = false;
        st.up = true;
        if let (true, Some(s)) = (st.silent, &sock) {
            let _ = socket2::SockRef::from(s).set_keepalive(false);
        }
        st.sock = sock;
    }
    (inner.on_event)(ClientEvent::Up(made.web.as_ref().map(WebAddr::authority)));
    read_loop(inner, &stream, early, &key, made, generation, &dead, &q);
    // gone
    dead.store(true, Ordering::Relaxed);
    {
        let mut st = inner.lock();
        st.queue = None;
        st.up = false;
        st.sock = None;
    }
    q.close();
    stream.shutdown();
    let _ = writer.join();
    (inner.on_event)(ClientEvent::Down);
}

/// Is it time to replace the connection (see [`TcpClient::rekey_stream`])?
/// Clears the request when the connection already uses the newest key.
fn rekey_due(inner: &Inner, key: &StreamKey) -> bool {
    let at = inner.lock().rekey_at;
    let Some(at) = at else {
        return false;
    };
    if Instant::now() < at {
        return false;
    }
    match (inner.key)() {
        Some(newest) if newest.epoch != key.epoch => true,
        _ => {
            inner.lock().rekey_at = None;
            false
        }
    }
}

fn should_stop(inner: &Inner, made: &Made, generation: u64, dead: &AtomicBool) -> bool {
    if inner.stop.load(Ordering::Relaxed) || dead.load(Ordering::Relaxed) {
        return true;
    }
    let st = inner.lock();
    st.generation != generation
        || !st.wanted
        || !made.fits(&st)
        || (made.web.is_none() && st.ready.is_some())
}

/// Before a connection is closed on purpose: what is queued goes out first
/// (the writer drains the queue; this waits for it, not for long).
fn drain(inner: &Inner, q: &SendQueue) {
    let until = Instant::now() + inner.timing.drain;
    while !q.is_empty() && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    // the writer has taken the last batch; let it finish writing it
    thread::sleep(Duration::from_millis(50));
}

#[allow(clippy::too_many_arguments)]
fn read_loop(
    inner: &Arc<Inner>,
    stream: &Link,
    mut early: Vec<u8>,
    key: &StreamKey,
    made: &Made,
    generation: u64,
    dead: &AtomicBool,
    q: &SendQueue,
) {
    let started = Instant::now();
    let mut chunk = [0u8; 4096];
    let mut head: Vec<u8> = Vec::with_capacity(NONCE_LEN);
    let mut reader: Option<FrameReader> = None;
    loop {
        if should_stop(inner, made, generation, dead) {
            // (an answer to what arrived last may still be queued)
            if !inner.stop.load(Ordering::Relaxed) && !dead.load(Ordering::Relaxed) {
                drain(inner, q);
            }
            return;
        }
        if made.web.is_none() {
            maybe_try_web(inner);
        } else if started.elapsed() >= inner.timing.web_proof_timeout
            && inner
                .lock()
                .web
                .as_ref()
                .and_then(WebRoute::fallback)
                .is_some()
        {
            // nothing came through the website: back to the plain stream
            return;
        }
        if reader.is_none() && started.elapsed() >= inner.timing.hello_timeout {
            return;
        }
        if rekey_due(inner, key) {
            // graceful: the connection ends and the manager makes the next
            // at once
            drain(inner, q);
            let mut st = inner.lock();
            st.rekey_at = None;
            st.no_backoff = true;
            return;
        }
        let got = if early.is_empty() {
            stream.read(&mut chunk).map(|n| &chunk[..n])
        } else {
            Ok(&early[..])
        };
        let mut data = match got {
            Ok([]) => return,
            Ok(data) => data,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => return,
        };
        if reader.is_none() {
            let need = NONCE_LEN - head.len();
            let take = need.min(data.len());
            head.extend_from_slice(&data[..take]);
            data = &data[take..];
            if head.len() < NONCE_LEN {
                continue;
            }
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&head);
            reader = Some(FrameReader::new(LenMask::new(
                key,
                Dir::ServerToClient,
                &nonce,
            )));
        }
        let Some(r) = reader.as_mut() else {
            return;
        };
        r.push(data);
        loop {
            match r.next_frame() {
                Ok(Some(frame)) => {
                    inner.stats.frames_in.fetch_add(1, Ordering::Relaxed);
                    (inner.on_event)(ClientEvent::Datagram(frame));
                }
                Ok(None) => break,
                // a bad length: the stream is not what it should be
                Err(_) => return,
            }
        }
        early.clear();
    }
}

fn write_loop(
    inner: &Arc<Inner>,
    q: &Arc<SendQueue>,
    stream: Link,
    key: &StreamKey,
    nonce: &[u8; NONCE_LEN],
    dead: &AtomicBool,
) {
    let fail = |stream: &Link| {
        dead.store(true, Ordering::Relaxed);
        stream.shutdown();
    };
    let mut frames = FrameWriter::new(LenMask::new(key, Dir::ClientToServer, nonce));
    let mut out: Vec<u8> = Vec::new();
    let mut first = true;
    loop {
        let Some(batch) = q.take_batch(POLL) else {
            return;
        };
        if inner.stop.load(Ordering::Relaxed) || dead.load(Ordering::Relaxed) {
            return;
        }
        if batch.is_empty() {
            continue;
        }
        if first {
            // the nonce never travels alone: it leads the first frames
            out.extend_from_slice(nonce);
        }
        for d in batch {
            if frames.encode(&d, &mut out).is_err() {
                fail(&stream);
                return;
            }
            inner.stats.frames_out.fetch_add(1, Ordering::Relaxed);
        }
        if first {
            first = false;
            let cover = inner
                .cover
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some(d) = cover.and_then(|c| c()) {
                if frames.encode(&d, &mut out).is_err() {
                    fail(&stream);
                    return;
                }
            }
        }
        if stream.write_all(&out).is_err() {
            fail(&stream);
            return;
        }
        out.clear();
    }
}
