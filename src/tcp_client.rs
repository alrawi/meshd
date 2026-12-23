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
use std::net::{Shutdown, SocketAddr, SocketAddrV4, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rand::Rng;

use crate::obfs::StreamKey;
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
            web_roots: None,
        }
    }
}

/// What the connection tells its owner.
#[derive(Debug)]
pub enum ClientEvent {
    /// Connected; the caller starts a fresh lighthouse handshake, whose HS1
    /// is the first frame.
    Up,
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
    target: Option<SocketAddrV4>,
    fwmark: Option<u32>,
    bound_if: Option<u32>,
    /// The HTTPS fallback: connections are TLS and an upgrade of this.
    web: Option<WebAddr>,
    /// Why the last attempt to connect failed; cleared by a connection.
    last_error: Option<String>,
    /// The socket of an attempt in progress, so that it can be cut short.
    connecting: Option<TcpStream>,
    /// Bumped by `reconnect` and by changes the current connection cannot
    /// keep (target, interface).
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

/// Makes a sealed datagram that carries nothing (see
/// [`TcpClient::set_cover`]).
pub type Cover = Arc<dyn Fn() -> Option<Vec<u8>> + Send + Sync>;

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

    /// Socket options for the next connection (and a reconnect if they
    /// changed).
    pub fn set_socket_opts(&self, fwmark: Option<u32>, bound_if: Option<u32>) {
        let mut st = self.inner.lock();
        if st.fwmark != fwmark || st.bound_if != bound_if {
            st.fwmark = fwmark;
            st.bound_if = bound_if;
            st.generation += 1;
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
    pub fn set_target(&self, target: Option<SocketAddrV4>) {
        let mut st = self.inner.lock();
        if st.target != target {
            st.target = target;
            st.generation += 1;
        }
        drop(st);
        self.inner.cv.notify_all();
    }

    /// Connect by HTTPS to `web` (its port and address are the target's). A
    /// change between plain and HTTPS, or of the name, drops the current
    /// connection; a new path is used from the next one on.
    pub fn set_web(&self, web: Option<WebAddr>) {
        let mut st = self.inner.lock();
        let name = |w: &Option<WebAddr>| w.as_ref().map(WebAddr::authority);
        if name(&st.web) != name(&web) {
            st.generation += 1;
        }
        st.web = web;
        drop(st);
        self.inner.cv.notify_all();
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
        }
        drop(st);
        self.inner.cv.notify_all();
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
        self.inner.lock().generation += 1;
        self.inner.cv.notify_all();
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
    addr: SocketAddrV4,
    fwmark: Option<u32>,
    bound_if: Option<u32>,
    t: Duration,
) -> io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(mark) = fwmark {
        s.set_mark(mark)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot set SO_MARK {mark}: {e}")))?;
    }
    #[cfg(target_os = "macos")]
    if let Some(i) = bound_if {
        s.bind_device_by_index_v4(std::num::NonZeroU32::new(i))
            .map_err(|e| io::Error::new(e.kind(), format!("cannot bind to interface {i}: {e}")))?;
    }
    let _ = (fwmark, bound_if);
    s.connect_timeout(&SocketAddr::V4(addr).into(), t)?;
    let stream: TcpStream = s.into();
    let _ = stream.set_nodelay(true);
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&ka);
    Ok(stream)
}

fn manager(inner: &Arc<Inner>) {
    let mut backoff = Backoff::new(
        inner.timing.backoff_min,
        inner.timing.backoff_max,
        inner.timing.healthy,
    );
    let mut last_err_log: Option<Instant> = None;
    while !inner.stop.load(Ordering::Relaxed) {
        let (wanted, target, web, fwmark, bound_if, generation) = {
            let st = inner.lock();
            let web = st.web.clone();
            (
                st.wanted,
                st.target,
                web,
                st.fwmark,
                st.bound_if,
                st.generation,
            )
        };
        let (true, Some(target)) = (wanted, target) else {
            inner.wait(POLL);
            continue;
        };
        let started = Instant::now();
        let res = connect(target, fwmark, bound_if, inner.timing.connect_timeout)
            .and_then(|stream| link(inner, stream, web.as_ref()));
        inner.lock().connecting = None;
        let lived = match res {
            Ok((link, early)) => {
                inner.stats.connects.fetch_add(1, Ordering::Relaxed);
                inner.lock().last_error = None;
                session(inner, link, early, generation);
                started.elapsed()
            }
            Err(e) => {
                inner.stats.connect_failures.fetch_add(1, Ordering::Relaxed);
                inner.lock().last_error = Some(e.to_string());
                if last_err_log.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                    last_err_log = Some(Instant::now());
                    let how = match &web {
                        Some(w) => format!("HTTPS ({target}, {})", w.domain),
                        None => format!("TCP ({target})"),
                    };
                    crate::errln!("meshd: cannot connect to the lighthouse over {how}: {e}");
                }
                Duration::ZERO
            }
        };
        // wait out the backoff, but a change of settings ends it at once
        // (and a connection closed to be replaced by one under a new secret
        // is not a failure: its replacement comes at once)
        let replaced = std::mem::take(&mut inner.lock().no_backoff);
        let delay = if replaced {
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
            if now >= until || inner.lock().generation != generation {
                break;
            }
            inner.wait((until - now).min(POLL));
        }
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
fn session(inner: &Arc<Inner>, stream: Link, early: Vec<u8>, generation: u64) {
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
    }
    (inner.on_event)(ClientEvent::Up);
    read_loop(inner, &stream, early, &key, generation, &dead, &q);
    // gone
    dead.store(true, Ordering::Relaxed);
    {
        let mut st = inner.lock();
        st.queue = None;
        st.up = false;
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

fn should_stop(inner: &Inner, generation: u64, dead: &AtomicBool) -> bool {
    if inner.stop.load(Ordering::Relaxed) || dead.load(Ordering::Relaxed) {
        return true;
    }
    let st = inner.lock();
    st.generation != generation || !st.wanted
}

fn read_loop(
    inner: &Arc<Inner>,
    stream: &Link,
    mut early: Vec<u8>,
    key: &StreamKey,
    generation: u64,
    dead: &AtomicBool,
    q: &SendQueue,
) {
    let started = Instant::now();
    let mut chunk = [0u8; 4096];
    let mut head: Vec<u8> = Vec::with_capacity(NONCE_LEN);
    let mut reader: Option<FrameReader> = None;
    loop {
        if should_stop(inner, generation, dead) {
            return;
        }
        if reader.is_none() && started.elapsed() >= inner.timing.hello_timeout {
            return;
        }
        if rekey_due(inner, key) {
            // graceful: what is queued goes out first (the writer drains
            // the queue; this waits for it, not for long), then the
            // connection ends and the manager makes the next at once
            let until = Instant::now() + inner.timing.drain;
            while !q.is_empty() && Instant::now() < until {
                thread::sleep(Duration::from_millis(5));
            }
            // the writer has taken the last batch; let it finish writing it
            thread::sleep(Duration::from_millis(50));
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
