//! The node's connection for the HTTPS fallback: Chrome's TLS handshake
//! ([`crate::webtls`]), one WebSocket upgrade, and then a stream of bytes in
//! both directions that one thread can read while another writes.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::web::{head_end, WebAddr, MAX_HEAD};
use crate::webtls::{self, Connector, TlsStream};

/// How long one TLS write or read may hold the connection from the other
/// thread.
const TURN: Duration = Duration::from_millis(10);

/// A socket whose every read and write ends by `until`: the handshake and the
/// upgrade take so long at most, however slowly the other end talks.
pub struct Bounded {
    sock: TcpStream,
    until: Option<Instant>,
}

impl Bounded {
    fn left(&self) -> io::Result<Option<Duration>> {
        let Some(until) = self.until else {
            return Ok(None);
        };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the server took too long to answer",
            ));
        }
        Ok(Some(left))
    }
}

impl Read for Bounded {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.sock.set_read_timeout(Some(left))?;
        }
        self.sock.read(buf)
    }
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(left) = self.left()? {
            self.sock.set_write_timeout(Some(left))?;
        }
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// An upgraded connection. The reader waits for the socket without holding
/// the TLS state, and neither side holds it longer than [`TURN`], so a stalled
/// direction does not stop the other.
#[derive(Clone)]
pub struct WebLink {
    tls: Arc<Mutex<TlsStream<Bounded>>>,
    /// The same socket, for waiting on it and shutting it down.
    sock: Arc<TcpStream>,
    poll: Duration,
    write_stall: Duration,
}

fn lock(m: &Mutex<TlsStream<Bounded>>) -> MutexGuard<'_, TlsStream<Bounded>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// TLS for `addr.domain` over `sock`, then the upgrade of `addr.path`, all
/// within `within`. Also returns what the server sent after its answer.
pub fn open(
    connector: &Connector,
    addr: &WebAddr,
    sock: TcpStream,
    within: Duration,
    poll: Duration,
    write_stall: Duration,
) -> io::Result<(WebLink, Vec<u8>)> {
    let kept = sock.try_clone()?;
    let bounded = Bounded {
        sock,
        until: Some(Instant::now() + within),
    };
    let mut tls = connector
        .connect(&addr.domain, bounded)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let key = webtls::new_websocket_key();
    tls.write_all(webtls::upgrade_request(addr, &key).as_bytes())?;
    let mut got = Vec::new();
    let mut chunk = [0u8; 1024];
    let end = loop {
        if let Some(end) = head_end(&got) {
            break end;
        }
        if got.len() > MAX_HEAD {
            return Err(io::Error::other("the server's answer is too long"));
        }
        match tls.read(&mut chunk)? {
            0 => return Err(io::Error::other("the server closed the connection")),
            n => got.extend_from_slice(&chunk[..n]),
        }
    };
    webtls::check_upgrade(&got[..end], &key).map_err(io::Error::other)?;
    tls.get_mut().until = None;
    kept.set_write_timeout(Some(TURN))?;
    let link = WebLink {
        tls: Arc::new(Mutex::new(tls)),
        sock: Arc::new(kept),
        poll,
        write_stall,
    };
    Ok((link, got.split_off(end)))
}

impl WebLink {
    /// Like a socket's read with a timeout of `poll`. For one thread only.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if lock(&self.tls).ssl().pending() == 0 {
            self.sock.set_read_timeout(Some(self.poll))?;
            if self.sock.peek(&mut [0u8; 1])? == 0 {
                return Ok(0);
            }
        }
        // there is something to read, but maybe not a whole record yet
        self.sock.set_read_timeout(Some(TURN))?;
        lock(&self.tls).read(buf)
    }

    pub fn write_all(&self, mut data: &[u8]) -> io::Result<()> {
        let mut progress = Instant::now();
        while !data.is_empty() {
            let wrote = lock(&self.tls).write(data);
            match wrote {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    data = &data[n..];
                    progress = Instant::now();
                }
                Err(e) if would_block(&e) && progress.elapsed() < self.write_stall => {
                    // the reader's turn
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn shutdown(&self) {
        let _ = self.sock.shutdown(Shutdown::Both);
    }
}
