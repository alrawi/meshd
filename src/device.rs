//! The packet device behind the mesh interface.
//!
//! The engine only sees raw IPv4 packets going to and from "the OS". The real
//! TUN implementation arrives with the platform layer; [`MemDevice`] is the
//! in-memory stand-in used by tests.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A layer-3 packet device carrying raw IPv4 packets (no framing header).
pub trait Device: Send + Sync {
    /// Block until the OS hands us a packet; returns its length. A packet
    /// longer than `buf` is truncated, as with a real TUN read. May return
    /// `WouldBlock`/`TimedOut`/`Interrupted` to let the caller re-check its
    /// shutdown flag; any other error ends the engine's reader thread.
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// Deliver a packet to the OS.
    fn send(&self, packet: &[u8]) -> io::Result<()>;
    fn name(&self) -> String;
    /// Unblock threads parked in `recv` and make later `recv` calls fail.
    /// Called by the engine on shutdown. The default does nothing, which is
    /// right for devices whose `recv` already times out.
    fn close(&self) {}
}

/// A device that carries nothing: the engine of `meshd rekey` has no
/// interface. `recv` waits a little and times out; `send` drops.
#[derive(Default)]
pub struct NullDevice {
    closed: std::sync::atomic::AtomicBool,
}

impl Device for NullDevice {
    fn recv(&self, _buf: &mut [u8]) -> io::Result<usize> {
        std::thread::sleep(Duration::from_millis(50));
        if self.closed.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "closed"));
        }
        Err(io::Error::from(io::ErrorKind::WouldBlock))
    }

    fn send(&self, _packet: &[u8]) -> io::Result<()> {
        Ok(())
    }

    fn name(&self) -> String {
        "null".to_owned()
    }

    fn close(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

const QUEUE_CAP: usize = 8192;

struct QState {
    q: VecDeque<Vec<u8>>,
    closed: bool,
}

struct Queue {
    st: Mutex<QState>,
    cv: Condvar,
}

impl Queue {
    fn new() -> Arc<Queue> {
        Arc::new(Queue {
            st: Mutex::new(QState {
                q: VecDeque::new(),
                closed: false,
            }),
            cv: Condvar::new(),
        })
    }

    fn push(&self, p: Vec<u8>) -> bool {
        let mut st = self.st.lock().unwrap_or_else(PoisonError::into_inner);
        if st.closed || st.q.len() >= QUEUE_CAP {
            return false;
        }
        st.q.push_back(p);
        self.cv.notify_one();
        true
    }

    fn close(&self) {
        let mut st = self.st.lock().unwrap_or_else(PoisonError::into_inner);
        st.closed = true;
        self.cv.notify_all();
    }

    /// `Ok(Some)` packet, `Ok(None)` timeout, `Err(())` closed and drained.
    fn pop(&self, timeout: Option<Duration>) -> std::result::Result<Option<Vec<u8>>, ()> {
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut st = self.st.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if let Some(p) = st.q.pop_front() {
                return Ok(Some(p));
            }
            if st.closed {
                return Err(());
            }
            match deadline {
                None => st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner),
                Some(d) => {
                    let now = Instant::now();
                    if now >= d {
                        return Ok(None);
                    }
                    st = self
                        .cv
                        .wait_timeout(st, d - now)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            }
        }
    }
}

/// The node's side of an in-memory device pair.
pub struct MemDevice {
    name: String,
    from_os: Arc<Queue>,
    to_os: Arc<Queue>,
}

/// The "operating system" side of a [`MemDevice`]: tests inject packets as if
/// an application had written them to the interface, and read what the node
/// delivered to the OS.
#[derive(Clone)]
pub struct MemOs {
    from_os: Arc<Queue>,
    to_os: Arc<Queue>,
}

/// Create a connected [`MemDevice`] / [`MemOs`] pair.
pub fn mem_pair(name: &str) -> (Arc<MemDevice>, MemOs) {
    let from_os = Queue::new();
    let to_os = Queue::new();
    (
        Arc::new(MemDevice {
            name: name.to_owned(),
            from_os: from_os.clone(),
            to_os: to_os.clone(),
        }),
        MemOs { from_os, to_os },
    )
}

impl Device for MemDevice {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self.from_os.pop(None) {
            Ok(Some(p)) => {
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                Ok(n)
            }
            Ok(None) => Err(io::ErrorKind::TimedOut.into()),
            Err(()) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "device closed")),
        }
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        // A full queue behaves like a full OS socket buffer: drop.
        let _ = self.to_os.push(packet.to_vec());
        Ok(())
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    fn close(&self) {
        self.from_os.close();
    }
}

impl MemOs {
    /// Hand a packet to the node as if written to the interface.
    pub fn inject(&self, packet: &[u8]) {
        let _ = self.from_os.push(packet.to_vec());
    }

    /// The interface vanishes under the node (`ip link del`): the node's
    /// reads fail for good, without the node having been told to stop.
    pub fn remove_interface(&self) {
        self.from_os.close();
    }

    /// Next packet the node delivered to the OS, waiting up to `timeout`.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Vec<u8>> {
        self.to_os.pop(Some(timeout)).ok().flatten()
    }

    pub fn try_recv(&self) -> Option<Vec<u8>> {
        self.recv_timeout(Duration::ZERO)
    }

    /// Everything delivered so far.
    pub fn drain(&self) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| self.try_recv()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_flow_both_ways() {
        let (dev, os) = mem_pair("mem0");
        assert_eq!(dev.name(), "mem0");
        os.inject(&[1, 2, 3]);
        let mut buf = [0u8; 8];
        assert_eq!(dev.recv(&mut buf).unwrap(), 3);
        assert_eq!(&buf[..3], &[1, 2, 3]);
        dev.send(&[9, 9]).unwrap();
        assert_eq!(os.recv_timeout(Duration::from_secs(1)).unwrap(), vec![9, 9]);
        assert!(os.try_recv().is_none());
    }

    #[test]
    fn long_packet_is_truncated_like_a_tun_read() {
        let (dev, os) = mem_pair("mem0");
        os.inject(&[7; 10]);
        let mut buf = [0u8; 4];
        assert_eq!(dev.recv(&mut buf).unwrap(), 4);
    }

    #[test]
    fn close_unblocks_a_parked_reader() {
        let (dev, _os) = mem_pair("mem0");
        let d2 = dev.clone();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 8];
            d2.recv(&mut buf)
        });
        std::thread::sleep(Duration::from_millis(50));
        dev.close();
        let err = t.join().unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn queued_packets_survive_close_then_fail() {
        let (dev, os) = mem_pair("mem0");
        os.inject(&[1]);
        dev.close();
        let mut buf = [0u8; 4];
        assert_eq!(dev.recv(&mut buf).unwrap(), 1);
        assert!(dev.recv(&mut buf).is_err());
        // injecting after close is ignored rather than panicking
        os.inject(&[2]);
    }
}
