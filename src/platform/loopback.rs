//! Delivering packets for our own mesh address locally.
//!
//! On Linux the kernel handles traffic to an address of the machine itself
//! (`local` routing table) without involving the TUN. On macOS the
//! point-to-point `utun` configuration (`ifconfig utunN inet IP IP`) makes
//! the route to our own mesh address a plain `UH ... utunN` route, so a ping
//! or a connection to the machine's own mesh address is written *into* the
//! interface and arrives at the engine, which has no peer for it and drops it
//! (seen on a macOS CI runner: "dropped 4" after four pings).
//!
//! [`SelfLoop`] closes that loop in the device: a packet read from the TUN
//! whose destination is our own address is written straight back, so the
//! kernel receives it as if it had arrived on the interface and delivers it
//! to the local socket. Everything else passes through unchanged.

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;

use crate::device::Device;

pub struct SelfLoop {
    inner: Arc<dyn Device>,
    ip: Ipv4Addr,
}

impl SelfLoop {
    pub fn new(inner: Arc<dyn Device>, ip: Ipv4Addr) -> SelfLoop {
        SelfLoop { inner, ip }
    }

    fn is_for_us(&self, p: &[u8]) -> bool {
        p.len() >= 20 && p[0] >> 4 == 4 && p[16..20] == self.ip.octets()
    }
}

impl Device for SelfLoop {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.inner.recv(buf)?;
            if self.is_for_us(&buf[..n.min(buf.len())]) {
                // a failure to hand it back is the same as the packet being
                // lost on the wire: the sender retries
                let _ = self.inner.send(&buf[..n.min(buf.len())]);
                continue;
            }
            return Ok(n);
        }
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        self.inner.send(packet)
    }

    fn name(&self) -> String {
        self.inner.name()
    }

    fn close(&self) {
        self.inner.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::mem_pair;
    use std::time::Duration;

    fn packet(dst: [u8; 4], tag: u8) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 24];
        p.extend_from_slice(&[0; 8]);
        p.extend_from_slice(&[10, 77, 0, 2]);
        p.extend_from_slice(&dst);
        p.extend_from_slice(&[tag; 4]);
        p
    }

    #[test]
    fn packets_for_our_address_are_reflected_and_others_pass() {
        let (dev, os) = mem_pair("utun9");
        let lo = SelfLoop::new(dev, Ipv4Addr::new(10, 77, 0, 2));
        let own = packet([10, 77, 0, 2], 1);
        let other = packet([10, 77, 0, 3], 2);
        os.inject(&own);
        os.inject(&other);
        let mut buf = [0u8; 2048];
        // the first read swallows the packet for us and returns the next one
        let n = lo.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &other[..]);
        // the kernel gets the reflected packet back
        assert_eq!(os.recv_timeout(Duration::from_secs(1)).unwrap(), own);
        assert!(os.try_recv().is_none());
        assert_eq!(lo.name(), "utun9");
    }

    #[test]
    fn junk_and_short_packets_are_not_mistaken_for_ours() {
        let (dev, os) = mem_pair("utun9");
        let lo = SelfLoop::new(dev, Ipv4Addr::new(10, 77, 0, 2));
        os.inject(&[0x45, 0, 0]); // runt
        let mut v6 = packet([10, 77, 0, 2], 3);
        v6[0] = 0x60; // not IPv4
        os.inject(&v6);
        let mut buf = [0u8; 2048];
        assert_eq!(lo.recv(&mut buf).unwrap(), 3);
        assert_eq!(lo.recv(&mut buf).unwrap(), v6.len());
        assert!(os.try_recv().is_none(), "nothing was reflected");
    }

    #[test]
    fn close_and_send_are_forwarded() {
        let (dev, os) = mem_pair("utun9");
        let lo = SelfLoop::new(dev, Ipv4Addr::new(10, 77, 0, 2));
        lo.send(&[1, 2, 3]).unwrap();
        assert_eq!(os.try_recv().unwrap(), vec![1, 2, 3]);
        lo.close();
        assert!(lo.recv(&mut [0u8; 8]).is_err());
    }
}
