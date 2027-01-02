//! The real TUN device: `/dev/net/tun` on Linux, a `utun` control socket on
//! macOS.
//!
//! The descriptor is non-blocking and `recv` waits in `poll(2)` with a
//! timeout, checking a flag that [`Device::close`] sets. Closing a descriptor
//! does not wake a thread blocked in `read(2)`, so this is what lets engine
//! shutdown finish promptly. macOS prefixes every packet with a 4-byte
//! address-family header, added and stripped here (what is neither IPv4 nor
//! IPv6 is dropped), so the engine always sees bare IP packets.
#![allow(unsafe_code)]

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::device::Device;

/// MTU of the mesh interface. The engine forwards IP packets up to 1368
/// bytes, but UDP over a 1500-byte path leaves room for the 1300 that fits
/// with the DATA header, the AEAD tag and a possible RELAY wrapper.
pub const MTU: u32 = 1300;

/// How long `recv` waits before returning `TimedOut` so the caller can
/// re-check its stop flag. `close()` is noticed within this time.
const POLL_MS: i32 = 200;

/// The utun headers: `AF_INET` (2) and macOS's `AF_INET6` (30), in network
/// byte order.
const AF_INET_HEADER: [u8; 4] = [0, 0, 0, 2];
const AF_INET6_HEADER: [u8; 4] = [0, 0, 0, 30];

pub struct TunDevice {
    fd: OwnedFd,
    name: String,
    closed: AtomicBool,
    /// macOS: 4-byte address-family header on every packet.
    framing: bool,
}

/// Errors from a TUN descriptor that never go away by retrying: the interface
/// was removed (`EBADFD`/`ENXIO`/`ENODEV`/`EIO`) or the descriptor is closed.
fn is_gone(e: &io::Error) -> bool {
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    if code == libc::EBADFD {
        return true;
    }
    matches!(code, libc::EIO | libc::ENXIO | libc::ENODEV | libc::EBADF)
}

#[cfg(target_os = "macos")]
fn os_err(what: &str, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{what}: {e}"))
}

/// A failure to create the TUN that keeps the step and the error number, so
/// that [`is_unavailable`] can tell "there is no TUN here" from the rest.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct OpenError {
    /// `/dev/net/tun` itself could not be opened (else: TUNSETIFF failed).
    at_open: bool,
    code: i32,
    msg: String,
}

#[cfg(target_os = "linux")]
impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

#[cfg(target_os = "linux")]
impl std::error::Error for OpenError {}

#[cfg(target_os = "linux")]
fn open_err(at_open: bool, what: &str, e: io::Error) -> io::Error {
    io::Error::new(
        e.kind(),
        OpenError {
            at_open,
            code: e.raw_os_error().unwrap_or(0),
            msg: format!("{what}: {e}"),
        },
    )
}

/// Does this error of [`TunDevice::open`] mean that this machine gives us no
/// TUN, and that trying again will not change it: no device node, no driver,
/// or no permission? Never for a name that is taken (`EBUSY`, `EINVAL`) or a
/// passing lack of resources.
#[cfg(target_os = "linux")]
pub fn is_unavailable(e: &io::Error) -> bool {
    let Some(o) = e.get_ref().and_then(|i| i.downcast_ref::<OpenError>()) else {
        return false;
    };
    if o.at_open {
        matches!(
            o.code,
            libc::ENOENT | libc::ENODEV | libc::ENXIO | libc::EPERM | libc::EACCES
        )
    } else {
        o.code == libc::EPERM
    }
}

fn set_nonblocking_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fcntl` with F_GETFL/F_SETFL/F_GETFD/F_SETFD on a descriptor we
    // own takes and returns plain integers.
    unsafe {
        let fl = libc::fcntl(fd, libc::F_GETFL);
        if fl < 0 || libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
        let fdfl = libc::fcntl(fd, libc::F_GETFD);
        if fdfl < 0 || libc::fcntl(fd, libc::F_SETFD, fdfl | libc::FD_CLOEXEC) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Wait until `fd` is readable or `ms` pass. `Ok(false)` on timeout or when a
/// signal interrupted the wait.
fn poll_readable(fd: RawFd, ms: i32) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is a valid `pollfd` and the count passed is 1.
    let n = unsafe { libc::poll(&mut p, 1, ms) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(n > 0)
}

impl TunDevice {
    /// Wrap an already open, datagram-preserving descriptor (a TUN, or in
    /// tests a socket pair). Sets it non-blocking.
    pub fn from_fd(fd: OwnedFd, name: String, framing: bool) -> io::Result<TunDevice> {
        set_nonblocking_cloexec(fd.as_raw_fd())?;
        Ok(TunDevice {
            fd,
            name,
            closed: AtomicBool::new(false),
            framing,
        })
    }

    /// Create the TUN interface. `preferred` names it on Linux; macOS ignores
    /// it, the kernel picks `utunN`.
    #[cfg(target_os = "linux")]
    pub fn open(preferred: &str) -> io::Result<TunDevice> {
        let bytes = preferred.as_bytes();
        if bytes.len() >= libc::IFNAMSIZ || crate::config::validate_interface(preferred).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad interface name {preferred:?}"),
            ));
        }
        // SAFETY: the path is a valid NUL-terminated C string.
        let raw = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(open_err(
                true,
                "cannot open /dev/net/tun",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `ifreq` is plain data for which all-zero is a valid value.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in ifr.ifr_name.iter_mut().zip(bytes) {
            *dst = *src as libc::c_char;
        }
        ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        // SAFETY: TUNSETIFF reads a `struct ifreq` through the pointer, which
        // is valid for the whole call, and writes the final name back into it.
        let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TUNSETIFF as _, &mut ifr) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            let hint = if e.raw_os_error() == Some(libc::EBUSY) {
                format!(" (is another meshd running? interface {preferred} already exists)")
            } else {
                String::new()
            };
            return Err(open_err(
                false,
                &format!("cannot create interface {preferred}{hint}"),
                e,
            ));
        }
        let name_bytes: Vec<u8> = ifr
            .ifr_name
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8)
            .collect();
        let name = String::from_utf8_lossy(&name_bytes).into_owned();
        TunDevice::from_fd(fd, name, false)
    }

    #[cfg(target_os = "macos")]
    pub fn open(_preferred: &str) -> io::Result<TunDevice> {
        // SAFETY: plain `socket` call with constant arguments.
        let raw =
            unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
        if raw < 0 {
            return Err(os_err(
                "cannot open a utun control socket (is meshd running as root?)",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `ctl_info` is plain data for which all-zero is valid.
        let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
        let ctl = b"com.apple.net.utun_control";
        for (dst, src) in info.ctl_name.iter_mut().zip(ctl) {
            *dst = *src as libc::c_char;
        }
        // SAFETY: CTLIOCGINFO reads and writes a `ctl_info` through the
        // pointer, valid for the call.
        if unsafe { libc::ioctl(fd.as_raw_fd(), libc::CTLIOCGINFO, &mut info) } < 0 {
            return Err(os_err(
                "cannot look up the utun control (CTLIOCGINFO)",
                io::Error::last_os_error(),
            ));
        }
        let addr = libc::sockaddr_ctl {
            sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: 0, // 0: the kernel picks the first free utunN
            sc_reserved: [0; 5],
        };
        // SAFETY: `addr` is a valid `sockaddr_ctl` and the length passed is
        // its size.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                std::ptr::addr_of!(addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(os_err(
                "cannot create a utun interface",
                io::Error::last_os_error(),
            ));
        }
        let mut buf = [0u8; 64];
        let mut len = buf.len() as libc::socklen_t;
        // SAFETY: `buf` and `len` are valid for the call; the kernel writes at
        // most `len` bytes and updates `len`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(os_err(
                "cannot read the utun interface name",
                io::Error::last_os_error(),
            ));
        }
        let n = buf[..(len as usize).min(buf.len())]
            .iter()
            .position(|b| *b == 0)
            .unwrap_or((len as usize).min(buf.len()));
        let name = String::from_utf8_lossy(&buf[..n]).into_owned();
        TunDevice::from_fd(fd, name, true)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn open(_preferred: &str) -> io::Result<TunDevice> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "meshd supports Linux and macOS only",
        ))
    }

    /// One non-blocking read. `Ok(None)`: a packet that is neither IPv4 nor
    /// IPv6 was dropped. `WouldBlock` when nothing is there.
    fn read_packet(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        let fd = self.fd.as_raw_fd();
        if !self.framing {
            // SAFETY: `buf` is valid for writes of `buf.len()` bytes.
            let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
            return if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(Some(n as usize))
            };
        }
        let mut hdr = [0u8; 4];
        let iov = [
            libc::iovec {
                iov_base: hdr.as_mut_ptr().cast(),
                iov_len: hdr.len(),
            },
            libc::iovec {
                iov_base: buf.as_mut_ptr().cast(),
                iov_len: buf.len(),
            },
        ];
        // SAFETY: both iovecs point into live buffers of the stated sizes,
        // and the count is 2.
        let n = unsafe { libc::readv(fd, iov.as_ptr(), 2) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n < hdr.len() || (hdr != AF_INET_HEADER && hdr != AF_INET6_HEADER) {
            return Ok(None);
        }
        Ok(Some(n - hdr.len()))
    }
}

impl Device for TunDevice {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "device closed"));
            }
            if !poll_readable(self.fd.as_raw_fd(), POLL_MS)? {
                return Err(io::ErrorKind::TimedOut.into());
            }
            match self.read_packet(buf) {
                Ok(Some(n)) => return Ok(n),
                Ok(None) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) if is_gone(&e) => {
                    // the interface was deleted under us (`ip link del`) or
                    // the descriptor is otherwise dead: retrying cannot help,
                    // so say so in a way the engine treats as fatal
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        format!("the interface is gone: {e}"),
                    ));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "device closed"));
        }
        let fd = self.fd.as_raw_fd();
        let n = if self.framing {
            let header = match packet.first().map(|b| b >> 4) {
                Some(4) => &AF_INET_HEADER,
                Some(6) => &AF_INET6_HEADER,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "not an IP packet",
                    ));
                }
            };
            let iov = [
                libc::iovec {
                    iov_base: header.as_ptr().cast_mut().cast(),
                    iov_len: header.len(),
                },
                libc::iovec {
                    iov_base: packet.as_ptr().cast_mut().cast(),
                    iov_len: packet.len(),
                },
            ];
            // SAFETY: both iovecs describe live buffers of the stated sizes
            // that `writev` only reads (the `*mut` is a type formality), and
            // the count is 2.
            unsafe { libc::writev(fd, iov.as_ptr(), 2) }
        } else {
            // SAFETY: `packet` is valid for reads of `packet.len()` bytes.
            unsafe { libc::write(fd, packet.as_ptr().cast(), packet.len()) }
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            // a full queue behaves like a full NIC: the packet is dropped
            return if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                Ok(())
            } else {
                Err(e)
            };
        }
        Ok(())
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn pair(framing_a: bool) -> (TunDevice, OwnedFd) {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` has room for the two descriptors `socketpair` writes.
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0);
        // SAFETY: both descriptors are fresh and owned by nobody else.
        let (a, b) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        (TunDevice::from_fd(a, "t0".into(), framing_a).unwrap(), b)
    }

    #[test]
    fn a_dead_descriptor_is_a_fatal_error_but_a_full_queue_is_not() {
        for code in [libc::EIO, libc::ENXIO, libc::ENODEV, libc::EBADF] {
            assert!(is_gone(&io::Error::from_raw_os_error(code)), "{code}");
        }
        #[cfg(target_os = "linux")]
        assert!(is_gone(&io::Error::from_raw_os_error(libc::EBADFD)));
        for code in [libc::EAGAIN, libc::EINTR, libc::ENOBUFS, libc::EMSGSIZE] {
            assert!(!is_gone(&io::Error::from_raw_os_error(code)), "{code}");
        }
        assert!(!is_gone(&io::Error::other("x")));
    }

    #[test]
    fn interface_names_are_validated_before_the_ioctl() {
        #[cfg(target_os = "linux")]
        for bad in ["-h", "", "a b", "0123456789abcdef"] {
            assert_eq!(
                TunDevice::open(bad).err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput),
                "{bad:?}"
            );
        }
    }

    fn write_fd(fd: &OwnedFd, data: &[u8]) {
        // SAFETY: `data` is valid for reads of its length.
        let n = unsafe { libc::write(fd.as_raw_fd(), data.as_ptr().cast(), data.len()) };
        assert_eq!(n as usize, data.len());
    }

    fn read_fd(fd: &OwnedFd) -> Vec<u8> {
        let mut buf = [0u8; 2048];
        assert!(
            poll_readable(fd.as_raw_fd(), 2000).unwrap(),
            "nothing written"
        );
        // SAFETY: `buf` is valid for writes of its length.
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        buf[..n as usize].to_vec()
    }

    fn ipv4(payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 20 + payload.len() as u8];
        p.extend_from_slice(&[0; 16]);
        p.extend_from_slice(payload);
        p
    }

    #[test]
    fn idle_recv_times_out_instead_of_blocking() {
        let (dev, _peer) = pair(false);
        let t = Instant::now();
        let e = dev.recv(&mut [0u8; 64]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(t.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn close_unblocks_a_reader_promptly() {
        let (dev, _peer) = pair(false);
        let dev = std::sync::Arc::new(dev);
        let d2 = dev.clone();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            loop {
                match d2.recv(&mut buf) {
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                    other => return other,
                }
            }
        });
        std::thread::sleep(Duration::from_millis(100));
        let t0 = Instant::now();
        dev.close();
        let e = t.join().unwrap().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
        assert!(dev.send(&ipv4(b"x")).is_err());
    }

    #[test]
    fn raw_packets_pass_unchanged() {
        let (dev, peer) = pair(false);
        let p = ipv4(b"hello");
        write_fd(&peer, &p);
        let mut buf = [0u8; 2048];
        let n = dev.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &p[..]);
        dev.send(&p).unwrap();
        assert_eq!(read_fd(&peer), p);
        assert_eq!(dev.name(), "t0");
    }

    #[test]
    fn long_packets_are_truncated_like_a_tun_read() {
        let (dev, peer) = pair(false);
        write_fd(&peer, &ipv4(&[7; 100]));
        let mut buf = [0u8; 32];
        assert_eq!(dev.recv(&mut buf).unwrap(), 32);
    }

    #[test]
    fn utun_framing_is_added_and_stripped() {
        let (dev, peer) = pair(true);
        let p = ipv4(b"payload");
        dev.send(&p).unwrap();
        let wire = read_fd(&peer);
        assert_eq!(&wire[..4], &[0, 0, 0, 2], "AF_INET, network byte order");
        assert_eq!(&wire[4..], &p[..]);
        let mut framed = vec![0, 0, 0, 2];
        framed.extend_from_slice(&p);
        write_fd(&peer, &framed);
        let mut buf = [0u8; 2048];
        let n = dev.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &p[..]);
    }

    #[test]
    fn utun_carries_ipv6_and_drops_what_is_neither() {
        let (dev, peer) = pair(true);
        // an unknown family, then a runt, then IPv6 (AF_INET6 = 30 on macOS)
        let mut other = vec![0, 0, 0, 99];
        other.extend_from_slice(&[0x60; 40]);
        write_fd(&peer, &other);
        write_fd(&peer, &[0, 0]);
        let mut p = vec![0x60; 40];
        p[4..6].fill(0);
        let mut framed = vec![0, 0, 0, 30];
        framed.extend_from_slice(&p);
        write_fd(&peer, &framed);
        let mut buf = [0u8; 2048];
        let n = dev.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], &p[..]);
        dev.send(&p).unwrap();
        assert_eq!(&read_fd(&peer)[..4], &[0, 0, 0, 30]);
        // and sending what is no IP packet is refused
        let e = dev.send(&[0x50, 0, 0, 0]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_a_missing_or_forbidden_tun_counts_as_unavailable() {
        let e = |at_open, code| open_err(at_open, "x", io::Error::from_raw_os_error(code));
        for code in [
            libc::ENOENT,
            libc::ENODEV,
            libc::ENXIO,
            libc::EPERM,
            libc::EACCES,
        ] {
            assert!(is_unavailable(&e(true, code)), "open {code}");
        }
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOMEM, libc::EBUSY] {
            assert!(!is_unavailable(&e(true, code)), "open {code}");
        }
        assert!(is_unavailable(&e(false, libc::EPERM)));
        for code in [libc::EBUSY, libc::EINVAL, libc::EEXIST, libc::ENOENT] {
            assert!(!is_unavailable(&e(false, code)), "TUNSETIFF {code}");
        }
        assert!(!is_unavailable(&io::Error::from_raw_os_error(libc::ENOENT)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn creating_a_tun_without_privilege_fails_cleanly() {
        // As root with /dev/net/tun this would succeed (and is exercised by
        // the end-to-end script); either way it must not panic, and a bad
        // name is rejected before touching the system.
        assert!(TunDevice::open("").is_err());
        assert!(TunDevice::open("this-name-is-way-too-long").is_err());
    }
}
