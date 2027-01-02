//! The one-line system calls that have no safe wrapper in `std`.
#![allow(unsafe_code)]

use std::net::UdpSocket;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::{
    io,
    os::fd::{AsRawFd, RawFd},
};

use socket2::SockRef;

/// Size asked for each buffer of meshd's UDP sockets. The small system default
/// drops packets under bursty relayed traffic; 4 MiB matches a common
/// `rmem_max` and is about 20 times that default.
pub const UDP_SOCK_BUF: usize = 4 * 1024 * 1024;

/// `setsockopt` for an option whose value is one `int`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn set_int(
    fd: RawFd,
    level: libc::c_int,
    opt: libc::c_int,
    v: libc::c_int,
) -> io::Result<()> {
    // SAFETY: the pointer is to a `c_int` that outlives the call, and the
    // length passed is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            std::ptr::addr_of!(v).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// `tcpi_segs_in` of `TCP_INFO`: how many TCP segments the connection has
/// received. `None` where the system does not say.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn tcp_segments_in(sock: &std::net::TcpStream) -> Option<u32> {
    // the offset of `tcpi_segs_in` in `struct tcp_info` (part of the ABI,
    // since Linux 4.2)
    const SEGS_IN: usize = 140;
    let mut buf = [0u8; SEGS_IN + 4];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: the pointer and length describe `buf`, which outlives the call;
    // the kernel writes at most `len` bytes and says how many in `len`.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < buf.len() {
        return None;
    }
    buf[SEGS_IN..].try_into().ok().map(u32::from_ne_bytes)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn tcp_segments_in(_sock: &std::net::TcpStream) -> Option<u32> {
    None
}

/// Ask for [`UDP_SOCK_BUF`] bytes of receive and of send buffer, and log the
/// receive buffer the kernel then reports. Best effort: a refusal leaves the
/// socket usable with the buffers it has.
pub fn enlarge_udp_buffers(sock: &UdpSocket) {
    let s = SockRef::from(sock);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    for (force, plain) in [
        (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
        (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
    ] {
        // the FORCE forms exceed `rmem_max`/`wmem_max` and need CAP_NET_ADMIN
        let (fd, v) = (sock.as_raw_fd(), UDP_SOCK_BUF as libc::c_int);
        if set_int(fd, libc::SOL_SOCKET, force, v).is_err() {
            let _ = set_int(fd, libc::SOL_SOCKET, plain, v);
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = s.set_recv_buffer_size(UDP_SOCK_BUF);
        let _ = s.set_send_buffer_size(UDP_SOCK_BUF);
    }
    if let Ok(n) = s.recv_buffer_size() {
        // the kernel reports about twice what was asked, for its own overhead
        crate::errln!("meshd: UDP receive buffer {n} bytes (kernel-reported, includes overhead)");
    }
}

/// Whether `signal` is ignored, as `nohup` leaves SIGHUP.
pub fn signal_ignored(signal: i32) -> bool {
    // SAFETY: with no new action sigaction only writes the current one into
    // `old`, a structure of the right type for which all zeroes is valid.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut old) == 0
            && old.sa_sigaction == libc::SIG_IGN
    }
}

/// Does this machine do IPv6 at all?
pub fn has_ipv6() -> bool {
    std::net::UdpSocket::bind("[::]:0").is_ok()
}

/// Keep the memory and the `/proc` entry of this process from other processes
/// (they need `CAP_SYS_PTRACE` then) and out of core dumps: for the commands
/// that hold the CA key. The lighthouse daemon is root too, and would
/// otherwise reach a running renewal's files through `/proc/PID/root`.
pub fn keep_from_other_processes() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let off: libc::c_ulong = 0;
        // SAFETY: `PR_SET_DUMPABLE` takes numbers only and changes a flag of
        // this process.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, off, off, off, off) } != 0 {
            crate::errln!(
                "meshd: warning: cannot keep other processes out of this one: {}",
                io::Error::last_os_error()
            );
        }
    }
}

/// Is the process running with root's effective user id?
pub fn is_root() -> bool {
    // SAFETY: `geteuid` takes no arguments, cannot fail and has no
    // preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// The effective user id.
pub fn euid() -> u32 {
    // SAFETY: as for `geteuid` above.
    unsafe { libc::geteuid() }
}

/// The kernel's index of the interface called `name`, if there is one.
pub fn if_index(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: `c` is a valid NUL-terminated string that outlives the call;
    // `if_nametoindex` only reads it.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i)
}

/// Ask on the controlling terminal for a line that is not shown: a password.
/// Fails where there is no terminal. Ctrl-C gives up; the terminal is put back
/// as it was either way.
pub fn read_password(prompt: &str) -> std::io::Result<zeroize::Zeroizing<String>> {
    use std::io::{Error, ErrorKind, Read, Write};
    use std::os::fd::AsRawFd;
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let fd = tty.as_raw_fd();
    // SAFETY: `termios` is plain data, so all zeroes is a value of it;
    // `tcgetattr` fills it in for the open descriptor `fd`.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return Err(Error::last_os_error());
    }
    // no echo, byte by byte, and Ctrl-C as a byte instead of a signal
    let mut quiet = old;
    quiet.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
    quiet.c_cc[libc::VMIN] = 1;
    quiet.c_cc[libc::VTIME] = 0;
    // SAFETY: both structures outlive the calls, which only read them.
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &quiet) } != 0 {
        return Err(Error::last_os_error());
    }
    // (all of the space at once: nothing is left behind by growing)
    let mut line = zeroize::Zeroizing::new(Vec::with_capacity(4096));
    let read = tty.write_all(prompt.as_bytes()).and_then(|()| loop {
        let mut byte = [0u8];
        match tty.read(&mut byte)? {
            0 => break Ok(()),
            _ => match byte[0] {
                b'\n' | b'\r' => break Ok(()),
                // Ctrl-C, or Ctrl-D with nothing typed
                3 => break Err(Error::new(ErrorKind::Interrupted, "given up")),
                4 if line.is_empty() => {
                    break Err(Error::new(ErrorKind::UnexpectedEof, "given up"))
                }
                8 | 127 => {
                    // one character, however many bytes it has
                    while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
                }
                b if line.len() < line.capacity() => line.push(b),
                _ => break Err(Error::new(ErrorKind::InvalidData, "too long")),
            },
        }
    });
    // SAFETY: as above.
    unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &old) };
    let _ = tty.write_all(b"\n");
    read?;
    match std::str::from_utf8(&line) {
        Ok(s) => Ok(zeroize::Zeroizing::new(s.to_owned())),
        Err(_) => Err(Error::new(ErrorKind::InvalidData, "not UTF-8")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enlarge_udp_buffers_grows_and_never_shrinks() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let s = SockRef::from(&sock);
        let before = (s.recv_buffer_size().unwrap(), s.send_buffer_size().unwrap());
        enlarge_udp_buffers(&sock);
        let after = (s.recv_buffer_size().unwrap(), s.send_buffer_size().unwrap());
        // never shrinks, whatever the privileges or the system caps
        assert!(after.0 >= before.0 && after.1 >= before.1);
        // with privilege the FORCE path exceeds the system caps, so a fresh
        // socket at the small default must actually grow
        if is_root() && before.0 < UDP_SOCK_BUF {
            assert!(
                after.0 > before.0 && after.1 > before.1,
                "buffers did not grow: {before:?} -> {after:?}"
            );
        }
    }

    #[test]
    fn loopback_has_an_index_and_nonsense_does_not() {
        let lo = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        assert!(if_index(lo).is_some());
        assert_eq!(if_index("meshd-no-such-if"), None);
        assert_eq!(if_index("bad\0name"), None);
    }
}
