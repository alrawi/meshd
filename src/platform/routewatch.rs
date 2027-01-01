//! macOS: the kernel tells every `PF_ROUTE` socket about changes of the
//! routing table. Reading it costs nothing while nothing changes, so another
//! VPN switched on or off is seen within seconds, not at the next refresh.
//! Elsewhere nothing is watched.

/// Route message types that change the table (`<net/route.h>`): add, delete,
/// change. Look-ups (`route get`) are told too and are not changes.
#[cfg(any(target_os = "macos", test))]
const RTM_CHANGES: [u8; 3] = [1, 2, 3];
/// A route for a single host: neighbour entries (`LLINFO`) and routes cloned
/// from others (`WASCLONED`) come and go all the time; one that was put there
/// (`STATIC`), as by a router for one address, is a change.
#[cfg(any(target_os = "macos", test))]
const RTF_HOST: i32 = 0x4;
#[cfg(any(target_os = "macos", test))]
const RTF_LLINFO: i32 = 0x400;
#[cfg(any(target_os = "macos", test))]
const RTF_STATIC: i32 = 0x800;
#[cfg(any(target_os = "macos", test))]
const RTF_WASCLONED: i32 = 0x20000;

/// Is this message (`struct rt_msghdr` and what follows) a change of a
/// route that somebody made, and that happened?
#[cfg(any(target_os = "macos", test))]
fn is_change(msg: &[u8]) -> bool {
    let int = |at: usize| {
        msg.get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(i32::from_ne_bytes)
    };
    // msglen u16, version u8, type u8, index u16, pad, flags @8, addrs, pid,
    // seq, errno @24
    msg.get(3).is_some_and(|t| RTM_CHANGES.contains(t))
        && int(8).is_some_and(|flags| {
            flags & RTF_HOST == 0
                || flags & RTF_STATIC != 0 && flags & (RTF_LLINFO | RTF_WASCLONED) == 0
        })
        && int(24) == Some(0)
}

#[cfg(target_os = "macos")]
pub struct RouteWatch(socket2::Socket);

#[cfg(target_os = "macos")]
impl RouteWatch {
    /// `None` if the socket cannot be had: the refresh still finds changes.
    pub fn open() -> Option<RouteWatch> {
        use socket2::{Domain, Socket, Type};
        let open = || -> std::io::Result<Socket> {
            let s = Socket::new(Domain::from(libc::AF_ROUTE), Type::RAW, None)?;
            s.set_nonblocking(true)?;
            Ok(s)
        };
        match open() {
            Ok(s) => Some(RouteWatch(s)),
            Err(e) => {
                crate::errln!("meshd: cannot watch the routing table: {e}");
                None
            }
        }
    }

    /// Has a route changed since the last call?
    pub fn changed(&mut self) -> bool {
        use std::io::Read;
        let mut buf = [0u8; 2048];
        let mut changed = false;
        // bounded: whatever is left is read at the next tick
        for _ in 0..256 {
            match self.0.read(&mut buf) {
                Ok(n) if n > 0 => changed |= is_change(&buf[..n]),
                _ => break,
            }
        }
        changed
    }
}

#[cfg(not(target_os = "macos"))]
pub struct RouteWatch;

#[cfg(not(target_os = "macos"))]
impl RouteWatch {
    pub fn open() -> Option<RouteWatch> {
        None
    }

    pub fn changed(&mut self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(kind: u8, flags: i32, errno: i32) -> Vec<u8> {
        let mut m = vec![0u8; 92];
        m[3] = kind;
        m[8..12].copy_from_slice(&flags.to_ne_bytes());
        m[24..28].copy_from_slice(&errno.to_ne_bytes());
        m
    }

    #[test]
    fn only_changes_that_somebody_made_count() {
        for kind in [1, 2, 3] {
            assert!(is_change(&msg(kind, 0x3, 0)));
        }
        assert!(!is_change(&msg(4, 0x3, 0)), "a look-up");
        for flags in [
            RTF_LLINFO | RTF_WASCLONED,
            RTF_LLINFO | RTF_STATIC,
            RTF_WASCLONED,
            RTF_WASCLONED | RTF_STATIC,
            0,
        ] {
            assert!(
                !is_change(&msg(1, 0x3 | RTF_HOST | flags, 0)),
                "a neighbour or a clone: {flags:#x}"
            );
        }
        // a router's route for one address
        assert!(is_change(&msg(1, 0x3 | RTF_HOST | RTF_STATIC, 0)));
        assert!(!is_change(&msg(1, 0x3, 17)), "it did not happen");
        assert!(!is_change(&[0; 8]), "too short");
    }
}
