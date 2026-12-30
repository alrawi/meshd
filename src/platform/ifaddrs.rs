//! Interface enumeration with `getifaddrs(3)`.
//!
//! Only the system call lives here; deciding which entries matter is
//! [`crate::platform::net::local_nets`].
#![allow(unsafe_code)]

use std::ffi::CStr;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::platform::net::IfEntry;

/// Frees the list `getifaddrs` allocated.
struct IfAddrs(*mut libc::ifaddrs);

impl Drop for IfAddrs {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful `getifaddrs` call and is
        // freed exactly once, here.
        unsafe { libc::freeifaddrs(self.0) };
    }
}

/// Read an address `sockaddr` as an IPv4 address; `None` for another family.
///
/// # Safety
/// `sa` must be null or point to a valid `sockaddr` as `getifaddrs` provides.
unsafe fn read_v4(sa: *const libc::sockaddr) -> Option<Ipv4Addr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: `sa` is valid (caller). The address is only interpreted as a
    // `sockaddr_in` once the family says AF_INET, for which `getifaddrs`
    // allocates a full `sockaddr_in`.
    unsafe {
        if i32::from((*sa).sa_family) != libc::AF_INET {
            return None;
        }
        let sin = &*sa.cast::<libc::sockaddr_in>();
        Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
    }
}

/// Read a netmask `sockaddr`. On BSD/macOS these can be shortened
/// (`sa_len` below `sizeof(sockaddr_in)`, family 0) with the missing
/// trailing bytes implicitly zero, so they are read by length.
///
/// # Safety
/// As for [`read_v4`].
#[cfg(target_vendor = "apple")]
unsafe fn read_netmask(sa: *const libc::sockaddr) -> Option<Ipv4Addr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: `sa` is valid (caller) and `sa_len` says how much of it is.
    // At most `sizeof(sockaddr_in)` bytes are copied into a zeroed
    // `sockaddr_in`, which then has the right layout to read.
    unsafe {
        let len = usize::from((*sa).sa_len).min(std::mem::size_of::<libc::sockaddr_in>());
        let mut sin: libc::sockaddr_in = std::mem::zeroed();
        std::ptr::copy_nonoverlapping(
            sa.cast::<u8>(),
            std::ptr::addr_of_mut!(sin).cast::<u8>(),
            len,
        );
        Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
    }
}

/// # Safety
/// As for [`read_v4`].
#[cfg(not(target_vendor = "apple"))]
unsafe fn read_netmask(sa: *const libc::sockaddr) -> Option<Ipv4Addr> {
    // SAFETY: forwarded to `read_v4` under the same contract.
    unsafe { read_v4(sa) }
}

/// The IPv6 address of `sa`, if it is one.
///
/// # Safety
/// As for [`read_v4`].
unsafe fn read_v6(sa: *const libc::sockaddr) -> Option<Ipv6Addr> {
    if sa.is_null() {
        return None;
    }
    // SAFETY: `sa` is valid (caller). The address is only interpreted as a
    // `sockaddr_in6` once the family says AF_INET6, for which `getifaddrs`
    // allocates a full `sockaddr_in6`.
    unsafe {
        if i32::from((*sa).sa_family) != libc::AF_INET6 {
            return None;
        }
        let sin = &*sa.cast::<libc::sockaddr_in6>();
        Some(Ipv6Addr::from(sin.sin6_addr.s6_addr))
    }
}

/// The IPv6 addresses of the up, non-loopback interfaces but `exclude` that
/// mean something to another computer (no link-local ones), sorted and
/// unique.
pub fn list_ipv6(exclude: &str) -> io::Result<Vec<Ipv6Addr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer for the list head.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrs(head);
    let mut out = Vec::new();
    let mut cur = list.0;
    while !cur.is_null() {
        // SAFETY: as in `list_interfaces`.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: `ifa_addr` is null or a valid sockaddr owned by the list.
        let Some(ip) = (unsafe { read_v6(ifa.ifa_addr) }) else {
            continue;
        };
        let up = ifa.ifa_flags & (libc::IFF_UP as u32) != 0;
        let loopback = ifa.ifa_flags & (libc::IFF_LOOPBACK as u32) != 0;
        if !up || loopback || ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) };
        let link_local = ip.segments()[0] & 0xffc0 == 0xfe80;
        if name.to_string_lossy() != exclude && !link_local && !ip.is_loopback() {
            out.push(ip);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Every IPv4 address of every interface, up or not.
pub fn list_interfaces() -> io::Result<Vec<IfEntry>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `head` is a valid out-pointer for the list head.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let list = IfAddrs(head);
    let mut out = Vec::new();
    let mut cur = list.0;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list owned by `list`, which is alive
        // until the end of this function; the list is not modified.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        // SAFETY: `ifa_addr` and `ifa_netmask` are null or valid sockaddrs
        // owned by the list (see `read_v4`).
        let ip = unsafe { read_v4(ifa.ifa_addr) };
        let Some(ip) = ip else {
            continue;
        };
        // SAFETY: as above.
        let mask = unsafe { read_netmask(ifa.ifa_netmask) }.unwrap_or(Ipv4Addr::UNSPECIFIED);
        if ifa.ifa_name.is_null() {
            continue;
        }
        // SAFETY: `ifa_name` is a NUL-terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let flags = ifa.ifa_flags;
        out.push(IfEntry {
            name,
            ip,
            mask,
            up: flags & (libc::IFF_UP as u32) != 0,
            loopback: flags & (libc::IFF_LOOPBACK as u32) != 0,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_loopback_interface() {
        let all = list_interfaces().unwrap();
        let lo = all
            .iter()
            .find(|e| e.loopback && e.ip == Ipv4Addr::LOCALHOST)
            .expect("every machine has 127.0.0.1 on a loopback interface");
        assert_eq!(lo.mask, Ipv4Addr::new(255, 0, 0, 0));
        assert!(lo.up);
        let n = crate::platform::net::local_nets(&all, "no-such-if");
        assert!(!n.ips.contains(&Ipv4Addr::LOCALHOST));
    }
}
