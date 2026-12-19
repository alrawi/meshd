//! The one-line system calls that have no safe wrapper in `std`.
#![allow(unsafe_code)]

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

#[cfg(test)]
mod tests {
    use super::*;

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
