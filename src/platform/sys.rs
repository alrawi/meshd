//! The one-line system calls that have no safe wrapper in `std`.
#![allow(unsafe_code)]

/// Is the process running with root's effective user id?
pub fn is_root() -> bool {
    // SAFETY: `geteuid` takes no arguments, cannot fail and has no
    // preconditions.
    unsafe { libc::geteuid() == 0 }
}
