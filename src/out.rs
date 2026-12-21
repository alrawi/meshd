//! Output of the command-line tool that survives a closed pipe.
//!
//! Rust ignores SIGPIPE, so a write to a standard stream whose reader has
//! gone (`meshd approve x | head -1`) fails with `EPIPE`, and `println!`
//! turns that into a panic. [`outln!`], [`out!`] and [`errln!`] write like
//! their std namesakes but never panic: after the reader of standard output
//! has gone, what would have been printed is discarded and the command
//! carries on and finishes its work (its exit status is not changed by the
//! closed pipe); any other write error on standard output is remembered (and later writes
//! are still attempted), and `main` reports it and fails
//! ([`take_stdout_error`]). Standard error is best effort: a failed write
//! there, of any kind, is ignored and never panics. Every log line of the
//! daemons goes through [`errln!`]; CI forbids bare `eprintln!`/`println!`
//! anywhere else in `src/`.

use std::fmt::Arguments;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

/// The reader of standard output is gone: stop writing to it.
static STDOUT_CLOSED: AtomicBool = AtomicBool::new(false);
static STDOUT_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Write `args` to standard output and flush. Not for direct use; see
/// [`outln!`].
pub fn stdout_args(args: Arguments<'_>) {
    if STDOUT_CLOSED.load(Ordering::Relaxed) {
        return;
    }
    let mut o = io::stdout().lock();
    if let Err(e) = o.write_fmt(args).and_then(|()| o.flush()) {
        note_stdout_error(&e);
    }
}

fn note_stdout_error(e: &io::Error) {
    if e.kind() == io::ErrorKind::BrokenPipe {
        // The reader is gone for good: stop trying.
        STDOUT_CLOSED.store(true, Ordering::Relaxed);
    } else {
        // Anything else (a full disk, an I/O error) may pass: remember the
        // first one and keep trying on later writes.
        let mut slot = STDOUT_ERROR.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert_with(|| e.to_string());
    }
}

/// Write `args` to standard error, ignoring failure. Not for direct use; see
/// [`errln!`].
pub fn stderr_args(args: Arguments<'_>) {
    let _ = io::stderr().lock().write_fmt(args);
}

/// The first write error on standard output other than a closed pipe.
pub fn take_stdout_error() -> Option<String> {
    STDOUT_ERROR
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
}

/// `print!` that tolerates a closed pipe.
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => { $crate::out::stdout_args(format_args!($($arg)*)) };
}

/// `println!` that tolerates a closed pipe.
#[macro_export]
macro_rules! outln {
    () => { $crate::out::stdout_args(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::out::stdout_args(format_args!("{}\n", format_args!($($arg)*))) };
}

/// `eprintln!` that never panics, whatever happens to standard error.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => { $crate::out::stderr_args(format_args!("{}\n", format_args!($($arg)*))) };
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a closed pipe silences standard output for good; a transient
    /// error (a full disk on a redirected log) is remembered but later
    /// writes are still tried. (The test touches the process-wide state of
    /// standard output only with errors that are not a closed pipe.)
    #[test]
    fn only_a_closed_pipe_makes_standard_output_go_quiet() {
        let full = io::Error::new(io::ErrorKind::StorageFull, "no space left on device");
        note_stdout_error(&full);
        assert!(
            !STDOUT_CLOSED.load(Ordering::Relaxed),
            "a write error that is not a closed pipe must not silence later writes"
        );
        assert_eq!(
            take_stdout_error().as_deref(),
            Some("no space left on device")
        );
        assert_eq!(take_stdout_error(), None);
    }
}
