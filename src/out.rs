//! Output of the command-line tool that survives a closed pipe.
//!
//! Rust ignores SIGPIPE, so a write to a standard stream whose reader has
//! gone (`meshd approve x | head -1`) fails with `EPIPE`, and `println!`
//! turns that into a panic. [`outln!`], [`out!`] and [`errln!`] write like
//! their std namesakes but never panic: after the reader of standard output
//! has gone, what would have been printed is discarded and the command
//! carries on and finishes its work (its exit status is not changed by the
//! closed pipe); any other write error on standard output is remembered, and
//! `main` reports it and fails ([`take_stdout_error`]). Standard error is
//! best effort: a failed write there is ignored.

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
    STDOUT_CLOSED.store(true, Ordering::Relaxed);
    if e.kind() != io::ErrorKind::BrokenPipe {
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

/// `eprintln!` that never panics.
#[macro_export]
macro_rules! errln {
    ($($arg:tt)*) => { $crate::out::stderr_args(format_args!("{}\n", format_args!($($arg)*))) };
}
