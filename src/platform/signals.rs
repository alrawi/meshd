//! Clean shutdown on SIGINT and SIGTERM, with `signal-hook`'s safe flag API:
//! the handler only sets an atomic flag; the main thread polls it.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGINT, SIGTERM};

#[derive(Clone)]
pub struct Shutdown {
    flag: Arc<AtomicBool>,
}

impl Shutdown {
    /// Install the handlers. Call before starting anything that needs
    /// cleanup, so a signal during startup is not lost.
    pub fn install() -> io::Result<Shutdown> {
        let flag = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(SIGINT, flag.clone())?;
        signal_hook::flag::register(SIGTERM, flag.clone())?;
        Ok(Shutdown { flag })
    }

    /// A flag that is never set by a signal (tests).
    pub fn manual() -> Shutdown {
        Shutdown {
            flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn requested(&self) -> bool {
        self.flag.load(Ordering::Relaxed)
    }

    pub fn request(&self) {
        self.flag.store(true, Ordering::Relaxed);
    }

    /// Sleep up to `d`, waking early (within 50 ms) once shutdown is
    /// requested. Returns whether it was.
    pub fn sleep(&self, d: Duration) -> bool {
        let end = Instant::now() + d;
        while !self.requested() {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            thread::sleep(left.min(Duration::from_millis(50)));
        }
        self.requested()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sleep_ends_early_on_request() {
        let s = Shutdown::manual();
        let s2 = s.clone();
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            s2.request();
        });
        let t0 = Instant::now();
        assert!(s.sleep(Duration::from_secs(10)));
        assert!(t0.elapsed() < Duration::from_secs(2));
        t.join().unwrap();
        assert!(
            s.sleep(Duration::from_secs(10)),
            "already requested: returns at once"
        );
    }

    #[test]
    fn sleep_runs_its_course_without_a_request() {
        let s = Shutdown::manual();
        assert!(!s.sleep(Duration::from_millis(60)));
    }

    #[test]
    fn a_real_sigterm_sets_the_flag() {
        let s = Shutdown::install().unwrap();
        assert!(!s.requested());
        signal_hook::low_level::raise(SIGTERM).unwrap();
        assert!(s.sleep(Duration::from_secs(2)));
    }
}
