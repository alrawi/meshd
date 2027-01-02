//! Clean shutdown on SIGINT, SIGTERM and SIGHUP (a closed terminal or a lost
//! SSH session; left alone if it was ignored at the start, as under `nohup`), with `signal-hook`'s safe iterator
//! API: a thread waits for signals and the main thread polls a flag. The
//! first signal asks for a clean shutdown; a second one means "now": the
//! emergency cleanup registered with [`Shutdown::on_force`] gets a few
//! seconds and the process exits, whatever the main thread is stuck in.
//! A signal counts as a second one only a second or more after the first:
//! a closing session can send TERM and HUP together. A second SIGHUP never
//! counts.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

/// How long the emergency cleanup may take after a second signal.
const FORCE_BUDGET: Duration = Duration::from_secs(3);

/// Signals closer to the first than this belong to the same stop.
const SAME_STOP: Duration = Duration::from_secs(1);

type ForceHook = Box<dyn Fn() + Send + Sync>;

/// The signals that stop meshd. Decided once, before any handler of ours is
/// installed.
fn stop_signals() -> &'static [i32] {
    static SIGNALS: OnceLock<Vec<i32>> = OnceLock::new();
    SIGNALS.get_or_init(|| {
        let mut all = vec![SIGINT, SIGTERM];
        if !crate::platform::sys::signal_ignored(SIGHUP) {
            all.push(SIGHUP);
        }
        all
    })
}

/// Run `f`, which makes something that must be removed again, with the stop
/// signals held back until it is done; then they take their usual effect. A
/// second one of the same kind does not wait.
pub fn defer<T>(f: impl FnOnce() -> T) -> io::Result<T> {
    let mut pending = Vec::new();
    for &sig in stop_signals() {
        let seen = Arc::new(AtomicBool::new(false));
        // the order matters: the first signal finds `seen` still false
        signal_hook::flag::register_conditional_default(sig, seen.clone())?;
        signal_hook::flag::register(sig, seen.clone())?;
        pending.push((sig, seen));
    }
    let out = f();
    for (sig, seen) in pending {
        // from here on the default action, also for one that arrived above
        if seen.swap(true, Ordering::SeqCst) {
            signal_hook::low_level::emulate_default_handler(sig)?;
        }
    }
    Ok(out)
}

#[derive(Clone)]
pub struct Shutdown {
    flag: Arc<AtomicBool>,
    force: Arc<Mutex<Option<Arc<ForceHook>>>>,
}

impl Shutdown {
    /// Install the handlers. Call this first thing, before anything that
    /// needs cleanup, so that a signal during startup is not lost (and does
    /// not kill the process half-configured).
    pub fn install() -> io::Result<Shutdown> {
        Shutdown::install_for(stop_signals(), |code| std::process::exit(code))
    }

    /// [`Shutdown::install`] for other signals, with the exit replaceable
    /// (tests).
    pub fn install_for(
        signals: &[i32],
        exit: impl Fn(i32) + Send + 'static,
    ) -> io::Result<Shutdown> {
        let flag = Arc::new(AtomicBool::new(false));
        let force: Arc<Mutex<Option<Arc<ForceHook>>>> = Arc::new(Mutex::new(None));
        let mut sigs = Signals::new(signals)?;
        let (f, fh) = (flag.clone(), force.clone());
        thread::Builder::new()
            .name("meshd-signals".into())
            .spawn(move || {
                let mut first = None;
                for sig in sigs.forever() {
                    f.store(true, Ordering::SeqCst);
                    let since = first.get_or_insert_with(Instant::now).elapsed();
                    if since < SAME_STOP || sig == SIGHUP {
                        continue;
                    }
                    crate::errln!(
                        "meshd: second signal: cleaning up as far as possible and exiting"
                    );
                    let hook = fh.lock().unwrap_or_else(PoisonError::into_inner).clone();
                    if let Some(hook) = hook {
                        let (tx, rx) = channel();
                        thread::spawn(move || {
                            (*hook)();
                            let _ = tx.send(());
                        });
                        let _ = rx.recv_timeout(FORCE_BUDGET);
                    }
                    exit(128 + sig);
                }
            })?;
        Ok(Shutdown { flag, force })
    }

    /// A flag that is never set by a signal (tests).
    pub fn manual() -> Shutdown {
        Shutdown {
            flag: Arc::new(AtomicBool::new(false)),
            force: Arc::new(Mutex::new(None)),
        }
    }

    /// What to do, in a thread of its own and for at most a few seconds,
    /// when a second signal arrives while the first is still being handled.
    pub fn on_force(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.force.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(Box::new(hook)));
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
    fn a_second_signal_runs_the_emergency_cleanup_and_exits() {
        use std::sync::atomic::AtomicI32;
        use std::sync::mpsc::channel;
        let code = Arc::new(AtomicI32::new(0));
        let (tx, rx) = channel();
        let c2 = code.clone();
        let s = Shutdown::install_for(&[signal_hook::consts::SIGUSR1], move |c| {
            c2.store(c, Ordering::SeqCst);
            let _ = tx.send(());
        })
        .unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let r2 = ran.clone();
        s.on_force(move || r2.store(true, Ordering::SeqCst));
        signal_hook::low_level::raise(signal_hook::consts::SIGUSR1).unwrap();
        assert!(
            s.sleep(Duration::from_secs(2)),
            "first signal: just the flag"
        );
        assert!(!ran.load(Ordering::SeqCst));
        // another at once is the same stop
        signal_hook::low_level::raise(signal_hook::consts::SIGUSR1).unwrap();
        assert!(rx
            .recv_timeout(SAME_STOP + Duration::from_millis(100))
            .is_err());
        assert!(!ran.load(Ordering::SeqCst));
        signal_hook::low_level::raise(signal_hook::consts::SIGUSR1).unwrap();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("exits on the second signal");
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(
            code.load(Ordering::SeqCst),
            128 + signal_hook::consts::SIGUSR1
        );
    }

    #[test]
    fn a_hung_emergency_cleanup_does_not_hold_up_the_exit() {
        use std::sync::mpsc::channel;
        let (tx, rx) = channel();
        let s = Shutdown::install_for(&[signal_hook::consts::SIGUSR2], move |_| {
            let _ = tx.send(Instant::now());
        })
        .unwrap();
        s.on_force(|| thread::sleep(Duration::from_secs(60)));
        let t0 = Instant::now();
        signal_hook::low_level::raise(signal_hook::consts::SIGUSR2).unwrap();
        thread::sleep(SAME_STOP + Duration::from_millis(100));
        signal_hook::low_level::raise(signal_hook::consts::SIGUSR2).unwrap();
        let t1 = rx.recv_timeout(Duration::from_secs(10)).expect("exits");
        assert!(t1.duration_since(t0) < Duration::from_secs(8));
    }

    #[test]
    fn a_real_sigterm_sets_the_flag() {
        let s = Shutdown::install().unwrap();
        assert!(!s.requested());
        signal_hook::low_level::raise(SIGTERM).unwrap();
        assert!(s.sleep(Duration::from_secs(2)));
    }
}
