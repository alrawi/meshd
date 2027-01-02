//! Running the OS's own tools: never through a shell, always with explicit
//! arguments, with the exit status checked and the command logged on failure.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};

/// A program and its arguments (and optionally text for its stdin).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cmd {
    pub prog: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

impl Cmd {
    pub fn new(prog: &str, args: &[&str]) -> Cmd {
        Cmd {
            prog: prog.to_owned(),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            stdin: None,
        }
    }

    pub fn with_args(prog: &str, args: Vec<String>) -> Cmd {
        Cmd {
            prog: prog.to_owned(),
            args,
            stdin: None,
        }
    }

    pub fn stdin(mut self, text: impl Into<String>) -> Cmd {
        self.stdin = Some(text.into());
        self
    }
}

impl fmt::Display for Cmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.prog)?;
        for a in &self.args {
            write!(f, " {a}")?;
        }
        if self.stdin.is_some() {
            write!(f, " <stdin>")?;
        }
        Ok(())
    }
}

/// What a finished command left behind.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub ok: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn success(stdout: &str) -> Output {
        Output {
            ok: true,
            code: Some(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    pub fn failure(stderr: &str) -> Output {
        Output {
            ok: false,
            code: Some(1),
            stdout: String::new(),
            stderr: stderr.to_owned(),
        }
    }

    /// stdout and stderr together (some tools print results on stderr).
    pub fn combined(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// Runs commands. Replaceable so the platform logic can be tested without
/// touching the machine.
pub trait Runner: Send + Sync {
    /// `Err` only if the program could not be started (e.g. not installed);
    /// a non-zero exit is an `Ok(Output { ok: false, .. })`.
    fn run(&self, cmd: &Cmd) -> io::Result<Output>;
}

/// Runs the real programs.
pub struct SystemRunner;

/// Where meshd looks for the tools it runs as root, whatever `PATH` it was
/// started with: a `sudo` that keeps the caller's (macOS') has directories in
/// it that the user can write to.
#[cfg(target_os = "macos")]
const TOOL_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
#[cfg(not(target_os = "macos"))]
const TOOL_PATH: &str =
    "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin:/run/current-system/sw/bin";

/// The program of `cmd`, looked for in [`TOOL_PATH`] if `fixed_path`. (A
/// debug build is not: the test suites give it stand-ins by `PATH`.)
fn command(cmd: &Cmd, fixed_path: bool) -> Command {
    let mut c = Command::new(&cmd.prog);
    c.args(&cmd.args);
    if fixed_path {
        c.env("PATH", TOOL_PATH);
    }
    c
}

impl Runner for SystemRunner {
    fn run(&self, cmd: &Cmd) -> io::Result<Output> {
        let mut c = command(cmd, !cfg!(debug_assertions));
        c.stdin(if cmd.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        let line = cmd.to_string();
        let limit = limit_for(
            PHASE.load(Ordering::Relaxed),
            hung().get(&line).copied(),
            HUNG_IN_STOP.load(Ordering::Relaxed),
        );
        let mut child = c.spawn()?;
        if let Some(text) = &cmd.stdin {
            if let Some(mut si) = child.stdin.take() {
                // beside the wait: a tool that hangs without reading must
                // not hold us past its limit
                let text = text.clone();
                thread::spawn(move || {
                    // a tool that exits early closes the pipe; its exit
                    // status tells the story, not the broken pipe
                    let _ = si.write_all(text.as_bytes());
                });
            }
        }
        match finish(&mut child, limit)? {
            Some((status, stdout, stderr)) => {
                hung().remove(&line);
                Ok(Output {
                    ok: status.success(),
                    code: status.code(),
                    stdout: String::from_utf8_lossy(&stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr).into_owned(),
                })
            }
            None => {
                HUNG_IN_STOP.store(true, Ordering::Relaxed);
                let mut hung = hung();
                let next = after_hang(hung.get(&line).copied());
                hung.insert(line, next);
                crate::errln!(
                    "meshd: `{cmd}` did not end within {} s and was killed",
                    limit.as_secs()
                );
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "did not end in time",
                ))
            }
        }
    }
}

/// How long a tool may run, and at the start of `up`, when a slow machine
/// loads modules and others hold the iptables lock.
const LIMIT: Duration = Duration::from_secs(10);
const START_LIMIT: Duration = Duration::from_secs(30);
/// For a command that hung before, and for every one during a stop in which
/// one hung: a stop runs many, and must end.
const AFTER_A_HANG: Duration = Duration::from_secs(1);

/// What meshd is doing; it sets how long a tool may run.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Run,
    Start,
    Stop,
}

static PHASE: AtomicU8 = AtomicU8::new(Phase::Run as u8);
static HUNG_IN_STOP: AtomicBool = AtomicBool::new(false);
/// The commands that hung and have not ended since, with what each may take
/// next: a second at first, so that a tool that is stuck holds little up, and
/// twice as long after every further hang, so that one that is only slow is
/// heard again.
static HUNG: Mutex<BTreeMap<String, Duration>> = Mutex::new(BTreeMap::new());

pub fn set_phase(phase: Phase) {
    HUNG_IN_STOP.store(false, Ordering::Relaxed);
    PHASE.store(phase as u8, Ordering::Relaxed);
}

fn limit_for(phase: u8, after_hang: Option<Duration>, one_hung_in_this_stop: bool) -> Duration {
    let usual = if phase == Phase::Start as u8 {
        START_LIMIT
    } else {
        LIMIT
    };
    match after_hang {
        _ if phase == Phase::Stop as u8 && one_hung_in_this_stop => AFTER_A_HANG,
        Some(next) => next.min(usual),
        None => usual,
    }
}

/// What a command that just hung may take the next time.
fn after_hang(before: Option<Duration>) -> Duration {
    before.map_or(AFTER_A_HANG, |d| (d * 2).min(LIMIT))
}

fn hung() -> MutexGuard<'static, BTreeMap<String, Duration>> {
    HUNG.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The exit status and both outputs of `child`; `None`: it was still running
/// after `limit` and has been killed.
#[allow(clippy::type_complexity)]
fn finish(
    child: &mut Child,
    limit: Duration,
) -> io::Result<Option<(ExitStatus, Vec<u8>, Vec<u8>)>> {
    let deadline = Instant::now() + limit;
    // read beside the wait, or a tool that says much would never end
    fn drain(mut from: impl io::Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut all = Vec::new();
            let _ = from.read_to_end(&mut all);
            let _ = tx.send(all);
        });
        rx
    }
    let (out, err) = (
        child.stdout.take().map(drain),
        child.stderr.take().map(drain),
    );
    let read = |r: Option<mpsc::Receiver<Vec<u8>>>| match r {
        Some(r) => r
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .ok(),
        None => Some(Vec::new()),
    };
    let (out, err) = (read(out), read(err));
    let mut pause = Duration::from_millis(1);
    while out.is_some() && err.is_some() {
        if let Some(status) = child.try_wait()? {
            return Ok(out.zip(err).map(|(o, e)| (status, o, e)));
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(pause);
        pause = (pause * 2).min(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
    Ok(None)
}

/// Is what `list` asks for seen to be gone? A tool that did not answer, or
/// answered something else, has not said so.
pub fn is_gone(runner: &dyn Runner, list: &Cmd) -> bool {
    matches!(runner.run(list), Ok(o) if !o.ok && o.stderr.contains("No such file or directory"))
}

/// What `cmd` said: `None`, it did not answer in time, so nothing is known
/// (a firewall that could not be listed is not a firewall that is gone);
/// `Some(None)`, it failed; `Some(Some(_))`, it worked.
pub fn answer(runner: &dyn Runner, cmd: &Cmd) -> Option<Option<Output>> {
    match runner.run(cmd) {
        Err(e) if e.kind() == io::ErrorKind::TimedOut => None,
        r => Some(r.ok().filter(|o| o.ok)),
    }
}

/// Run `cmd` and require success. On failure the command line and what the
/// tool said are logged to stderr and returned as the error.
pub fn run_checked(runner: &dyn Runner, cmd: &Cmd) -> Result<Output> {
    match runner.run(cmd) {
        Ok(o) if o.ok => Ok(o),
        Ok(o) => {
            let why = failure_text(&o);
            let msg = format!("`{cmd}` failed: {why}");
            crate::errln!("meshd: {msg}");
            Err(Error::state(msg))
        }
        Err(e) => {
            let msg = format!("cannot run `{}`: {e}", cmd.prog);
            crate::errln!("meshd: {msg}");
            Err(Error::state(msg))
        }
    }
}

pub fn failure_text(o: &Output) -> String {
    let text = o.combined();
    let text = text.trim();
    let code = o
        .code
        .map_or_else(|| "killed by a signal".to_owned(), |c| format!("exit {c}"));
    if text.is_empty() {
        code
    } else {
        format!("{code}: {}", text.replace('\n', "; "))
    }
}

#[cfg(test)]
pub use fake::FakeRunner;

#[cfg(test)]
mod fake {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    type Handler = Box<dyn Fn(&Cmd) -> Option<io::Result<Output>> + Send + Sync>;

    /// Records every command; answers from a handler (default: success with
    /// empty output).
    pub struct FakeRunner {
        pub log: Mutex<Vec<Cmd>>,
        handler: Mutex<Handler>,
        queue: Mutex<VecDeque<(String, Output)>>,
    }

    impl Default for FakeRunner {
        fn default() -> Self {
            Self::new()
        }
    }

    impl FakeRunner {
        pub fn new() -> FakeRunner {
            FakeRunner {
                log: Mutex::new(Vec::new()),
                handler: Mutex::new(Box::new(|_| None)),
                queue: Mutex::new(VecDeque::new()),
            }
        }

        pub fn on(&self, f: impl Fn(&Cmd) -> Option<io::Result<Output>> + Send + Sync + 'static) {
            *self.handler.lock().unwrap() = Box::new(f);
        }

        /// The next command whose text starts with `prefix` gets `out`.
        pub fn script(&self, prefix: &str, out: Output) {
            self.queue
                .lock()
                .unwrap()
                .push_back((prefix.to_owned(), out));
        }

        pub fn lines(&self) -> Vec<String> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.to_string())
                .collect()
        }

        pub fn clear(&self) {
            self.log.lock().unwrap().clear();
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, cmd: &Cmd) -> io::Result<Output> {
            self.log.lock().unwrap().push(cmd.clone());
            let text = cmd.to_string();
            {
                let mut q = self.queue.lock().unwrap();
                if let Some(i) = q.iter().position(|(p, _)| text.starts_with(p.as_str())) {
                    return Ok(q.remove(i).unwrap().1);
                }
            }
            if let Some(r) = (self.handler.lock().unwrap())(cmd) {
                return r;
            }
            Ok(Output::success(""))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tool_that_hangs_is_killed_and_gets_less_time_when_run_again() {
        let hang = Cmd::new("sleep", &["60"]);
        let start = Instant::now();
        let e = SystemRunner.run(&hang).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(20));
        let start = Instant::now();
        assert!(SystemRunner.run(&hang).is_err());
        assert!(start.elapsed() < Duration::from_secs(5));
        // much output and a normal end
        let o = SystemRunner
            .run(&Cmd::new("head", &["-c", "200000", "/dev/zero"]))
            .unwrap();
        assert!(o.ok && o.stdout.len() == 200_000);
    }

    #[test]
    fn only_the_command_that_hung_and_a_stop_after_a_hang_are_hurried() {
        let [run, start, stop] = [Phase::Run, Phase::Start, Phase::Stop].map(|p| p as u8);
        let second = Some(AFTER_A_HANG);
        assert_eq!(limit_for(run, None, false), LIMIT);
        assert_eq!(limit_for(start, None, false), START_LIMIT);
        assert_eq!(limit_for(stop, None, false), LIMIT);
        for phase in [run, start, stop] {
            assert_eq!(limit_for(phase, second, false), AFTER_A_HANG);
        }
        // another command: in a stop only
        assert_eq!(limit_for(stop, None, true), AFTER_A_HANG);
        assert_eq!(limit_for(run, None, true), LIMIT);
        assert_eq!(limit_for(start, None, true), START_LIMIT);
        // one that hangs again gets longer each time, up to the usual
        let mut given = None;
        let longer = [1, 2, 4, 8, 10, 10].map(|_| {
            given = Some(after_hang(given));
            limit_for(run, given, false).as_secs()
        });
        assert_eq!(longer, [1, 2, 4, 8, 10, 10]);
    }

    #[test]
    fn a_tool_that_did_not_answer_has_not_said_that_a_thing_is_gone() {
        let list = Cmd::new("nft", &["list", "table", "ip", "x"]);
        let f = FakeRunner::new();
        f.script(
            "nft list",
            Output::failure("Error: No such file or directory"),
        );
        assert!(is_gone(&f, &list));
        for other in [Output::success("table ip x {}"), Output::failure("busy")] {
            let f = FakeRunner::new();
            f.script("nft list", other);
            assert!(!is_gone(&f, &list));
        }
        let f = FakeRunner::new();
        f.on(|_| Some(Err(io::ErrorKind::TimedOut.into())));
        assert!(!is_gone(&f, &list));
    }

    #[test]
    fn a_tool_is_not_looked_for_where_the_caller_says() {
        let cmd = Cmd::new("sh", &["-c", "echo $PATH"]);
        let out = command(&cmd, true).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), TOOL_PATH);
        assert_eq!(command(&cmd, false).get_envs().count(), 0);
    }

    #[test]
    fn display_shows_the_command_line() {
        let c = Cmd::new("ip", &["route", "del", "10.0.0.0/8"]);
        assert_eq!(c.to_string(), "ip route del 10.0.0.0/8");
        assert_eq!(
            Cmd::new("nft", &["-f", "-"]).stdin("x").to_string(),
            "nft -f - <stdin>"
        );
    }

    #[test]
    fn system_runner_captures_output_and_status() {
        let r = SystemRunner;
        let o = r
            .run(&Cmd::new("sh", &["-c", "echo hi; echo err >&2"]))
            .unwrap();
        assert!(o.ok);
        assert_eq!(o.stdout.trim(), "hi");
        assert_eq!(o.stderr.trim(), "err");
        let o = r.run(&Cmd::new("sh", &["-c", "exit 3"])).unwrap();
        assert!(!o.ok);
        assert_eq!(o.code, Some(3));
        let o = r.run(&Cmd::new("cat", &[]).stdin("piped text")).unwrap();
        assert_eq!(o.stdout, "piped text");
        assert!(r.run(&Cmd::new("meshd-no-such-program", &[])).is_err());
    }

    /// A tool that never reads what it is given, more than a pipe holds.
    #[test]
    fn a_tool_that_does_not_read_its_text_is_killed_in_time() {
        let started = Instant::now();
        let text = "x".repeat(1 << 20);
        let r = SystemRunner.run(&Cmd::new("sleep", &["45"]).stdin(text));
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(40));
    }

    #[test]
    fn run_checked_reports_failures() {
        let f = FakeRunner::new();
        f.script(
            "ip route",
            Output::failure("RTNETLINK answers: File exists"),
        );
        let err = run_checked(&f, &Cmd::new("ip", &["route", "add", "x"])).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("ip route add x") && msg.contains("File exists"),
            "{msg}"
        );
        assert!(run_checked(&f, &Cmd::new("ip", &["link"])).is_ok());
        f.on(|_| Some(Err(io::ErrorKind::NotFound.into())));
        let err = run_checked(&f, &Cmd::new("nft", &[])).unwrap_err();
        assert!(err.to_string().contains("cannot run `nft`"));
    }
}
