//! End-to-end checks of the `meshd` binary's lighthouse admin commands.

use std::io::Write;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use meshd::ca;
use meshd::cert::verification_code;
use meshd::obfs::{Obfs, PacketKind, PadPolicy};
use meshd::session::{generate_static_keypair, Initiator};
use meshd::wire::Packet;

mod common;
use common::seal_as_previous_version;

fn tmp() -> PathBuf {
    std::env::temp_dir().join(format!("meshd-cli-{:016x}", rand::random::<u64>()))
}

fn meshd(args: &[&str], dir: &PathBuf) -> Output {
    Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(args)
        .arg("--dir")
        .arg(dir)
        .output()
        .unwrap()
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn approve_with_code_and_prints_signed_code() {
    let d = tmp();
    let out = meshd(
        &[
            "lighthouse",
            "init",
            "--network",
            "10.77.0.0/24",
            "--endpoint",
            "h.example:4242",
        ],
        &d,
    );
    assert!(out.status.success(), "{}", text(&out));

    let key = [4u8; 32];
    let src: SocketAddr = "203.0.113.5:1000".parse().unwrap();
    ca::write_pending(&d, "laptop", &key, src).unwrap();
    let code = verification_code("laptop", &key);

    let listing = text(&meshd(&["pending"], &d));
    assert!(listing.contains(&code), "{listing}");

    // wrong code: refused, request still pending
    let wrong = verification_code("laptop", &[5u8; 32]);
    let out = meshd(&["approve", "laptop", "--code", &wrong], &d);
    assert!(!out.status.success());
    assert!(text(&out).contains("does not match"), "{}", text(&out));
    assert_eq!(ca::list_pending(&d).unwrap().len(), 1);

    // right code (lowercase, no dashes) works and the signed code is printed
    let typed = code.replace('-', "").to_lowercase();
    let out = meshd(&["approve", "laptop", "--code", &typed], &d);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains(&code), "{}", text(&out));

    // without --code it still works and still prints the code
    ca::write_pending(&d, "phone", &[6u8; 32], src).unwrap();
    let out = meshd(&["approve", "phone"], &d);
    assert!(out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains(&verification_code("phone", &[6u8; 32])),
        "{}",
        text(&out)
    );
}

/// `init` prints a join string with the mesh secret in it and says it is a
/// secret; `lighthouse join-string` prints the same string again, and refuses
/// a secret file that others can read; `join` refuses the old two-part form.
#[test]
fn the_join_string_carries_the_secret_and_can_be_printed_again() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp();
    let out = meshd(
        &[
            "lighthouse",
            "init",
            "--network",
            "10.77.0.0/24",
            "--endpoint",
            "h.example:4242",
        ],
        &d,
    );
    assert!(out.status.success(), "{}", text(&out));
    let shown = text(&out);
    let join = ca::join_string(&d).unwrap();
    assert!(shown.contains(&join), "{shown}");
    assert!(shown.contains("SECRET"), "{shown}");
    let info = ca::parse_join_string(&join).unwrap();
    assert_eq!(info.secret, ca::load_mesh_secret(&d).unwrap());
    assert_eq!(info.ca_pub, ca::load_ca_pub(&d).unwrap());
    assert_eq!(join.matches('/').count(), 4, "meshd://host:port/ca/secret");

    let again = meshd(&["lighthouse", "join-string"], &d);
    assert!(again.status.success(), "{}", text(&again));
    assert_eq!(String::from_utf8_lossy(&again.stdout).trim(), join);

    // the old form, without the secret, is refused with a pointer
    let old = join.rsplit_once('/').unwrap().0.to_owned();
    let out = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(["join", &old, "--name", "x", "--dir"])
        .arg(tmp())
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(text(&out).contains("mesh secret"), "{}", text(&out));

    // a secret file that group or others can read is refused
    let path = d.join("secrets/mesh.secrets");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = meshd(&["lighthouse", "join-string"], &d);
    assert!(!out.status.success());
    assert!(text(&out).contains("chmod 600"), "{}", text(&out));
}

mod daemon_cli {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use meshd::ca::{self, ApproveOpts};
    use meshd::config;
    use meshd::platform::sys::is_root;

    use super::{meshd, text, tmp};

    /// Kills the child when dropped, so a failing test leaves nothing behind.
    struct Guard(Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn lighthouse_run_and_join_work_through_the_binary() {
        let lh_dir = tmp();
        let node_dir = tmp();
        let out = meshd(
            &[
                "lighthouse",
                "init",
                "--network",
                "10.77.0.0/24",
                "--endpoint",
                "127.0.0.1:1",
            ],
            &lh_dir,
        );
        assert!(out.status.success(), "{}", text(&out));
        let ca_pub = ca::load_ca_pub(&lh_dir).unwrap();

        let mut child = Command::new(env!("CARGO_BIN_EXE_meshd"))
            .args(["lighthouse", "run", "--listen", "127.0.0.1:0", "--dir"])
            .arg(&lh_dir)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let _guard = Guard(child);
        let mut line = String::new();
        BufReader::new(stdout).read_line(&mut line).unwrap();
        let addr = line
            .split("listening on ")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .unwrap_or_else(|| panic!("unexpected first line {line:?}"))
            .to_owned();
        let join = ca::make_join_string(&addr, &ca_pub, &ca::load_mesh_secret(&lh_dir).unwrap());

        let joiner = Command::new(env!("CARGO_BIN_EXE_meshd"))
            .args([
                "join",
                &join,
                "--name",
                "studio",
                "--poll-ms",
                "100",
                "--dir",
            ])
            .arg(&node_dir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut joiner = Guard(joiner);
        let deadline = Instant::now() + Duration::from_secs(15);
        let pending = loop {
            if let Some(r) = ca::list_pending(&lh_dir)
                .unwrap()
                .into_iter()
                .find(|r| r.name == "studio")
            {
                break r;
            }
            assert!(
                Instant::now() < deadline,
                "no request reached the lighthouse"
            );
            std::thread::sleep(Duration::from_millis(50));
        };
        let pending_list = text(&meshd(&["pending"], &lh_dir));
        assert!(pending_list.contains(&pending.code()), "{pending_list}");
        ca::approve(&lh_dir, "studio", ApproveOpts::default()).unwrap();
        let status = loop {
            if let Some(st) = joiner.0.try_wait().unwrap() {
                break st;
            }
            assert!(Instant::now() < deadline, "join did not finish");
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut out = String::new();
        std::io::Read::read_to_string(&mut joiner.0.stdout.take().unwrap(), &mut out).unwrap();
        assert!(status.success(), "{out}");
        assert!(
            out.contains(&format!("Verification code: {}", pending.code())),
            "{out}"
        );
        assert!(out.contains("Approved: studio is 10.77.0.2"), "{out}");

        let files = config::load_node(&node_dir).unwrap();
        assert_eq!(files.cert.name, "studio");
        assert_eq!(files.config.lighthouse, addr);
        assert_eq!(
            files.secrets.current(),
            &ca::load_mesh_secret(&lh_dir).unwrap()
        );
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(config::secret_path(&node_dir))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // `up` needs root (it makes an interface and routes). Unprivileged it
        // says so, before touching anything; the privileged path is covered
        // by tests/e2e/netns.sh (Linux) and tests/e2e/macos-smoke.sh, not
        // here, because running it would reconfigure the test machine.
        if !is_root() {
            let up = meshd(&["up", "--exit-node", "gw", "--relay-only"], &node_dir);
            assert!(!up.status.success());
            let msg = text(&up);
            assert!(msg.contains("must run as root"), "{msg}");
        }
        // a directory that was never joined is refused clearly (as root this
        // fails while loading the files, so nothing is brought up)
        if is_root() {
            let up = meshd(&["up"], &tmp());
            assert!(!up.status.success());
            assert!(text(&up).contains("config.toml"), "{}", text(&up));
        }
    }

    #[test]
    fn status_prints_the_daemons_file_and_explains_when_there_is_none() {
        let dir = tmp();
        fs::create_dir_all(&dir).unwrap();
        let run = tmp();
        let ca = [1u8; 32];
        let mut cfg = config::Config::new("127.0.0.1:1", &ca);
        cfg.runtime_dir = run.clone();
        cfg.save(&config::config_path(&dir)).unwrap();

        let out = meshd(&["status"], &dir);
        assert!(!out.status.success());
        assert!(text(&out).contains("is meshd running"), "{}", text(&out));

        fs::create_dir_all(&run).unwrap();
        let body = format!(
            "updated: {}\nnode: x 10.77.0.2/24\npeers: 0\n",
            meshd::cert::now_unix()
        );
        fs::write(run.join("status"), &body).unwrap();
        let out = meshd(&["status"], &dir);
        assert!(out.status.success(), "{}", text(&out));
        assert_eq!(String::from_utf8_lossy(&out.stdout), body);
        assert!(!text(&out).contains("warning"));

        fs::write(run.join("status"), "updated: 1000\nnode: x\n").unwrap();
        let out = meshd(&["status"], &dir);
        assert!(out.status.success());
        assert!(
            text(&out).contains("is meshd still running"),
            "{}",
            text(&out)
        );
    }
}

fn init_lighthouse(d: &PathBuf) -> (String, [u8; 32]) {
    let out = meshd(
        &[
            "lighthouse",
            "init",
            "--network",
            "10.77.0.0/24",
            "--endpoint",
            "127.0.0.1:9",
        ],
        d,
    );
    assert!(out.status.success(), "{}", text(&out));
    (
        ca::join_string(d).unwrap(),
        ca::load_mesh_secret(d).unwrap(),
    )
}

fn kill(sig: &str, pid: u32) {
    assert!(Command::new("kill")
        .args([format!("-{sig}"), pid.to_string()])
        .status()
        .unwrap()
        .success());
}

/// `join -` reads the join string from stdin and `--join-string-file` from a
/// private file; neither needs the secret in argv. The request reaching the
/// lighthouse proves the string was read.
#[test]
fn join_reads_the_join_string_from_stdin_or_a_private_file() {
    let t = common::TempDir::new();
    let d = t.join("lh");
    let (_, _) = init_lighthouse(&d);
    // a lighthouse on a real port, with the endpoint of the join string
    let lh = common::start_lighthouse(&d, 0, common::fast_lh_timing());
    let js = ca::make_join_string(
        &lh.local_addr().to_string(),
        &ca::load_ca_pub(&d).unwrap(),
        &ca::load_mesh_secret(&d).unwrap(),
    );
    let join = |extra: &[&str], name: &str, stdin: Option<&str>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_meshd"));
        c.args(["join"])
            .args(extra)
            .args([
                "--name",
                name,
                "--poll-ms",
                "100",
                "--timeout-secs",
                "2",
                "--dir",
            ])
            .arg(t.join(&format!("node-{name}")))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let mut si = child.stdin.take().unwrap();
        if let Some(s) = stdin {
            si.write_all(s.as_bytes()).unwrap();
        }
        drop(si);
        child.wait_with_output().unwrap()
    };
    // stdin
    let out = join(&["-"], "viastdin", Some(&format!("{js}\n")));
    assert!(text(&out).contains("Verification code"), "{}", text(&out));
    assert!(ca::list_pending(&d)
        .unwrap()
        .iter()
        .any(|r| r.name == "viastdin"));
    // file: a world-readable one is refused, a private one works
    let f = t.join("join.txt");
    std::fs::write(&f, &js).unwrap();
    let fs_ = f.to_str().unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let out = join(&["--join-string-file", fs_], "viafile", None);
        assert!(!out.status.success());
        assert!(text(&out).contains("chmod 600"), "{}", text(&out));
        assert!(!ca::list_pending(&d)
            .unwrap()
            .iter()
            .any(|r| r.name == "viafile"));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = join(&["--join-string-file", fs_], "viafile", None);
    assert!(text(&out).contains("Verification code"), "{}", text(&out));
    assert!(ca::list_pending(&d)
        .unwrap()
        .iter()
        .any(|r| r.name == "viafile"));
    // both forms at once, or none, is an error
    let out = join(&["-", "--join-string-file", fs_], "both", None);
    assert!(!out.status.success());
    let out = join(&[], "none", None);
    assert!(!out.status.success());
}

/// A stale datagram (valid tag, clock far off) makes `lighthouse run` log how
/// far the sender's clock is off, and SIGUSR1 prints the drop counters.
#[test]
fn lighthouse_run_logs_clock_skew_and_prints_counters_on_sigusr1() {
    let d = tmp();
    let (_, secret) = init_lighthouse(&d);
    let port = {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args([
            "lighthouse",
            "run",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--dir",
        ])
        .arg(&d)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(800));
    let kp = generate_static_keypair().unwrap();
    let mut i = Initiator::new(&kp.private, vec![1]).unwrap();
    let hs1 = Packet::Hs1 {
        init_idx: 1,
        msg: i.write_msg1().unwrap(),
    }
    .encode()
    .unwrap();
    let ts = (meshd::cert::now_unix() as u32).wrapping_sub(431);
    let datagram = Obfs::new(&secret)
        .seal_at(
            PacketKind::Handshake,
            &hs1,
            PadPolicy::Auto { pad_data: 0 },
            ts,
        )
        .unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..3 {
        s.send_to(&datagram, ("127.0.0.1", port)).unwrap();
    }
    // garbage never produces a line
    s.send_to(&[7u8; 300], ("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    kill("USR1", child.id());
    std::thread::sleep(Duration::from_millis(1500));
    kill("TERM", child.id());
    let out = child.wait_with_output().unwrap();
    let (so, se) = (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    );
    // 432 when a second ticked over on the way
    assert!(
        ["431 s", "432 s"]
            .iter()
            .any(|d| se.contains(&format!("differs from this machine's by {d}"))),
        "stderr: {se}"
    );
    assert!(se.contains("behind"), "{se}");
    assert_eq!(
        se.matches("differs from this machine's").count(),
        1,
        "rate-limited: {se}"
    );
    assert!(so.contains("3 stale"), "stdout: {so}");
    assert!(so.contains("1 without a valid tag"), "stdout: {so}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A pipe whose reading end is already closed: whatever is written to it
/// fails with EPIPE (`cmd | head -1` after `head` has gone).
fn closed_pipe() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    writer
}

fn meshd_closed_stdout(args: &[&str], dir: &PathBuf) -> Output {
    Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(args)
        .arg("--dir")
        .arg(dir)
        .stdout(closed_pipe())
        .stderr(Stdio::piped())
        .output()
        .unwrap()
}

/// Output piped into something that closes early (`meshd approve x | head
/// -1`) is not a panic: the command does its work, exits 0, and says nothing
/// about the pipe. A failure is still a failure, reported on stderr.
#[test]
fn a_closed_stdout_is_not_a_panic() {
    let d = tmp();
    let out = meshd_closed_stdout(
        &[
            "lighthouse",
            "init",
            "--network",
            "10.77.0.0/24",
            "--endpoint",
            "h.example:4242",
        ],
        &d,
    );
    let quiet = |out: &Output| {
        let e = String::from_utf8_lossy(&out.stderr);
        assert!(!e.contains("panicked") && !e.contains("Broken pipe"), "{e}");
        assert_eq!(out.status.code(), Some(0), "{e}");
        assert!(e.is_empty(), "{e}");
    };
    quiet(&out);
    // the work was done: the CA exists and the join string can be read back
    assert!(ca::join_string(&d).is_ok());

    let src: SocketAddr = "203.0.113.5:1000".parse().unwrap();
    ca::write_pending(&d, "laptop", &[4u8; 32], src).unwrap();
    quiet(&meshd_closed_stdout(&["pending"], &d));
    quiet(&meshd_closed_stdout(&["approve", "laptop"], &d));
    assert_eq!(
        ca::list_issued(&d).unwrap().len(),
        1,
        "approve did its work"
    );
    quiet(&meshd_closed_stdout(&["list"], &d));
    quiet(&meshd_closed_stdout(&["lighthouse", "join-string"], &d));
    ca::write_pending(&d, "phone", &[6u8; 32], src).unwrap();
    quiet(&meshd_closed_stdout(&["deny", "phone"], &d));
    assert!(ca::list_pending(&d).unwrap().is_empty());
    quiet(&meshd_closed_stdout(&["revoke", "laptop"], &d));

    // an error is reported (on stderr) and fails, closed stdout or not
    let out = meshd_closed_stdout(&["approve", "nobody"], &d);
    let e = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{e}");
    assert!(
        e.contains("meshd: error:") && !e.contains("panicked"),
        "{e}"
    );
    // and with both streams closed: no panic, the same status
    let out = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(["approve", "nobody", "--dir"])
        .arg(&d)
        .stdout(closed_pipe())
        .stderr(closed_pipe())
        .status()
        .unwrap();
    assert_eq!(out.code(), Some(1));
    let out = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(["list", "--dir"])
        .arg(&d)
        .stdout(closed_pipe())
        .stderr(closed_pipe())
        .status()
        .unwrap();
    assert_eq!(out.code(), Some(0));
}

/// `--pad-data` takes 0, a number from 2 to 1472, or `mtu`, on `init` (and
/// is then in `mesh.toml`) and on `run`; nothing else.
#[test]
fn pad_data_flags_are_validated_and_init_records_the_default() {
    use meshd::pad::PadData;
    let init = |pad: &str, dir: &PathBuf| {
        meshd(
            &[
                "lighthouse",
                "init",
                "--network",
                "10.77.0.0/24",
                "--endpoint",
                "h.example:4242",
                &format!("--pad-data={pad}"),
            ],
            dir,
        )
    };
    for bad in ["1", "1473", "-3", "off", "abc", "", "256k", "99999"] {
        let d = tmp();
        let out = init(bad, &d);
        assert!(!out.status.success(), "--pad-data {bad:?} was accepted");
        assert!(!d.join("ca.key").exists(), "{bad:?} created a CA");
        let t = text(&out);
        assert!(t.contains("pad_data") || t.contains("pad-data"), "{t}");
        assert!(!t.contains("panicked"), "{t}");
    }
    for (arg, want) in [
        ("0", PadData::Off),
        ("256", PadData::Bucket(256)),
        ("1472", PadData::Bucket(1472)),
        ("mtu", PadData::Mtu),
    ] {
        let d = tmp();
        let out = init(arg, &d);
        assert!(out.status.success(), "{arg}: {}", text(&out));
        assert_eq!(ca::load_mesh(&d).unwrap().pad_data, Some(want), "{arg}");
    }
    // not given: nothing in mesh.toml
    let d = tmp();
    assert!(meshd(
        &[
            "lighthouse",
            "init",
            "--network",
            "10.77.0.0/24",
            "--endpoint",
            "h.example:1"
        ],
        &d
    )
    .status
    .success());
    assert_eq!(ca::load_mesh(&d).unwrap().pad_data, None);
    assert!(!std::fs::read_to_string(d.join("mesh.toml"))
        .unwrap()
        .contains("pad_data"));
    // `run` validates before it does anything
    let out = meshd(&["lighthouse", "run", "--pad-data", "1"], &d);
    assert!(!out.status.success());
    assert!(text(&out).contains("pad_data"), "{}", text(&out));
}

/// A daemon whose log goes nowhere (journald restarted, a terminal closed)
/// must not die from it, or worse, stay up with a dead thread. Standard
/// error is closed (a pipe nobody reads), a datagram that makes the
/// lighthouse log a line arrives, and the lighthouse still answers a
/// handshake afterwards. (`eprintln!` panics on EPIPE: the socket thread
/// died on that line and the process went on, mute.)
#[test]
fn lighthouse_run_survives_a_closed_stderr_and_keeps_answering() {
    let d = tmp();
    let (_, secret) = init_lighthouse(&d);
    let port = {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };
    let mut child = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args([
            "lighthouse",
            "run",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--dir",
        ])
        .arg(&d)
        .stdout(closed_pipe())
        .stderr(closed_pipe())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(800));
    let kp = generate_static_keypair().unwrap();
    let mut i = Initiator::new(&kp.private, vec![1]).unwrap();
    let hs1 = Packet::Hs1 {
        init_idx: 1,
        msg: i.write_msg1().unwrap(),
    }
    .encode()
    .unwrap();
    // valid tag, clock far off: the lighthouse logs a line about it
    let ts = (meshd::cert::now_unix() as u32).wrapping_sub(431);
    let stale = Obfs::new(&secret)
        .seal_at(
            PacketKind::Handshake,
            &hs1,
            PadPolicy::Auto { pad_data: 0 },
            ts,
        )
        .unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.send_to(&stale, ("127.0.0.1", port)).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        child.try_wait().unwrap().is_none(),
        "the lighthouse is still running"
    );
    // and it still answers: a fresh HS1 gets an HS2
    let fresh = Obfs::new(&secret)
        .seal(PacketKind::Handshake, &hs1, PadPolicy::Auto { pad_data: 0 })
        .unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.send_to(&fresh, ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 2048];
    let got = s.recv_from(&mut buf);
    kill("TERM", child.id());
    let status = child.wait().unwrap();
    let n = got
        .expect("the lighthouse answered the handshake after the log line")
        .0;
    let reply = Obfs::new(&secret)
        .open(&buf[..n])
        .expect("a valid datagram");
    assert!(
        matches!(Packet::decode(&reply.packet), Ok(Packet::Hs2 { .. })),
        "an HS2"
    );
    assert!(status.success(), "{status:?}");
    let _ = std::fs::remove_dir_all(&d);
}

/// A machine still running the previous release reaches an upgraded
/// lighthouse: the lighthouse says so in its log, and in its counters, rather
/// than staying silent about it.
#[test]
fn lighthouse_run_names_a_peer_of_another_wire_version() {
    let d = tmp();
    let (_, secret) = init_lighthouse(&d);
    let port = {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.local_addr().unwrap().port()
    };
    let child = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args([
            "lighthouse",
            "run",
            "--listen",
            &format!("127.0.0.1:{port}"),
            "--dir",
        ])
        .arg(&d)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(800));
    let kp = generate_static_keypair().unwrap();
    let mut i = Initiator::new(&kp.private, vec![1]).unwrap();
    let hs1 = Packet::Hs1 {
        init_idx: 1,
        msg: i.write_msg1().unwrap(),
    }
    .encode()
    .unwrap();
    let old = seal_as_previous_version(&secret, &hs1, meshd::cert::now_unix() as u32);
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..3 {
        s.send_to(&old, ("127.0.0.1", port)).unwrap();
        std::thread::sleep(Duration::from_millis(60));
    }
    kill("USR1", child.id());
    std::thread::sleep(Duration::from_millis(1500));
    kill("TERM", child.id());
    let out = child.wait_with_output().unwrap();
    let (so, se) = (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    );
    assert!(
        se.contains("127.0.0.1 speaks a different meshd wire version"),
        "stderr: {se}"
    );
    assert_eq!(
        se.matches("speaks a different meshd wire version").count(),
        1,
        "rate-limited: {se}"
    );
    assert!(
        so.contains("from another meshd wire version"),
        "stdout: {so}"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// `lighthouse rotate-secret`, `join-string`, `revoke --rotate-secret` and
/// `rekey` as an operator runs them.
#[test]
fn rotate_secret_and_rekey_commands() {
    use meshd::{config, secrets};
    let t = common::TempDir::new();
    let d = t.join("lh");
    let (js1, s1) = init_lighthouse(&d);
    assert_eq!(js1.matches('/').count(), 4, "epoch 1 has no epoch part");

    // rotate: a new join string with the epoch, the old secret as previous
    let out = meshd(&["lighthouse", "rotate-secret", "--grace", "1d"], &d);
    assert!(out.status.success(), "{}", text(&out));
    let shown = text(&out);
    let js2 = ca::join_string(&d).unwrap();
    assert!(js2.ends_with("/2"), "{js2}");
    assert!(shown.contains(&js2), "{shown}");
    assert!(shown.contains("epoch 2"), "{shown}");
    assert!(shown.contains("1 day"), "{shown}");
    let set = secrets::load(&d).unwrap();
    assert_eq!(set.epoch(), 2);
    assert_eq!(set.previous().unwrap().0, &s1);
    let again = meshd(&["lighthouse", "join-string"], &d);
    assert_eq!(String::from_utf8_lossy(&again.stdout).trim(), js2);

    // a second rotation inside the grace is refused, and nothing changes
    let out = meshd(&["lighthouse", "rotate-secret"], &d);
    assert!(!out.status.success());
    assert!(text(&out).contains("--force"), "{}", text(&out));
    assert_eq!(secrets::load(&d).unwrap().epoch(), 2);
    // bad durations are refused
    for bad in ["soon", "7", "-1d", "1x"] {
        let out = meshd(
            &["lighthouse", "rotate-secret", "--grace", bad, "--force"],
            &d,
        );
        assert!(!out.status.success(), "{bad}");
    }
    assert_eq!(secrets::load(&d).unwrap().epoch(), 2);
    let out = meshd(
        &["lighthouse", "rotate-secret", "--force", "--grace", "0"],
        &d,
    );
    assert!(out.status.success(), "{}", text(&out));
    let js3 = ca::join_string(&d).unwrap();
    assert!(js3.ends_with("/3"), "{js3}");
    assert!(secrets::load(&d).unwrap().previous().is_none());
    assert!(
        text(&out).contains("not accepted any more"),
        "{}",
        text(&out)
    );
    // nothing ever ran on this directory: the command cannot tell whether a
    // daemon does, and says what that means in both cases
    assert!(text(&out).contains("WARNING: --grace 0"), "{}", text(&out));
    assert!(
        text(&out).contains("could not tell") && text(&out).contains("meshd rekey"),
        "{}",
        text(&out)
    );

    // a machine that is enrolled at epoch 1
    let n = t.join("node");
    std::fs::create_dir_all(&n).unwrap();
    config::Config::new("127.0.0.1:9", &ca::load_ca_pub(&d).unwrap())
        .save(&config::config_path(&n))
        .unwrap();
    config::write_secrets(&n, &secrets::SecretSet::initial(s1)).unwrap();
    // `join` on it with the newer string points to `rekey`
    let out = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(["join", &js3, "--name", "n", "--timeout-secs", "1", "--dir"])
        .arg(&n)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(text(&out).contains("meshd rekey"), "{}", text(&out));
    assert_eq!(config::load_secrets(&n).unwrap().epoch(), 1);

    // rekey from a private file and from stdin
    let f = t.join("js.txt");
    std::fs::write(&f, &js3).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let out = meshd(
        &[
            "rekey",
            "--offline",
            "--join-string-file",
            f.to_str().unwrap(),
        ],
        &n,
    );
    assert!(!out.status.success());
    assert!(text(&out).contains("chmod 600"), "{}", text(&out));
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = meshd(
        &[
            "rekey",
            "--offline",
            "--join-string-file",
            f.to_str().unwrap(),
        ],
        &n,
    );
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(config::load_secrets(&n).unwrap().epoch(), 3);
    assert!(
        text(&out).contains("--offline") && text(&out).contains("could check"),
        "an offline rekey says that nothing verified the string: {}",
        text(&out)
    );
    assert!(!text(&out).contains(&js3), "the join string was echoed");
    // the same again: already current
    let mut c = Command::new(env!("CARGO_BIN_EXE_meshd"));
    c.args(["rekey", "--offline", "-", "--dir"])
        .arg(&n)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(js3.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("already"), "{}", text(&out));

    // a join string of another mesh is refused
    let d2 = t.join("lh2");
    let (other, _) = init_lighthouse(&d2);
    let out = meshd(&["rekey", "--offline", &other], &n);
    assert!(!out.status.success());
    assert!(text(&out).contains("another mesh"), "{}", text(&out));
    assert_eq!(config::load_secrets(&n).unwrap().epoch(), 3);
    // a directory that is not enrolled
    let out = meshd(&["rekey", "--offline", &js3], &t.join("nothing"));
    assert!(!out.status.success());
    assert!(text(&out).contains("not enrolled"), "{}", text(&out));

    // revoke --rotate-secret does both; the flags need each other
    let src: SocketAddr = "203.0.113.5:1000".parse().unwrap();
    ca::write_pending(&d, "lost", &[9u8; 32], src).unwrap();
    assert!(meshd(&["approve", "lost"], &d).status.success());
    let out = meshd(&["revoke", "lost", "--grace", "1h"], &d);
    assert!(!out.status.success(), "--grace needs --rotate-secret");
    let out = meshd(&["revoke", "lost", "--rotate-secret", "--grace", "1h"], &d);
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(secrets::load(&d).unwrap().epoch(), 4);
    assert!(ca::load_crl(&d).unwrap().is_some());
    assert!(text(&out).contains("Revoked lost"), "{}", text(&out));
}

/// `--grace 0` cuts every node that is not online right now off; what the
/// operator is told depends on whether a lighthouse daemon holds the
/// directory (review S5).
#[test]
fn grace_zero_says_what_it_costs_with_and_without_a_daemon() {
    let t = common::TempDir::new();
    let d = t.join("lh");
    init_lighthouse(&d);
    std::fs::create_dir_all(d.join("pending")).unwrap();
    let lock = ca::daemon_lock_path(&d);

    // a lock file nobody holds: no daemon
    std::fs::write(&lock, b"").unwrap();
    let out = meshd(&["lighthouse", "rotate-secret", "--grace", "0"], &d);
    assert!(out.status.success(), "no --yes needed: {}", text(&out));
    let shown = text(&out);
    assert!(shown.contains("WARNING: --grace 0"), "{shown}");
    assert!(
        shown.contains("NO lighthouse daemon") && shown.contains("EVERY node is cut off"),
        "{shown}"
    );

    // a daemon holding it
    let held = std::fs::File::open(&lock).unwrap();
    held.lock().unwrap();
    let out = meshd(&["lighthouse", "rotate-secret", "--grace", "0"], &d);
    assert!(out.status.success(), "{}", text(&out));
    let shown = text(&out);
    assert!(shown.contains("WARNING: --grace 0"), "{shown}");
    assert!(shown.contains("daemon is running"), "{shown}");
    assert!(shown.contains("offline"), "{shown}");
    assert!(!shown.contains("NO lighthouse daemon"), "{shown}");
    drop(held);

    // a grace period is not a warning
    let out = meshd(&["lighthouse", "rotate-secret", "--grace", "1h"], &d);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains("WARNING"), "{}", text(&out));
}

/// The join string on a command line is visible to every user of the machine
/// (`ps`): the help of `rekey` says so and names the safe ways (review N3).
#[test]
fn rekey_help_warns_about_the_join_string_on_the_command_line() {
    let out = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(["rekey", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let h = text(&out);
    assert!(h.contains("ps"), "{h}");
    assert!(
        h.contains("--join-string-file") && h.contains("standard input"),
        "{h}"
    );
    assert!(h.contains("--offline") && h.contains("--timeout"), "{h}");
}

/// `revoke` does not sign over a revocation list that has gone missing
/// (review B1): the admin restores it, or says so with a flag.
#[test]
fn revoke_refuses_a_missing_revocation_list_unless_told() {
    let t = common::TempDir::new();
    let d = t.join("lh");
    init_lighthouse(&d);
    let src: SocketAddr = "203.0.113.5:1000".parse().unwrap();
    for (name, k) in [("a", 1u8), ("b", 2), ("c", 3)] {
        ca::write_pending(&d, name, &[k; 32], src).unwrap();
        assert!(meshd(&["approve", name], &d).status.success());
    }
    assert!(meshd(&["revoke", "a"], &d).status.success());
    let crl = std::fs::read(d.join("crl")).unwrap();
    std::fs::remove_file(d.join("crl")).unwrap();

    let out = meshd(&["revoke", "b"], &d);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("missing") && text(&out).contains("--accept-missing-crl"),
        "{}",
        text(&out)
    );
    assert!(!d.join("crl").exists(), "a refused revoke wrote a list");

    // the restored list is accepted and keeps `a`
    std::fs::write(d.join("crl"), &crl).unwrap();
    assert!(meshd(&["revoke", "b"], &d).status.success());
    let l = ca::load_crl(&d).unwrap().unwrap();
    assert!(l.serials.len() >= 2, "{:?}", l.serials);

    // and the flag is the way to go on without it
    std::fs::remove_file(d.join("crl")).unwrap();
    let out = meshd(&["revoke", "c", "--accept-missing-crl"], &d);
    assert!(out.status.success(), "{}", text(&out));
}

fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Every file of a state directory except mesh.toml and the lock.
fn other_files(d: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut dirs = vec![d.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else if !p.ends_with("mesh.toml") && !p.ends_with("ca.lock") {
                out.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn lighthouse_tcp_turns_the_fallback_on_changes_the_port_and_off() {
    use std::os::unix::fs::PermissionsExt;
    let d = tmp();
    init_lighthouse(&d);
    let toml = d.join("mesh.toml");
    let text_of = || std::fs::read_to_string(&toml).unwrap();
    std::fs::write(&toml, format!("# mine\n{}pad_data = 256\n", text_of())).unwrap();
    std::fs::set_permissions(&toml, std::fs::Permissions::from_mode(0o640)).unwrap();
    let before = (text_of(), other_files(&d));
    let join = ca::join_string(&d).unwrap();

    let show = |args: &[&str]| {
        let out = meshd(args, &d);
        assert!(out.status.success(), "{}", text(&out));
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(show(&["lighthouse", "tcp"]), "tcp: off\n");

    let on = "tcp: on\nlisten: 0.0.0.0:443\nadvertise: 443\n";
    assert_eq!(show(&["lighthouse", "tcp", "443"]), on);
    assert_eq!(ca::join_string(&d).unwrap(), format!("{join}?tcp=443"));
    assert_eq!(mode(&toml), 0o640, "the mode is kept");
    assert!(text_of().starts_with("# mine\n"), "{}", text_of());
    assert!(text_of().contains("pad_data = 256"), "{}", text_of());
    assert!(before.1 == other_files(&d), "keys and secrets changed");

    // the same setting again does not rewrite the file
    let inode = || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&toml).unwrap());
    let first = inode();
    assert_eq!(show(&["lighthouse", "tcp", "443"]), on);
    assert_eq!(first, inode());

    assert_eq!(
        show(&["lighthouse", "tcp", "8443"]),
        "tcp: on\nlisten: 0.0.0.0:8443\nadvertise: 8443\n"
    );
    assert_eq!(show(&["lighthouse", "tcp", "off"]), "tcp: off\n");
    assert_eq!(text_of(), before.0, "off restores the file");
    assert_eq!(mode(&toml), 0o640);
    assert_eq!(ca::join_string(&d).unwrap(), join);
}

#[test]
fn lighthouse_tcp_keeps_a_chosen_address_and_refuses_bad_input() {
    let d = tmp();
    init_lighthouse(&d);
    let toml = d.join("mesh.toml");
    let base = std::fs::read_to_string(&toml).unwrap();
    for bad in ["0", "65536", "-1", "443x", "", "on"] {
        let out = meshd(&["lighthouse", "tcp", bad], &d);
        assert!(!out.status.success(), "{bad:?} was accepted");
        assert_eq!(std::fs::read_to_string(&toml).unwrap(), base);
    }

    // a specific address stays; a port mapping and further entries go, said so
    let custom =
        format!("{base}listen_tcp = [\"192.0.2.5:443\", \"192.0.2.6:443\"]\ntcp_port = 8443\n");
    std::fs::write(&toml, custom).unwrap();
    let out = meshd(&["lighthouse", "tcp", "9443"], &d);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("192.0.2.6:443"), "{}", text(&out));
    let mesh = ca::load_mesh(&d).unwrap();
    assert_eq!(mesh.listen_tcp, ["192.0.2.5:9443"]);
    assert_eq!(mesh.tcp_port, None);

    // a broken mesh.toml is left as it is
    std::fs::write(&toml, "network = 1\n").unwrap();
    let out = meshd(&["lighthouse", "tcp", "443"], &d);
    assert!(!out.status.success());
    assert!(text(&out).contains("mesh.toml"), "{}", text(&out));
    assert_eq!(std::fs::read_to_string(&toml).unwrap(), "network = 1\n");

    // not a lighthouse: nothing is created
    let empty = tmp();
    std::fs::create_dir_all(&empty).unwrap();
    assert!(!meshd(&["lighthouse", "tcp", "443"], &empty)
        .status
        .success());
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
}

#[test]
fn lighthouse_web_shows_and_changes_the_https_fallback() {
    let d = tmp();
    init_lighthouse(&d);
    let toml = || std::fs::read_to_string(d.join("mesh.toml")).unwrap();
    let base = toml();
    let show = |args: &[&str]| {
        let out = meshd(args, &d);
        assert!(out.status.success(), "{}", text(&out));
        (String::from_utf8(out.stdout.clone()).unwrap(), text(&out))
    };
    assert_eq!(show(&["lighthouse", "web"]).0, "web: off\n");

    let (on, said) = show(&["lighthouse", "web", "Mesh.Example.org"]);
    let path = ca::load_mesh(&d).unwrap().web.unwrap().path;
    assert_eq!(
        on,
        format!(
            "web: on\ndomain: mesh.example.org\npath: {path}\nlisten: 127.0.0.1:9446\nannounce: yes\n"
        )
    );
    assert!(said.contains("restart"), "{said}");
    assert_eq!(show(&["lighthouse", "web"]).0, on);

    let (moved, said) = show(&["lighthouse", "web", "--new-path"]);
    assert_ne!(moved, on);
    assert!(said.contains("meshd-setup --web"), "{said}");

    // a path that is already in the web server (added by hand) is adopted
    let mine = "/0123456789abcdef0123456789abcdef";
    let (adopted, _) = show(&["lighthouse", "web", "mesh.example.org", "--path", mine]);
    assert!(adopted.contains(&format!("path: {mine}\n")), "{adopted}");

    let before = toml();
    for bad in [
        &["lighthouse", "web", "a.org", "--path", "/short"][..],
        &[
            "lighthouse",
            "web",
            "a.org",
            "--path",
            "/0123456789abcdef 123456",
        ],
        &["lighthouse", "web", "--path", mine],
        &["lighthouse", "web", "no spaces.org"],
        &["lighthouse", "web", "a.org", "--listen", "0.0.0.0:9446"],
        &["lighthouse", "web", "--listen", "127.0.0.1:1"],
        &["lighthouse", "web", "a.org", "--new-path"],
    ] {
        assert!(!meshd(bad, &d).status.success(), "{bad:?}");
        assert_eq!(toml(), before);
    }
    assert_eq!(show(&["lighthouse", "web", "off"]).0, "web: off\n");
    assert!(ca::load_mesh(&d).unwrap().web.unwrap().off);
    assert!(toml().starts_with(base.trim_end()), "{}", toml());
}

#[test]
fn node_lighthouse_tcp_sets_the_port_and_keeps_the_rest() {
    let d = tmp();
    std::fs::create_dir_all(&d).unwrap();
    let toml = d.join("config.toml");
    let cfg = meshd::config::Config::new("vps.example.com:51820", &[1; 32]);
    cfg.save(&toml).unwrap();
    let read = || std::fs::read_to_string(&toml).unwrap();
    std::fs::write(&toml, format!("# mine\n{}", read())).unwrap();
    let base = read();
    let run = |args: &[&str]| {
        let out = meshd(args, &d);
        assert!(out.status.success(), "{}", text(&out));
        String::from_utf8(out.stdout).unwrap()
    };
    assert_eq!(
        run(&["lighthouse-tcp"]),
        "lighthouse tcp: vps.example.com:443\n"
    );
    assert_eq!(
        run(&["lighthouse-tcp", "8443"]),
        "lighthouse tcp: vps.example.com:8443\n"
    );
    assert!(read().starts_with("# mine\n"));
    assert_eq!(mode(&toml), 0o644);
    let load = || meshd::config::Config::load(&toml).unwrap();
    assert_eq!(
        load().lighthouse_tcp.as_deref(),
        Some("vps.example.com:8443")
    );
    run(&["lighthouse-tcp", "443"]);
    assert_eq!(read(), base, "443 is the default: the line is gone");

    // another TCP host keeps its host, also at 443
    std::fs::write(
        &toml,
        format!("{base}lighthouse_tcp = \"other.example:1\"\n"),
    )
    .unwrap();
    run(&["lighthouse-tcp", "443"]);
    assert_eq!(load().lighthouse_tcp.as_deref(), Some("other.example:443"));

    for bad in ["0", "70000", "off"] {
        assert!(!meshd(&["lighthouse-tcp", bad], &d).status.success());
    }
    let empty = tmp();
    std::fs::create_dir_all(&empty).unwrap();
    assert!(!meshd(&["lighthouse-tcp", "443"], &empty).status.success());
    assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
}

/// The lighthouse daemon is root with a capability or two, the daily renewal
/// root with none: what the daemon may not read (`ca.key`), it must not reach
/// through the renewal's `/proc` entry either.
#[cfg(target_os = "linux")]
#[test]
fn a_command_that_reads_the_ca_key_keeps_other_processes_out() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::MetadataExt;
    use std::process::{Child, Stdio};

    let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
    // (as root: with the capabilities the two services have)
    let with = |caps: &str, program: &str| {
        if !root {
            return Command::new(program);
        }
        let mut c = Command::new("setpriv");
        c.arg(format!("--bounding-set=-all{caps}"))
            .args(["--inh-caps=-all", program]);
        c
    };
    let may_look = |child: &Child| {
        with(",+net_bind_service", "readlink")
            .arg(format!("/proc/{}/root", child.id()))
            .output()
            .unwrap()
            .status
            .success()
    };

    let dir = std::env::temp_dir().join(format!("meshd-hidden-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    meshd::ca::init(&dir, "10.77.0.0/24", "203.0.113.1:443").unwrap();
    // the renewal waits for this, and can be looked at meanwhile
    let lock = std::fs::File::options()
        .write(true)
        .open(dir.join("ca.lock"))
        .unwrap();
    lock.lock().unwrap();
    // (so that `list` has something to record, and takes the lock for it)
    std::fs::write(dir.join("restored.floor"), "1\n").unwrap();
    std::fs::write(dir.join("pending/x.1.found"), "").unwrap();
    let asking = |args: &[&str]| {
        let mut c = with("", env!("CARGO_BIN_EXE_meshd"))
            .args(args)
            .arg("--dir")
            .arg(&dir)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut said = String::new();
        BufReader::new(c.stderr.take().unwrap())
            .read_line(&mut said)
            .unwrap();
        (c, said)
    };
    let (mut renew, said) = asking(&["lighthouse", "renew"]);
    let (mut list, list_said) = asking(&["list"]);
    let mut other = with("", "sleep").arg("30").spawn().unwrap();
    // (until it is `sleep`, and not `setpriv` with more capabilities)
    std::thread::sleep(std::time::Duration::from_millis(300));
    let seen = (may_look(&other), may_look(&renew), may_look(&list));
    for child in [&mut renew, &mut list, &mut other] {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&dir);
    for said in [said, list_said] {
        assert!(said.contains("waiting for"), "{said}");
    }
    assert_eq!(seen, (true, false, false), "(control, the renewal, list)");
}
