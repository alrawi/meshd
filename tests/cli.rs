//! End-to-end checks of the `meshd` binary's lighthouse admin commands.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Command, Output};

use meshd::ca;
use meshd::cert::verification_code;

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
    let path = d.join("mesh.secret");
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
        assert_eq!(files.secret, ca::load_mesh_secret(&lh_dir).unwrap());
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
