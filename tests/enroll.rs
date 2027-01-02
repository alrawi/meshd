//! Enrollment end to end: `enroll::join` against a running lighthouse and the
//! CA commands.

mod common;

use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use common::*;
use meshd::ca::{self, ApproveOpts};
use meshd::cert::{now_unix, verification_code, Cert};
use meshd::config::{self, Config};
use meshd::enroll::{self, JoinEvent, JoinOpts};
use meshd::lighthouse;
use meshd::wire::Packet;

struct Env {
    tmp: TempDir,
    ca_dir: std::path::PathBuf,
    ca_pub: [u8; 32],
    secret: [u8; 32],
    lh: lighthouse::LighthouseHandle,
}

fn env() -> Env {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());
    Env {
        tmp,
        ca_dir,
        ca_pub,
        secret,
        lh,
    }
}

impl Env {
    fn join_string(&self, ca_pub: &[u8; 32]) -> String {
        ca::make_join_string(
            &format!("127.0.0.1:{}", self.lh.local_addr().port()),
            ca_pub,
            &self.secret,
        )
    }

    fn opts(&self, name: &str, dir: &str, ca_pub: &[u8; 32]) -> JoinOpts {
        let mut o = JoinOpts::new(&self.join_string(ca_pub), name, self.tmp.join(dir));
        o.poll_interval = Duration::from_millis(100);
        o.timeout = Duration::from_secs(20);
        o
    }
}

fn spawn_join(opts: JoinOpts) -> thread::JoinHandle<(meshd::Result<Cert>, Vec<JoinEvent>)> {
    thread::spawn(move || {
        let mut events = Vec::new();
        let r = enroll::join(&opts, |e| events.push(e));
        (r, events)
    })
}

fn wait_pending(ca_dir: &std::path::Path, name: &str) -> ca::PendingRequest {
    let mut found = None;
    wait_until(&format!("pending request {name}"), WAIT, || {
        found = ca::list_pending(ca_dir)
            .unwrap()
            .into_iter()
            .find(|r| r.name == name);
        found.is_some()
    });
    found.unwrap()
}

#[test]
fn join_then_approve_writes_key_cert_and_config() {
    let e = env();
    let opts = e.opts("studio", "node-studio", &e.ca_pub);
    let dir = opts.dir.clone();
    let t = spawn_join(opts);

    let pending = wait_pending(&e.ca_dir, "studio");
    let (res, events) = {
        // the key exists, mode 0600, before anything was approved
        let key_path = config::key_path(&dir);
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let private = config::load_node_key(&dir).unwrap();
        assert_eq!(
            config::public_from_private(&private).unwrap(),
            pending.pubkey,
            "the request carries the public half of node.key"
        );
        assert!(
            !config::cert_path(&dir).exists(),
            "no certificate before approval"
        );
        ca::approve(
            &e.ca_dir,
            "studio",
            ApproveOpts {
                expect_code: Some(pending.code()),
                ..ApproveOpts::default()
            },
        )
        .unwrap();
        t.join().unwrap()
    };
    let cert = res.expect("join succeeds after approval");
    assert_eq!(cert.name, "studio");
    assert_eq!(cert.pubkey, pending.pubkey);
    assert_eq!(events[0], JoinEvent::Code(pending.code()));
    assert_eq!(
        events[0],
        JoinEvent::Code(verification_code("studio", &pending.pubkey))
    );
    assert!(events.contains(&JoinEvent::Pending));

    // what was written verifies and is usable by `up`
    let files = config::load_node(&dir).unwrap();
    assert_eq!(files.cert, cert);
    files.cert.verify(&e.ca_pub, now_unix(), None).unwrap();
    assert_eq!(files.config.ca_pub().unwrap(), e.ca_pub);
    assert_eq!(
        files.config.lighthouse,
        format!("127.0.0.1:{}", e.lh.local_addr().port())
    );
    assert!(files.config.accept_routes && !files.config.relay_only);
    // the mesh secret from the join string is stored beside the key, 0600,
    // and not in config.toml
    assert_eq!(files.secrets.current(), &e.secret);
    assert_eq!(files.secrets.epoch(), 1);
    let secret_mode = fs::metadata(config::secret_path(&dir))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(secret_mode, 0o600);
    let toml_text = fs::read_to_string(config::config_path(&dir)).unwrap();
    assert!(!toml_text.contains("secret"), "{toml_text}");
    for enc in [
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, e.secret),
        base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, e.secret),
    ] {
        assert!(
            !toml_text.contains(&enc),
            "the secret is not in config.toml"
        );
    }
    // a secret file that others can read is refused like a key file
    fs::set_permissions(config::secret_path(&dir), fs::Permissions::from_mode(0o644)).unwrap();
    assert!(config::load_node(&dir).is_err());
    fs::set_permissions(config::secret_path(&dir), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        config::public_from_private(&files.key).unwrap(),
        files.cert.pubkey
    );
}

#[test]
fn rejoin_keeps_the_key_and_the_config_settings() {
    let e = env();
    let opts = e.opts("laptop", "node-laptop", &e.ca_pub);
    let dir = opts.dir.clone();
    let t = spawn_join(opts.clone());
    wait_pending(&e.ca_dir, "laptop");
    ca::approve(&e.ca_dir, "laptop", ApproveOpts::default()).unwrap();
    t.join().unwrap().0.unwrap();
    let key_before = fs::read(config::key_path(&dir)).unwrap();

    // the operator's edits to config.toml survive a re-join
    let mut cfg = Config::load(&config::config_path(&dir)).unwrap();
    cfg.relay_only = true;
    cfg.exit_node = Some("gw".into());
    cfg.save(&config::config_path(&dir)).unwrap();

    // the lighthouse already holds a certificate for this key: immediate answer
    let again = enroll::join(&opts, |_| {}).unwrap();
    assert_eq!(again.name, "laptop");
    assert_eq!(fs::read(config::key_path(&dir)).unwrap(), key_before);
    let cfg = Config::load(&config::config_path(&dir)).unwrap();
    assert!(cfg.relay_only);
    assert_eq!(cfg.exit_node.as_deref(), Some("gw"));
}

#[test]
fn wrong_ca_in_join_string_is_rejected_and_nothing_is_installed() {
    let e = env();
    let other = TempDir::new();
    let other_pub = init_ca(&other.join("ca2"));
    assert_ne!(other_pub, e.ca_pub);

    let opts = e.opts("studio", "node-studio", &other_pub);
    let dir = opts.dir.clone();
    let t = spawn_join(opts);
    wait_pending(&e.ca_dir, "studio");
    ca::approve(&e.ca_dir, "studio", ApproveOpts::default()).unwrap();
    let (res, _) = t.join().unwrap();
    let err = res.expect_err("a certificate from another CA must not be accepted");
    assert!(err.to_string().contains("join string"), "{err}");
    assert!(!config::cert_path(&dir).exists());
    assert!(!config::config_path(&dir).exists());
}

#[test]
fn name_taken_by_another_key_is_an_error() {
    let e = env();
    let first = e.opts("studio", "node-one", &e.ca_pub);
    let t = spawn_join(first);
    wait_pending(&e.ca_dir, "studio");
    ca::approve(&e.ca_dir, "studio", ApproveOpts::default()).unwrap();
    t.join().unwrap().0.unwrap();

    let second = e.opts("studio", "node-two", &e.ca_pub);
    let dir = second.dir.clone();
    let err = enroll::join(&second, |_| {}).expect_err("the name belongs to another key");
    assert!(err.to_string().contains("taken"), "{err}");
    assert!(!config::cert_path(&dir).exists());
    // the second machine still has its own, different key
    assert_ne!(
        fs::read(config::key_path(&dir)).unwrap(),
        fs::read(config::key_path(&e.tmp.join("node-one"))).unwrap()
    );
}

#[test]
fn join_gives_up_after_its_timeout() {
    let e = env();
    let mut o = e.opts("nobody", "node-x", &e.ca_pub);
    o.timeout = Duration::from_millis(400);
    let start = std::time::Instant::now();
    let err = enroll::join(&o, |_| {}).expect_err("nobody approves");
    assert!(err.to_string().contains("gave up"), "{err}");
    assert!(start.elapsed() < Duration::from_secs(5));
    // a request did arrive
    assert!(ca::list_pending(&e.ca_dir)
        .unwrap()
        .iter()
        .any(|r| r.name == "nobody"));
}

#[test]
fn join_survives_a_lighthouse_that_is_not_up_yet() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    let ca_pub = init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    // find a free port, leave it closed
    let port = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut o = JoinOpts::new(
        &ca::make_join_string(&format!("127.0.0.1:{port}"), &ca_pub, &secret),
        "late",
        tmp.join("node"),
    );
    o.poll_interval = Duration::from_millis(100);
    o.timeout = Duration::from_secs(20);
    let t = spawn_join(o);
    thread::sleep(Duration::from_millis(400));
    let _lh = start_lighthouse(&ca_dir, port, fast_lh_timing());
    wait_pending(&ca_dir, "late");
    ca::approve(&ca_dir, "late", ApproveOpts::default()).unwrap();
    t.join()
        .unwrap()
        .0
        .expect("join works once the lighthouse is up");
}

#[test]
fn enrollment_is_rate_limited_per_source_and_never_floods_the_disk() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let mut t = fast_lh_timing();
    t.enroll_per_ip.burst = 5.0;
    t.enroll_per_ip.per_sec = 0.01;
    let lh = start_lighthouse(&ca_dir, 0, t);
    let wire = Wire::bind(&secret);
    let req = Packet::EnrollRequest {
        pubkey: [9; 32],
        name: "flood".into(),
    }
    .encode()
    .unwrap();
    // (some datagrams may be lost in the kernel's receive buffer; that only
    // makes the flood smaller)
    for _ in 0..300 {
        wire.send_to(&req, lh.local_addr());
    }
    wait_until("the flood to be rate limited", WAIT, || {
        lh.stats().enroll_limited >= 150
    });
    let s = lh.stats();
    assert_eq!(s.enroll_accepted, 5, "burst of 5, then nothing: {s:?}");
    // the accepted requests are written by the worker thread, a moment later
    wait_until("the request to be recorded", WAIT, || {
        ca::list_pending(&ca_dir).unwrap().len() == 1
    });

    // A different source is not penalised for it. 127.0.0.2 is a loopback
    // address only on Linux (macOS configures just 127.0.0.1 on lo0), so
    // this half runs there; the per-source separation itself is unit tested
    // in `limiter`.
    #[cfg(target_os = "linux")]
    {
        let other = Wire::on(
            UdpSocket::bind("127.0.0.2:0").expect("Linux routes all of 127/8 to lo"),
            &secret,
        );
        other.send_to(&req, lh.local_addr());
        wait_until("second source accepted", WAIT, || {
            lh.stats().enroll_accepted == 6
        });
    }
}

#[test]
fn lighthouse_answers_enrollment_without_the_ca_key() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let (cert, _) = issue(&ca_dir, "known", &[], false);
    // The lighthouse daemon must not need ca.key at all (and `ca.lock`, which
    // `init` created, is the only other file enrollment takes).
    assert!(ca_dir.join("ca.lock").is_file());
    fs::rename(ca_dir.join("ca.key"), tmp.join("ca.key.away")).unwrap();
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());

    let wire = Wire::bind(&secret);
    wire.sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let ask = |name: &str, key: [u8; 32]| -> Packet {
        wire.send_to(
            &Packet::EnrollRequest {
                pubkey: key,
                name: name.into(),
            }
            .encode()
            .unwrap(),
            lh.local_addr(),
        );
        let (pkt, from) = wire.recv().unwrap();
        assert_eq!(from, lh.local_addr());
        Packet::decode(&pkt).unwrap()
    };
    assert_eq!(ask("fresh", [3; 32]), Packet::EnrollPending);
    assert_eq!(ask("fresh", [4; 32]), Packet::EnrollTaken);
    assert_eq!(ask("known", [5; 32]), Packet::EnrollTaken);
    assert_eq!(
        ask("known", cert.pubkey),
        Packet::EnrollIssued {
            cert: cert.encode().unwrap()
        }
    );
    let _: SocketAddr = lh.local_addr();
}

/// What `InaccessiblePaths=/var/lib/meshd/ca.key` in the lighthouse's systemd
/// unit does: the file is there but cannot be opened by anyone, root included.
/// A symlink to itself gives that (every open and stat fails with ELOOP) while
/// a directory listing still shows the name. The daemon must start, answer
/// enrollment requests, record them in `pending/` and take `ca.lock`, which it
/// creates itself if it is missing, all without touching `ca.key`.
#[test]
fn lighthouse_enrolls_with_an_unopenable_ca_key_and_a_fresh_lock_file() {
    let tmp = TempDir::new();
    let ca_dir = tmp.join("lh");
    init_ca(&ca_dir);
    let secret = secret_of(&ca_dir);
    let key = ca_dir.join("ca.key");
    fs::remove_file(&key).unwrap();
    std::os::unix::fs::symlink("ca.key", &key).unwrap();
    assert!(
        fs::File::open(&key).is_err(),
        "ca.key must really be unopenable"
    );
    assert!(fs::metadata(&key).is_err());
    // no lock file either: the daemon has to create it
    fs::remove_file(ca_dir.join("ca.lock")).unwrap();
    let lh = start_lighthouse(&ca_dir, 0, fast_lh_timing());

    let wire = Wire::bind(&secret);
    wire.sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    wire.send_to(
        &Packet::EnrollRequest {
            pubkey: [3; 32],
            name: "fresh".into(),
        }
        .encode()
        .unwrap(),
        lh.local_addr(),
    );
    let (reply, _) = wire.recv().unwrap();
    assert_eq!(Packet::decode(&reply).unwrap(), Packet::EnrollPending);
    assert!(ca_dir.join("pending/fresh.req").is_file());
    let lock = ca_dir.join("ca.lock");
    assert!(lock.is_file(), "the daemon creates the lock itself");
    assert_eq!(
        fs::metadata(&lock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_link(&key).unwrap(),
        std::path::PathBuf::from("ca.key"),
        "ca.key was not touched"
    );
    lh.shutdown();
}

/// A forged "name taken" (from anyone able to spoof the lighthouse's address)
/// must not end a join on its own; a real lighthouse repeats it every poll.
#[test]
fn name_taken_must_repeat_on_three_polls_in_a_row() {
    let tmp = TempDir::new();
    let ca_pub = [7u8; 32];
    let secret = [8u8; 32];
    let fake = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = fake.local_addr().unwrap().port();
    fake.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let fake = Wire::on(fake, &secret);
    // one answer per request: a lone Taken, Taken split by Pending, then three
    // in a row
    let script = [
        Packet::EnrollTaken,
        Packet::EnrollPending,
        Packet::EnrollTaken,
        Packet::EnrollTaken,
        Packet::EnrollPending,
        Packet::EnrollTaken,
        Packet::EnrollTaken,
        Packet::EnrollTaken,
    ];
    let seen = Arc::new(AtomicUsize::new(0));
    let seen2 = seen.clone();
    thread::spawn(move || {
        while let Some((_, from)) = fake.recv() {
            let n = seen2.fetch_add(1, Ordering::SeqCst);
            let reply = script.get(n).cloned().unwrap_or(Packet::EnrollTaken);
            fake.send_to(&reply.encode().unwrap(), from);
        }
    });
    let mut o = JoinOpts::new(
        &ca::make_join_string(&format!("127.0.0.1:{port}"), &ca_pub, &secret),
        "spoofed",
        tmp.join("node"),
    );
    o.poll_interval = Duration::from_millis(100);
    o.timeout = Duration::from_secs(20);
    let (res, _) = spawn_join(o).join().unwrap();
    let err = res.expect_err("three Taken in a row end the join");
    assert!(err.to_string().contains("taken"), "{err}");
    // it gave up exactly at the third Taken of the final run, not before
    assert_eq!(seen.load(Ordering::SeqCst), 8);
}

/// A certificate that does not check out does not end a join either: one
/// forged packet would. What was wrong with it is said when the join gives up.
#[test]
fn a_certificate_that_does_not_check_out_does_not_end_a_join() {
    let tmp = TempDir::new();
    let secret = [8u8; 32];
    let fake = UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = fake.local_addr().unwrap();
    fake.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let fake = Wire::on(fake, &secret);
    let answered = Arc::new(AtomicUsize::new(0));
    let answered2 = answered.clone();
    thread::spawn(move || {
        let junk = Packet::EnrollIssued {
            cert: vec![1, 2, 3],
        };
        while let Some((_, from)) = fake.recv() {
            answered2.fetch_add(1, Ordering::SeqCst);
            fake.send_to(&junk.encode().unwrap(), from);
        }
    });
    let mut o = JoinOpts::new(
        &ca::make_join_string(&at.to_string(), &[7; 32], &secret),
        "laptop",
        tmp.join("node"),
    );
    o.poll_interval = Duration::from_millis(100);
    o.timeout = Duration::from_secs(2);
    let err = enroll::join(&o, |_| {}).expect_err("no certificate at all");
    assert!(err.to_string().contains("unreadable certificate"), "{err}");
    assert!(answered.load(Ordering::SeqCst) > 3, "it went on asking");
}

/// One forged certificate and then the lighthouse's own "pending": the join
/// ends by saying that nobody approved it.
#[test]
fn pending_after_a_junk_certificate_is_what_the_join_says_at_its_end() {
    let tmp = TempDir::new();
    let secret = [8u8; 32];
    let fake = UdpSocket::bind("127.0.0.1:0").unwrap();
    let at = fake.local_addr().unwrap();
    fake.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let fake = Wire::on(fake, &secret);
    thread::spawn(move || {
        let mut answer = Packet::EnrollIssued {
            cert: vec![1, 2, 3],
        };
        while let Some((_, from)) = fake.recv() {
            fake.send_to(&answer.encode().unwrap(), from);
            answer = Packet::EnrollPending;
        }
    });
    let mut o = JoinOpts::new(
        &ca::make_join_string(&at.to_string(), &[7; 32], &secret),
        "laptop",
        tmp.join("node"),
    );
    o.poll_interval = Duration::from_millis(100);
    o.timeout = Duration::from_secs(2);
    let err = enroll::join(&o, |_| {}).expect_err("never approved");
    assert!(err.to_string().contains("without approval"), "{err}");
}

/// A join string with the wrong mesh secret gets no answer at all, and the
/// lighthouse learns of it only as datagrams it could not authenticate: no
/// request is queued, nothing is written to `pending/`.
#[test]
fn join_with_the_wrong_secret_gets_no_answer_and_leaves_no_request() {
    let e = env();
    let wrong = ca::make_join_string(
        &format!("127.0.0.1:{}", e.lh.local_addr().port()),
        &e.ca_pub,
        &[0x55; 32],
    );
    let mut o = JoinOpts::new(&wrong, "stranger", e.tmp.join("node-stranger"));
    o.poll_interval = Duration::from_millis(50);
    o.timeout = Duration::from_millis(800);
    let err = enroll::join(&o, |_| {}).expect_err("no answer without the secret");
    assert!(err.to_string().contains("gave up"), "{err}");
    wait_until("the lighthouse to count the datagrams", WAIT, || {
        e.lh.stats().obfs_invalid >= 5
    });
    let s = e.lh.stats();
    assert_eq!((s.enroll_accepted, s.enroll_limited), (0, 0), "{s:?}");
    assert!(ca::list_pending(&e.ca_dir).unwrap().is_empty());
    assert!(!config::cert_path(&o.dir).exists());
    assert!(!config::secret_path(&o.dir).exists());
}

/// Debug output of the options never shows the join string, which holds the
/// mesh secret.
#[test]
fn join_options_do_not_print_the_secret() {
    let e = env();
    let o = e.opts("x", "node-x", &e.ca_pub);
    let shown = format!("{o:?}");
    assert!(!shown.contains("meshd://"), "{shown}");
    assert!(
        !shown.contains(&o.join_string[o.join_string.len() - 20..]),
        "{shown}"
    );
}

/// With nothing valid coming back, `join` says what to check once the wait
/// passes its limit, and not on every poll.
#[test]
fn join_hints_at_the_clock_address_and_secret_when_nothing_answers() {
    let e = env();
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let js = ca::make_join_string(
        &silent.local_addr().unwrap().to_string(),
        &e.ca_pub,
        &e.secret,
    );
    let mut o = JoinOpts::new(&js, "mute", e.tmp.join("node-mute"));
    o.poll_interval = Duration::from_millis(50);
    o.timeout = Duration::from_millis(1200);
    o.hint_after = Duration::from_millis(400);
    let mut events = Vec::new();
    let r = enroll::join(&o, |ev| events.push(ev));
    assert!(r.is_err());
    let hints = events.iter().filter(|e| **e == JoinEvent::NoReply).count();
    assert_eq!(hints, 1, "{events:?}");
    assert!(enroll::NO_REPLY_HINT.contains("clock is within two minutes"));
}
