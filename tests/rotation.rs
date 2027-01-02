//! Mesh secret rotation over real loopback UDP sockets: epochs, the grace
//! window, distribution of the new secret through the lighthouse, and what
//! a holder of only an old secret can and cannot do.

mod common;

use std::fs;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use meshd::cert::{now_unix, Kind};
use meshd::node::{LighthouseState, PathState};
use meshd::obfs::Obfs;
use meshd::secrets::SecretSet;
use meshd::wire::{Message, SecretBytes};
use meshd::{ca, config, enroll, lighthouse, secrets};

/// Two nodes online and peered; the lighthouse has both.
fn online_pair(mesh: &Mesh) -> (TestNode, TestNode) {
    let a = mesh.node("a", NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    mesh.wait_peers(&[&a, &b]);
    wait_until("lighthouse sessions", WAIT, || {
        a.status().lighthouse == LighthouseState::Up && b.status().lighthouse == LighthouseState::Up
    });
    (a, b)
}

fn rotate(mesh: &Mesh, grace: u64) -> SecretSet {
    ca::rotate_secret(&mesh.ca_dir, grace, false)
        .unwrap()
        .secrets
}

fn epoch_of(n: &TestNode) -> u32 {
    n.status().secret_epoch
}

/// Both directions deliver one packet, retrying (a datagram lost in the
/// instant of a switch-over is expected; a session that never recovers is
/// not).
fn exchange(a: &TestNode, b: &TestNode, tag: u32) {
    let p = packet(a.ip(), b.ip(), tag);
    deliver_eventually(&a.os, &b.os, &p, WAIT);
    let q = packet(b.ip(), a.ip(), tag + 1);
    deliver_eventually(&b.os, &a.os, &q, WAIT);
}

#[test]
fn online_nodes_pick_up_a_rotation_without_a_restart() {
    let mesh = Mesh::new();
    let (a, b) = online_pair(&mesh);
    assert_eq!(epoch_of(&a), 1);
    assert_eq!(a.status().secret_previous_until, None);
    assert!(!a.status().render().contains("previous secret"));
    let before = mesh.lh().stats();
    assert_eq!(before.secret_epoch, 1);

    let new = rotate(&mesh, 600);
    assert_eq!(new.epoch(), 2);
    wait_until("both nodes on epoch 2", WAIT, || {
        epoch_of(&a) == 2 && epoch_of(&b) == 2
    });
    // (no restart: the nodes were never stopped; the wait above is bounded
    // by WAIT, not by a hand-picked stopwatch)

    let st = a.status();
    let until = st.secret_previous_until.expect("grace is shown");
    assert!(until > now_unix() + 500);
    let text = st.render();
    assert!(text.contains("mesh secret: epoch 2"), "{text}");
    assert!(text.contains("previous secret accepted until"), "{text}");
    {
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(new.current());
        assert!(!text.contains(&b64), "the status shows the secret");
    }

    // persisted: epoch 2 current, the former secret as previous. The daemon
    // switches in memory (what `status` shows) and writes the file after, so
    // the file is waited for, not read in the same instant
    wait_until("a's secrets file", WAIT, || {
        config::load_secrets(&a.dir).is_ok_and(|s| s.epoch() == 2)
    });
    let on_disk = config::load_secrets(&a.dir).unwrap();
    assert_eq!(on_disk.epoch(), 2);
    assert_eq!(on_disk.current(), new.current());
    assert_eq!(on_disk.previous_not_after(), Some(until));

    wait_until("lighthouse counts both on the new epoch", WAIT, || {
        mesh.lh().stats().nodes_current_epoch == 2
    });
    let s = mesh.lh().stats();
    assert_eq!(s.secret_epoch, 2);
    assert_eq!(s.rotations, 1);
    assert!(s.secret_previous_until.is_some());
    assert!(s.report().contains("epoch"), "{}", s.report());
    // each node was sent it (by the push or by the REGISTER reply, whichever
    // came first), and one that has reported the new epoch is sent no more
    let sent = || [&a, &b].map(|n| mesh.lh().secrets_sent_to(n.ip()));
    let after_reporting = sent();
    assert!(
        after_reporting.iter().all(|n| *n >= 1),
        "{after_reporting:?}"
    );
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(
        sent(),
        after_reporting,
        "sent again after the node reported"
    );
    exchange(&a, &b, 100);
}

#[test]
fn traffic_between_nodes_continues_across_a_rotation() {
    let mesh = Mesh::new();
    let (a, b) = online_pair(&mesh);
    exchange(&a, &b, 1);
    wait_until("direct path", WAIT, || {
        a.peer_path("b") == Some(PathState::Direct)
    });
    let hs_before = mesh.lh().stats().handshakes_ok;

    let rot = std::thread::scope(|sc| {
        let h = sc.spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            rotate(&mesh, 600)
        });
        // a steady stream of packets while the switch-over happens
        let end = Instant::now() + Duration::from_secs(3);
        let mut tag = 10;
        while Instant::now() < end {
            exchange(&a, &b, tag);
            tag += 2;
        }
        h.join().unwrap()
    });
    assert_eq!(rot.epoch(), 2);
    wait_until("epoch 2 everywhere", WAIT, || {
        epoch_of(&a) == 2 && epoch_of(&b) == 2
    });
    exchange(&a, &b, 5000);
    // the direct session and the sessions with the lighthouse survived
    assert_eq!(a.peer_path("b"), Some(PathState::Direct));
    assert_eq!(
        mesh.lh().stats().handshakes_ok,
        hs_before,
        "a node had to handshake with the lighthouse again"
    );
}

#[test]
fn a_node_enrolled_after_a_rotation_reaches_one_that_only_has_the_old_secret() {
    // the lighthouse sits on SECRET messages for a while: `a` stays on epoch 1
    let hold = Arc::new(AtomicBool::new(true));
    let mesh = Mesh::with_secret_hold(hold.clone());
    let a = mesh.node("a", NodeCfg::default());
    wait_until("a up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    rotate(&mesh, 600);
    let c = mesh.node(
        "c",
        NodeCfg {
            // as a join string gives it: the current secret, no previous
            secrets: Some({
                let cur = secrets_of(&mesh.ca_dir);
                SecretSet::from_parts(cur.epoch(), *cur.current(), None).unwrap()
            }),
            ..NodeCfg::default()
        },
    );
    assert_eq!(epoch_of(&c), 2);
    mesh.wait_peers(&[&a, &c]);
    // `a` still speaks the old secret: c cannot read its datagrams, so the
    // two talk through the lighthouse, which reads both
    assert_eq!(epoch_of(&a), 1);
    exchange(&a, &c, 1);
    // the hold is a flag the test owns: nothing here depends on the clock
    assert_eq!(epoch_of(&a), 1, "a learned the secret while it was held");
    assert_ne!(a.peer_path("c"), Some(PathState::Direct));
    let s = mesh.lh().stats();
    assert!(s.obfs_previous_key > 0, "{s:?}");
    // (the gauge is brought up to date by the housekeeping: waited for)
    wait_until("only c counted on epoch 2", WAIT, || {
        mesh.lh().stats().nodes_current_epoch == 1
    });

    // once the lighthouse lets go of the secret, `a` refreshes and the
    // two find each other directly
    hold.store(false, std::sync::atomic::Ordering::SeqCst);
    wait_until("a refreshed", Duration::from_secs(20), || epoch_of(&a) == 2);
    wait_until("direct path", Duration::from_secs(20), || {
        a.peer_path("c") == Some(PathState::Direct)
    });
    exchange(&a, &c, 50);
    wait_until("both current", WAIT, || {
        mesh.lh().stats().nodes_current_epoch == 2
    });
}

#[test]
fn after_the_grace_a_holder_of_the_old_secret_gets_no_reply_at_all() {
    let mesh = Mesh::new();
    let (a, _b) = online_pair(&mesh);
    let old = mesh.secret;
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    rotate(&mesh, 2);
    wait_until("a on epoch 2", WAIT, || epoch_of(&a) == 2);

    // inside the grace the old secret still works, on the lighthouse and
    // on a node
    let mut w = Raw::connect(
        mesh.lh_addr,
        &old,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .expect("the old secret is accepted during the grace");
    w.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    drop(w);
    assert!(Raw::connect(a.addr(), &old, &xcert, &xkey, &mesh.ca_pub, Kind::Node).is_some());

    // after it, nothing: no handshake, no reply
    wait_until(
        "grace over on the lighthouse",
        Duration::from_secs(10),
        || mesh.lh().stats().secret_previous_until.is_none(),
    );
    wait_until("grace over on the node", Duration::from_secs(10), || {
        a.status().secret_previous_until.is_none()
    });
    let lh_before = mesh.lh().stats();
    let a_before = a.status();
    let wire = Wire::bind(&old);
    wire.sock
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    for target in [mesh.lh_addr, a.addr()] {
        assert!(
            Raw::connect(target, &old, &xcert, &xkey, &mesh.ca_pub, Kind::Lighthouse).is_none(),
            "a reply to a holder of the expired secret from {target}"
        );
        wire.send_to(&packet(a.ip(), a.ip(), 9), target);
        assert!(wire.recv().is_none());
    }
    let lh_after = mesh.lh().stats();
    assert_eq!(lh_after.handshakes_ok, lh_before.handshakes_ok);
    assert_eq!(lh_after.handshakes_rejected, lh_before.handshakes_rejected);
    assert_eq!(lh_after.enroll_accepted, lh_before.enroll_accepted);
    assert_eq!(lh_after.obfs_previous_key, lh_before.obfs_previous_key);
    assert!(lh_after.obfs_invalid > lh_before.obfs_invalid);
    let a_after = a.status();
    assert_eq!(a_after.secret_epoch, a_before.secret_epoch);
    assert_eq!(
        a_after.counters.rx_previous_key,
        a_before.counters.rx_previous_key
    );
    assert_eq!(
        a_after.peers.len(),
        a_before.peers.len(),
        "a datagram of the old secret changed the peer table"
    );

    // the new secret is fine
    assert!(Raw::connect(
        mesh.lh_addr,
        &secret_of(&mesh.ca_dir),
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .is_some());
}

#[test]
fn grace_zero_cuts_the_old_secret_off_at_once() {
    let mesh = Mesh::new();
    let (a, b) = online_pair(&mesh);
    let old = mesh.secret;
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let new = rotate(&mesh, 0);
    assert!(new.previous().is_none());
    wait_until("lighthouse on epoch 2", WAIT, || {
        mesh.lh().stats().secret_epoch == 2
    });
    assert!(mesh.lh().stats().secret_previous_until.is_none());
    // While the copies of the SECRET go out (a few seconds at most) the
    // lighthouse still answers the old key, so that a node that has not
    // switched is told under the key it knows. Then it does not.
    wait_until("the old secret is refused", WAIT, || {
        !Raw::answers(
            mesh.lh_addr,
            &old,
            &xcert,
            &xkey,
            Duration::from_millis(300),
        )
    });
    assert!(
        Raw::connect(
            mesh.lh_addr,
            &old,
            &xcert,
            &xkey,
            &mesh.ca_pub,
            Kind::Lighthouse
        )
        .is_none(),
        "the old secret still works after --grace 0"
    );
    // the nodes that were online got the new secret before the cut-over
    wait_until("nodes on epoch 2", WAIT, || {
        epoch_of(&a) == 2 && epoch_of(&b) == 2
    });
    assert!(a.status().secret_previous_until.is_none());
    exchange(&a, &b, 1);
    assert_eq!(a.status().lighthouse, LighthouseState::Up);
}

#[test]
fn the_previous_secret_is_erased_from_every_file_after_the_grace() {
    let mesh = Mesh::new();
    let (a, _b) = online_pair(&mesh);
    rotate(&mesh, 2);
    wait_until("a has a previous secret", WAIT, || {
        config::load_secrets(&a.dir).unwrap().previous().is_some()
    });
    assert!(secrets::load(&mesh.ca_dir).unwrap().previous().is_some());
    wait_until("erased on the lighthouse", Duration::from_secs(10), || {
        secrets::load(&mesh.ca_dir).unwrap().previous().is_none()
    });
    wait_until("erased on the node", Duration::from_secs(10), || {
        secrets::load(&a.dir).unwrap().previous().is_none()
    });
    let text = fs::read_to_string(secrets::path(&a.dir)).unwrap();
    assert!(!text.contains("previous"), "{text}");
    assert_eq!(a.status().secret_previous_until, None);
    // and the node still works
    assert_eq!(a.status().lighthouse, LighthouseState::Up);
}

#[test]
fn a_node_that_missed_the_whole_window_is_silent_until_rekeyed() {
    let mesh = Mesh::new();
    let (cert, key) = issue(&mesh.ca_dir, "a", &[], false);
    let a = mesh.node_with("a", cert.clone(), key, &mesh.ca_pub, NodeCfg::default());
    wait_until("a up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    let old_set = config::load_secrets(&a.dir).unwrap();
    drop(a);

    // offline while the secret rotates twice, the last time with no grace
    rotate(&mesh, 0);
    rotate(&mesh, 0);
    assert_eq!(secrets_of(&mesh.ca_dir).epoch(), 3);
    wait_until("lighthouse on epoch 3", WAIT, || {
        mesh.lh().stats().secret_epoch == 3
    });
    // (the lighthouse answers the key it just replaced for a few seconds:
    // wait until it does not)
    let (probe_cert, probe_key) = issue(&mesh.ca_dir, "probe", &[], false);
    wait_until("epoch 1 is refused", WAIT, || {
        !Raw::answers(
            mesh.lh_addr,
            old_set.current(),
            &probe_cert,
            &probe_key,
            Duration::from_millis(300),
        )
    });

    // back online with only the epoch 1 secret: unheard
    let before = mesh.lh().stats();
    let a2 = mesh.node_with(
        "a",
        cert.clone(),
        key,
        &mesh.ca_pub,
        NodeCfg {
            secrets: Some(old_set),
            ..NodeCfg::default()
        },
    );
    std::thread::sleep(Duration::from_millis(2500));
    assert_ne!(a2.status().lighthouse, LighthouseState::Up);
    assert_eq!(epoch_of(&a2), 1);
    let s = mesh.lh().stats();
    assert_eq!(s.handshakes_ok, before.handshakes_ok);
    assert_eq!(s.handshakes_rejected, before.handshakes_rejected);

    // the way back: a fresh join string; key and certificate untouched
    let js = ca::join_string(&mesh.ca_dir).unwrap();
    let (outcome, _note) = enroll::rekey_offline(&a2.dir, &js).unwrap();
    assert_eq!(
        outcome,
        enroll::RekeyOutcome::Installed {
            from_epoch: 1,
            to_epoch: 3
        }
    );
    wait_until("a reconnects", WAIT, || {
        epoch_of(&a2) == 3 && a2.status().lighthouse == LighthouseState::Up
    });
    let s = mesh.lh().stats();
    assert_eq!(s.enroll_accepted, 0, "rekey must not enroll again");
    assert!(s.handshakes_ok > before.handshakes_ok);
    assert_eq!(config::load_secrets(&a2.dir).unwrap().epoch(), 3);
    assert_eq!(a2.status().ip, cert.ip);
}

#[test]
fn rekey_refuses_a_join_string_of_another_mesh_and_stale_ones() {
    let mesh = Mesh::new();
    let a = mesh.node("a", NodeCfg::default());
    let before = fs::read_to_string(secrets::path(&a.dir)).unwrap();

    // another mesh (another CA): refused, nothing changes
    let other = TempDir::new();
    let other_dir = other.join("lh");
    init_ca(&other_dir);
    rotate_dir_twice(&other_dir);
    let foreign = ca::join_string(&other_dir).unwrap();
    let e = enroll::rekey_offline(&a.dir, &foreign)
        .unwrap_err()
        .to_string();
    assert!(e.contains("another mesh"), "{e}");
    assert_eq!(fs::read_to_string(secrets::path(&a.dir)).unwrap(), before);

    // this mesh's own join string at the same epoch: nothing to do
    let js = ca::join_string(&mesh.ca_dir).unwrap();
    let (outcome, _) = enroll::rekey_offline(&a.dir, &js).unwrap();
    assert_eq!(outcome, enroll::RekeyOutcome::AlreadyCurrent { epoch: 1 });

    // a machine that is not running: a newer one installs; going back to the
    // old one is refused
    let d = TempDir::new();
    let cfg = meshd::config::Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub);
    cfg.save(&config::config_path(&d.0)).unwrap();
    config::write_secrets(&d.0, &SecretSet::initial(mesh.secret)).unwrap();
    rotate(&mesh, 600);
    let js2 = ca::join_string(&mesh.ca_dir).unwrap();
    enroll::rekey_offline(&d.0, &js2).unwrap();
    assert_eq!(config::load_secrets(&d.0).unwrap().epoch(), 2);
    let e = enroll::rekey_offline(&d.0, &js).unwrap_err().to_string();
    assert!(
        e.contains("older") || e.contains("nothing to install"),
        "{e}"
    );
    // a machine without config.toml is not enrolled
    let empty = TempDir::new();
    assert!(enroll::rekey_offline(&empty.0, &js2).is_err());
}

fn rotate_dir_twice(dir: &std::path::Path) {
    ca::rotate_secret(dir, 0, false).unwrap();
    ca::rotate_secret(dir, 0, false).unwrap();
}

#[test]
fn a_second_rotation_inside_the_grace_needs_force() {
    let mesh = Mesh::new();
    let first = rotate(&mesh, 600);
    let e = ca::rotate_secret(&mesh.ca_dir, 600, false).unwrap_err();
    assert!(e.to_string().contains("--force"), "{e}");
    assert_eq!(
        secrets_of(&mesh.ca_dir).epoch(),
        2,
        "a refused rotation changed the file"
    );
    assert_eq!(secrets_of(&mesh.ca_dir).current(), first.current());

    let forced = ca::rotate_secret(&mesh.ca_dir, 600, true).unwrap().secrets;
    assert_eq!(forced.epoch(), 3);
    // the older secret (epoch 1) is gone; epoch 2 is the previous one
    assert_eq!(forced.previous().unwrap().0, first.current());
    assert_ne!(forced.previous().unwrap().0, &mesh.secret);
    // with --grace 0 there is nothing to refuse: no previous remains
    let zero = ca::rotate_secret(&mesh.ca_dir, 0, true).unwrap().secrets;
    assert!(zero.previous().is_none());
    assert_eq!(zero.epoch(), 4);
}

#[test]
fn a_revoked_node_never_gets_the_new_secret() {
    // the periodic CRL reload is an hour away: the only thing that can make
    // the lighthouse see the revocation before it distributes the new secret
    // is the reload a rotation forces (the old 100 ms timer made this pass
    // by luck)
    let mesh = Mesh::with_lighthouse_timing(lighthouse::Timing {
        crl_check: Duration::from_secs(3600),
        ..fast_lh_timing()
    });
    let (a, b) = online_pair(&mesh);
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let old = mesh.secret;
    let (_crl, rot) = ca::revoke_and_rotate(&mesh.ca_dir, "b", 3, false).unwrap();
    assert_eq!(rot.secrets.epoch(), 2);
    wait_until("a on epoch 2", WAIT, || epoch_of(&a) == 2);
    wait_until("b dropped", WAIT, || mesh.lh().stats().nodes_online == 1);
    // keep watching b through the grace and a little after it
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        assert_eq!(epoch_of(&b), 1, "the revoked node was given the secret");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(config::load_secrets(&b.dir).unwrap().previous().is_none());
    assert_eq!(config::load_secrets(&b.dir).unwrap().epoch(), 1);
    assert_ne!(b.status().lighthouse, LighthouseState::Up);
    // and after the grace nobody with the old secret is heard
    assert!(Raw::connect(
        mesh.lh_addr,
        &old,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse
    )
    .is_none());
    assert_eq!(a.status().lighthouse, LighthouseState::Up);
}

#[test]
fn a_peer_cannot_push_a_secret_to_a_node() {
    let mesh = Mesh::new();
    let (a, _b) = online_pair(&mesh);
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let mut x = Raw::connect(
        a.addr(),
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Node,
    )
    .expect("a member can open a session with a node");
    let evil = secrets::generate();
    for epoch in [2u32, 9, u32::MAX] {
        x.send(&Message::Secret {
            epoch,
            current: SecretBytes(evil),
            previous_not_after: now_unix() + 3600,
        });
    }
    std::thread::sleep(Duration::from_millis(600));
    let st = a.status();
    assert_eq!(st.secret_epoch, 1);
    assert_eq!(st.secret_previous_until, None);
    assert_eq!(st.counters.secrets_adopted, 0);
    assert_eq!(
        config::load_secrets(&a.dir).unwrap().current(),
        &mesh.secret
    );
    assert_eq!(st.lighthouse, LighthouseState::Up);
    // the node is not confused: it still talks to the mesh
    wait_until("still on the lighthouse", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
}

#[test]
fn a_node_with_an_expired_previous_secret_erases_it_at_start() {
    let mesh = Mesh::new();
    let now = now_unix();
    let cur = secrets::generate();
    let set = SecretSet::from_parts(2, cur, Some((mesh.secret, now - 5))).unwrap();
    let a = mesh.node(
        "a",
        NodeCfg {
            secrets: Some(set),
            ..NodeCfg::default()
        },
    );
    wait_until("previous erased", WAIT, || {
        secrets::load(&a.dir).unwrap().previous().is_none()
    });
    assert_eq!(a.status().secret_previous_until, None);
    assert_eq!(secrets::load(&a.dir).unwrap().current(), &cur);
}

#[test]
fn a_node_whose_certificate_has_expired_is_not_sent_the_secret() {
    // the lighthouse's certificate clock is moved, not waited for
    let skew = Arc::new(AtomicU64::new(0));
    let s2 = skew.clone();
    let mesh = Mesh::with_lh_opts(move |o| o.cert_clock_skew_for_test = Some(s2));
    let kp = meshd::session::generate_static_keypair().unwrap();
    ca::write_pending(
        &mesh.ca_dir,
        "old",
        &kp.public,
        "127.0.0.1:1".parse().unwrap(),
    )
    .unwrap();
    let cert = ca::approve(
        &mesh.ca_dir,
        "old",
        ca::ApproveOpts {
            days: 1,
            ..ca::ApproveOpts::default()
        },
    )
    .unwrap();
    let a = mesh.node_with("old", cert, kp.private, &mesh.ca_pub, NodeCfg::default());
    let b = mesh.node("b", NodeCfg::default());
    wait_until("both up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up && b.status().lighthouse == LighthouseState::Up
    });
    // two days on: a's one-day certificate is over, b's is not
    skew.store(2 * 86_400, Ordering::SeqCst);
    rotate(&mesh, 600);
    wait_until("b on epoch 2", WAIT, || epoch_of(&b) == 2);
    // the lighthouse closes a's sessions; a calls again and again
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        epoch_of(&a),
        1,
        "an expired certificate was sent the secret"
    );
    assert_eq!(mesh.lh().secrets_sent_to(a.ip()), 0, "a was sent it");
    // b may be sent it again if its REGISTER was slow, so no exact count
    assert!(mesh.lh().secrets_sent_to(b.ip()) >= 1);
}

/// The push of a rotation and the reply to a REGISTER that still names the
/// old epoch carry the same thing: whichever goes first, the node gets one.
/// A REGISTER that still says so a while later is answered again (the copy
/// was lost).
#[test]
fn a_register_crossing_the_push_does_not_get_the_secret_twice() {
    let mesh = Mesh::with_lighthouse_timing(lighthouse::Timing {
        rotation_stagger: Duration::from_millis(600),
        ..fast_lh_timing()
    });
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let mut x = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    let register = Message::Register {
        epoch: 1,
        endpoints: vec![],
    };
    x.send(&register);
    let _ = x.recv_all(Duration::from_millis(300));
    rotate(&mesh, 600);
    wait_until("the rotation", WAIT, || mesh.lh().stats().rotations == 1);
    x.send(&register);
    let secrets = |m: &[Message]| {
        m.iter()
            .filter(|m| matches!(m, Message::Secret { .. }))
            .count()
    };
    let first = |x: &mut Raw| loop {
        match x.recv(WAIT) {
            Some(Message::Secret { .. }) => break,
            Some(_) => {}
            None => panic!("no SECRET"),
        }
    };
    first(&mut x);
    // past the latest time the push could be due: no second one
    let got = x.recv_all(Duration::from_millis(800));
    assert_eq!(secrets(&got), 0, "{got:?}");

    // past the resend gap (1 s), still on epoch 1: sent again
    std::thread::sleep(Duration::from_millis(1200));
    x.send(&register);
    first(&mut x);
}

// ---------------------------------------------------------------------------
// `meshd rekey` trusts nothing in the join string but the CA key and the
// secret; the epoch comes from the lighthouse (review S1)

/// A node directory as `meshd join` leaves it (no daemon running): config,
/// certificate, key and the given secret set. `lh` is the lighthouse the
/// config names and `ca_pub` the CA it trusts.
fn enrolled_dir(
    mesh: &Mesh,
    dir: &std::path::Path,
    name: &str,
    set: &SecretSet,
) -> meshd::cert::Cert {
    let (cert, key) = issue(&mesh.ca_dir, name, &[], false);
    fs::create_dir_all(dir).unwrap();
    meshd::config::Config::new(&mesh.lh_addr.to_string(), &mesh.ca_pub)
        .save(&config::config_path(dir))
        .unwrap();
    config::write_node_cert(dir, &cert).unwrap();
    config::create_node_key(dir, &key).unwrap();
    config::write_secrets(dir, set).unwrap();
    cert
}

fn string_for(mesh: &Mesh, secret: &[u8; 32], epoch: u32) -> String {
    ca::make_join_string_at(&mesh.lh_addr.to_string(), &mesh.ca_pub, secret, epoch)
}

#[test]
fn rekey_does_not_take_the_epoch_of_a_join_string_on_trust() {
    let mesh = Mesh::new();
    let d = TempDir::new();
    let dir = d.join("n");
    enrolled_dir(&mesh, &dir, "n", &SecretSet::initial(mesh.secret));
    let before = fs::read_to_string(secrets::path(&dir)).unwrap();

    // right CA, a secret that is not the lighthouse's, an epoch that would
    // pin the node above every future rotation: nobody answers under that
    // secret, so nothing is installed
    let forged = string_for(&mesh, &[7u8; 32], u32::MAX);
    let e = enroll::rekey_online(&dir, &forged, Duration::from_secs(3), None)
        .unwrap_err()
        .to_string();
    assert!(e.contains("no answer"), "{e}");
    assert_eq!(fs::read_to_string(secrets::path(&dir)).unwrap(), before);
    // and without the lighthouse's say-so the jump is capped
    let e = enroll::rekey_offline(&dir, &forged)
        .unwrap_err()
        .to_string();
    assert!(e.contains("epoch"), "{e}");
    assert_eq!(fs::read_to_string(secrets::path(&dir)).unwrap(), before);
}

#[test]
fn an_online_rekey_installs_the_lighthouses_epoch_not_the_strings() {
    let mesh = Mesh::new();
    rotate(&mesh, 600); // the lighthouse is on epoch 2
    let cur = secrets_of(&mesh.ca_dir);
    let d = TempDir::new();

    // the real secret with an epoch written by hand: the node ends on the
    // lighthouse's epoch
    let dir = d.join("n");
    enrolled_dir(&mesh, &dir, "n", &SecretSet::initial(mesh.secret));
    let edited = string_for(&mesh, cur.current(), 45);
    let (outcome, _) = enroll::rekey_online(&dir, &edited, WAIT, None).unwrap();
    assert_eq!(
        outcome,
        enroll::RekeyOutcome::Installed {
            from_epoch: 1,
            to_epoch: 2
        }
    );
    assert_eq!(config::load_secrets(&dir).unwrap().epoch(), 2);
    assert_eq!(config::load_secrets(&dir).unwrap().current(), cur.current());

    // a node whose stored epoch is ABOVE the lighthouse's (a wrong file; or
    // a lighthouse restored from an older backup) is brought back by an
    // online rekey: it replaces the file whatever its epoch
    let dir2 = d.join("m");
    let high = SecretSet::from_parts(45, *cur.current(), None).unwrap();
    enrolled_dir(&mesh, &dir2, "m", &high);
    let ok = string_for(&mesh, cur.current(), cur.epoch());
    let (outcome, note) = enroll::rekey_online(&dir2, &ok, WAIT, None).unwrap();
    assert_eq!(
        outcome,
        enroll::RekeyOutcome::Installed {
            from_epoch: 45,
            to_epoch: 2
        }
    );
    assert!(note.unwrap().contains("above the lighthouse"));
    assert_eq!(config::load_secrets(&dir2).unwrap().epoch(), 2);
    // the offline path would have refused to go back down
    assert!(enroll::rekey_offline(&dir2, &string_for(&mesh, cur.current(), 3)).is_ok());
}

#[test]
fn a_node_ahead_of_the_lighthouse_is_counted_and_logged() {
    let mesh = Mesh::new();
    let ahead = SecretSet::from_parts(9, mesh.secret, None).unwrap();
    let a = mesh.node(
        "a",
        NodeCfg {
            secrets: Some(ahead),
            ..NodeCfg::default()
        },
    );
    wait_until("a up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    wait_until("the lighthouse noticed", WAIT, || {
        mesh.lh().stats().registers_ahead > 0
    });
    // and it was sent nothing: it is not behind
    assert_eq!(mesh.lh().stats().secrets_sent, 0);
    assert_eq!(epoch_of(&a), 9);
}

#[test]
fn rekey_against_a_lighthouse_of_another_ca_installs_nothing() {
    let mesh = Mesh::new();
    let other = Mesh::new(); // another CA, another secret, another lighthouse
    let d = TempDir::new();
    let dir = d.join("n");
    enrolled_dir(&mesh, &dir, "n", &SecretSet::initial(mesh.secret));
    let before = fs::read_to_string(secrets::path(&dir)).unwrap();
    // the string names the other lighthouse and its secret, but this mesh's
    // CA: that lighthouse cannot prove a certificate from our CA
    let s = ca::make_join_string_at(&other.lh_addr.to_string(), &mesh.ca_pub, &other.secret, 2);
    let e = enroll::rekey_online(&dir, &s, Duration::from_secs(3), None).unwrap_err();
    assert!(!e.to_string().is_empty());
    assert_eq!(fs::read_to_string(secrets::path(&dir)).unwrap(), before);
    assert_eq!(other.lh().stats().secrets_sent, 0);
}

#[test]
fn a_secret_from_the_lighthouse_never_overwrites_a_newer_file_from_rekey() {
    // the lighthouse sits on its SECRET messages while the operator runs
    // `meshd rekey` (offline here) on the node's directory; the SECRET that
    // is let go afterwards carries a lower epoch than the file now holds
    let hold = Arc::new(AtomicBool::new(true));
    let mesh = Mesh::with_secret_hold(hold.clone());
    // the node does not watch its file (an hour): only what the lighthouse
    // sends makes it look at the disk again
    let a = mesh.node(
        "a",
        NodeCfg {
            timing: Some(meshd::node::Timing {
                secrets_file_check: Duration::from_secs(3600),
                ..fast_timing()
            }),
            ..NodeCfg::default()
        },
    );
    wait_until("a up", WAIT, || {
        a.status().lighthouse == LighthouseState::Up
    });
    rotate(&mesh, 600);
    let cur = secrets_of(&mesh.ca_dir);
    assert_eq!(cur.epoch(), 2);
    // a join string whose epoch is ahead of the lighthouse's (allowed
    // offline, within the cap): the file now says epoch 5
    let js = string_for(&mesh, cur.current(), 5);
    enroll::rekey_offline(&a.dir, &js).unwrap();
    assert_eq!(config::load_secrets(&a.dir).unwrap().epoch(), 5);
    // the lighthouse lets its SECRET go: epoch 2, for a node that has epoch 5
    // on disk (and, until the daemon looks, epoch 1 in memory)
    hold.store(false, std::sync::atomic::Ordering::SeqCst);
    wait_until("the node settles on the file's epoch", WAIT, || {
        epoch_of(&a) == 5
    });
    // stay a while: the lighthouse's SECRET may still be on its way
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(
        config::load_secrets(&a.dir).unwrap().epoch(),
        5,
        "the daemon wrote a lower epoch over the file"
    );
    assert_eq!(epoch_of(&a), 5);
}

#[test]
fn the_copies_of_a_grace_zero_secret_are_spaced_out() {
    // copies at 0, 400 ms and 1.2 s (the real ones: 0, 1 s, 3 s): a burst
    // of three back to back would be lost together in one bad moment
    let gaps = [
        Duration::ZERO,
        Duration::from_millis(400),
        Duration::from_millis(1200),
    ];
    let mesh = Mesh::with_lighthouse_timing(lighthouse::Timing {
        rotation_stagger: Duration::from_millis(20),
        secret_copies: gaps,
        ..fast_lh_timing()
    });
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let mut x = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    // x says it is on epoch 1 (and then stays quiet: a REGISTER would be
    // answered with a SECRET of its own, which is not what is measured)
    x.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    std::thread::sleep(Duration::from_millis(300));
    // taken before the rotation: nothing can be sent before it, so the
    // bounds below hold however slow the machine is
    let t0 = Instant::now();
    rotate(&mesh, 0);
    let mut at = Vec::new();
    while at.len() < 3 {
        match x.recv(Duration::from_secs(5)) {
            Some(Message::Secret { .. }) => at.push(t0.elapsed()),
            Some(_) => {}
            None => break,
        }
    }
    assert_eq!(at.len(), 3, "copies of the SECRET: {at:?}");
    // Each copy no earlier than its own offset after the rotation. (The gap
    // between two arrivals is no bound: a first copy held up on a busy
    // machine arrives closer to the second.) A burst would have the second
    // and third arrive at once, well before these.
    assert!(at[1] >= gaps[1], "copies at {at:?}");
    assert!(at[2] >= gaps[2], "copies at {at:?}");
}

#[test]
fn nobody_gets_a_new_secret_while_the_revocation_list_cannot_be_read() {
    let mesh = Mesh::new();
    let (a, _b) = online_pair(&mesh);
    // the list that says who must not get the secret is unreadable
    fs::write(mesh.ca_dir.join("crl"), b"not a revocation list").unwrap();
    // (the periodic check is 100 ms: give it a few rounds)
    std::thread::sleep(Duration::from_millis(300));
    rotate(&mesh, 600);
    // a good while for a lighthouse that would distribute anyway
    std::thread::sleep(Duration::from_millis(1500));
    let s = mesh.lh().stats();
    assert_eq!(s.secret_epoch, 1, "the lighthouse took the new secret up");
    assert_eq!(s.rotations, 0);
    assert_eq!(s.secrets_sent, 0, "a secret went out");
    assert_eq!(epoch_of(&a), 1);

    // the list is readable again (here: gone, as before the first
    // revocation): the rotation goes ahead
    fs::remove_file(mesh.ca_dir.join("crl")).unwrap();
    wait_until("rotation taken up", WAIT, || {
        mesh.lh().stats().secret_epoch == 2
    });
    wait_until("a on epoch 2", WAIT, || epoch_of(&a) == 2);
}

#[test]
fn the_cli_can_tell_whether_the_lighthouse_daemon_runs() {
    // a state directory nothing ever ran on: cannot tell
    let fresh = TempDir::new();
    let dir = fresh.join("lh");
    init_ca(&dir);
    assert_eq!(ca::lighthouse_running(&dir), ca::Running::Unknown);

    let mut mesh = Mesh::new();
    assert_eq!(ca::lighthouse_running(&mesh.ca_dir), ca::Running::Yes);
    mesh.stop_lighthouse();
    assert_eq!(ca::lighthouse_running(&mesh.ca_dir), ca::Running::No);
    mesh.start_lighthouse_again();
    assert_eq!(ca::lighthouse_running(&mesh.ca_dir), ca::Running::Yes);
}

/// Two changes of the secret before a node is heard again, the second with no
/// grace: what the lighthouse last heard from it was under the first secret,
/// which it no longer holds, but the node has the middle one, and must be able
/// to read a copy of the last.
#[test]
fn two_rotations_close_together_still_reach_a_node_that_has_the_middle_secret() {
    let mesh = Mesh::with_lighthouse_timing(fast_lh_timing());
    let (xcert, xkey) = issue(&mesh.ca_dir, "x", &[], false);
    let mut x = Raw::connect(
        mesh.lh_addr,
        &mesh.secret,
        &xcert,
        &xkey,
        &mesh.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    x.send(&Message::Register {
        epoch: 1,
        endpoints: vec![],
    });
    let _ = x.recv_all(Duration::from_millis(300));
    let pushed = |x: &mut Raw, epoch: u32| loop {
        match x.recv(WAIT) {
            Some(Message::Secret { epoch: e, .. }) if e == epoch => break true,
            Some(_) => {}
            None => break false,
        }
    };
    rotate(&mesh, 600);
    assert!(pushed(&mut x, 2), "no SECRET of epoch 2");
    // x takes the new secret and says nothing before the next change
    x.obfs = Obfs::with_secrets(&secrets_of(&mesh.ca_dir));
    ca::rotate_secret(&mesh.ca_dir, 0, true).unwrap();
    assert!(pushed(&mut x, 3), "no SECRET of epoch 3 that x can read");
}
