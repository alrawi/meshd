//! Certificates renew by themselves: the lighthouse marks a due one when its
//! computer authenticates, `renew` (root, once a day) signs it, and the node
//! fetches it with the enrollment request and uses it without a restart.

mod common;

use std::fs;
use std::time::Duration;

use common::*;
use meshd::ca::{self, ApproveOpts, RenewOutcome};
use meshd::cert::{now_unix, Cert, Kind};
use meshd::session::generate_static_keypair;

const DAY: u64 = 86_400;

/// A certificate approved `ago` days ago for 730 days.
fn aged(m: &Mesh, name: &str, ago: u64) -> (Cert, [u8; 32]) {
    let kp = generate_static_keypair().unwrap();
    ca::write_pending(&m.ca_dir, name, &kp.public, "127.0.0.1:1".parse().unwrap()).unwrap();
    let cert = ca::approve_at(
        &m.ca_dir,
        name,
        ApproveOpts::default(),
        now_unix() - ago * DAY,
    )
    .unwrap();
    (cert, kp.private)
}

fn asking(cfg: NodeCfg) -> NodeCfg {
    let mut timing = fast_timing();
    timing.renew_after_start = Duration::from_millis(200);
    timing.renew_every = Duration::from_millis(300);
    NodeCfg {
        timing: Some(timing),
        ..cfg
    }
}

/// Start `name` with a certificate approved `ago` days ago, its file in the
/// node directory as `join` leaves it.
fn node_aged(m: &Mesh, name: &str, ago: u64, cfg: NodeCfg) -> TestNode {
    let (cert, key) = aged(m, name, ago);
    let dir = m.tmp.join(&format!("node-{name}"));
    fs::create_dir_all(&dir).unwrap();
    meshd::config::write_node_cert(&dir, &cert).unwrap();
    m.node_with(name, cert, key, &m.ca_pub, asking(cfg))
}

fn on_disk(n: &TestNode) -> Cert {
    meshd::config::load_node_cert(&n.dir).unwrap()
}

#[test]
fn a_due_certificate_is_renewed_and_taken_up_without_a_restart() {
    let m = Mesh::new();
    let a = node_aged(&m, "a", 700, NodeCfg::default());
    let b = m.node("b", NodeCfg::default());
    m.wait_peers(&[&a, &b]);
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 1), WAIT);
    let marker = m.ca_dir.join("pending/a.renew");
    wait_until("the lighthouse to mark a", WAIT, || marker.exists());
    assert!(!m.ca_dir.join("pending/b.renew").exists());
    assert_eq!(on_disk(&a), a.cert, "nothing signed yet, nothing changes");
    assert_eq!(a.status().cert.not_after, a.cert.not_after);

    let done = ca::renew(&m.ca_dir, false).unwrap();
    assert!(
        matches!(done[0].outcome, RenewOutcome::Renewed { .. }),
        "{done:?}"
    );
    let new = ca::lookup_issued(&m.ca_dir, "a").unwrap().unwrap();
    wait_until("a to fetch and save it", WAIT, || on_disk(&a) == new);
    wait_until("a to use it", WAIT, || a.status().cert == new);
    assert!(a.status().render().contains("renews by itself"));

    // the lighthouse knows the new one and hands it on
    let (probe, key) = issue(&m.ca_dir, "probe", &[], false);
    let mut raw = Raw::connect(
        m.lh_addr,
        &m.secret,
        &probe,
        &key,
        &m.ca_pub,
        Kind::Lighthouse,
    )
    .unwrap();
    wait_until("the lighthouse to give out the new one", WAIT, || {
        raw.send(&meshd::wire::Message::Register {
            epoch: 1,
            endpoints: vec![],
        });
        raw.recv_all(Duration::from_millis(100)).iter().any(|msg| {
            matches!(msg, meshd::wire::Message::Peer { cert, .. }
                    if Cert::decode(cert).unwrap().serial == new.serial)
        })
    });
    deliver_eventually(&a.os, &b.os, &packet(a.ip(), b.ip(), 2), WAIT);
    deliver_eventually(&b.os, &a.os, &packet(b.ip(), a.ip(), 3), WAIT);

    // revoking takes both certificates, and the node is cut off
    let crl = ca::revoke(&m.ca_dir, "a").unwrap();
    assert!(crl.contains(a.cert.serial) && crl.contains(new.serial));
    wait_until("b to drop a", WAIT, || b.status().peer("a").is_none());
}

#[test]
fn nothing_changes_while_the_lighthouse_answers_with_the_old_certificate() {
    // also what a lighthouse of an older release does
    let m = Mesh::new();
    let a = node_aged(&m, "a", 700, NodeCfg::default());
    wait_until("a few requests", WAIT, || {
        m.lh().stats().enroll_accepted >= 3
    });
    assert_eq!(on_disk(&a), a.cert);
    assert_eq!(a.status().cert, a.cert);
}

#[test]
fn a_certificate_that_is_not_due_asks_for_nothing() {
    let m = Mesh::new();
    let a = node_aged(&m, "a", 10, NodeCfg::default());
    wait_until("a session", WAIT, || m.lh().stats().registers >= 3);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(m.lh().stats().enroll_accepted, 0);
    assert!(!m.ca_dir.join("pending/a.renew").exists());
    drop(a);
}

#[test]
fn a_node_on_tcp_fetches_its_new_certificate() {
    let m = Mesh::with_tcp();
    let a = node_aged(&m, "a", 700, NodeCfg::tcp());
    let marker = m.ca_dir.join("pending/a.renew");
    wait_until("the lighthouse to mark a", WAIT, || marker.exists());
    ca::renew(&m.ca_dir, false).unwrap();
    let new = ca::lookup_issued(&m.ca_dir, "a").unwrap().unwrap();
    wait_until("a to fetch it over tcp", WAIT, || on_disk(&a) == new);
}

#[test]
fn the_lighthouse_takes_up_its_renewed_certificate_without_a_restart() {
    let mut m = Mesh::new();
    // make the lighthouse's own certificate due: sign it with 30 days left
    m.stop_lighthouse();
    let mut lh = ca::load_lighthouse_cert(&m.ca_dir).unwrap();
    lh.not_before = lh.not_before + 30 * DAY - ca::MAX_DAYS * DAY;
    lh.not_after = now_unix() + 30 * DAY;
    lh.sign(&ca::load_ca_key(&m.ca_dir).unwrap()).unwrap();
    fs::write(m.ca_dir.join("lighthouse.cert"), lh.encode().unwrap()).unwrap();
    m.start_lighthouse_again();
    let (cert, key) = issue(&m.ca_dir, "probe", &[], false);
    let shown = |m: &Mesh| {
        Raw::connect(
            m.lh_addr,
            &m.secret,
            &cert,
            &key,
            &m.ca_pub,
            Kind::Lighthouse,
        )
        .unwrap()
        .peer_serial
    };
    assert_eq!(shown(&m), lh.serial);
    let done = ca::renew(&m.ca_dir, false).unwrap();
    assert!(
        matches!(done[0].outcome, RenewOutcome::Renewed { .. }),
        "{done:?}"
    );
    let new = ca::load_lighthouse_cert(&m.ca_dir).unwrap();
    wait_until("the new certificate in handshakes", WAIT, || {
        shown(&m) == new.serial
    });
}

#[test]
fn a_certificate_that_could_not_be_saved_is_asked_for_again() {
    let m = Mesh::new();
    let a = node_aged(&m, "a", 700, NodeCfg::default());
    wait_until("the lighthouse to mark a", WAIT, || {
        m.ca_dir.join("pending/a.renew").exists()
    });
    // nothing can be saved (as with a full or read-only disk)
    let lock = a.dir.join("node.lock");
    let _ = fs::remove_file(&lock);
    fs::create_dir(&lock).unwrap();
    ca::renew(&m.ca_dir, false).unwrap();
    let new = ca::lookup_issued(&m.ca_dir, "a").unwrap().unwrap();
    // it is used at once, but the status goes by what is on disk
    let requests = m.lh().stats().enroll_accepted;
    wait_until("more requests", WAIT, || {
        m.lh().stats().enroll_accepted >= requests + 4
    });
    assert_eq!(on_disk(&a), a.cert);
    assert_eq!(a.status().cert, a.cert);
    fs::remove_dir(&lock).unwrap();
    wait_until("a to save it", WAIT, || on_disk(&a) == new);
    wait_until("the status to say so", WAIT, || a.status().cert == new);
}
