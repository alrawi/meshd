//! Remembered computers: a node keeps what it knows of the others in
//! `peers.cache`, and reaches them directly while the lighthouse is away.

mod common;

use std::fs;
use std::time::Duration;

use common::*;
use meshd::ca;
use meshd::cert::Cert;
use meshd::node::Timing;

fn timing() -> Timing {
    let mut t = fast_timing();
    t.remember_after = Duration::from_millis(500);
    t.cache_first = Duration::from_millis(300);
    t.cache_every = Duration::from_millis(500);
    t
}

fn cfg() -> NodeCfg {
    NodeCfg {
        timing: Some(timing()),
        ..NodeCfg::default()
    }
}

/// What it takes to start a node again.
struct Id {
    name: String,
    cert: Cert,
    key: [u8; 32],
}

fn id(m: &Mesh, name: &str) -> Id {
    let (cert, key) = issue(&m.ca_dir, name, &[], false);
    Id {
        name: name.to_owned(),
        cert,
        key,
    }
}

fn start(m: &Mesh, id: &Id) -> TestNode {
    m.node_with(&id.name, id.cert.clone(), id.key, &m.ca_pub, cfg())
}

fn cache(n: &TestNode) -> std::path::PathBuf {
    n.dir.join("peers.cache")
}

/// `a` and `b` meet (directly), and both stop.
fn met(m: &Mesh, a: &Id, b: &Id) {
    let (na, nb) = (start(m, a), start(m, b));
    m.wait_peers(&[&na, &nb]);
    deliver_eventually(&na.os, &nb.os, &packet(na.ip(), nb.ip(), 1), WAIT);
    wait_until("a direct path", WAIT, || {
        na.peer_path("b") == Some(meshd::node::PathState::Direct)
            && nb.peer_path("a") == Some(meshd::node::PathState::Direct)
    });
    na.handle.shutdown();
    nb.handle.shutdown();
}

#[test]
fn without_the_lighthouse_restarted_nodes_find_each_other_again() {
    let mut m = Mesh::new();
    let (a, b) = (id(&m, "a"), id(&m, "b"));
    met(&m, &a, &b);
    m.stop_lighthouse();

    let (na, nb) = (start(&m, &a), start(&m, &b));
    deliver_eventually(
        &na.os,
        &nb.os,
        &packet(na.ip(), nb.ip(), 2),
        Duration::from_secs(15),
    );
    deliver_eventually(
        &nb.os,
        &na.os,
        &packet(nb.ip(), na.ip(), 3),
        Duration::from_secs(15),
    );
    let both = [(a.cert.ip, "a".to_owned()), (b.cert.ip, "b".to_owned())];
    assert_eq!(na.handle.names(), both);
    let s = na.status();
    assert!(s.peer("b").unwrap().remembered, "{}", s.render());
    assert!(s.render().contains("remembered"), "{}", s.render());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(cache(&na)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // the lighthouse is back: its list counts, and b is on it
    m.start_lighthouse_again();
    wait_until("the list to take over", WAIT, || {
        na.status().peer("b").is_some_and(|p| !p.remembered)
    });
}

#[test]
fn the_lighthouses_list_replaces_what_was_remembered() {
    let mut m = Mesh::new();
    let (a, b) = (id(&m, "a"), id(&m, "b"));
    met(&m, &a, &b);
    m.stop_lighthouse();
    let na = start(&m, &a);
    wait_until("b to be remembered", WAIT, || {
        na.status().peer("b").is_some()
    });
    // b stays off, so the lighthouse does not list it
    m.start_lighthouse_again();
    wait_until("b to go", WAIT, || na.status().peer("b").is_none());
}

#[test]
fn a_revoked_peer_is_not_called() {
    let mut m = Mesh::new();
    let (a, b) = (id(&m, "a"), id(&m, "b"));
    met(&m, &a, &b);
    let na = start(&m, &a);
    let kept = fs::read(cache(&na)).unwrap();
    assert_eq!(na.handle.names().len(), 2);
    ca::revoke(&m.ca_dir, "b").unwrap();
    wait_until("b to lose its name", WAIT, || na.handle.names().len() == 1);
    wait_until("a to save the revocation list", WAIT, || {
        na.dir.join("crl").exists()
    });
    na.handle.shutdown();
    m.stop_lighthouse();
    // even from a file written before the revocation
    fs::write(m.tmp.join("node-a/peers.cache"), kept).unwrap();

    let na = start(&m, &a);
    std::thread::sleep(Duration::from_secs(2));
    assert!(na.status().peer("b").is_none(), "{}", na.status().render());
}

#[test]
fn a_damaged_file_is_ignored() {
    let mut m = Mesh::new();
    let (a, b) = (id(&m, "a"), id(&m, "b"));
    met(&m, &a, &b);
    m.stop_lighthouse();
    let file = m.tmp.join("node-a/peers.cache");
    let good = fs::read_to_string(&file).unwrap();
    fs::write(&file, &good[..good.len() / 2]).unwrap();

    let na = start(&m, &a);
    std::thread::sleep(Duration::from_secs(2));
    assert!(na.status().peer("b").is_none());
}

#[test]
fn a_file_that_could_not_be_saved_is_saved_later() {
    let m = Mesh::new();
    let (a, b) = (id(&m, "a"), id(&m, "b"));
    let na = start(&m, &a);
    // in the way of the file
    fs::create_dir(cache(&na)).unwrap();
    let nb = start(&m, &b);
    m.wait_peers(&[&na, &nb]);
    std::thread::sleep(Duration::from_secs(1));
    fs::remove_dir(cache(&na)).unwrap();
    wait_until("the file", WAIT, || cache(&na).is_file());
}
