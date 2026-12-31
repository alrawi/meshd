//! Remembered computers: a node keeps what it knows of the others in
//! `peers.cache`, and reaches them directly while the lighthouse is away.

mod common;

use std::fs;
use std::net::IpAddr;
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

fn names4(n: &TestNode) -> Vec<(IpAddr, String)> {
    let mut v = n.handle.names();
    v.retain(|(ip, _)| ip.is_ipv4());
    v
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
    let both = [
        (IpAddr::V4(a.cert.ip), "a".to_owned()),
        (IpAddr::V4(b.cert.ip), "b".to_owned()),
    ];
    assert_eq!(names4(&na), both);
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
    assert_eq!(names4(&na).len(), 2);
    ca::revoke(&m.ca_dir, "b").unwrap();
    wait_until("b to lose its name", WAIT, || names4(&na).len() == 1);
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

/// Longer than it takes to forget a peer that is silent and unlisted.
const PAST_PRUNING: Duration = Duration::from_secs(7);

fn exit_cfg(exit_node: Option<&str>) -> NodeCfg {
    let mut t = timing();
    t.peer_prune_after = Duration::from_secs(1);
    NodeCfg {
        exit_node: exit_node.map(str::to_owned),
        timing: Some(t),
        ..NodeCfg::default()
    }
}

fn uses_exit(n: &TestNode) -> bool {
    n.status().exit.is_some_and(|e| e.name == "x")
}

/// The chosen exit node is never dropped for being silent: dropping it would
/// take its routes out and send the traffic directly.
fn the_exit_node_stays(lighthouse_stays: bool, traffic: bool) {
    let mut m = Mesh::new();
    let (cert, key) = issue(&m.ca_dir, "x", &[], true);
    let x = Id {
        name: "x".to_owned(),
        cert,
        key,
    };
    let (e, y) = (id(&m, "e"), id(&m, "y"));
    let start_x = |m: &Mesh| m.node_with("x", x.cert.clone(), x.key, &m.ca_pub, exit_cfg(None));
    let gw = start_x(&m);
    let ne = m.node_with("e", e.cert.clone(), e.key, &m.ca_pub, exit_cfg(Some("x")));
    let ny = start(&m, &y);
    m.wait_peers(&[&gw, &ne, &ny]);
    let internet = "192.0.2.7".parse().unwrap();
    let out = packet(ne.ip(), internet, 1);
    deliver_eventually(&ne.os, &gw.os, &out, WAIT);
    assert!(uses_exit(&ne) && !ne.status().exit_silent);

    gw.handle.shutdown();
    if !lighthouse_stays {
        m.stop_lighthouse();
    }
    let since = std::time::Instant::now();
    while since.elapsed() < PAST_PRUNING {
        if traffic {
            ne.os.inject(&out);
        }
        assert!(uses_exit(&ne), "{}", ne.status().render());
        std::thread::sleep(Duration::from_millis(100));
    }
    if traffic {
        wait_until("status says the exit is silent", WAIT, || {
            ne.os.inject(&out);
            ne.status().exit_silent
        });
        assert!(ne.status().render().contains("exit node x does not answer"));
    }
    // the mesh itself does not use the exit
    let inward = packet(ny.ip(), ne.ip(), 2);
    deliver_eventually(&ny.os, &ne.os, &inward, WAIT);

    if !lighthouse_stays {
        m.start_lighthouse_again();
    }
    let gw = start_x(&m);
    deliver_eventually(&ne.os, &gw.os, &packet(ne.ip(), internet, 3), WAIT);
    wait_until("the exit answers again", WAIT, || !ne.status().exit_silent);
}

#[test]
fn a_silent_exit_node_stays_chosen_without_traffic() {
    the_exit_node_stays(true, false);
}

#[test]
fn a_silent_exit_node_stays_chosen_with_traffic() {
    the_exit_node_stays(true, true);
}

#[test]
fn a_silent_exit_node_stays_chosen_without_the_lighthouse() {
    the_exit_node_stays(false, true);
}

/// Restarted with the lighthouse away: the remembered exit node is used once
/// it has answered, and is not dropped when it dies, nor when the lighthouse
/// comes back and does not list it.
#[test]
fn a_remembered_exit_node_that_had_answered_stays_chosen() {
    let mut m = Mesh::new();
    let (cert, key) = issue(&m.ca_dir, "x", &[], true);
    let e = id(&m, "e");
    let gw = m.node_with("x", cert, key, &m.ca_pub, exit_cfg(None));
    let start_e =
        |m: &Mesh| m.node_with("e", e.cert.clone(), e.key, &m.ca_pub, exit_cfg(Some("x")));
    let ne = start_e(&m);
    m.wait_peers(&[&gw, &ne]);
    let internet = "192.0.2.7".parse().unwrap();
    let out = packet(ne.ip(), internet, 1);
    deliver_eventually(&ne.os, &gw.os, &out, WAIT);
    wait_until("x in the cache", WAIT, || {
        fs::read_to_string(cache(&ne)).is_ok_and(|t| t.contains("\npeer "))
    });
    ne.handle.shutdown();
    m.stop_lighthouse();

    let ne = start_e(&m);
    wait_until("the remembered exit node", WAIT, || uses_exit(&ne));
    gw.handle.shutdown();
    let since = std::time::Instant::now();
    while since.elapsed() < PAST_PRUNING {
        ne.os.inject(&out);
        assert!(uses_exit(&ne), "{}", ne.status().render());
        std::thread::sleep(Duration::from_millis(100));
    }
    m.start_lighthouse_again();
    wait_until("the lighthouse", WAIT, || {
        ne.status().lighthouse == meshd::node::LighthouseState::Up
    });
    let since = std::time::Instant::now();
    while since.elapsed() < PAST_PRUNING {
        assert!(uses_exit(&ne), "{}", ne.status().render());
        std::thread::sleep(Duration::from_millis(100));
    }
}
