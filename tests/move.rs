//! `meshd lighthouse-address`: a computer takes a new address for its
//! lighthouse only when the lighthouse answers there.

mod common;

use std::fs;
use std::path::Path;
use std::time::Duration;

use common::*;
use meshd::config::{self, Config};
use meshd::enroll;
use meshd::secrets::SecretSet;

const SHORT: Duration = Duration::from_secs(3);

fn enrolled(mesh: &Mesh, dir: &Path, address: &str) {
    let (cert, key) = issue(&mesh.ca_dir, "n", &[], false);
    fs::create_dir_all(dir).unwrap();
    let path = config::config_path(dir);
    Config::new(address, &mesh.ca_pub).save(&path).unwrap();
    let text = format!("# mine\n{}", fs::read_to_string(&path).unwrap());
    fs::write(&path, text).unwrap();
    config::write_node_cert(dir, &cert).unwrap();
    config::create_node_key(dir, &key).unwrap();
    config::write_secrets(dir, &SecretSet::initial(mesh.secret)).unwrap();
}

#[test]
fn the_new_address_is_tried_first_and_kept_out_if_nothing_answers() {
    let mesh = Mesh::new();
    let d = TempDir::new();
    let dir = d.join("n");
    enrolled(&mesh, &dir, "old.invalid:4242");
    let path = config::config_path(&dir);
    let before = fs::read_to_string(&path).unwrap();

    // a port where nothing listens, and another mesh's lighthouse
    let unused = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let other = Mesh::new();
    for wrong in [unused.local_addr().unwrap(), other.lh_addr] {
        let e = enroll::move_lighthouse(&dir, &wrong.to_string(), SHORT, None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("no answer"), "{e}");
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }
    for bad in ["host", "host:0", "a b:1"] {
        assert!(enroll::move_lighthouse(&dir, bad, SHORT, None).is_err());
    }

    let right = mesh.lh_addr.to_string();
    assert!(enroll::move_lighthouse(&dir, &right, WAIT, None).unwrap());
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("# mine\n"), "{text}");
    assert_eq!(Config::load(&path).unwrap().lighthouse, right);
    // the same again is nothing to do, answer or not
    assert!(!enroll::move_lighthouse(&dir, &right, SHORT, None).unwrap());
}
