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
