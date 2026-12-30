//! The `format` file of the lighthouse directory: 1.0 writes none and reads
//! it, so that it stops at a directory a later release has marked. And what
//! a node says about a key it does not know.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const NEWER: &str = "this directory was written by a newer meshd (format 2); \
                     use that release or a newer one";

fn scratch(what: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("meshd-format-{what}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Exit status (`None`: still running after 10 s, and killed) and stderr.
fn meshd(args: &[&str], dir: &Path) -> (Option<bool>, String) {
    let err = dir.with_extension("stderr");
    let mut child = Command::new(env!("CARGO_BIN_EXE_meshd"))
        .args(args)
        .arg("--dir")
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(fs::File::create(&err).unwrap())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status.success());
        }
        if start.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let text = fs::read_to_string(&err).unwrap();
    let _ = fs::remove_file(&err);
    (status, text)
}

/// Every file below `dir` with its contents.
fn contents(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut all = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all.insert(path.clone(), Vec::new());
            all.extend(contents(&path));
        } else {
            all.insert(path.clone(), fs::read(&path).unwrap());
        }
    }
    all
}

#[test]
fn every_command_stops_at_the_directory_of_a_newer_release() {
    let work = scratch("commands");
    let lh = work.join("lh");
    let password = work.join("password");
    fs::write(&password, "a password for the tests\n").unwrap();
    let backup = work.join("backup");
    let (password, backup) = (password.to_str().unwrap(), backup.to_str().unwrap());
    let init = [
        "lighthouse",
        "init",
        "--network",
        "10.77.0.0/24",
        "--endpoint",
        "vps.example.com:51820",
    ];
    assert_eq!(meshd(&init, &lh).0, Some(true));
    assert!(!lh.join("format").exists(), "init writes no mark");

    let commands: [&[&str]; 17] = [
        &init,
        &["lighthouse", "join-string"],
        &["lighthouse", "rotate-secret"],
        &["lighthouse", "renew"],
        &["lighthouse", "migrate"],
        &["lighthouse", "tcp"],
        &["lighthouse", "tcp", "8443"],
        &["lighthouse", "web"],
        &["lighthouse", "web", "mesh.example.com"],
        &["lighthouse", "endpoint", "vps.example.com:51821"],
        &["lighthouse", "backup", backup, "--password-file", password],
        &["lighthouse", "run", "--listen", "127.0.0.1:0", "--no-tcp"],
        &["pending"],
        &["approve", "alpha"],
        &["deny", "alpha"],
        &["revoke", "alpha"],
        &["list"],
    ];
    for mark in ["2\n", "two\n", "-1", ""] {
        fs::write(lh.join("format"), mark).unwrap();
        let before = contents(&lh);
        for command in commands {
            let (status, err) = meshd(command, &lh);
            assert_eq!(status, Some(false), "{mark:?} {command:?}: {err}");
            let want = if mark.is_empty() {
                "the file `format` in this directory is empty".to_owned()
            } else {
                NEWER.replace("format 2", &format!("format {}", mark.trim()))
            };
            assert!(err.contains(&want), "{mark:?} {command:?}: {err}");
            assert_eq!(contents(&lh), before, "{mark:?} {command:?} wrote");
        }
    }
    assert!(!Path::new(backup).exists());

    // the control: with the mark of this release, or none, the same commands
    // get past it
    for mark in [Some("1\n"), None] {
        match mark {
            Some(m) => fs::write(lh.join("format"), m).unwrap(),
            None => fs::remove_file(lh.join("format")).unwrap(),
        }
        for command in commands {
            // (the daemon would run on; a second backup has its file already)
            if command.contains(&"run") {
                continue;
            }
            let _ = fs::remove_file(backup);
            let (status, err) = meshd(command, &lh);
            assert!(status.is_some(), "{mark:?} {command:?}");
            assert!(!err.contains("newer meshd"), "{mark:?} {command:?}: {err}");
        }
    }
    fs::remove_dir_all(&work).unwrap();
}

#[test]
fn a_node_says_that_an_unknown_key_may_be_from_a_newer_release() {
    let dir = scratch("node").join("node");
    fs::create_dir_all(&dir).unwrap();
    let config = "lighthouse = \"vps.example.com:51820\"\n\
                  ca_pubkey = \"iEuIV/TqoWE8YVBNs01L6vNGUXoOMd483dTZtCAdnQs=\"\n";
    let run = |extra: &str| {
        fs::write(dir.join("config.toml"), format!("{config}{extra}")).unwrap();
        meshd(&["lighthouse-tcp", "8443"], &dir).1
    };
    let hint = "a newer meshd may have written this";
    let err = run("from_a_later_release = true\n");
    assert!(err.contains("unknown field") && err.contains(hint), "{err}");
    // a mistake of another kind gets no such guess
    let err = run("listen_port = \"many\"\n");
    assert!(err.contains("listen_port") && !err.contains(hint), "{err}");

    let secrets = "epoch = 1\n\
                   current = \"ERERERERERERERERERERERERERERERERERERERERERE=\"\n";
    let parse = |extra: &str| {
        meshd::secrets::SecretSet::from_toml(&format!("{secrets}{extra}"))
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    assert_eq!(parse(""), Ok(()));
    let err = parse("from_a_later_release = 1\n").unwrap_err();
    assert!(err.contains("unknown field") && err.contains(hint), "{err}");
    let err = parse("previous_not_after = \"soon\"\n").unwrap_err();
    assert!(!err.contains(hint), "{err}");
    fs::remove_dir_all(dir.parent().unwrap()).unwrap();
}
