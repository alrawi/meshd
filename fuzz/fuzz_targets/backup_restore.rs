#![no_main]
//! `lighthouse restore`. First byte odd: the rest is the inside of a backup,
//! sealed with the password, so that the files get written. Even: the rest is
//! the file as it is.
use std::fs;
use std::path::Path;

use boring::symm::{encrypt_aead, Cipher};
use libfuzzer_sys::fuzz_target;

const PASSWORD: &str = "test vectors only";

fn seal(plain: &[u8]) -> Vec<u8> {
    let (salt, nonce) = ([0x81u8; 16], [0x82u8; 12]);
    let mut out = b"meshdbak".to_vec();
    out.extend([1, 10, 8, 1]);
    out.extend(salt);
    out.extend(nonce);
    let mut key = [0u8; 32];
    boring::pkcs5::scrypt(PASSWORD.as_bytes(), &salt, 1 << 10, 8, 1, 1 << 26, &mut key).unwrap();
    let mut tag = [0; 16];
    let cipher = Cipher::aes_256_gcm();
    let sealed = encrypt_aead(cipher, &key, Some(&nonce), &out, plain, &mut tag).unwrap();
    out.extend(sealed);
    out.extend(tag);
    out
}

/// Nothing below `dir` is a link or lies elsewhere.
fn only_files_and_directories(dir: &Path) {
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let kind = e.file_type().unwrap();
        assert!(kind.is_file() || kind.is_dir());
        if kind.is_dir() {
            only_files_and_directories(&e.path());
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, rest)) = data.split_first() else {
        return;
    };
    let file = if mode & 1 == 0 {
        // (a high cost in the header makes each run take seconds, no more)
        if rest.len() > 9 && (12..=17).contains(&rest[9]) {
            return;
        }
        rest.to_vec()
    } else {
        seal(rest)
    };
    let base = std::env::temp_dir().join(format!("meshd-fuzz-restore-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("in")).unwrap();
    let backup = base.join("backup");
    fs::write(&backup, &file).unwrap();
    let dir = base.join("in").join("lh");
    let restored = meshd::backup::restore(&dir, &backup, PASSWORD);
    // all or nothing, and nothing beside it
    assert_eq!(dir.exists(), restored.is_ok());
    let beside = fs::read_dir(base.join("in")).unwrap().count();
    assert_eq!(beside, usize::from(restored.is_ok()));
    assert_eq!(fs::read_dir(&base).unwrap().count(), 2);
    only_files_and_directories(&base);
    let _ = fs::remove_dir_all(&base);
});
