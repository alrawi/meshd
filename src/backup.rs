//! `meshd lighthouse backup` and `restore`: the lighthouse's whole state
//! directory in one file, encrypted with a password.
//!
//! The file is a header (`meshdbak`, a version byte, the scrypt parameters,
//! a salt, a nonce) and the AES-256-GCM encryption of the files, with the
//! header as associated data. Both primitives are BoringSSL's.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use boring::pkcs5::scrypt;
use boring::symm::{decrypt_aead, encrypt_aead, Cipher};
use zeroize::Zeroizing;

use crate::ca;
use crate::cert::now_unix;
use crate::codec::Reader;
use crate::error::{Error, Result};
use crate::fsutil::{discard_stage, sync_dir};

/// The shortest password a backup is made with.
pub const MIN_PASSWORD_CHARS: usize = 12;

const MAGIC: &[u8; 8] = b"meshdbak";
const VERSION: u8 = 1;
/// scrypt: N = 2^17, r = 8, p = 1 (128 MiB, under a second).
const LOG_N: u8 = 17;
const R: u8 = 8;
const P: u8 = 1;
/// Magic, version, log2(N), r, p, salt, nonce.
const HEADER: usize = 8 + 1 + 3 + 16 + 12;
const TAG: usize = 16;
/// A state directory is some hundred small files.
const MAX_BYTES: usize = 16 << 20;

/// The files without which a backup is of no use.
const NEEDED: [&str; 6] = [
    "ca.key",
    "ca.pub",
    "lighthouse.key",
    "lighthouse.cert",
    "mesh.toml",
    "secrets/mesh.secrets",
];

/// A file or (name ending in `/`) directory of the state directory.
#[derive(PartialEq, Eq)]
struct Entry {
    name: String,
    mode: u32,
    data: Zeroizing<Vec<u8>>,
}

fn io_ctx(path: &Path, e: std::io::Error) -> Error {
    Error::state(format!("{}: {e}", path.display()))
}

fn state(message: impl Into<String>) -> Error {
    Error::state(message.into())
}

fn cipher_key(password: &str, salt: &[u8], log_n: u8, r: u8, p: u8) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    scrypt(
        password.as_bytes(),
        salt,
        1 << log_n,
        u64::from(r),
        u64::from(p),
        256 << 20,
        &mut key[..],
    )
    .map_err(|e| state(format!("scrypt: {e}")))?;
    Ok(key)
}

fn seal(password: &str, plain: &[u8]) -> Result<Vec<u8>> {
    let salt: [u8; 16] = rand::random();
    let nonce: [u8; 12] = rand::random();
    let mut out = Vec::with_capacity(HEADER + plain.len() + TAG);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, LOG_N, R, P]);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    let key = cipher_key(password, &salt, LOG_N, R, P)?;
    let mut tag = [0u8; TAG];
    let sealed = encrypt_aead(
        Cipher::aes_256_gcm(),
        &key[..],
        Some(&nonce),
        &out,
        plain,
        &mut tag,
    )
    .map_err(|e| state(format!("encryption: {e}")))?;
    out.extend_from_slice(&sealed);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// What a password that does not open the file gives (or a damaged file,
/// which cannot be told apart).
pub const WRONG_PASSWORD: &str = "wrong password, or the file is damaged";

fn open(password: &str, file: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let wrong = || state(WRONG_PASSWORD);
    if file.len() < HEADER + TAG || &file[..8] != MAGIC {
        return Err(state("this is not a meshd backup"));
    }
    if file[8] != VERSION {
        return Err(state("this backup needs a newer meshd"));
    }
    let (log_n, r, p) = (file[9], file[10], file[11]);
    // (the header is not trusted before the password has proved it)
    if !(10..=17).contains(&log_n) || !(1..=8).contains(&r) || !(1..=4).contains(&p) {
        return Err(wrong());
    }
    let key = cipher_key(password, &file[12..28], log_n, r, p)?;
    let (body, tag) = file[HEADER..].split_at(file.len() - HEADER - TAG);
    decrypt_aead(
        Cipher::aes_256_gcm(),
        &key[..],
        Some(&file[28..HEADER]),
        &file[..HEADER],
        body,
        tag,
    )
    .map(Zeroizing::new)
    .map_err(|_| wrong())
}

/// Every file and directory of the state directory, but for locks, temporary
/// files, what the daemon leaves in `pending/` and `renew.ran`. What a restore
/// would refuse (a name meshd does not write, a directory in a directory) and
/// earlier backups are left out and named in `skipped`.
fn collect(
    dir: &Path,
    prefix: &str,
    into: &mut Vec<Entry>,
    skipped: &mut Vec<String>,
) -> Result<()> {
    let here = dir.join(prefix);
    let mut names = Vec::new();
    for entry in fs::read_dir(&here).map_err(|e| io_ctx(&here, e))? {
        let entry = entry.map_err(|e| io_ctx(&here, e))?;
        names.push(entry.file_name());
    }
    names.sort();
    for name in names {
        let name = match name.into_string() {
            Ok(name) => name,
            Err(name) => {
                skipped.push(format!("{prefix}{}", name.to_string_lossy()));
                continue;
            }
        };
        if name.starts_with('.')
            || (prefix.is_empty() && ["ca.lock", "renew.ran"].contains(&&*name))
        {
            continue;
        }
        let path = here.join(&name);
        let name = format!("{prefix}{name}");
        if !name_ok(&name) {
            skipped.push(name);
            continue;
        }
        let meta = fs::metadata(&path).map_err(|e| io_ctx(&path, e))?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.is_dir() && prefix.is_empty() {
            let name = format!("{name}/");
            into.push(Entry {
                name: name.clone(),
                mode,
                data: Zeroizing::new(Vec::new()),
            });
            if name != "pending/" {
                collect(dir, &name, into, skipped)?;
            }
        } else if meta.is_file() {
            if meta.len() > MAX_BYTES as u64 {
                return Err(state(format!("{} is too large", path.display())));
            }
            let data = Zeroizing::new(fs::read(&path).map_err(|e| io_ctx(&path, e))?);
            if data.starts_with(MAGIC) {
                skipped.push(name);
            } else {
                into.push(Entry { name, mode, data });
            }
        } else {
            skipped.push(name);
        }
    }
    Ok(())
}

fn encode(created: u64, entries: &[Entry]) -> Result<Zeroizing<Vec<u8>>> {
    let size = entries.iter().map(|e| e.data.len() + 300).sum::<usize>();
    if size > MAX_BYTES {
        return Err(state("the state directory is too large for a backup"));
    }
    // (one allocation: nothing is left behind unerased)
    let mut out = Zeroizing::new(Vec::with_capacity(8 + size));
    out.extend_from_slice(&created.to_be_bytes());
    for e in entries {
        let name = u8::try_from(e.name.len()).map_err(|_| state("file name too long"))?;
        out.push(name);
        out.extend_from_slice(e.name.as_bytes());
        out.extend_from_slice(&(e.mode as u16).to_be_bytes());
        out.extend_from_slice(&(e.data.len() as u32).to_be_bytes());
        out.extend_from_slice(&e.data);
    }
    Ok(out)
}

/// One name, or a directory's and one in it; nothing that leads elsewhere.
fn name_ok(name: &str) -> bool {
    let name = name.strip_suffix('/').unwrap_or(name);
    let part = |p: &str| {
        !p.is_empty()
            && !p.starts_with('.')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    name.split('/').count() <= 2 && name.split('/').all(part)
}

/// Whether this program writes a file or directory of this name.
fn known(name: &str) -> bool {
    const TOP: [&str; 17] = [
        "ca.key",
        "ca.pub",
        "crl",
        "crl.version",
        "mesh.toml",
        "lighthouse.key",
        "lighthouse.cert",
        ca::RESTORED_FLOOR,
        ca::FORMAT_FILE,
        // (where older releases kept the secrets)
        "mesh.secret",
        "mesh.secrets",
        "secrets/",
        "pending/",
        "issued/",
        "revoked/",
        "superseded/",
        "expired/",
    ];
    TOP.contains(&name)
        || name == "secrets/mesh.secrets"
        || name.split_once('/').is_some_and(|(dir, file)| {
            ["issued", "revoked", "superseded", "expired"].contains(&dir) && file.ends_with(".cert")
        })
}

fn decode(plain: &[u8]) -> Result<(u64, Vec<Entry>)> {
    let mut r = Reader::new(plain);
    let created = r.u64()?;
    let mut entries = Vec::new();
    while r.remaining() > 0 {
        let len = usize::from(r.u8()?);
        let name = std::str::from_utf8(r.take(len)?)
            .ok()
            .filter(|n| name_ok(n))
            .ok_or_else(|| state("the backup holds a file name that meshd does not write"))?
            .to_owned();
        let mode = u32::from(r.u16()?);
        let len = r.u32()? as usize;
        let data = Zeroizing::new(r.take(len)?.to_vec());
        entries.push(Entry { name, mode, data });
    }
    Ok((created, entries))
}

// (for fuzz/ only: a way in to what has none; not in any build of meshd)
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_decode(plain: &[u8]) -> Option<(u64, Vec<(String, u32, Vec<u8>)>)> {
    let (created, entries) = decode(plain).ok()?;
    let entries = entries
        .into_iter()
        .map(|e| (e.name, e.mode, e.data.to_vec()));
    Some((created, entries.collect()))
}

/// Write the state directory `dir` to the new file `file` (mode 0600) and
/// read it back. Returns what was left out (see [`collect`]).
pub fn backup(dir: &Path, file: &Path, password: &str) -> Result<Vec<String>> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(Error::invalid(format!(
            "the password must have at least {MIN_PASSWORD_CHARS} characters"
        )));
    }
    // before the lock: that would create ca.lock in any directory named here
    let mesh = dir.join("mesh.toml");
    fs::metadata(&mesh).map_err(|e| io_ctx(&mesh, e))?;
    let mut skipped = Vec::new();
    let plain = {
        let _lock = ca::lock_ca(dir)?;
        let mut entries = Vec::new();
        collect(dir, "", &mut entries, &mut skipped)?;
        if let Some(missing) = NEEDED
            .iter()
            .find(|n| !entries.iter().any(|e| e.name == **n))
        {
            return Err(state(format!(
                "{} is missing: a backup without it could not be restored",
                dir.join(missing).display()
            )));
        }
        encode(now_unix(), &entries)?
    };
    let sealed = seal(password, &plain)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => state(format!(
                "{} is there already; choose another name",
                file.display()
            )),
            _ => io_ctx(file, e),
        })?;
    let written = out
        .write_all(&sealed)
        .and_then(|()| out.sync_all())
        .map_err(|e| io_ctx(file, e))
        .and_then(|()| {
            let back = fs::read(file).map_err(|e| io_ctx(file, e))?;
            let back = open(password, &back)?;
            // (what the restore will do with it)
            decode(&back)?;
            if *back != *plain {
                return Err(state("the file does not read back as it was written"));
            }
            Ok(())
        });
    if written.is_err() {
        let _ = fs::remove_file(file);
    } else if let Some(parent) = file.parent() {
        // (a file system that cannot do this is not one to fail for)
        let _ = sync_dir(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        });
    }
    written.map(|()| skipped)
}

/// What [`restore`] put back.
#[derive(Debug)]
pub struct Restored {
    /// When the backup was made (Unix time).
    pub created: u64,
    /// Names that this program does not write, put back like the rest.
    pub unknown: Vec<String>,
}

fn read_backup(file: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(file)
        .and_then(|f| f.take(MAX_BYTES as u64 * 2).read_to_end(&mut data))
        .map_err(|e| io_ctx(file, e))?;
    Ok(data)
}

/// Put the backup `file` into `dir`, which must be empty or not there. It is
/// built in a directory beside it and renamed, so that nothing half-done is
/// ever in `dir`.
pub fn restore(dir: &Path, file: &Path, password: &str) -> Result<Restored> {
    let (empty, there) = match fs::read_dir(dir) {
        Ok(mut entries) => (entries.next().is_none(), true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (true, false),
        Err(e) => return Err(io_ctx(dir, e)),
    };
    if !empty {
        // (under root's home, which the lighthouse service cannot see: what is
        // put aside holds a CA key)
        let aside = if cfg!(target_os = "macos") {
            "/var/root/meshd.old"
        } else {
            "/root/meshd.old"
        };
        return Err(state(format!(
            "{0} is not empty; a backup is only restored into an empty directory (to put it \
             aside: sudo mv {0} {aside}; that copy holds the CA key: delete it when the mesh \
             works)",
            dir.display()
        )));
    }
    let plain = open(password, &read_backup(file)?)?;
    let (created, mut entries) = decode(&plain)?;
    // (before what it lacks is named: a newer layout may lack it rightly)
    if let Some(format) = entries.iter().find(|e| e.name == ca::FORMAT_FILE) {
        ca::check_format_text(&format.data, "the backup")?;
    }
    if let Some(missing) = NEEDED
        .iter()
        .find(|n| !entries.iter().any(|e| e.name == **n))
    {
        return Err(state(format!("the backup has no {missing}")));
    }
    // Serials and list versions given after the backup was made are not in
    // it: go on from a number that is above any of them. After an earlier
    // restore those went on from its number, one by one.
    let earlier = entries
        .iter()
        .find(|e| e.name == ca::RESTORED_FLOOR)
        .and_then(|e| {
            std::str::from_utf8(&e.data)
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()
        });
    let floor = now_unix()
        .max(created)
        .max(earlier.map_or(0, |f| f.saturating_add(1 << 20)));
    entries.retain(|e| e.name != ca::RESTORED_FLOOR);
    entries.push(Entry {
        name: ca::RESTORED_FLOOR.to_owned(),
        mode: 0o644,
        data: Zeroizing::new(format!("{floor}\n").into_bytes()),
    });
    // (a link to an empty directory stays one)
    let dir = if there {
        fs::canonicalize(dir).map_err(|e| io_ctx(dir, e))?
    } else {
        dir.to_owned()
    };
    let parent = match dir.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent).map_err(|e| io_ctx(parent, e))?;
    let stage = parent.join(format!(".restore-{:016x}", rand::random::<u64>()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage)
        .map_err(|e| io_ctx(&stage, e))?;
    let written = put_back(&stage, &entries).and_then(|()| {
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o755))
            .and_then(|()| fs::rename(&stage, &dir))
            .map_err(|e| io_ctx(&dir, e))
    });
    if let Err(e) = written {
        return Err(discard_stage(&stage, e));
    }
    sync_dir(parent).map_err(|e| io_ctx(parent, e))?;
    let unknown = entries
        .iter()
        .filter(|e| !known(&e.name))
        .map(|e| e.name.clone())
        .collect();
    Ok(Restored { created, unknown })
}

fn put_back(dir: &Path, entries: &[Entry]) -> Result<()> {
    // whatever the file says: never writable by others, and always readable and
    // writable by the owner, or what was put back could not be synced, nor
    // removed again when something fails
    let permissions = |name: &str, mode: u32| {
        let owner = if name.ends_with('/') { 0o700 } else { 0o600 };
        fs::Permissions::from_mode(mode & 0o755 | owner)
    };
    for e in entries {
        let path = dir.join(&e.name);
        if e.name.ends_with('/') {
            fs::create_dir(&path).map_err(|e| io_ctx(&path, e))?;
        } else {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| io_ctx(&path, e))?;
            f.write_all(&e.data)
                .and_then(|()| f.sync_all())
                .map_err(|e| io_ctx(&path, e))?;
        }
        fs::set_permissions(&path, permissions(&e.name, e.mode)).map_err(|e| io_ctx(&path, e))?;
    }
    for e in entries.iter().filter(|e| e.name.ends_with('/')) {
        let path = dir.join(&e.name);
        sync_dir(&path).map_err(|e| io_ctx(&path, e))?;
    }
    // (the service file names it: without it the service does not start)
    drop(ca::lock_ca(dir)?);
    sync_dir(dir).map_err(|e| io_ctx(dir, e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::ApproveOpts;
    use std::path::PathBuf;

    const PASSWORD: &str = "correct horse battery";

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-backup-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    fn enroll(d: &Path, name: &str, seed: u8) -> crate::cert::Cert {
        let from = "203.0.113.9:5555".parse().unwrap();
        ca::write_pending(d, name, &[seed; 32], from).unwrap();
        ca::approve(d, name, ApproveOpts::default()).unwrap()
    }

    /// A lighthouse with a computer, a revoked one and a waiting one.
    fn lighthouse() -> (PathBuf, PathBuf) {
        let t = tmp();
        let d = t.join("state");
        ca::init(&d, "10.77.0.0/24", "vps.example.com:4242").unwrap();
        enroll(&d, "studio", 1);
        enroll(&d, "old", 2);
        ca::revoke(&d, "old").unwrap();
        let from = "203.0.113.9:5555".parse().unwrap();
        ca::write_pending(&d, "waiting", &[3; 32], from).unwrap();
        (d, t.join("mesh.backup"))
    }

    #[test]
    fn what_meshd_does_not_know_is_put_back_and_named() {
        let (d, file) = lighthouse();
        fs::write(d.join("notes.txt"), "x").unwrap();
        fs::write(d.join("issued/studio.bak"), "y").unwrap();
        fs::create_dir(d.join("later")).unwrap();
        fs::write(d.join("later/z.cert"), "z").unwrap();
        backup(&d, &file, PASSWORD).unwrap();
        let new = tmp().join("new");
        let got = restore(&new, &file, PASSWORD).unwrap();
        assert_eq!(
            got.unknown,
            ["issued/studio.bak", "later/", "later/z.cert", "notes.txt"]
        );
        for f in got.unknown.iter().filter(|f| !f.ends_with('/')) {
            assert_eq!(fs::read(new.join(f)).unwrap(), fs::read(d.join(f)).unwrap());
        }
    }

    #[test]
    fn what_was_backed_up_comes_back() {
        let (d, file) = lighthouse();
        backup(&d, &file, PASSWORD).unwrap();
        assert_eq!(mode(&file), 0o600);
        let bytes = fs::read(&file).unwrap();
        let key = fs::read_to_string(d.join("ca.key")).unwrap();
        assert!(!bytes.windows(20).any(|w| w == &key.as_bytes()[..20]));

        let new = tmp().join("new");
        let got = restore(&new, &file, PASSWORD).unwrap();
        assert!(crate::cert::now_unix() - got.created < 600);
        // (all of it is meshd's own)
        assert_eq!(got.unknown, Vec::<String>::new());
        for f in [
            "ca.key",
            "ca.pub",
            "lighthouse.key",
            "lighthouse.cert",
            "mesh.toml",
            "secrets/mesh.secrets",
            "crl",
            "crl.version",
        ] {
            assert_eq!(
                fs::read(new.join(f)).unwrap(),
                fs::read(d.join(f)).unwrap(),
                "{f}"
            );
            assert_eq!(mode(&new.join(f)), mode(&d.join(f)), "{f}");
        }
        assert_eq!(mode(&new.join("secrets")), 0o700);
        for sub in ["pending", "issued", "revoked", "expired"] {
            assert!(new.join(sub).is_dir(), "{sub}");
        }
        assert_eq!(ca::list_issued(&new).unwrap(), ca::list_issued(&d).unwrap());
        assert_eq!(
            ca::list_revoked(&new).unwrap(),
            ca::list_revoked(&d).unwrap()
        );
        assert!(ca::list_pending(&new).unwrap().is_empty());
    }

    /// What was signed after the backup is not known to the restored
    /// lighthouse, and must not be signed or numbered again.
    #[test]
    fn no_number_is_used_twice_after_a_restore() {
        let (d, file) = lighthouse();
        backup(&d, &file, PASSWORD).unwrap();
        // after the backup: two more computers, one of them revoked
        let later = enroll(&d, "later", 4);
        enroll(&d, "gone", 5);
        let published = ca::revoke(&d, "gone").unwrap();

        let new = tmp().join("new");
        restore(&new, &file, PASSWORD).unwrap();
        let next = enroll(&new, "another", 6);
        assert!(next.serial > later.serial + 1, "{}", next.serial);
        let crl = ca::revoke(&new, "studio").unwrap();
        assert!(crl.version > published.version, "{}", crl.version);
        // and a backup of the restored one keeps that
        let file = file.with_extension("2");
        backup(&new, &file, PASSWORD).unwrap();
        let third = tmp().join("third");
        restore(&third, &file, PASSWORD).unwrap();
        assert!(enroll(&third, "more", 7).serial > next.serial);
    }

    #[test]
    fn what_is_to_be_put_aside_goes_under_roots_home() {
        let e = restore(
            Path::new(env!("CARGO_MANIFEST_DIR")),
            Path::new("unread"),
            PASSWORD,
        )
        .unwrap_err()
        .to_string();
        let home = if cfg!(target_os = "macos") {
            "/var/root"
        } else {
            "/root"
        };
        assert!(e.contains(&format!(" {home}/meshd.old")), "{e}");
        assert!(e.contains("holds the CA key"), "{e}");
    }

    #[test]
    fn a_missing_pending_directory_counts_as_empty() {
        let (dir, file) = lighthouse();
        backup(&dir, &file, PASSWORD).unwrap();
        // (a restored one: it looks in pending/ for what connected since)
        let back = tmp().join("lh");
        restore(&back, &file, PASSWORD).unwrap();
        fs::remove_dir_all(back.join("pending")).unwrap();
        ca::revoke(&back, "studio").unwrap();
        ca::renew(&back, false).unwrap();
        assert!(ca::list_pending(&back).unwrap().is_empty());
    }

    #[test]
    fn the_format_mark_goes_along_and_a_newer_one_is_refused() {
        let (dir, file) = lighthouse();
        fs::write(dir.join("format"), "1\n").unwrap();
        backup(&dir, &file, PASSWORD).unwrap();
        let back = tmp().join("lh");
        restore(&back, &file, PASSWORD).unwrap();
        assert_eq!(fs::read(back.join("format")).unwrap(), b"1\n");

        // the same backup as a newer program would have made it, without a
        // file that this one needs
        let plain = open(PASSWORD, &fs::read(&file).unwrap()).unwrap();
        let (created, mut entries) = decode(&plain).unwrap();
        entries.retain(|e| e.name != "lighthouse.cert");
        for e in entries.iter_mut().filter(|e| e.name == "format") {
            e.data = Zeroizing::new(b"2\n".to_vec());
        }
        let newer = tmp().join("newer");
        let sealed = seal(PASSWORD, &encode(created, &entries).unwrap()).unwrap();
        fs::write(&newer, sealed).unwrap();
        let into = tmp().join("lh");
        let e = restore(&into, &newer, PASSWORD).unwrap_err().to_string();
        assert!(e.contains("written by a newer meshd (format 2)"), "{e}");
        assert!(!into.exists(), "something was written");
    }

    #[test]
    fn nothing_is_written_for_a_bad_password_or_file() {
        let (d, file) = lighthouse();
        for short in ["", "elevenchars"] {
            assert!(backup(&d, &file, short).is_err());
            assert!(!file.exists());
        }
        backup(&d, &file, PASSWORD).unwrap();
        let new = tmp().join("new");
        let e = restore(&new, &file, "correct horse batterz").unwrap_err();
        assert!(e.to_string().contains("password"), "{e}");
        let good = fs::read(&file).unwrap();
        for at in [0, 8, 9, 12, 30, 45, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x40;
            fs::write(&file, &bad).unwrap();
            assert!(restore(&new, &file, PASSWORD).is_err(), "byte {at}");
        }
        for len in [0, 20, 40, 55, good.len() - 1] {
            fs::write(&file, &good[..len]).unwrap();
            assert!(restore(&new, &file, PASSWORD).is_err(), "{len} bytes");
        }
        assert!(!new.exists());
    }

    #[test]
    fn nothing_is_overwritten() {
        let (d, file) = lighthouse();
        backup(&d, &file, PASSWORD).unwrap();
        let before = fs::read(&file).unwrap();
        assert!(backup(&d, &file, PASSWORD).is_err());
        assert_eq!(fs::read(&file).unwrap(), before);
        let e = restore(&d, &file, PASSWORD).unwrap_err();
        assert!(e.to_string().contains("empty"), "{e}");
        let new = tmp();
        fs::write(new.join("notes"), "mine").unwrap();
        assert!(restore(&new, &file, PASSWORD).is_err());
        assert_eq!(fs::read_dir(&new).unwrap().count(), 1);
        // an empty directory will do
        restore(&tmp(), &file, PASSWORD).unwrap();
    }

    #[test]
    fn a_directory_that_is_no_lighthouse_is_not_backed_up() {
        let d = tmp();
        let file = d.join("x");
        assert!(backup(&d, &file, PASSWORD).is_err());
        assert!(!file.exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
    }

    /// (the service file names it: without it the service does not start)
    #[test]
    fn a_restored_lighthouse_has_its_lock_file() {
        let (d, file) = lighthouse();
        backup(&d, &file, PASSWORD).unwrap();
        let new = tmp().join("new");
        restore(&new, &file, PASSWORD).unwrap();
        assert!(new.join("ca.lock").is_file());
    }

    /// What the restore would refuse is not written, and said.
    #[test]
    fn what_cannot_be_restored_is_left_out_and_named() {
        let (d, file) = lighthouse();
        backup(&d, &file, PASSWORD).unwrap();
        for stray in [
            "mesh.toml~",
            "mesh copy.toml",
            "mesh.toml.10:00",
            "issued/a b",
        ] {
            fs::write(d.join(stray), "x").unwrap();
        }
        fs::create_dir(d.join("lost+found")).unwrap();
        fs::create_dir(d.join("issued/older")).unwrap();
        // an earlier backup kept here
        fs::copy(&file, d.join("old.backup")).unwrap();
        let second = file.with_extension("2");
        let skipped = backup(&d, &second, PASSWORD).unwrap();
        assert_eq!(
            skipped,
            [
                "issued/a b",
                "issued/older",
                "lost+found",
                "mesh copy.toml",
                "mesh.toml.10:00",
                "mesh.toml~",
                "old.backup"
            ]
        );
        restore(&tmp(), &second, PASSWORD).unwrap();
    }

    #[test]
    fn the_floor_of_an_earlier_restore_is_passed() {
        let (d, file) = lighthouse();
        // an earlier restore with the clock far ahead
        fs::write(d.join("restored.floor"), "4102444800\n").unwrap();
        backup(&d, &file, PASSWORD).unwrap();
        // given after the backup, above that floor
        let published = ca::revoke(&d, "studio").unwrap();
        let new = tmp().join("new");
        restore(&new, &file, PASSWORD).unwrap();
        let crl = ca::revoke(&new, "studio").unwrap();
        assert!(crl.version > published.version, "{}", crl.version);
    }

    /// Built beside it and renamed: nothing half-done is ever there, the modes
    /// do not depend on the umask, and a link to an empty directory stays.
    #[test]
    fn a_restore_leaves_nothing_beside_it() {
        let (d, file) = lighthouse();
        backup(&d, &file, PASSWORD).unwrap();
        let t = tmp();
        let empty = t.join("empty");
        fs::create_dir(&empty).unwrap();
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o777)).unwrap();
        std::os::unix::fs::symlink(&empty, t.join("link")).unwrap();
        restore(&t.join("link"), &file, PASSWORD).unwrap();
        assert!(t.join("link").is_symlink());
        assert_eq!(mode(&empty), 0o755);
        assert!(empty.join("mesh.toml").is_file());
        assert_eq!(fs::read_dir(&t).unwrap().count(), 2);
    }

    /// A backup that gives its owner too few rights: they are given all the
    /// same. (Checked by the modes, so that it says the same for root, whom no
    /// mode stops.)
    #[test]
    fn the_owner_keeps_the_rights_whatever_the_backup_says() {
        let (d, file) = lighthouse();
        fs::create_dir_all(d.join("expired")).unwrap();
        fs::write(d.join("expired/gone.cert"), "x").unwrap();
        let (mut entries, mut skipped) = (Vec::new(), Vec::new());
        collect(&d, "", &mut entries, &mut skipped).unwrap();
        for e in &mut entries {
            match e.name.as_str() {
                "expired/" => e.mode = 0o355,
                "issued/" => e.mode = 0o022,
                "expired/gone.cert" => e.mode = 0o133,
                "ca.key" => e.mode = 0,
                "ca.pub" => e.mode = 0o777,
                _ => {}
            }
        }
        let plain = encode(now_unix(), &entries).unwrap();
        fs::write(&file, &*seal(PASSWORD, &plain).unwrap()).unwrap();
        let new = tmp().join("new");
        restore(&new, &file, PASSWORD).unwrap();
        for (name, want) in [
            ("expired", 0o755),
            ("issued", 0o700),
            ("expired/gone.cert", 0o711),
            ("ca.key", 0o600),
            ("ca.pub", 0o755),
        ] {
            assert_eq!(mode(&new.join(name)), want, "{name}");
        }
    }
}
