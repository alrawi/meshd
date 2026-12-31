//! Atomic file helpers. Files are always created with their final mode, so a
//! private key is never readable by others, not even briefly.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Mode for private key material.
pub const MODE_PRIVATE: u32 = 0o600;
/// Mode for ordinary state files.
pub const MODE_PUBLIC: u32 = 0o644;

fn write_temp(path: &Path, data: &[u8], mode: u32) -> io::Result<PathBuf> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    for _ in 0..16 {
        let tmp = dir.join(format!(".{fname}.tmp{:016x}", rand::random::<u64>()));
        let mut f = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
        {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        };
        let res = f.write_all(data).and_then(|_| f.sync_all());
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        return Ok(tmp);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a temporary file",
    ))
}

/// Remove a directory in which something was being built when `error` stopped
/// it. If it cannot be removed, the error says so too, and names it: a key may
/// be in it.
pub(crate) fn discard_stage(stage: &Path, error: crate::Error) -> crate::Error {
    match fs::remove_dir_all(stage) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => crate::Error::state(format!(
            "{error}; {} could not be removed ({e}) and holds the CA key: delete it",
            stage.display()
        )),
        _ => error,
    }
}

/// fsync a directory so that renames, links and unlinks inside it survive a
/// power loss.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn sync_parent(path: &Path) -> io::Result<()> {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => sync_dir(d),
        _ => sync_dir(Path::new(".")),
    }
}

/// Rename `from` to `to` and make the change durable in both directories.
pub fn rename_durable(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    sync_parent(to)?;
    if from.parent() != to.parent() {
        sync_parent(from)?;
    }
    Ok(())
}

/// Remove a file and make the removal durable. A missing file is an error,
/// as with `fs::remove_file`.
pub fn remove_durable(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    sync_parent(path)
}

/// Write `data` to `path` atomically (temp file + rename + directory fsync),
/// replacing any existing file.
pub fn atomic_write(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = write_temp(path, data, mode)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })?;
    sync_parent(path)
}

/// [`atomic_write`] for a file that exists: the new one gets the permissions
/// of the old, whatever the umask of this process is.
pub fn atomic_replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let perms = fs::metadata(path)?.permissions();
    let tmp = write_temp(path, data, MODE_PRIVATE)?;
    fs::set_permissions(&tmp, perms)
        .and_then(|()| fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })?;
    sync_parent(path)
}

/// Atomically create `path` with `data`; fails with `AlreadyExists` if the
/// file is already there (first writer wins, even across processes).
pub fn write_new(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = write_temp(path, data, mode)?;
    let res = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    res?;
    sync_parent(path)
}

/// What identifies one version of a file that is replaced atomically:
/// modification time, length and inode. A watcher that remembers it sees
/// every rename-over, and nothing else.
pub type FileKey = (std::time::SystemTime, u64, u64);

/// The [`FileKey`] of `path`, `None` if it cannot be read.
pub fn file_key(path: &Path) -> Option<FileKey> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len(), m.ino()))
}

/// An exclusive advisory lock on a file, released when dropped (or when the
/// process exits, however it exits). Each `lock_exclusive` call opens its own
/// file description, so it also excludes other threads in this process.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

/// Create (if needed) and exclusively lock `path`, blocking until the lock is
/// free.
pub fn lock_exclusive(path: &Path) -> io::Result<FileLock> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(MODE_PRIVATE)
        .open(path)?;
    file.lock()?;
    Ok(FileLock { _file: file })
}

/// [`lock_exclusive`] that says it is waiting and in the end gives up:
/// `waiting` is called once after `tell_after`, and `Ok(None)` is returned
/// after `give_up`.
pub fn lock_exclusive_within(
    path: &Path,
    tell_after: Duration,
    give_up: Duration,
    waiting: impl FnOnce(),
) -> io::Result<Option<FileLock>> {
    let start = Instant::now();
    let mut waiting = Some(waiting);
    loop {
        if let Some(lock) = try_lock_exclusive(path)? {
            return Ok(Some(lock));
        }
        let waited = start.elapsed();
        if waited >= give_up {
            return Ok(None);
        }
        if waited >= tell_after {
            if let Some(say) = waiting.take() {
                say();
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Like [`lock_exclusive`] but never waits: `Ok(None)` if another file
/// description (another process, or another call in this one) holds the lock.
pub fn try_lock_exclusive(path: &Path) -> io::Result<Option<FileLock>> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(MODE_PRIVATE)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(FileLock { _file: file })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

/// Create a directory (and parents) if missing.
pub fn ensure_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

/// Is `meta` (of `what`) owned by `owner` and not writable by group or
/// others? Symlinks are not followed by the caller (`symlink_metadata`), so
/// one never passes.
pub fn check_trusted(
    meta: &fs::Metadata,
    owner: u32,
    what: &str,
    dir: bool,
) -> std::result::Result<(), String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if dir && !meta.is_dir() {
        return Err(format!("{what} is not a directory"));
    }
    if !dir && !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    if meta.uid() != owner {
        return Err(format!(
            "{what} is owned by uid {}, not by uid {owner}",
            meta.uid()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "{what} is writable by group or others (mode {mode:03o})"
        ));
    }
    Ok(())
}

/// The runtime directory holds the state file that the next start acts on
/// as root, so it must be root's: create it (mode 0700) if it is missing,
/// and refuse a directory, or a state file in it, that another user owns or
/// could write to. `owner` is the effective user (root for `meshd up`).
pub fn prepare_runtime_dir(dir: &Path, owner: u32, state_file: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    let bad = |m: String| io::Error::new(io::ErrorKind::PermissionDenied, m);
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        Err(e) => return Err(e),
    }
    let what = format!("the runtime directory {}", dir.display());
    check_trusted(&fs::symlink_metadata(dir)?, owner, &what, true).map_err(bad)?;
    let sf = dir.join(state_file);
    match fs::symlink_metadata(&sf) {
        Ok(m) => check_trusted(
            &m,
            owner,
            &format!("the state file {}", sf.display()),
            false,
        )
        .map_err(bad)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// The most that [`read_small`] takes: far more than a waiting request or a
/// certificate needs.
pub(crate) const SMALL_FILE: u64 = 4096;

/// What a file holds that another program, with fewer rights, has put there:
/// a regular file of at most [`SMALL_FILE`] bytes. A link is not followed, and
/// a pipe is not waited on.
pub(crate) fn read_small(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.raw_os_error() {
            Some(libc::ELOOP) => io::Error::new(e.kind(), "is a link"),
            _ => e,
        })?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "is not a regular file",
        ));
    }
    let mut data = Vec::new();
    file.take(SMALL_FILE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > SMALL_FILE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "is too large"));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-fs-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_runtime_directory_is_created_private_and_checked() {
        let base = tmp();
        let me = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&base).unwrap().uid()
        };
        let d = base.join("run/meshd");
        prepare_runtime_dir(&d, me, "state").unwrap();
        assert_eq!(
            fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
        prepare_runtime_dir(&d, me, "state").unwrap();
        // someone else's directory
        let e = prepare_runtime_dir(&d, me + 1, "state")
            .unwrap_err()
            .to_string();
        assert!(e.contains("owned by uid"), "{e}");
        // group/world-writable directory
        fs::set_permissions(&d, fs::Permissions::from_mode(0o770)).unwrap();
        let e = prepare_runtime_dir(&d, me, "state")
            .unwrap_err()
            .to_string();
        assert!(e.contains("writable by group or others"), "{e}");
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        prepare_runtime_dir(&d, me, "state").unwrap();
        // the state file
        let sf = d.join("state");
        fs::write(&sf, "x").unwrap();
        fs::set_permissions(&sf, fs::Permissions::from_mode(0o666)).unwrap();
        let e = prepare_runtime_dir(&d, me, "state")
            .unwrap_err()
            .to_string();
        assert!(e.contains("state file") && e.contains("writable"), "{e}");
        fs::set_permissions(&sf, fs::Permissions::from_mode(0o644)).unwrap();
        prepare_runtime_dir(&d, me, "state").unwrap();
        // a symlink is not followed
        let l = base.join("link");
        std::os::unix::fs::symlink(&d, &l).unwrap();
        assert!(prepare_runtime_dir(&l, me, "state").is_err());
    }

    #[test]
    fn atomic_and_exclusive_writes() {
        let d = tmp();
        let f = d.join("a");
        atomic_write(&f, b"one", MODE_PRIVATE).unwrap();
        atomic_write(&f, b"two", MODE_PRIVATE).unwrap();
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let g = d.join("b");
        write_new(&g, b"first", MODE_PUBLIC).unwrap();
        let err = write_new(&g, b"second", MODE_PUBLIC).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&g).unwrap(), b"first");
        let h = d.join("c");
        rename_durable(&g, &h).unwrap();
        assert!(!g.exists() && h.is_file());
        remove_durable(&h).unwrap();
        assert!(remove_durable(&h).is_err());
        // no temp files left behind
        let names: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(sync_dir(&d).is_ok());
    }

    #[test]
    fn a_replaced_file_keeps_its_mode() {
        let d = tmp();
        let f = d.join("a");
        fs::write(&f, "one").unwrap();
        for mode in [0o600, 0o640, 0o644] {
            fs::set_permissions(&f, fs::Permissions::from_mode(mode)).unwrap();
            atomic_replace(&f, b"two").unwrap();
            assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, mode);
        }
        assert_eq!(fs::read(&f).unwrap(), b"two");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        assert!(atomic_replace(&d.join("missing"), b"x").is_err());
    }

    #[test]
    fn try_lock_refuses_while_held() {
        let d = tmp();
        let path = d.join("y.lock");
        let first = try_lock_exclusive(&path).unwrap().expect("free");
        assert!(try_lock_exclusive(&path).unwrap().is_none());
        drop(first);
        assert!(try_lock_exclusive(&path).unwrap().is_some());
    }

    #[test]
    fn a_wait_for_a_lock_is_said_and_ends() {
        let d = tmp();
        let path = d.join("z.lock");
        let (short, long) = (Duration::from_millis(100), Duration::from_millis(400));
        let held = try_lock_exclusive(&path).unwrap().expect("free");
        let mut told = 0;
        let start = Instant::now();
        let got = lock_exclusive_within(&path, short, long, || told += 1).unwrap();
        assert!(got.is_none() && start.elapsed() >= long);
        assert_eq!(told, 1);
        drop(held);
        let got = lock_exclusive_within(&path, short, long, || told += 1).unwrap();
        assert!(got.is_some());
        assert_eq!(told, 1, "a free lock is taken without a word");
    }

    #[test]
    fn lock_excludes_until_dropped() {
        let d = tmp();
        let path = d.join("x.lock");
        let first = lock_exclusive(&path).unwrap();
        let p2 = path.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            let _second = lock_exclusive(&p2).unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx
            .recv_timeout(std::time::Duration::from_millis(200))
            .is_err());
        drop(first);
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        t.join().unwrap();
    }

    #[test]
    fn a_stage_that_stays_is_named() {
        let d = std::env::temp_dir().join(format!("meshd-stage-{:016x}", rand::random::<u64>()));
        let inner = d.join("inner");
        fs::create_dir_all(&inner).unwrap();
        fs::write(inner.join("ca.key"), "x").unwrap();
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o500)).unwrap();
        // (root is stopped by no mode: nothing to see then)
        if fs::write(inner.join("probe"), "").is_err() {
            let said = discard_stage(&d, crate::Error::state("first")).to_string();
            assert!(said.starts_with("first; "), "{said}");
            assert!(said.contains(&d.display().to_string()), "{said}");
            assert!(said.contains("holds the CA key: delete it"), "{said}");
        }
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
        let said = discard_stage(&d, crate::Error::state("first")).to_string();
        assert_eq!(said, "first");
        assert!(!d.exists());
    }
}
