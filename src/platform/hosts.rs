//! `NAME.mesh` for the computers of the mesh: a block in `/etc/hosts` between
//! two marker lines that carry the interface name, so that two meshd on one
//! host keep one each. The lines outside it are not changed.
//!
//! The file is written in place (in a container it can be a bind mount, which
//! a rename cannot replace). A block that changes goes to the end of the file,
//! so that the bytes of the lines before it are never written: a write that
//! is cut off costs names of the mesh, not lines of the user. (See `put` for
//! the one time lines of the user have to move.)

use std::collections::HashSet;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read as _, Seek, SeekFrom, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::cert::validate_name;

pub const HOSTS: &str = "/etc/hosts";
/// A larger file is left alone.
const MAX_BYTES: u64 = 8 << 20;

fn markers(tag: &str) -> (String, String) {
    (format!("# meshd {tag} begin"), format!("# meshd {tag} end"))
}

fn starts(line: &[u8], marker: &str) -> bool {
    line.strip_prefix(marker.as_bytes())
        .is_some_and(|rest| rest.first().is_none_or(u8::is_ascii_whitespace))
}

/// A line as [`rewrite`] writes them inside the block.
fn is_entry(line: &[u8]) -> bool {
    let line = String::from_utf8_lossy(line);
    let mut f = line.split_whitespace();
    f.next().is_some_and(|a| a.parse::<IpAddr>().is_ok())
        && f.next().is_some_and(|n| n.ends_with(".mesh"))
        && f.next().is_none()
}

/// The lines of `old` (each with its line end) outside the block of `tag`,
/// and where the block began. A begin marker without its end (edited by hand)
/// takes only the entries that follow it.
fn outside<'a>(old: &'a [u8], tag: &str) -> (Vec<&'a [u8]>, Option<usize>) {
    let (begin, end) = markers(tag);
    let lines: Vec<&[u8]> = old.split_inclusive(|b| *b == b'\n').collect();
    let mut keep = Vec::new();
    let mut at = None;
    let mut i = 0;
    while i < lines.len() {
        if starts(lines[i], &begin) {
            at.get_or_insert(keep.len());
            let next = |m: &str, from: usize| {
                lines[from..]
                    .iter()
                    .position(|l| starts(l, m))
                    .map(|p| p + from)
            };
            match next(&end, i + 1) {
                Some(e) if next(&begin, i + 1).is_none_or(|b| b > e) => i = e + 1,
                _ => {
                    i += 1;
                    while i < lines.len() && is_entry(lines[i]) {
                        i += 1;
                    }
                }
            }
        } else if starts(lines[i], &end) {
            i += 1;
        } else {
            keep.push(lines[i]);
            i += 1;
        }
    }
    (keep, at)
}

/// The names the user's own lines define.
fn defined(lines: &[&[u8]]) -> HashSet<String> {
    let mut set = HashSet::new();
    for l in lines {
        let l = String::from_utf8_lossy(l);
        let l = l.split('#').next().unwrap_or_default();
        set.extend(l.split_whitespace().skip(1).map(str::to_ascii_lowercase));
    }
    set
}

/// `old` with the block of `tag` holding `names` (none: no block), and the
/// names left out because the user's own lines define them.
pub fn rewrite(old: &[u8], tag: &str, names: &[(IpAddr, String)]) -> (Vec<u8>, Vec<String>) {
    let (keep, at) = outside(old, tag);
    let theirs = defined(&keep);
    let mut left_out = Vec::new();
    let mut block = String::new();
    for (ip, name) in names {
        if validate_name(name).is_err() {
            continue;
        }
        let full = format!("{name}.mesh");
        if theirs.contains(&full) {
            // (once, though it has two addresses)
            if !left_out.contains(&full) {
                left_out.push(full);
            }
        } else {
            block.push_str(&format!("{ip}\t{full}\n"));
        }
    }
    if !block.is_empty() {
        let (begin, end) = markers(tag);
        block = format!(
            "{begin} (kept by meshd; `hosts = false` in config.toml turns this off)\n\
             {block}{end}\n"
        );
    }
    // unchanged: where it is; else at the end
    let at = at.filter(|at| {
        let same = [
            &keep[..*at].concat()[..],
            block.as_bytes(),
            &keep[*at..].concat()[..],
        ]
        .concat();
        same == old
    });
    let at = at.unwrap_or(keep.len());
    let mut new: Vec<u8> = keep[..at].concat();
    if !block.is_empty() {
        if new.last().is_some_and(|b| *b != b'\n') {
            new.push(b'\n');
        }
        new.extend_from_slice(block.as_bytes());
    }
    new.extend(keep[at..].concat());
    (new, left_out)
}

fn read_all(f: &mut File) -> io::Result<Vec<u8>> {
    let mut v = Vec::new();
    f.seek(SeekFrom::Start(0))?;
    f.take(MAX_BYTES + 1).read_to_end(&mut v)?;
    if v.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("the file is too large"));
    }
    Ok(v)
}

/// What [`put`] writes to (the tests have a disk that can fill up).
trait Disk: Write + Seek {
    fn cut(&mut self, len: u64) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

impl Disk for File {
    fn cut(&mut self, len: u64) -> io::Result<()> {
        self.set_len(len)
    }

    fn sync(&mut self) -> io::Result<()> {
        self.sync_all()
    }
}

/// Write what differs. `users` is the length of what is not the block.
///
/// Where lines of the user move (the block was not at the end), all that is
/// about to be written is put behind the end of the file first: whatever cuts
/// the write off, each of those lines is whole in one place.
fn put(f: &mut impl Disk, old: &[u8], new: &[u8], users: usize) -> io::Result<()> {
    let at = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    let moved = at < users;
    if moved {
        let line = new[..at].iter().rposition(|b| *b == b'\n');
        let mut spare = vec![b'\n'; new.len().saturating_sub(old.len()) + 1];
        spare.extend_from_slice(&new[line.map_or(0, |i| i + 1)..]);
        f.seek(SeekFrom::Start(old.len() as u64))?;
        if let Err(e) = f.write_all(&spare).and_then(|()| f.sync()) {
            f.cut(old.len() as u64)?;
            return Err(e);
        }
    }
    f.seek(SeekFrom::Start(at as u64))?;
    if let Err(e) = f.write_all(&new[at..]) {
        // (the disk is full: no half block)
        if !moved {
            f.cut(users as u64)?;
        }
        return Err(e);
    }
    // (the lines that moved are on disk in their new place before the copy
    // behind the end goes)
    if moved {
        f.sync()?;
    }
    f.cut(new.len() as u64)?;
    f.sync()
}

/// Bring the block of `tag` in the file at `path` up to date. Returns the
/// names left out (see [`rewrite`]). Nothing is written if nothing changes.
pub fn update(path: &Path, tag: &str, names: &[(IpAddr, String)]) -> io::Result<Vec<String>> {
    let old = read_all(&mut File::open(path)?)?;
    let (new, left_out) = rewrite(&old, tag, names);
    if new == old {
        return Ok(left_out);
    }
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    // another meshd on this host writes the same file
    lock(&f)?;
    // (read again right before the write: other programs do not lock)
    let old = read_all(&mut f)?;
    let (new, left_out) = rewrite(&old, tag, names);
    if new != old {
        let users = rewrite(&old, tag, &[]).0.len();
        put(&mut f, &old, &new, users)?;
    }
    Ok(left_out)
}

/// An exclusive lock on the file, waited for a second at most: whoever can
/// read the file can hold one for as long as they like, and the main loop must
/// not stand still for them. The next look tries again.
fn lock(f: &File) -> io::Result<()> {
    for _ in 0..20 {
        match f.try_lock() {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(50)),
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::WouldBlock,
        "another program holds a lock on it",
    ))
}

/// Keeps the block while `meshd up` runs; removes it when dropped.
pub struct Keeper {
    path: PathBuf,
    tag: String,
    on: bool,
    said: HashSet<String>,
    failed: bool,
}

impl Keeper {
    /// With `on = false` only a block left from before is removed.
    pub fn new(path: &Path, tag: &str, on: bool) -> Keeper {
        let mut k = Keeper {
            path: path.to_owned(),
            tag: tag.to_owned(),
            on,
            said: HashSet::new(),
            failed: false,
        };
        if !on {
            k.write(&[]);
        }
        k
    }

    pub fn keep(&mut self, names: &[(IpAddr, String)]) {
        if self.on {
            self.write(names);
        }
    }

    fn write(&mut self, names: &[(IpAddr, String)]) {
        match update(&self.path, &self.tag, names) {
            Ok(left_out) => {
                self.failed = false;
                for n in left_out {
                    if self.said.insert(n.clone()) {
                        crate::errln!(
                            "meshd: {n} is already in {}; that line is left to decide",
                            self.path.display()
                        );
                    }
                }
            }
            // (once, not at every look; a machine with no hosts file at all
            // has nothing to keep)
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                if !std::mem::replace(&mut self.failed, true) {
                    crate::errln!(
                        "meshd: cannot keep the .mesh names in {}: {e}",
                        self.path.display()
                    );
                }
            }
        }
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        if self.on {
            self.write(&[]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "127.0.0.1\tlocalhost\n# a comment\n\n192.0.2.7   printer  # mine\n";

    fn names(list: &[(&str, &str)]) -> Vec<(IpAddr, String)> {
        list.iter()
            .map(|(ip, n)| (ip.parse().unwrap(), (*n).to_owned()))
            .collect()
    }

    fn text(old: &str, list: &[(&str, &str)]) -> String {
        String::from_utf8(rewrite(old.as_bytes(), "mesh0", &names(list)).0).unwrap()
    }

    const TWO: &[(&str, &str)] = &[("10.77.0.2", "studio"), ("10.77.0.3", "nas")];

    #[test]
    fn a_lock_of_somebody_else_is_not_waited_for() {
        let path =
            std::env::temp_dir().join(format!("meshd-hosts-lock-{:016x}", rand::random::<u64>()));
        std::fs::write(&path, USER).unwrap();
        let theirs = File::open(&path).unwrap();
        theirs.lock().unwrap();
        let name = names(&[("10.77.0.2", "studio")]);
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let n = name.clone();
        std::thread::spawn(move || tx.send(update(&p, "mesh0", &n)));
        let got = rx.recv_timeout(Duration::from_secs(10)).expect("waited");
        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(theirs);
        update(&path, "mesh0", &name).unwrap();
        let now = std::fs::read_to_string(&path).unwrap();
        assert!(now.contains("studio.mesh"), "{now}");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_block_is_added_replaced_and_removed() {
        let with = text(USER, TWO);
        assert!(with.starts_with(USER), "{with}");
        assert!(with.contains("10.77.0.2\tstudio.mesh\n10.77.0.3\tnas.mesh\n# meshd mesh0 end\n"));
        assert_eq!(text(&with, TWO), with, "stable");
        let one = text(&with, &TWO[..1]);
        assert!(!one.contains("nas.mesh") && one.contains("studio.mesh"));
        assert_eq!(text(&with, &[]), USER, "byte for byte");
        assert_eq!(text(USER, &[]), USER);
    }

    #[test]
    fn lines_after_the_block_and_without_a_line_end_stay() {
        let mut old = text(USER, TWO);
        old.push_str("198.51.100.9 added-later\r\n203.0.113.4 no-newline");
        let new = text(&old, &TWO[..1]);
        // a block that changes goes to the end
        assert!(new.starts_with(&format!(
            "{USER}198.51.100.9 added-later\r\n203.0.113.4 no-newline\n# meshd mesh0 begin"
        )));
        assert_eq!(
            text(&old, &[]),
            format!("{USER}198.51.100.9 added-later\r\n203.0.113.4 no-newline")
        );
        let new = text("127.0.0.1 localhost", &TWO[..1]);
        assert!(
            new.starts_with("127.0.0.1 localhost\n# meshd mesh0 begin"),
            "{new}"
        );
    }

    #[test]
    fn the_users_own_names_win() {
        let old = "192.0.2.1 x STUDIO.mesh\n# 192.0.2.2 nas.mesh\n";
        let (new, left_out) = rewrite(old.as_bytes(), "mesh0", &names(TWO));
        let new = String::from_utf8(new).unwrap();
        assert_eq!(left_out, ["studio.mesh"]);
        assert!(!new.contains("10.77.0.2") && new.contains("10.77.0.3\tnas.mesh"));
    }

    #[test]
    fn another_instances_block_and_broken_markers_are_left() {
        let other = "# meshd mesh1 begin\n10.9.0.1\tz.mesh\n# meshd mesh1 end\n";
        let both = text(other, TWO);
        assert!(both.starts_with(other));
        assert_eq!(text(&both, &[]), other);
        // the end marker was deleted by hand: the user's line below stays
        let broken = "# meshd mesh0 begin\n10.77.0.9\told.mesh\n192.0.2.1 mine\n";
        assert_eq!(text(broken, &[]), "192.0.2.1 mine\n");
        assert_eq!(text("# meshd mesh0 end\na\n", &[]), "a\n");
    }

    /// A file that grows to `room` bytes at most, and of which `writes` more
    /// bytes can be written before the power goes.
    struct Full {
        data: io::Cursor<Vec<u8>>,
        room: usize,
        writes: usize,
    }

    impl Full {
        fn new(data: &[u8], room: usize, writes: usize) -> Full {
            Full {
                data: io::Cursor::new(data.to_vec()),
                room,
                writes,
            }
        }
    }

    impl Write for Full {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let free = self.room.saturating_sub(self.data.position() as usize);
            let n = buf.len().min(free).min(self.writes);
            if n == 0 {
                return Err(io::ErrorKind::StorageFull.into());
            }
            self.writes -= n;
            self.data.write(&buf[..n])
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Seek for Full {
        fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
            self.data.seek(to)
        }
    }

    impl Disk for Full {
        fn cut(&mut self, len: u64) -> io::Result<()> {
            if self.writes == 0 {
                return Err(io::ErrorKind::Other.into());
            }
            self.data.get_mut().truncate(len as usize);
            Ok(())
        }

        fn sync(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Where lines of the user move, everything written is synced before the
    /// file is cut: a power loss may keep the cut and not the writes.
    #[test]
    fn moved_lines_are_on_disk_before_the_cut() {
        struct Order(io::Cursor<Vec<u8>>, bool);
        impl Write for Order {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.1 = true;
                self.0.write(buf)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        impl Seek for Order {
            fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
                self.0.seek(to)
            }
        }
        impl Disk for Order {
            fn cut(&mut self, len: u64) -> io::Result<()> {
                assert!(!self.1, "cut with writes not synced");
                self.0.get_mut().truncate(len as usize);
                Ok(())
            }
            fn sync(&mut self) -> io::Result<()> {
                self.1 = false;
                Ok(())
            }
        }
        let mut moved = 0;
        for (old, new, _) in cases() {
            let users = rewrite(&old, "mesh0", &[]).0.len();
            if old.iter().zip(&new).take_while(|(a, b)| a == b).count() < users {
                moved += 1;
                let mut f = Order(io::Cursor::new(old.clone()), false);
                put(&mut f, &old, &new, users).unwrap();
            }
        }
        assert!(moved > 0);
    }

    /// Lines of the user before and after a block, some of those after longer
    /// than the block is, and what the names change to.
    fn cases() -> Vec<(Vec<u8>, Vec<u8>, Vec<String>)> {
        let after = format!(
            "198.51.100.9 {}\n198.51.100.10 nas\n",
            "long-name.example ".repeat(20)
        );
        let users: Vec<String> = format!("{USER}{after}")
            .lines()
            .map(str::to_owned)
            .collect();
        let with = |list| text(USER, list) + &after;
        [
            (USER.to_owned() + &after, TWO),
            (with(TWO), &TWO[..1]),
            (with(&TWO[..1]), TWO),
            (with(TWO), &[]),
        ]
        .into_iter()
        .map(|(old, list)| {
            let new = text(&old, list);
            (old.into_bytes(), new.into_bytes(), users.clone())
        })
        .collect()
    }

    fn assert_kept(file: &[u8], users: &[String], what: &str) {
        let file = String::from_utf8_lossy(file);
        for l in users {
            assert!(file.lines().any(|x| x == l), "{what}: {l:?} gone:\n{file}");
        }
    }

    #[test]
    fn a_full_disk_costs_no_line_of_the_user() {
        for (old, new, users) in cases() {
            let mine = rewrite(&old, "mesh0", &[]).0.len();
            // no room to grow, then ever more
            let ample = old.len() + 2 * new.len() + 1;
            for room in old.len()..=ample {
                let mut f = Full::new(&old, room, usize::MAX);
                let done = put(&mut f, &old, &new, mine).is_ok();
                let got = f.data.into_inner();
                assert_kept(&got, &users, "full disk");
                assert!(done || room < ample, "room {room}");
                if done {
                    assert_eq!(got, new);
                }
            }
        }
    }

    #[test]
    fn a_write_cut_off_at_any_byte_costs_no_line_of_the_user() {
        for (old, new, users) in cases() {
            let mine = rewrite(&old, "mesh0", &[]).0.len();
            for writes in 0.. {
                let mut f = Full::new(&old, usize::MAX, writes);
                let done = put(&mut f, &old, &new, mine).is_ok();
                // what the next look finds, and what it makes of it
                let cut = f.data.into_inner();
                let next = rewrite(&cut, "mesh0", &names(TWO)).0;
                assert_kept(&next, &users, &format!("cut after {writes}"));
                if done {
                    break;
                }
            }
        }
    }

    #[test]
    fn the_file_is_updated_in_place_and_nothing_is_left_beside_it() {
        let dir = std::env::temp_dir().join(format!("meshd-hosts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hosts");
        std::fs::write(&path, USER).unwrap();
        #[cfg(unix)]
        let inode = {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(&path).unwrap().ino()
        };
        update(&path, "mesh0", &names(TWO)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text(USER, TWO));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        }
        // the user edits the file before the next start: the edit stays
        let edited = std::fs::read_to_string(&path)
            .unwrap()
            .replace("printer", "new-printer");
        std::fs::write(&path, &edited).unwrap();
        update(&path, "mesh0", &[]).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            USER.replace("printer", "new-printer")
        );
        // two with their own hosts files (network namespaces) do not meet
        let other = dir.join("other");
        std::fs::create_dir_all(&other).unwrap();
        let second = other.join("hosts");
        std::fs::write(&second, "192.0.2.1 second\n").unwrap();
        update(&second, "mesh0", &names(TWO)).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
        assert_eq!(std::fs::read_dir(&other).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
