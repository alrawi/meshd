//! `NAME.mesh` for the computers of the mesh: a block in `/etc/hosts` between
//! two marker lines that carry the interface name, so that two meshd on one
//! host keep one each. The lines outside it are not changed.
//!
//! The file is written in place (in a container it can be a bind mount, which
//! a rename cannot replace): only from the first byte that differs, without
//! emptying it first, and with a copy of the old content beside it until the
//! new one is on disk.

use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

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
    f.next().is_some_and(|a| a.parse::<Ipv4Addr>().is_ok())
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
pub fn rewrite(old: &[u8], tag: &str, names: &[(Ipv4Addr, String)]) -> (Vec<u8>, Vec<String>) {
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
            left_out.push(full);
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
    // where it was, else at the end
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

fn copy_path(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".meshd-copy");
    PathBuf::from(p)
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

fn put(f: &mut File, old: &[u8], new: &[u8]) -> io::Result<()> {
    let same = old.iter().zip(new).take_while(|(a, b)| a == b).count();
    f.seek(SeekFrom::Start(same as u64))?;
    f.write_all(&new[same..])?;
    f.set_len(new.len() as u64)?;
    f.sync_all()
}

/// Bring the block of `tag` in the file at `path` up to date. Returns the
/// names left out (see [`rewrite`]). Nothing is written if nothing changes.
pub fn update(path: &Path, tag: &str, names: &[(Ipv4Addr, String)]) -> io::Result<Vec<String>> {
    let mut f = OpenOptions::new().read(true).open(path)?;
    let copy = copy_path(path);
    let old = read_all(&mut f)?;
    let (new, left_out) = rewrite(&old, tag, names);
    if new == old && !copy.exists() {
        return Ok(left_out);
    }
    let mut f = OpenOptions::new().read(true).write(true).open(path)?;
    // another meshd on this host writes the same file
    f.lock()?;
    let mut old = read_all(&mut f)?;
    // A copy left behind: a write was cut off. If lines of the copy are
    // gone, it is put back.
    if let Ok(mut kept) = File::open(&copy) {
        let kept = read_all(&mut kept)?;
        let have: HashSet<&[u8]> = outside(&old, tag).0.into_iter().collect();
        if outside(&kept, tag).0.iter().any(|l| !have.contains(l)) {
            put(&mut f, &old, &kept)?;
            old = kept;
        }
        std::fs::remove_file(&copy)?;
    }
    let (new, left_out) = rewrite(&old, tag, names);
    if new != old {
        let mut c = File::create(&copy)?;
        c.write_all(&old)?;
        c.sync_all()?;
        if let Some(dir) = copy.parent() {
            File::open(dir)?.sync_all()?;
        }
        put(&mut f, &old, &new)?;
        std::fs::remove_file(&copy)?;
    }
    Ok(left_out)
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

    pub fn keep(&mut self, names: &[(Ipv4Addr, String)]) {
        if self.on {
            self.write(names);
        }
    }

    fn write(&mut self, names: &[(Ipv4Addr, String)]) {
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

    fn names(list: &[(&str, &str)]) -> Vec<(Ipv4Addr, String)> {
        list.iter()
            .map(|(ip, n)| (ip.parse().unwrap(), (*n).to_owned()))
            .collect()
    }

    fn text(old: &str, list: &[(&str, &str)]) -> String {
        String::from_utf8(rewrite(old.as_bytes(), "mesh0", &names(list)).0).unwrap()
    }

    const TWO: &[(&str, &str)] = &[("10.77.0.2", "studio"), ("10.77.0.3", "nas")];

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
        assert!(new.starts_with(USER));
        assert!(new.ends_with("end\n198.51.100.9 added-later\r\n203.0.113.4 no-newline"));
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

    #[test]
    fn the_file_is_updated_in_place_and_a_cut_off_write_is_undone() {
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
        let with = std::fs::read_to_string(&path).unwrap();
        assert_eq!(with, text(USER, TWO));
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
        }
        assert!(!copy_path(&path).exists());
        // cut off while writing: the copy is there, the file is half
        std::fs::write(copy_path(&path), &with).unwrap();
        std::fs::write(&path, &USER[..30]).unwrap();
        update(&path, "mesh0", &names(TWO)).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), with);
        assert!(!copy_path(&path).exists());
        // a copy left after a complete write changes nothing
        std::fs::write(copy_path(&path), USER).unwrap();
        update(&path, "mesh0", &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), USER);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
