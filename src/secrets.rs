//! The mesh secret and its rotation: epochs, the grace window and the file
//! that holds them.
//!
//! A mesh has a **current** secret and, for a while after a rotation, one
//! **previous** secret that is still accepted (never preferred for sending).
//! Each secret generation has an **epoch** number, 1 for the secret
//! `lighthouse init` made, one more for every rotation. The epoch is never on
//! the wire in the clear (it would be a fingerprint): receivers try the
//! current key and then the previous one, and the epoch travels only inside
//! authenticated sessions (REGISTER, SECRET) and in the join string. See
//! DESIGN.md, "Secret rotation".
//!
//! [`SecretSet`] is the pure state (no clock of its own: every method that
//! depends on time takes `now`, Unix seconds, so the receiver's own clock
//! decides). The functions at the end read and write it:
//!
//! ```text
//! <dir>/secrets/mesh.secrets   TOML, mode 0600 (the directory 0700): epoch,
//!                              current, previous, previous_not_after
//! <dir>/mesh.secrets           legacy (an unreleased build): same format, top level
//! <dir>/mesh.secret            legacy (meshd 0.2): one base64 line = epoch 1
//! ```
//!
//! The file lives in its own directory so that the lighthouse's service unit
//! can make exactly that directory writable for the daemon (it rewrites the
//! file when a previous secret expires) without making the whole state
//! directory writable: the daemon must not be able to touch the revocation
//! list, the certificates or `ca.pub`. Replacing a file by rename needs the
//! directory, and a file-level bind mount cannot be renamed over.
//!
//! [`load`] reads only the new location, which is all the confined daemon
//! may do. The command-line tools, which run unconfined, use [`load_any`]
//! and [`migrate`]: the legacy files are read, moved to the new location and
//! removed there, never by the daemon.
//!
//! Keys are wiped when a set is dropped (best effort: copies that were made
//! on the way, in the obfuscation layer's key schedule or the stack, are
//! overwritten when they are dropped, but a process cannot promise more).

use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::cert::format_time;
use crate::error::{Error, Result};
use crate::fsutil::{atomic_write, MODE_PRIVATE};

/// The file that holds the epochs.
pub const FILE: &str = "mesh.secrets";
/// The directory of that file, below the state directory.
pub const DIR: &str = "secrets";
/// The file of meshd 0.2: one base64 secret, epoch 1.
pub const LEGACY_FILE: &str = "mesh.secret";
/// `rotate-secret` keeps the old secret this long unless told otherwise.
pub const DEFAULT_GRACE_SECS: u64 = 7 * 86_400;
/// The longest grace `rotate-secret` accepts, and the furthest a node will
/// let a lighthouse push `previous_not_after` into the future: a secret
/// that is meant to be retired must not be kept for ever.
pub const MAX_GRACE_SECS: u64 = 90 * 86_400;
/// The most epochs an offline `meshd rekey` will move a node up. Rotations
/// are rare events; a bigger jump is a typo or an attack on a string that
/// nothing can authenticate offline.
pub const MAX_OFFLINE_EPOCH_JUMP: u32 = 16;

/// The previous secret and the Unix time it stops being accepted.
struct Previous {
    secret: [u8; 32],
    not_after: u64,
}

impl Clone for Previous {
    fn clone(&self) -> Self {
        Previous {
            secret: self.secret,
            not_after: self.not_after,
        }
    }
}

impl Drop for Previous {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

/// The secrets of a mesh as one machine knows them. Invariants (kept by
/// every constructor): `epoch >= 1`; a previous secret exists only from
/// epoch 2 on; neither secret is all zero; they differ.
pub struct SecretSet {
    epoch: u32,
    current: [u8; 32],
    previous: Option<Previous>,
}

impl Clone for SecretSet {
    fn clone(&self) -> Self {
        SecretSet {
            epoch: self.epoch,
            current: self.current,
            previous: self.previous.clone(),
        }
    }
}

impl From<[u8; 32]> for SecretSet {
    /// A mesh at epoch 1 with this secret.
    fn from(secret: [u8; 32]) -> SecretSet {
        SecretSet::initial(secret)
    }
}

impl Drop for SecretSet {
    fn drop(&mut self) {
        self.current.zeroize();
        // `Previous` wipes itself
    }
}

impl PartialEq for SecretSet {
    fn eq(&self, o: &Self) -> bool {
        use subtle::ConstantTimeEq;
        self.epoch == o.epoch
            && bool::from(self.current.ct_eq(&o.current))
            && match (&self.previous, &o.previous) {
                (None, None) => true,
                (Some(a), Some(b)) => {
                    a.not_after == b.not_after && bool::from(a.secret.ct_eq(&b.secret))
                }
                _ => false,
            }
    }
}

impl Eq for SecretSet {}

impl std::fmt::Debug for SecretSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretSet")
            .field("epoch", &self.epoch)
            .field("current", &"<redacted>")
            .field(
                "previous_not_after",
                &self.previous.as_ref().map(|p| p.not_after),
            )
            .finish()
    }
}

fn is_zero(s: &[u8; 32]) -> bool {
    s.iter().all(|b| *b == 0)
}

/// A fresh random secret.
pub fn generate() -> [u8; 32] {
    let mut s = [0u8; 32];
    rand::RngCore::fill_bytes(&mut OsRng, &mut s);
    s
}

impl SecretSet {
    /// The secret of a new mesh, or of a legacy `mesh.secret`: epoch 1.
    pub fn initial(secret: [u8; 32]) -> SecretSet {
        SecretSet {
            epoch: 1,
            current: secret,
            previous: None,
        }
    }

    /// A set from its parts, checking the invariants.
    pub fn from_parts(
        epoch: u32,
        current: [u8; 32],
        previous: Option<([u8; 32], u64)>,
    ) -> Result<SecretSet> {
        if epoch == 0 {
            return Err(Error::invalid("the mesh secret epoch starts at 1"));
        }
        if is_zero(&current) {
            return Err(Error::invalid("the mesh secret is all zero"));
        }
        if let Some((p, _)) = &previous {
            if epoch < 2 {
                return Err(Error::invalid(
                    "epoch 1 cannot have a previous secret (there was none before it)",
                ));
            }
            if is_zero(p) || *p == current {
                return Err(Error::invalid(
                    "the previous mesh secret is zero or the same as the current one",
                ));
            }
        }
        Ok(SecretSet {
            epoch,
            current,
            previous: previous.map(|(secret, not_after)| Previous { secret, not_after }),
        })
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn current(&self) -> &[u8; 32] {
        &self.current
    }

    /// The previous secret and when it stops being accepted, whether or not
    /// that time has passed (see [`SecretSet::live_previous`]).
    pub fn previous(&self) -> Option<(&[u8; 32], u64)> {
        self.previous.as_ref().map(|p| (&p.secret, p.not_after))
    }

    /// When the previous secret stops being accepted, if there is one.
    pub fn previous_not_after(&self) -> Option<u64> {
        self.previous.as_ref().map(|p| p.not_after)
    }

    /// The previous secret if it is still accepted at `now`: strictly before
    /// its `not_after`.
    pub fn live_previous(&self, now: u64) -> Option<(&[u8; 32], u64)> {
        self.previous().filter(|(_, until)| now < *until)
    }

    /// Forget the previous secret if its time has come. True if it did.
    pub fn expire(&mut self, now: u64) -> bool {
        if self.previous.as_ref().is_some_and(|p| now >= p.not_after) {
            self.previous = None; // wipes on drop
            return true;
        }
        false
    }

    /// This set without a previous secret that has expired by `now`.
    pub fn expired(mut self, now: u64) -> SecretSet {
        self.expire(now);
        self
    }

    /// The set after a rotation to `new`: `new` becomes current at the next
    /// epoch, and the old current stays acceptable for `grace_secs` (none for
    /// 0). Refuses while a previous secret is still in grace unless `force`,
    /// which drops it: nodes that never got to the intermediate secret are
    /// then cut off (and must be rekeyed by hand).
    pub fn rotate(
        &self,
        new: [u8; 32],
        grace_secs: u64,
        now: u64,
        force: bool,
    ) -> Result<SecretSet> {
        if grace_secs > MAX_GRACE_SECS {
            return Err(Error::invalid(format!(
                "the grace period is longer than {} days; a retired secret must not be kept \
                 that long",
                MAX_GRACE_SECS / 86_400
            )));
        }
        let mut base = self.clone();
        base.expire(now);
        if let Some(until) = base.previous_not_after() {
            if !force {
                return Err(Error::state(format!(
                    "the previous mesh secret (epoch {}) is still accepted until {} ({} from \
                     now): rotating again would cut off every node that has not updated yet. \
                     Wait for it to expire, or pass --force to drop it now",
                    base.epoch - 1,
                    format_time(until),
                    describe_secs(until.saturating_sub(now))
                )));
            }
        }
        if is_zero(&new) || new == base.current {
            return Err(Error::invalid("the new mesh secret is not usable"));
        }
        let epoch = base
            .epoch
            .checked_add(1)
            .ok_or_else(|| Error::state("the mesh secret epoch cannot go any higher"))?;
        let previous = (grace_secs > 0).then(|| Previous {
            secret: base.current,
            not_after: now.saturating_add(grace_secs),
        });
        Ok(SecretSet {
            epoch,
            current: new,
            previous,
        })
    }

    /// What a node does with a SECRET message from its lighthouse (the
    /// caller has checked that it came on the lighthouse session): `None`
    /// unless `epoch` is strictly above ours, so nothing replayed, rolled
    /// back or sent twice changes anything. The former current secret stays
    /// as the previous one only if the new epoch directly follows ours
    /// (otherwise it is not the secret the lighthouse calls previous) and
    /// `previous_not_after` is in the future; the time is capped at
    /// [`MAX_GRACE_SECS`] from now, on our own clock.
    pub fn adopt(
        &self,
        epoch: u32,
        current: [u8; 32],
        previous_not_after: u64,
        now: u64,
    ) -> Option<SecretSet> {
        if epoch <= self.epoch || is_zero(&current) {
            return None;
        }
        if current == self.current || self.previous().is_some_and(|(p, _)| *p == current) {
            return None;
        }
        let until = previous_not_after.min(now.saturating_add(MAX_GRACE_SECS));
        let previous = (epoch == self.epoch.checked_add(1)? && until > now).then(|| Previous {
            secret: self.current,
            not_after: until,
        });
        Some(SecretSet {
            epoch,
            current,
            previous,
        })
    }

    /// The set `meshd rekey` installs from what the lighthouse itself
    /// answered (a SECRET on a session whose certificate was verified
    /// against the CA): its epoch and secret replace ours **whatever our
    /// epoch is** (the lighthouse is the authority, also when we claimed a
    /// higher one). `held` is the secret the session was set up under, the
    /// join string's: if it is not the lighthouse's current one and the
    /// lighthouse says its previous secret is still accepted
    /// (`previous_not_after` in the future, capped at [`MAX_GRACE_SECS`]),
    /// it is kept as the previous secret, so that peers that have not
    /// switched yet can still be heard. `None` for something unusable.
    pub fn from_lighthouse(
        epoch: u32,
        current: [u8; 32],
        previous_not_after: u64,
        held: &[u8; 32],
        now: u64,
    ) -> Option<SecretSet> {
        let until = previous_not_after.min(now.saturating_add(MAX_GRACE_SECS));
        let previous = (epoch >= 2 && until > now && *held != current).then_some((*held, until));
        SecretSet::from_parts(epoch, current, previous).ok()
    }

    /// The set after installing the secret of a join string **without
    /// asking the lighthouse** (`meshd rekey --offline`): the joined epoch
    /// must be above ours, by at most [`MAX_OFFLINE_EPOCH_JUMP`] (a string
    /// is not authenticated: a wild epoch could only lock this machine out),
    /// and there is no previous secret (a node that needs this was offline
    /// for the whole grace).
    pub fn rekeyed(&self, epoch: u32, secret: [u8; 32]) -> Result<SecretSet> {
        if epoch <= self.epoch {
            return Err(Error::state(format!(
                "this machine already has mesh secret epoch {}, and the join string is for \
                 epoch {epoch}: nothing to install",
                self.epoch
            )));
        }
        if epoch - self.epoch > MAX_OFFLINE_EPOCH_JUMP {
            return Err(Error::state(format!(
                "the join string is for mesh secret epoch {epoch}, {} epochs above this \
                 machine's {}: more than an offline `rekey` accepts ({MAX_OFFLINE_EPOCH_JUMP}). \
                 Nothing can verify a join string without the lighthouse, and a wrong epoch \
                 would lock this machine out. Run `meshd rekey` without --offline once the \
                 lighthouse can be reached",
                epoch - self.epoch,
                self.epoch
            )));
        }
        SecretSet::from_parts(epoch, secret, None)
    }

    // ----- file form -----

    /// The TOML text of the file. Contains the secrets: the caller wipes it
    /// (the intermediate copies made here are wiped before it returns).
    pub fn to_toml(&self) -> String {
        let form = FileForm {
            epoch: self.epoch,
            current: STANDARD.encode(self.current),
            previous: self.previous.as_ref().map(|p| STANDARD.encode(p.secret)),
            previous_not_after: self.previous.as_ref().map(|p| p.not_after),
        };
        // a flat struct of integers and strings cannot fail to serialise
        let mut body = toml::to_string(&form).unwrap_or_default();
        let text = format!(
            "# meshd mesh secrets. SECRET: whoever reads this can fingerprint the mesh's \
             traffic.\n# Written by meshd; edit with `meshd lighthouse rotate-secret` / \
             `meshd rekey`.\n{body}"
        );
        body.zeroize();
        text // `form` wipes its strings when it goes
    }

    /// Parse the TOML form. The error never repeats the file's text. The
    /// caller wipes `text`; the copies made here are wiped.
    pub fn from_toml(text: &str) -> Result<SecretSet> {
        let form: FileForm = toml::from_str(text).map_err(|e| {
            let why = e.message();
            let newer = crate::config::newer_hint(why);
            Error::state(format!("not a valid mesh secrets file: {why}{newer}"))
        })?;
        let current = decode32(&form.current, "current")?;
        let previous = match (form.previous.as_deref(), form.previous_not_after) {
            (None, None) => None,
            (Some(p), Some(until)) => Some((decode32(p, "previous")?, until)),
            _ => {
                return Err(Error::state(
                    "previous and previous_not_after must be given together",
                ))
            }
        };
        SecretSet::from_parts(form.epoch, current, previous)
            .map_err(|e| Error::state(format!("not a valid mesh secrets file: {e}")))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileForm {
    epoch: u32,
    current: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_not_after: Option<u64>,
}

impl Drop for FileForm {
    fn drop(&mut self) {
        self.current.zeroize();
        if let Some(p) = &mut self.previous {
            p.zeroize();
        }
    }
}

fn decode32(text: &str, what: &str) -> Result<[u8; 32]> {
    let mut raw = STANDARD
        .decode(text.trim())
        .map_err(|_| Error::state(format!("{what} is not valid base64")))?;
    let out: std::result::Result<[u8; 32], _> = raw.as_slice().try_into();
    raw.zeroize();
    out.map_err(|_| Error::state(format!("{what} has the wrong length")))
}

/// "3 days 4 hours" and the like, for messages.
pub fn describe_secs(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    let unit = |n: u64, s: &str| format!("{n} {s}{}", if n == 1 { "" } else { "s" });
    if d > 0 {
        format!("{} {}", unit(d, "day"), unit(h, "hour"))
    } else if h > 0 {
        format!("{} {}", unit(h, "hour"), unit(m, "minute"))
    } else if m > 0 {
        format!("{} {}", unit(m, "minute"), unit(secs % 60, "second"))
    } else {
        unit(secs, "second")
    }
}

/// `--grace`: `0`, or one or more `<number><unit>` with unit `s`, `m`, `h`
/// or `d` (`7d`, `36h`, `1d12h`). Capped at [`MAX_GRACE_SECS`].
pub fn parse_grace(s: &str) -> std::result::Result<u64, String> {
    let s = s.trim();
    if s == "0" {
        return Ok(0);
    }
    let bad =
        || format!("{s:?} is not a duration: use 0, or a number and a unit, e.g. 12h, 7d, 1d12h");
    if s.is_empty() {
        return Err(bad());
    }
    let mut total: u64 = 0;
    let mut digits = String::new();
    let mut seen_unit = false;
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            seen_unit = false;
            continue;
        }
        let mult = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return Err(bad()),
        };
        if digits.is_empty() {
            return Err(bad());
        }
        let n: u64 = digits.parse().map_err(|_| bad())?;
        total = n
            .checked_mul(mult)
            .and_then(|v| total.checked_add(v))
            .ok_or_else(bad)?;
        digits.clear();
        seen_unit = true;
    }
    if !digits.is_empty() || !seen_unit {
        return Err(bad());
    }
    if total > MAX_GRACE_SECS {
        return Err(format!(
            "{s} is longer than the {} days allowed",
            MAX_GRACE_SECS / 86_400
        ));
    }
    Ok(total)
}

// ---------- files ----------

/// The directory that holds the secrets file.
pub fn dir_path(dir: &Path) -> PathBuf {
    dir.join(DIR)
}

/// The secrets file: `<dir>/secrets/mesh.secrets`.
pub fn path(dir: &Path) -> PathBuf {
    dir_path(dir).join(FILE)
}

/// The top-level `<dir>/mesh.secrets` of an earlier, unreleased build.
pub fn legacy_toml_path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// The bare `<dir>/mesh.secret` of meshd 0.2.
pub fn legacy_path(dir: &Path) -> PathBuf {
    dir.join(LEGACY_FILE)
}

fn io_ctx(path: &Path, e: std::io::Error) -> Error {
    Error::Io(std::io::Error::new(
        e.kind(),
        format!("{}: {e}", path.display()),
    ))
}

/// Far more than a key or the mesh secrets take.
const PRIVATE_FILE_MAX: u64 = 64 * 1024;

/// Read a file that holds secrets, refusing it if group or others have any
/// access. The mode is taken from the opened file, so it cannot change
/// between the check and the read. The returned text holds a secret: the
/// caller wipes it.
pub(crate) fn read_private_text(path: &Path) -> Result<String> {
    // (the daemon can write where the secrets are: a pipe there must not
    // hold up root's commands. A link is followed: an owner may have made one.)
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_ctx(path, e))?;
    let meta = f.metadata().map_err(|e| io_ctx(path, e))?;
    if !meta.is_file() {
        return Err(Error::state(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::state(format!(
            "{} has mode {mode:04o}, but it holds a private key and must not be \
             accessible to group or others (try: chmod 600 {})",
            path.display(),
            path.display()
        )));
    }
    if meta.len() > PRIVATE_FILE_MAX {
        return Err(Error::state(format!("{} is too large", path.display())));
    }
    // (in one piece: nothing is left behind unerased)
    let mut s = String::with_capacity(meta.len() as usize + 1);
    if let Err(e) = f.take(PRIVATE_FILE_MAX).read_to_string(&mut s) {
        s.zeroize();
        return Err(io_ctx(path, e));
    }
    Ok(s)
}

fn is_present(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Is there a mesh secret in `dir` (any of the three places)?
pub fn exists(dir: &Path) -> bool {
    is_present(&path(dir)) || is_present(&legacy_toml_path(dir)) || is_present(&legacy_path(dir))
}

fn parse_file(p: &Path) -> Result<SecretSet> {
    let mut text = read_private_text(p)?;
    let res = SecretSet::from_toml(&text);
    text.zeroize();
    res.map_err(|e| match e {
        Error::State(m) => Error::State(format!("{}: {m}", p.display())),
        other => other,
    })
}

/// Read the secrets from `secrets/mesh.secrets` and nowhere else: the only
/// read the lighthouse daemon does (confined, it cannot move anything, and
/// it is not to trust what it can no longer write). A previous secret whose
/// time has passed is returned as it is stored; the caller applies
/// [`SecretSet::expire`] with its own clock. A mesh that still has its
/// secret in a legacy place gets an error that says how to move it.
pub fn load(dir: &Path) -> Result<SecretSet> {
    let p = path(dir);
    match parse_file(&p) {
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            if is_present(&legacy_toml_path(dir)) || is_present(&legacy_path(dir)) {
                Err(Error::state(format!(
                    "the mesh secret is still in its old place in {} and has not been moved to \
                     {}: run `meshd lighthouse migrate --dir {}` (as root; any `rotate-secret`, \
                     `join-string` or `revoke` does it too, and so does `meshd up` on a node)",
                    dir.display(),
                    p.display(),
                    dir.display()
                )))
            } else {
                Err(Error::Io(e))
            }
        }
        other => other,
    }
}

/// [`load`] for the command-line tools: when `secrets/mesh.secrets` is
/// absent, the legacy top-level `mesh.secrets` and then the bare
/// `mesh.secret` are read (as epoch 1). When several exist the highest epoch
/// wins and the new place wins a tie. Writes nothing: see [`migrate`].
pub fn load_any(dir: &Path) -> Result<SecretSet> {
    let mut best: Option<SecretSet> = None;
    let mut first_err: Option<Error> = None;
    let mut consider = |r: Result<SecretSet>| match r {
        Ok(set) => {
            if best.as_ref().is_none_or(|b| set.epoch() > b.epoch()) {
                best = Some(set);
            }
        }
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            first_err.get_or_insert(e);
        }
    };
    consider(parse_file(&path(dir)));
    consider(parse_file(&legacy_toml_path(dir)));
    consider(
        crate::ca::read_private_key32(&legacy_path(dir))
            .and_then(|secret| SecretSet::from_parts(1, secret, None)),
    );
    // a file that cannot be read is an error even if another could be: the
    // one we skip may be the newer
    if let Some(e) = first_err {
        return Err(e);
    }
    best.ok_or_else(|| {
        Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("{}: no mesh secret found", path(dir).display()),
        ))
    })
}

/// Write the secrets to `secrets/mesh.secrets` atomically, mode 0600 from
/// the first byte (the directory is made, mode 0700, if it is not there).
/// Touches no other file: the legacy ones are [`migrate`]'s business, and
/// the confined daemon cannot remove them.
pub fn save(dir: &Path, set: &SecretSet) -> Result<()> {
    let d = dir_path(dir);
    match std::fs::DirBuilder::new().mode(0o700).create(&d) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io_ctx(&d, e)),
    }
    let p = path(dir);
    let mut text = set.to_toml();
    let res = atomic_write(&p, text.as_bytes(), MODE_PRIVATE);
    text.zeroize();
    res.map_err(|e| io_ctx(&p, e))
}

/// Whether there is a secrets file in a legacy place, for [`migrate`].
pub(crate) fn has_legacy(dir: &Path) -> bool {
    [legacy_toml_path(dir), legacy_path(dir)]
        .iter()
        .any(|p| is_present(p))
}

/// Move a legacy secrets file to `secrets/mesh.secrets` and delete it (a
/// retired secret must not stay on disk). Does nothing when there is no
/// legacy file. The caller holds the lock that protects the directory.
/// Returns whether anything was migrated.
pub fn migrate(dir: &Path) -> Result<bool> {
    let legacy = [legacy_toml_path(dir), legacy_path(dir)];
    if !has_legacy(dir) {
        return Ok(false);
    }
    let set = load_any(dir)?;
    save(dir, &set)?;
    for l in &legacy {
        match crate::fsutil::remove_durable(l) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_ctx(l, e)),
        }
    }
    Ok(true)
}

/// Rewrite the file without an expired previous secret, if it has one
/// (the "erase from disk" half of expiry). Returns the set as it now is.
/// The caller holds whatever lock protects the file. Reads and writes only
/// `secrets/mesh.secrets`.
pub fn scrub_expired(dir: &Path, now: u64) -> Result<SecretSet> {
    let mut set = load(dir)?;
    if set.expire(now) {
        save(dir, &set)?;
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u8) -> [u8; 32] {
        [n; 32]
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn rotation_makes_the_old_secret_previous_for_the_grace_and_bumps_the_epoch() {
        let a = SecretSet::initial(s(1));
        assert_eq!((a.epoch(), a.previous()), (1, None));
        let b = a.rotate(s(2), 3600, NOW, false).unwrap();
        assert_eq!(b.epoch(), 2);
        assert_eq!(*b.current(), s(2));
        assert_eq!(b.previous(), Some((&s(1), NOW + 3600)));
        // grace 0: no previous at all
        let z = a.rotate(s(2), 0, NOW, false).unwrap();
        assert_eq!((z.epoch(), z.previous()), (2, None));
        // the old set is untouched
        assert_eq!(a.epoch(), 1);
    }

    #[test]
    fn a_second_rotation_inside_the_grace_needs_force_and_drops_the_older_secret() {
        let b = SecretSet::initial(s(1))
            .rotate(s(2), 3600, NOW, false)
            .unwrap();
        let e = b
            .rotate(s(3), 3600, NOW + 10, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("--force") && e.contains("epoch 1"), "{e}");
        let c = b.rotate(s(3), 3600, NOW + 10, true).unwrap();
        assert_eq!(c.epoch(), 3);
        assert_eq!(c.previous(), Some((&s(2), NOW + 10 + 3600)));
        // secret 1 is gone for good
        assert!(c.previous().is_none_or(|(p, _)| *p != s(1)));
        // once the grace is over, no force is needed
        let d = b.rotate(s(3), 60, NOW + 3600, false).unwrap();
        assert_eq!(d.epoch(), 3);
        assert_eq!(d.previous(), Some((&s(2), NOW + 3600 + 60)));
        // and a grace of 0 leaves no previous even with --force
        let z = b.rotate(s(3), 0, NOW + 1, true).unwrap();
        assert_eq!((z.epoch(), z.previous()), (3, None));
    }

    #[test]
    fn rotation_refuses_unusable_input() {
        let a = SecretSet::initial(s(1));
        assert!(a.rotate([0; 32], 10, NOW, false).is_err());
        assert!(a.rotate(s(1), 10, NOW, false).is_err(), "same secret");
        assert!(a.rotate(s(2), MAX_GRACE_SECS + 1, NOW, false).is_err());
        assert!(a.rotate(s(2), MAX_GRACE_SECS, NOW, false).is_ok());
        let top = SecretSet::from_parts(u32::MAX, s(9), None).unwrap();
        assert!(top.rotate(s(2), 0, NOW, false).is_err(), "epoch overflow");
    }

    #[test]
    fn the_previous_secret_is_live_strictly_before_its_time_and_expires_after() {
        let mut b = SecretSet::initial(s(1))
            .rotate(s(2), 100, NOW, false)
            .unwrap();
        assert!(b.live_previous(NOW).is_some());
        assert!(b.live_previous(NOW + 99).is_some());
        assert!(
            b.live_previous(NOW + 100).is_none(),
            "not_after itself is out"
        );
        // not expired yet: still stored
        assert!(!b.expire(NOW + 99));
        assert!(b.previous().is_some());
        assert!(b.expire(NOW + 100));
        assert!(b.previous().is_none());
        assert!(!b.expire(NOW + 1000), "nothing left to expire");
        assert_eq!(b.epoch(), 2, "expiry never touches the epoch or current");
        assert_eq!(*b.current(), s(2));
    }

    #[test]
    fn adopt_takes_only_a_strictly_higher_epoch() {
        let a = SecretSet::initial(s(1));
        // the next epoch: the former current is kept as previous
        let b = a.adopt(2, s(2), NOW + 600, NOW).unwrap();
        assert_eq!((b.epoch(), *b.current()), (2, s(2)));
        assert_eq!(b.previous(), Some((&s(1), NOW + 600)));
        // the same epoch, an older one, and the replay of what we have
        assert!(b.adopt(2, s(3), NOW + 600, NOW).is_none(), "same epoch");
        assert!(b.adopt(1, s(3), NOW + 600, NOW).is_none(), "rollback");
        assert!(b.adopt(0, s(3), NOW + 600, NOW).is_none());
        assert!(a.adopt(1, s(2), NOW + 600, NOW).is_none());
        // a higher epoch carrying a secret we already hold is no update
        assert!(b.adopt(3, s(2), NOW + 600, NOW).is_none());
        assert!(b.adopt(3, s(1), NOW + 600, NOW).is_none());
        assert!(b.adopt(3, [0; 32], NOW + 600, NOW).is_none());
        // two epochs ahead: the former current is not the lighthouse's
        // previous secret, so it is not kept
        let c = a.adopt(3, s(3), NOW + 600, NOW).unwrap();
        assert_eq!(c.epoch(), 3);
        assert!(c.previous().is_none());
        // no grace (0), or one that has passed: no previous
        assert!(a.adopt(2, s(2), 0, NOW).unwrap().previous().is_none());
        assert!(a.adopt(2, s(2), NOW, NOW).unwrap().previous().is_none());
        assert!(a.adopt(2, s(2), NOW - 5, NOW).unwrap().previous().is_none());
        // a lighthouse cannot make us keep a secret for ever
        let far = a.adopt(2, s(2), u64::MAX, NOW).unwrap();
        assert_eq!(far.previous(), Some((&s(1), NOW + MAX_GRACE_SECS)));
        // the current secret never goes away through adopt
        assert_eq!(*a.adopt(7, s(9), NOW + 5, NOW).unwrap().current(), s(9));
    }

    #[test]
    fn epochs_only_ever_go_up_across_a_chain_of_updates() {
        let mut set = SecretSet::initial(s(1));
        let mut seen = vec![set.epoch()];
        let msgs: [(u32, u8); 7] = [(2, 2), (2, 2), (1, 1), (4, 4), (3, 3), (4, 5), (5, 5)];
        for (epoch, n) in msgs {
            if let Some(next) = set.adopt(epoch, s(n), NOW + 60, NOW) {
                assert!(next.epoch() > set.epoch());
                set = next;
            }
            seen.push(set.epoch());
        }
        assert!(seen.windows(2).all(|w| w[0] <= w[1]), "{seen:?}");
        assert_eq!(set.epoch(), 5);
    }

    #[test]
    fn rekeyed_takes_only_a_higher_epoch_and_drops_the_previous() {
        let b = SecretSet::initial(s(1))
            .rotate(s(2), 600, NOW, false)
            .unwrap();
        assert!(b.rekeyed(2, s(2)).is_err());
        assert!(b.rekeyed(1, s(1)).is_err());
        let c = b.rekeyed(5, s(5)).unwrap();
        assert_eq!((c.epoch(), *c.current()), (5, s(5)));
        assert!(c.previous().is_none());
        assert!(b.rekeyed(5, [0; 32]).is_err());
    }

    #[test]
    fn the_file_form_round_trips_and_is_strict() {
        for set in [
            SecretSet::initial(s(1)),
            SecretSet::initial(s(1))
                .rotate(s(2), 3600, NOW, false)
                .unwrap(),
            SecretSet::initial(s(1))
                .rotate(s(2), 0, NOW, false)
                .unwrap(),
        ] {
            let text = set.to_toml();
            assert_eq!(SecretSet::from_toml(&text).unwrap(), set, "{text}");
        }
        let good = SecretSet::initial(s(1))
            .rotate(s(2), 3600, NOW, false)
            .unwrap()
            .to_toml();
        // unknown key, missing or extra parts, bad values: all refused
        for bad in [
            format!("{good}extra = 1\n"),
            good.replace("epoch = 2", "epoch = 0"),
            good.replace("epoch = 2", "epoch = -1"),
            good.replace("epoch = 2", "epoch = 4294967296"),
            good.replace(&format!("previous_not_after = {}\n", NOW + 3600), ""),
            "epoch = 1\n".to_owned(),
            "epoch = 1\ncurrent = \"AAAA\"\n".to_owned(),
            "".to_owned(),
            "not toml at all [".to_owned(),
        ] {
            assert!(SecretSet::from_toml(&bad).is_err(), "{bad}");
        }
        // epoch 1 with a previous secret cannot exist
        let one = good.replace("epoch = 2", "epoch = 1");
        assert!(SecretSet::from_toml(&one).is_err());
        // an error never repeats the secret
        let cur = STANDARD.encode(s(2));
        let broken = good.replace("epoch = 2", "epoch = \"two\"");
        let e = SecretSet::from_toml(&broken).unwrap_err().to_string();
        assert!(
            !e.contains(&cur) && !e.contains(&STANDARD.encode(s(1))),
            "{e}"
        );
    }

    #[test]
    fn debug_output_hides_the_secrets() {
        let set = SecretSet::initial(s(7))
            .rotate(s(8), 10, NOW, false)
            .unwrap();
        let d = format!("{set:?}");
        assert!(d.contains("redacted"), "{d}");
        assert!(
            !d.contains(&STANDARD.encode(s(8))) && !d.contains("[8, 8"),
            "{d}"
        );
    }

    #[test]
    fn grace_durations_parse() {
        assert_eq!(parse_grace("0"), Ok(0));
        assert_eq!(parse_grace("7d"), Ok(7 * 86_400));
        assert_eq!(parse_grace("36h"), Ok(36 * 3600));
        assert_eq!(parse_grace("1d12h"), Ok(86_400 + 12 * 3600));
        assert_eq!(parse_grace("90m"), Ok(5400));
        assert_eq!(parse_grace("30s"), Ok(30));
        assert_eq!(parse_grace("90d"), Ok(MAX_GRACE_SECS));
        for bad in [
            "", "d", "7", "7x", "-1d", "1.5h", "7d3", "91d", "0d1", "h7", "7 d",
        ] {
            assert!(parse_grace(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_grace("0s"), Ok(0));
        assert!(parse_grace("99999999999999999999d").is_err());
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-sec-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn save_is_private_and_atomic_and_load_reads_it_back() {
        let d = tmp();
        let set = SecretSet::initial(s(1))
            .rotate(s(2), 3600, NOW, false)
            .unwrap();
        save(&d, &set).unwrap();
        assert_eq!(path(&d), d.join("secrets").join("mesh.secrets"));
        assert_eq!(mode(&path(&d)), 0o600);
        assert_eq!(mode(&dir_path(&d)), 0o700);
        assert_eq!(load(&d).unwrap(), set);
        // nothing at the top level, and no temp files in the directory
        let names = |p: &Path| -> Vec<String> {
            fs::read_dir(p)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(names(&d), vec![DIR.to_owned()]);
        assert_eq!(names(&dir_path(&d)), vec![FILE.to_owned()]);
        fs::remove_dir_all(&d).unwrap();
    }

    fn put_legacy_secret(d: &Path, n: u8) {
        crate::fsutil::atomic_write(&legacy_path(d), &crate::ca::key_text(&s(n)), MODE_PRIVATE)
            .unwrap();
    }

    fn put_legacy_toml(d: &Path, set: &SecretSet) {
        crate::fsutil::atomic_write(&legacy_toml_path(d), set.to_toml().as_bytes(), MODE_PRIVATE)
            .unwrap();
    }

    #[test]
    fn the_daemon_read_ignores_legacy_files_and_says_how_to_move_them() {
        let d = tmp();
        put_legacy_secret(&d, 5);
        put_legacy_toml(&d, &SecretSet::initial(s(6)));
        let e = load(&d).unwrap_err().to_string();
        assert!(e.contains("migrate") && e.contains("secrets"), "{e}");
        assert!(!path(&d).exists(), "load never writes");
        assert!(legacy_path(&d).exists() && legacy_toml_path(&d).exists());
        // no legacy file either: a plain not-found
        let e = load(&tmp()).unwrap_err().to_string();
        assert!(!e.contains("migrate") && e.contains("mesh.secrets"), "{e}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_bare_legacy_mesh_secret_is_epoch_one_and_migrate_moves_it() {
        let d = tmp();
        put_legacy_secret(&d, 5);
        let set = load_any(&d).unwrap();
        assert_eq!((set.epoch(), *set.current()), (1, s(5)));
        assert!(set.previous().is_none());
        assert!(exists(&d));
        assert!(migrate(&d).unwrap());
        assert!(!legacy_path(&d).exists(), "the retired file is removed");
        assert_eq!(load(&d).unwrap(), set);
        assert_eq!(mode(&path(&d)), 0o600);
        assert!(!migrate(&d).unwrap(), "nothing left to migrate");
        // a rotated set is saved in the new place only
        let next = set.rotate(s(6), 60, NOW, false).unwrap();
        save(&d, &next).unwrap();
        assert_eq!(load(&d).unwrap(), next);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_top_level_file_of_the_earlier_build_is_migrated_and_the_highest_epoch_wins() {
        let d = tmp();
        let two = SecretSet::initial(s(1))
            .rotate(s(2), 600, NOW, false)
            .unwrap();
        put_legacy_toml(&d, &two);
        assert_eq!(load_any(&d).unwrap(), two);
        assert!(migrate(&d).unwrap());
        assert!(!legacy_toml_path(&d).exists());
        assert_eq!(load(&d).unwrap(), two);
        // all three at once: the highest epoch is kept, a tie goes to the
        // new place, and every legacy file is gone afterwards
        let three = two.rotate(s(3), 0, NOW, true).unwrap();
        put_legacy_toml(&d, &three);
        put_legacy_secret(&d, 9);
        assert_eq!(load_any(&d).unwrap(), three);
        assert!(migrate(&d).unwrap());
        assert_eq!(load(&d).unwrap(), three);
        assert!(!legacy_toml_path(&d).exists() && !legacy_path(&d).exists());
        put_legacy_secret(&d, 9);
        assert_eq!(
            load_any(&d).unwrap(),
            three,
            "epoch 1 does not beat epoch 3"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn files_open_to_group_or_others_are_refused() {
        let d = tmp();
        save(&d, &SecretSet::initial(s(1))).unwrap();
        for bad in [0o640, 0o604, 0o644, 0o660, 0o666, 0o601] {
            fs::set_permissions(path(&d), fs::Permissions::from_mode(bad)).unwrap();
            let e = load(&d).unwrap_err().to_string();
            assert!(e.contains(FILE) && e.contains("chmod 600"), "{bad:o}: {e}");
            assert!(load_any(&d).is_err());
        }
        fs::set_permissions(path(&d), fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load(&d).is_ok(), "read-only for the owner is fine");
        // the legacy files are held to the same rule, and one that cannot be
        // read is never skipped in favour of another
        fs::remove_file(path(&d)).unwrap();
        crate::fsutil::atomic_write(&legacy_path(&d), &crate::ca::key_text(&s(1)), 0o644).unwrap();
        assert!(load_any(&d).unwrap_err().to_string().contains("chmod 600"));
        assert!(migrate(&d).is_err());
        put_legacy_toml(&d, &SecretSet::initial(s(2)));
        assert!(load_any(&d).is_err(), "the unreadable file is not skipped");
        // a missing file is an I/O error naming the file
        let e = load(&tmp()).unwrap_err().to_string();
        assert!(e.contains(FILE), "{e}");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn scrub_removes_an_expired_previous_secret_from_the_disk() {
        let d = tmp();
        let set = SecretSet::initial(s(1))
            .rotate(s(2), 100, NOW, false)
            .unwrap();
        save(&d, &set).unwrap();
        let old = STANDARD.encode(s(1));
        assert!(fs::read_to_string(path(&d)).unwrap().contains(&old));
        // not yet: untouched
        let kept = scrub_expired(&d, NOW + 99).unwrap();
        assert!(kept.previous().is_some());
        assert!(fs::read_to_string(path(&d)).unwrap().contains(&old));
        // expired: gone from memory and from the file
        let after = scrub_expired(&d, NOW + 100).unwrap();
        assert!(after.previous().is_none());
        assert!(!fs::read_to_string(path(&d)).unwrap().contains(&old));
        assert_eq!(load(&d).unwrap(), after);
        assert_eq!(after.epoch(), 2);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn describe_secs_reads_naturally() {
        assert_eq!(describe_secs(1), "1 second");
        assert_eq!(describe_secs(125), "2 minutes 5 seconds");
        assert_eq!(describe_secs(3 * 3600 + 60), "3 hours 1 minute");
        assert_eq!(describe_secs(86_400 * 2 + 3600), "2 days 1 hour");
    }

    #[test]
    fn generated_secrets_differ() {
        assert_ne!(generate(), generate());
        assert_ne!(generate(), [0; 32]);
    }
}
