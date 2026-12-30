//! Crate-wide error type.

use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

/// The exit status for [`Error::NoDevice`] and [`Error::DirFormat`]
/// (`EX_CONFIG` of `sysexits.h`).
pub const EXIT_NO_DEVICE: u8 = 78;

#[derive(Debug)]
pub enum Error {
    /// Malformed or out-of-range input (decoding, validation, bad arguments).
    Invalid(String),
    /// Signature did not verify.
    BadSignature,
    /// Certificate is not yet valid.
    NotYetValid,
    /// Certificate has expired.
    Expired,
    /// Certificate serial is on the revocation list.
    Revoked,
    /// Certificate public key differs from the Noise static key.
    KeyMismatch,
    /// Replayed or too-old packet counter.
    Replay,
    /// Cryptographic failure (handshake, decryption, key handling).
    Crypto(String),
    /// Operation not valid in the current on-disk or protocol state.
    State(String),
    /// This machine cannot create a mesh interface at all, and trying again
    /// will not change that (`meshd` exits with [`EXIT_NO_DEVICE`], which
    /// the service file does not restart).
    NoDevice(String),
    /// The `format` file of a lighthouse directory says that this program
    /// must not use it (`meshd` exits with [`EXIT_NO_DEVICE`], so that the
    /// service is not started again and again).
    DirFormat(String),
    Io(std::io::Error),
}

impl Error {
    pub fn invalid(msg: impl Into<String>) -> Self {
        Error::Invalid(msg.into())
    }
    pub fn state(msg: impl Into<String>) -> Self {
        Error::State(msg.into())
    }
    pub fn crypto(msg: impl fmt::Display) -> Self {
        Error::Crypto(msg.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(m) => write!(f, "invalid input: {m}"),
            Error::BadSignature => write!(f, "signature verification failed"),
            Error::NotYetValid => write!(f, "certificate is not yet valid"),
            Error::Expired => write!(f, "certificate has expired"),
            Error::Revoked => write!(f, "certificate has been revoked"),
            Error::KeyMismatch => write!(f, "certificate key does not match the session key"),
            Error::Replay => write!(f, "replayed or stale packet"),
            Error::Crypto(m) => write!(f, "crypto error: {m}"),
            Error::State(m) | Error::NoDevice(m) | Error::DirFormat(m) => write!(f, "{m}"),
            Error::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
