//! meshd: a lightweight mesh overlay for personal computers.
//!
//! This crate currently contains the foundation layers: certificates, the
//! file-backed certificate authority, wire codecs and Noise sessions. The
//! daemons, UDP networking and TUN handling arrive in later changes.
#![forbid(unsafe_code)]

pub mod ca;
pub mod cert;
pub mod codec;
pub mod error;
pub mod fsutil;
pub mod session;
pub mod wire;

pub use error::{Error, Result};
