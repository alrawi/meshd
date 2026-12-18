//! meshd: a lightweight mesh overlay for personal computers.
//!
//! Layers, bottom up: certificates, the file-backed certificate authority,
//! wire codecs and Noise sessions; then the protocol engine over UDP
//! (lighthouse daemon, node engine, enrollment) with the TUN hidden behind
//! the [`device::Device`] trait. The real TUN and OS route handling arrive
//! in the platform layer.
#![forbid(unsafe_code)]

pub mod ca;
pub mod cert;
pub mod codec;
pub mod config;
pub mod device;
pub mod endpoint;
pub mod enroll;
pub mod error;
pub mod fsutil;
pub mod hs;
pub mod lighthouse;
pub mod limiter;
pub mod node;
pub mod routing;
pub mod session;
pub mod wire;

pub use error::{Error, Result};
