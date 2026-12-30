//! meshd: a lightweight mesh overlay for personal computers.
//!
//! Layers, bottom up: certificates, the file-backed certificate authority,
//! wire codecs and Noise sessions; then the protocol engine over UDP
//! (lighthouse daemon, node engine, enrollment) with the TUN hidden behind
//! the [`device::Device`] trait. The [`platform`] layer supplies the real TUN
//! device, OS routes, forwarding/NAT and signal handling; it is the only place
//! `unsafe` is allowed.
#![deny(unsafe_code)]

pub mod backup;
pub mod ca;
pub mod cert;
pub mod codec;
pub mod config;
pub mod device;
mod dns;
pub mod endpoint;
pub mod enroll;
pub mod error;
pub mod fsutil;
pub mod gf256;
pub mod hs;
pub mod jitter;
pub mod lighthouse;
pub mod limiter;
pub mod node;
pub mod obfs;
pub mod out;
pub mod pad;
pub mod peers;
pub mod platform;
pub mod probe;
pub mod repair;
pub mod routing;
pub mod secrets;
pub mod session;
pub mod stealth;
pub mod stream;
pub mod tcp;
pub mod tcp_client;
pub mod transport;
pub mod web;
pub mod weblink;
pub mod webtls;
pub mod wire;

pub use error::{Error, Result};
