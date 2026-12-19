//! The platform layer: everything that touches the operating system.
//!
//! * [`tun`]: the real TUN [`Device`](crate::device::Device) (Linux
//!   `/dev/net/tun`, macOS `utun`), with an interruptible `recv`;
//! * [`ifaddrs`] and [`net`]: interface enumeration and the pure helpers
//!   around it (netmasks, default-gateway parsers);
//! * [`routes`]: [`routes::OsRoutes`], the [`Hooks`](crate::node::Hooks)
//!   implementation that installs subnet routes and the exit route;
//! * [`nat`]: IP forwarding and masquerading (`nft`/`iptables`, `pf`);
//! * [`loopback`]: macOS delivery of packets for our own mesh address;
//! * [`cmd`], [`iface`]: running the OS tools, configuring the interface;
//! * [`signals`], [`teardown`], [`up`]: `meshd up` and clean shutdown.
//!
//! `unsafe` is allowed only in [`tun`], [`ifaddrs`] and [`sys`]; every block
//! there carries a SAFETY comment.

pub mod cmd;
pub mod iface;
pub mod ifaddrs;
pub mod loopback;
pub mod nat;
pub mod net;
pub mod routes;
pub mod signals;
pub mod state;
pub mod sys;
pub mod teardown;
pub mod tun;
pub mod up;

pub use signals::Shutdown;
pub use up::{run_lighthouse, run_up};
