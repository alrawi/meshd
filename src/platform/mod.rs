//! The platform layer: everything that touches the operating system.
//!
//! * [`tun`]: the real TUN [`Device`](crate::device::Device) (Linux
//!   `/dev/net/tun`, macOS `utun`), with an interruptible `recv`;
//! * `veth`: the Linux stand-in where there is no TUN, a veth pair with a
//!   packet socket; [`devsel`] picks one of the two;
//! * [`ifaddrs`] and [`net`]: interface enumeration and the pure helpers
//!   around it (netmasks, default-gateway parsers);
//! * [`routes`]: [`routes::OsRoutes`], the [`Hooks`](crate::node::Hooks)
//!   implementation that installs subnet routes and the exit route;
//! * [`marks`]: Linux connmark rules and `src_valid_mark`, so that replies to
//!   meshd's own packets pass the reverse-path filter while an exit route is up;
//! * [`resolved`]: the name servers that go beside an exit node on Linux;
//! * [`nat`]: IP forwarding and masquerading (`nft`/`iptables`, `pf`);
//! * [`loopback`]: macOS delivery of packets for our own mesh address;
//! * [`cmd`], [`iface`]: running the OS tools, configuring the interface;
//! * [`signals`], [`teardown`], [`up`]: `meshd up` and clean shutdown.
//!
//! `unsafe` is allowed only in [`tun`], `veth`, [`ifaddrs`] and [`sys`]; every
//! block there carries a SAFETY comment.

pub mod cmd;
pub mod devsel;
pub mod exitpf;
pub mod guard;
pub mod hosts;
pub mod iface;
pub mod ifaddrs;
pub mod loopback;
pub mod marks;
pub mod nat;
pub mod net;
pub mod resolved;
pub mod routes;
pub mod routewatch;
pub mod signals;
pub mod state;
pub mod sys;
pub mod teardown;
pub mod tun;
pub mod up;
#[cfg(target_os = "linux")]
pub mod veth;

pub use signals::Shutdown;
pub use up::{remove_leftovers, run_lighthouse, run_up, set_tcp_timing};
