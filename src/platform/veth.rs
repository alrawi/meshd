//! The mesh interface made from a veth pair, for Linux machines that have no
//! `/dev/net/tun` (an LXC container whose host did not grant it).
//!
//! `mesh0` gets the mesh address, MTU and routes exactly like a TUN. Its
//! peer `mesh0p` stays in the same network namespace and carries no address:
//! meshd holds an `AF_PACKET` socket on it. What the system sends into
//! `mesh0` is read there, and what meshd sends on `mesh0p` arrives on
//! `mesh0`.
//!
//! The kernel's own IP stack also sees the frames that show up on `mesh0p`,
//! and must do nothing with them. With ARP off, a unicast frame sent into
//! `mesh0` carries `mesh0`'s own hardware address as destination, which is
//! not `mesh0p`'s, so it is `PACKET_OTHERHOST` and dropped before routing and
//! netfilter. Broadcast and multicast frames carry one of this machine's own
//! addresses as source, which the kernel refuses as a martian.
//!
//! A veth pair outlives a killed process. It is recognised as ours by its
//! hardware addresses, which are derived from the runtime directory and the
//! interface name and set by the same command that creates the pair, so
//! there is no moment at which it exists without the mark. Nothing that does
//! not carry it is ever deleted or taken over.
#![allow(unsafe_code)]

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::device::Device;
use crate::platform::cmd::{failure_text, Cmd, Runner};
use crate::platform::sys;
use crate::platform::tun::MTU;

/// How long `recv` waits before returning `TimedOut`.
const POLL_MS: i32 = 200;
/// Socket buffers asked for. Without `CAP_NET_ADMIN` in the initial user
/// namespace the kernel caps them at `net.core.rmem_max` / `wmem_max`.
const SOCK_BUF: libc::c_int = 4 * 1024 * 1024;
/// Frames held in meshd while the engine is busy, as many as a TUN's queue
/// holds. The socket buffer alone is often capped near 200 of them, and
/// bursts would be lost.
const QUEUE: usize = 500;

const SIOCETHTOOL: libc::c_ulong = 0x8946;
// ethtool commands: each "set" is the "get" plus one.
const ETHTOOL_GTXCSUM: u32 = 0x16;
const ETHTOOL_STXCSUM: u32 = 0x17;
const ETHTOOL_GSG: u32 = 0x18;
const ETHTOOL_SSG: u32 = 0x19;
const ETHTOOL_GTSO: u32 = 0x1e;
const ETHTOOL_STSO: u32 = 0x1f;
const ETHTOOL_GGSO: u32 = 0x23;
const ETHTOOL_SGSO: u32 = 0x24;
const ETHTOOL_SGRO: u32 = 0x2c;

/// The name of the other end: `<name>p`, kept within 15 characters and never
/// equal to `name`.
pub fn peer_name(name: &str) -> String {
    let stem = &name[..name.len().min(14)];
    let p = format!("{stem}p");
    if p == name {
        format!("{stem}q")
    } else {
        p
    }
}

/// The hardware addresses (mesh end, peer end) of the pair that the meshd
/// with this `owner` (its runtime directory) makes under `name`: locally
/// administered unicast addresses that nothing else would choose.
pub fn macs(owner: &str, name: &str) -> ([u8; 6], [u8; 6]) {
    let one = |end: &str| {
        let mut h = Sha256::new();
        for part in ["meshd-veth-v1", owner, name, end] {
            h.update(part.as_bytes());
            h.update([0]);
        }
        let d = h.finalize();
        let mut m = [0u8; 6];
        m.copy_from_slice(&d[..6]);
        m[0] = (m[0] & 0xfc) | 0x02;
        m
    };
    (one("mesh"), one("peer"))
}

fn mac_text(m: [u8; 6]) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

/// What `ip -o link show dev X` says about an interface that exists.
fn parse_link_mac(text: &str) -> Option<[u8; 6]> {
    let mut words = text.split_whitespace();
    words.find(|w| *w == "link/ether")?;
    let mut m = [0u8; 6];
    let mut parts = words.next()?.split(':');
    for b in &mut m {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(m)
}

#[derive(Debug, PartialEq, Eq)]
enum Existing {
    Absent,
    /// There, with this hardware address (`None`: not an Ethernet one).
    Mac(Option<[u8; 6]>),
}

fn look(runner: &dyn Runner, name: &str) -> Result<Existing, VethError> {
    let cmd = Cmd::new("ip", &["-o", "link", "show", "dev", name]);
    let out = runner
        .run(&cmd)
        .map_err(|e| VethError::other(format!("cannot run `ip` (install iproute2): {e}")))?;
    if out.ok {
        return Ok(Existing::Mac(parse_link_mac(&out.stdout)));
    }
    let text = out.combined();
    // iproute2 says "does not exist" or "Cannot find", busybox "can't find"
    if ["does not exist", "Cannot find device", "can't find device"]
        .iter()
        .any(|s| text.contains(s))
    {
        Ok(Existing::Absent)
    } else {
        Err(VethError::other(format!(
            "`{cmd}` failed: {}",
            failure_text(&out)
        )))
    }
}

/// Why a veth pair could not be made. `permanent`: trying again will not
/// help (no permission, no veth support), as opposed to a name that is taken
/// or a passing failure.
#[derive(Debug)]
pub struct VethError {
    pub permanent: bool,
    pub msg: String,
}

impl VethError {
    fn other(msg: String) -> VethError {
        VethError {
            permanent: false,
            msg,
        }
    }

    fn io(what: &str, e: io::Error) -> VethError {
        VethError {
            permanent: matches!(
                e.raw_os_error(),
                Some(libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
            ),
            msg: format!("{what}: {e}"),
        }
    }

    fn command(cmd: &Cmd, why: &str) -> VethError {
        VethError {
            permanent: [
                "Operation not permitted",
                "Permission denied",
                "not supported",
                "Unknown device type",
            ]
            .iter()
            .any(|s| why.contains(s)),
            msg: format!("`{cmd}` failed: {why}"),
        }
    }
}

fn ip(runner: &dyn Runner, args: &[&str]) -> Result<(), VethError> {
    let cmd = Cmd::new("ip", args);
    match runner.run(&cmd) {
        Ok(o) if o.ok => Ok(()),
        Ok(o) => Err(VethError::command(&cmd, &failure_text(&o))),
        Err(e) => Err(VethError::other(format!(
            "cannot run `ip` (install iproute2): {e}"
        ))),
    }
}

/// Delete the pair called `name` if it is the one `owner` made. `Ok(true)`
/// if it was deleted, `Ok(false)` if there is nothing of ours under that
/// name (absent, or somebody else's, which stays).
pub fn remove_ours(runner: &dyn Runner, owner: &str, name: &str) -> Result<bool, VethError> {
    let (mac, peer_mac) = macs(owner, name);
    // either end identifies the pair; deleting one removes both
    for (dev, want) in [(name.to_owned(), mac), (peer_name(name), peer_mac)] {
        if look(runner, &dev)? == Existing::Mac(Some(want)) {
            ip(runner, &["link", "del", "dev", &dev])?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// The `owner` of the pairs that probes make.
pub const PROBE_OWNER: &str = "probe";

/// Held for as long as a probe uses `name`: an abstract socket, which belongs
/// to the network namespace like the interfaces do and which the kernel frees
/// however the process ends. `None`: a probe that is running holds it.
pub fn probe_lock(name: &str) -> Option<UnixListener> {
    let addr = SocketAddr::from_abstract_name(format!("meshd-probe-{name}")).ok()?;
    UnixListener::bind_addr(&addr).ok()
}

fn is_probe_name(name: &str) -> bool {
    name.strip_prefix("mdpr")
        .is_some_and(|r| r.len() == 4 && r.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Delete the pairs of probes that were killed before they could. A pair
/// counts as a probe's by its hardware address, not by its name alone, and
/// one whose probe is still running stays.
pub fn remove_dead_probes(runner: &dyn Runner) {
    let Ok(out) = runner.run(&Cmd::new("ip", &["-o", "link", "show"])) else {
        return;
    };
    for line in out.stdout.lines() {
        // "7: mdpr1a2b@mdpr1a2bp: <...> ... link/ether 02:... brd ..."
        let Some(name) = line.split(": ").nth(1).and_then(|n| n.split('@').next()) else {
            continue;
        };
        if !is_probe_name(name) || parse_link_mac(line) != Some(macs(PROBE_OWNER, name).0) {
            continue;
        }
        let Some(_held) = probe_lock(name) else {
            continue;
        };
        if let Err(e) = remove_ours(runner, PROBE_OWNER, name) {
            crate::errln!(
                "meshd: cannot remove {name}, left by an earlier probe: {}",
                e.msg
            );
        }
    }
}

/// The pair itself. Deletes it when dropped (or [`VethLink::remove`]d).
pub struct VethLink {
    runner: Arc<dyn Runner>,
    owner: String,
    name: String,
    removed: AtomicBool,
}

impl VethLink {
    /// Make `name` and its peer, both ARP off with offloads off, the peer up.
    /// `name` still needs its address and to be brought up. A pair left by a
    /// dead run of the same `owner` is replaced; any other interface under
    /// either name is an error.
    pub fn create(runner: Arc<dyn Runner>, owner: &str, name: &str) -> Result<VethLink, VethError> {
        let peer = peer_name(name);
        remove_ours(&*runner, owner, name)?;
        for dev in [name, &peer] {
            if look(&*runner, dev)? != Existing::Absent {
                return Err(VethError::other(format!(
                    "the interface {dev} was not made by this meshd (or its runtime_dir has \
                     changed); if it is a leftover: `ip link del {dev}`; else set another \
                     `interface` in config.toml"
                )));
            }
        }
        let (mac, peer_mac) = macs(owner, name);
        let (mac, peer_mac) = (mac_text(mac), mac_text(peer_mac));
        ip(
            &*runner,
            &[
                "link", "add", name, "address", &mac, "type", "veth", "peer", "name", &peer,
                "address", &peer_mac,
            ],
        )?;
        // from here on, dropping `link` deletes the pair
        let link = VethLink {
            runner,
            owner: owner.to_owned(),
            name: name.to_owned(),
            removed: AtomicBool::new(false),
        };
        link.set_up(&peer)?;
        Ok(link)
    }

    fn set_up(&self, peer: &str) -> Result<(), VethError> {
        let r = &*self.runner;
        let name = self.name.as_str();
        let mtu = MTU.to_string();
        // a label for the person who reads `ip link`; busybox has no alias
        let label = format!("meshd mesh interface ({})", self.owner);
        let label: String = label.chars().take(200).collect();
        for dev in [name, peer] {
            let _ = ip(r, &["link", "set", "dev", dev, "alias", &label]);
            ip(r, &["link", "set", "dev", dev, "arp", "off", "mtu", &mtu])?;
            // no IPv6 addresses or router solicitations on either end
            let _ = ip(r, &["link", "set", "dev", dev, "addrgenmode", "none"]);
            let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{dev}/disable_ipv6"), "1");
        }
        offloads_off(name)?;
        offloads_off(peer)?;
        ip(r, &["link", "set", "dev", peer, "up"])
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Delete the pair. Safe to call twice. Returns whether it is gone.
    pub fn remove(&self) -> bool {
        if self.removed.load(Ordering::SeqCst) {
            return true;
        }
        match remove_ours(&*self.runner, &self.owner, &self.name) {
            Ok(_) => {
                self.removed.store(true, Ordering::SeqCst);
                true
            }
            Err(e) => {
                crate::errln!("meshd: could not remove the veth pair: {}", e.msg);
                false
            }
        }
    }
}

impl Drop for VethLink {
    fn drop(&mut self) {
        self.remove();
    }
}

/// `struct ethtool_value`.
#[repr(C)]
struct EthtoolValue {
    cmd: u32,
    data: u32,
}

fn ethtool(sock: RawFd, name: &str, cmd: u32, data: u32) -> io::Result<u32> {
    let mut v = EthtoolValue { cmd, data };
    // SAFETY: `ifreq` is plain data for which all-zero is a valid value.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, src) in ifr.ifr_name[..libc::IFNAMSIZ - 1]
        .iter_mut()
        .zip(name.bytes())
    {
        *dst = src as libc::c_char;
    }
    ifr.ifr_ifru.ifru_data = std::ptr::addr_of_mut!(v).cast();
    // SAFETY: SIOCETHTOOL reads the `ifreq` and reads and writes the
    // `ethtool_value` it points to; both live until the call returns, and
    // every command used here takes exactly that structure.
    if unsafe { libc::ioctl(sock, SIOCETHTOOL as _, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(v.data)
}

/// Make the kernel hand out complete, MTU-sized packets: no checksum left
/// for "the hardware" to fill in, no segmentation left for it to do. Without
/// this TCP does not even connect.
fn offloads_off(name: &str) -> Result<(), VethError> {
    // SAFETY: plain `socket` call with constant arguments.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(VethError::io("socket", io::Error::last_os_error()));
    }
    // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
    let s = unsafe { OwnedFd::from_raw_fd(raw) };
    let s = s.as_raw_fd();
    // turning checksumming off takes scatter-gather and TSO with it; a
    // failure to set one is judged by reading them all back
    let mut first = None;
    for cmd in [
        ETHTOOL_STXCSUM,
        ETHTOOL_SSG,
        ETHTOOL_STSO,
        ETHTOOL_SGSO,
        ETHTOOL_SGRO,
    ] {
        if let Err(e) = ethtool(s, name, cmd, 0) {
            first.get_or_insert(e);
        }
    }
    for (get, what) in [
        (ETHTOOL_GTXCSUM, "tx checksumming"),
        (ETHTOOL_GSG, "scatter-gather"),
        (ETHTOOL_GTSO, "TCP segmentation offload"),
        (ETHTOOL_GGSO, "generic segmentation offload"),
    ] {
        match ethtool(s, name, get, 0) {
            Ok(0) => {}
            Ok(_) => {
                let why = first.map(|e| format!(": {e}")).unwrap_or_default();
                return Err(VethError {
                    permanent: true,
                    msg: format!("cannot turn off {what} on {name}{why}"),
                });
            }
            Err(e) => return Err(VethError::io(&format!("cannot read {what} of {name}"), e)),
        }
    }
    Ok(())
}

/// The ones' complement sum of `data` added to `sum`.
fn sum16(mut sum: u32, data: &[u8]) -> u32 {
    // an odd last byte counts as if a zero followed it
    for w in data.chunks(2) {
        sum += u32::from(w[0]) << 8 | w.get(1).map_or(0, |b| u32::from(*b));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum
}

/// Fill in the TCP or UDP checksum of an IPv4 packet whose sender left it to
/// the hardware. `false`: not something this can complete (another protocol,
/// a fragment, lengths that do not fit), so the packet must not be used.
pub fn complete_checksum(p: &mut [u8]) -> bool {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return false;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
    let fragment = u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0;
    if ihl < 20 || total < ihl || total > p.len() || fragment {
        return false;
    }
    let proto = p[9];
    let (at, min) = match proto {
        6 => (16, 20),
        17 => (6, 8),
        _ => return false,
    };
    let len = total - ihl;
    if len < min {
        return false;
    }
    let mut pseudo = [0u8; 12];
    pseudo[..8].copy_from_slice(&p[12..20]);
    pseudo[9] = proto;
    pseudo[10..].copy_from_slice(&(len as u16).to_be_bytes());
    let seg = &mut p[ihl..total];
    seg[at] = 0;
    seg[at + 1] = 0;
    let mut c = !(sum16(sum16(0, &pseudo), seg) as u16);
    // UDP: zero means "no checksum"
    if c == 0 && proto == 17 {
        c = 0xffff;
    }
    seg[at..at + 2].copy_from_slice(&c.to_be_bytes());
    true
}

/// What became of the frames that were not passed on unchanged.
#[derive(Default)]
pub struct Counters {
    /// Longer than the engine can take; dropped.
    pub oversize: AtomicU64,
    /// Checksums meshd had to fill in.
    pub completed: AtomicU64,
    /// Unfinished checksum that could not be filled in; dropped.
    pub bad_checksum: AtomicU64,
    /// Not sent to the system: its queue was full.
    pub send_full: AtomicU64,
    /// Dropped by the kernel before meshd read them: the socket was full.
    pub recv_full: AtomicU64,
}

/// Decide what to do with one frame of `len` bytes read into `buf`: its
/// length if it goes to the engine.
fn accept_frame(
    buf: &mut [u8],
    len: usize,
    pkttype: u8,
    status: u32,
    counters: &Counters,
) -> Option<usize> {
    // our own injected frames, should the socket ever see them
    if pkttype == libc::PACKET_OUTGOING || len == 0 {
        return None;
    }
    if len > buf.len() {
        counters.oversize.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    if status & libc::TP_STATUS_CSUMNOTREADY != 0 {
        if !complete_checksum(&mut buf[..len]) {
            counters.bad_checksum.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        counters.completed.fetch_add(1, Ordering::Relaxed);
    }
    Some(len)
}

/// The packet socket on the peer end.
pub struct VethDevice {
    fd: OwnedFd,
    name: String,
    peer: String,
    index: u32,
    peer_index: u32,
    mac: [u8; 6],
    closed: AtomicBool,
    queue: Mutex<Queue>,
    pub counters: Counters,
}

/// Frames read from the socket and not yet handed to the engine.
#[derive(Default)]
struct Queue {
    ready: VecDeque<Vec<u8>>,
    /// Where one frame is read to.
    frame: Vec<u8>,
}

fn set_int(fd: RawFd, level: libc::c_int, opt: libc::c_int, v: libc::c_int) -> io::Result<()> {
    // SAFETY: the pointer is to a `c_int` that outlives the call, and the
    // length passed is its size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            std::ptr::addr_of!(v).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn link_address(index: u32, mac: [u8; 6]) -> libc::sockaddr_ll {
    // SAFETY: `sockaddr_ll` is plain data for which all-zero is valid.
    let mut a: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    a.sll_family = libc::AF_PACKET as u16;
    a.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    a.sll_ifindex = index as i32;
    a.sll_halen = 6;
    a.sll_addr[..6].copy_from_slice(&mac);
    a
}

impl VethDevice {
    /// Open the socket on `link`'s peer end.
    pub fn open(link: &VethLink) -> Result<VethDevice, VethError> {
        let name = link.name.clone();
        let peer = peer_name(&name);
        let gone = || VethError::other(format!("the veth pair {name}/{peer} has vanished"));
        let index = sys::if_index(&name).ok_or_else(gone)?;
        let peer_index = sys::if_index(&peer).ok_or_else(gone)?;
        // protocol 0: nothing arrives until the bind names one interface
        // SAFETY: plain `socket` call with constant arguments.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if raw < 0 {
            return Err(VethError::io(
                "cannot open a packet socket (CAP_NET_RAW is needed)",
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_int(raw, libc::SOL_PACKET, libc::PACKET_AUXDATA, 1)
            .map_err(|e| VethError::io("PACKET_AUXDATA", e))?;
        for (force, plain) in [
            (libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
            (libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
        ] {
            if set_int(raw, libc::SOL_SOCKET, force, SOCK_BUF).is_err() {
                let _ = set_int(raw, libc::SOL_SOCKET, plain, SOCK_BUF);
            }
        }
        let addr = link_address(peer_index, [0; 6]);
        // SAFETY: `addr` is a valid `sockaddr_ll` and the length passed is
        // its size.
        let rc = unsafe {
            libc::bind(
                raw,
                std::ptr::addr_of!(addr).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(VethError::io(
                "cannot bind the packet socket",
                io::Error::last_os_error(),
            ));
        }
        let (mac, _) = macs(&link.owner, &name);
        Ok(VethDevice {
            fd,
            name,
            peer,
            index,
            peer_index,
            mac,
            closed: AtomicBool::new(false),
            queue: Mutex::default(),
            counters: Counters::default(),
        })
    }

    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Are both ends still the interfaces we made?
    fn exists(&self) -> bool {
        sys::if_index(&self.name) == Some(self.index)
            && sys::if_index(&self.peer) == Some(self.peer_index)
    }

    fn gone(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::BrokenPipe,
            format!("the interface is gone: {} / {}", self.name, self.peer),
        )
    }

    /// Add what the kernel dropped on the socket since the last call to
    /// [`Counters::recv_full`].
    pub fn collect_drops(&self) {
        let mut st = [0u32; 2]; // struct tpacket_stats: packets, drops
        let mut len = std::mem::size_of_val(&st) as libc::socklen_t;
        // SAFETY: `st` and `len` are valid for the call; the kernel writes at
        // most `len` bytes.
        let rc = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_STATISTICS,
                st.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if rc == 0 {
            self.counters
                .recv_full
                .fetch_add(u64::from(st[1]), Ordering::Relaxed);
        }
    }

    /// Move what the socket holds into the queue, so that the socket has
    /// room again while the engine works on one packet. `max` is the longest
    /// packet the caller takes. An error is reported once nothing is queued.
    fn drain(&self, q: &mut Queue, max: usize) -> io::Result<()> {
        q.frame.resize(max, 0);
        while q.ready.len() < QUEUE {
            match self.read_frame(&mut q.frame) {
                Ok((len, pkttype, status)) => {
                    if let Some(n) =
                        accept_frame(&mut q.frame, len, pkttype, status, &self.counters)
                    {
                        q.ready.push_back(q.frame[..n].to_vec());
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    break
                }
                Err(e) if q.ready.is_empty() => return Err(e),
                Err(_) => break,
            }
        }
        Ok(())
    }

    /// One non-blocking read: (length of the whole frame, packet type,
    /// auxiliary status).
    fn read_frame(&self, buf: &mut [u8]) -> io::Result<(usize, u8, u32)> {
        // room for one `tpacket_auxdata` control message, aligned for it
        let mut control = [0u64; 16];
        let mut from = link_address(0, [0; 6]);
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        };
        // SAFETY: `msghdr` is plain data for which all-zero is valid.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = std::ptr::addr_of_mut!(from).cast();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: every pointer in `msg` is to a live buffer of the stated
        // size. MSG_TRUNC makes the return value the frame's real length.
        let n = unsafe { libc::recvmsg(self.fd.as_raw_fd(), &mut msg, libc::MSG_TRUNC) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut status = 0;
        // SAFETY: the CMSG macros walk the control buffer that `recvmsg`
        // filled, within `msg_controllen`; the data of a PACKET_AUXDATA
        // message is a `tpacket_auxdata`, read unaligned.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_PACKET && (*c).cmsg_type == libc::PACKET_AUXDATA {
                    let aux: libc::tpacket_auxdata =
                        std::ptr::read_unaligned(libc::CMSG_DATA(c).cast());
                    status = aux.tp_status;
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        Ok((n as usize, from.sll_pkttype, status))
    }
}

/// Wait until `fd` has something to say (data or an error) or `ms` pass.
fn poll_in(fd: RawFd, ms: i32) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is a valid `pollfd` and the count passed is 1.
    let n = unsafe { libc::poll(&mut p, 1, ms) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(n > 0)
}

impl Device for VethDevice {
    fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut q = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if self.closed.load(Ordering::Acquire) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "device closed"));
            }
            let drained = self.drain(&mut q, buf.len());
            if let Some(p) = q.ready.pop_front() {
                let n = p.len().min(buf.len());
                buf[..n].copy_from_slice(&p[..n]);
                return Ok(n);
            }
            match drained {
                Ok(()) => {}
                // ENETDOWN is reported both when the peer is set down (which
                // may be undone) and when the pair is deleted
                Err(e) if e.raw_os_error() == Some(libc::ENETDOWN) => {
                    std::thread::sleep(Duration::from_millis(POLL_MS as u64));
                    if !self.exists() {
                        return Err(self.gone());
                    }
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(e) => return Err(e),
            }
            if !poll_in(self.fd.as_raw_fd(), POLL_MS)? {
                // nothing to read: also the moment to notice `ip link del`
                if !self.exists() {
                    return Err(self.gone());
                }
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
    }

    fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "device closed"));
        }
        if packet.first().map(|b| b >> 4) != Some(4) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an IPv4 packet",
            ));
        }
        let to = link_address(self.peer_index, self.mac);
        // SAFETY: `packet` is valid for reads of its length and `to` is a
        // `sockaddr_ll` of the stated size.
        let n = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                packet.as_ptr().cast(),
                packet.len(),
                0,
                std::ptr::addr_of!(to).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if n >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            // a full queue behaves like a full NIC: the packet is dropped
            Some(libc::EAGAIN | libc::EINTR | libc::ENOBUFS) => {
                self.counters.send_full.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            _ => Err(e),
        }
    }

    fn name(&self) -> String {
        self.name.clone()
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

/// The owner string of the pairs of the meshd that uses `runtime_dir`.
pub fn owner_of(runtime_dir: &Path) -> String {
    let p: PathBuf = runtime_dir.components().collect();
    p.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::{FakeRunner, Output};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// `ip link` over a table of interfaces (name -> MAC).
    fn fake(links: &Arc<Mutex<BTreeMap<String, String>>>) -> Arc<FakeRunner> {
        let r = Arc::new(FakeRunner::new());
        let t = links.clone();
        r.on(move |c| {
            let a: Vec<&str> = c.args.iter().map(String::as_str).collect();
            let mut t = t.lock().unwrap();
            Some(Ok(match a[..] {
                ["-o", "link", "show"] => Output::success(
                    &t.iter()
                        .map(|(n, m)| format!("7: {n}@x: <NOARP>\\    link/ether {m} brd ff\n"))
                        .collect::<String>(),
                ),
                ["-o", "link", "show", "dev", n] => match t.get(n) {
                    Some(m) => Output::success(&format!(
                        "7: {n}@x: <BROADCAST> mtu 1500\\    link/ether {m} brd ff:ff:ff:ff:ff:ff"
                    )),
                    None => Output::failure(&format!("Device \"{n}\" does not exist.")),
                },
                ["link", "add", n, "address", m, "type", "veth", "peer", "name", p, "address", pm] => {
                    t.insert(n.to_owned(), m.to_owned());
                    t.insert(p.to_owned(), pm.to_owned());
                    Output::success("")
                }
                ["link", "del", "dev", n] => {
                    t.remove(n);
                    t.remove(&peer_name(n));
                    Output::success("")
                }
                _ => Output::success(""),
            }))
        });
        r
    }

    fn pair_of(owner: &str, name: &str) -> BTreeMap<String, String> {
        let (a, b) = macs(owner, name);
        BTreeMap::from([
            (name.to_owned(), mac_text(a)),
            (peer_name(name), mac_text(b)),
        ])
    }

    #[test]
    fn peer_names_fit_and_differ() {
        assert_eq!(peer_name("mesh0"), "mesh0p");
        assert_eq!(peer_name("abcdefghijklmn"), "abcdefghijklmnp");
        assert_eq!(peer_name("abcdefghijklmno"), "abcdefghijklmnp");
        assert_eq!(peer_name("abcdefghijklmnp"), "abcdefghijklmnq");
    }

    #[test]
    fn the_mark_is_a_local_unicast_address_that_depends_on_owner_and_name() {
        let (a, b) = macs("/run/meshd", "mesh0");
        assert_eq!(macs("/run/meshd", "mesh0"), (a, b), "stable across runs");
        for m in [a, b] {
            assert_eq!(m[0] & 0x03, 0x02, "locally administered, unicast");
        }
        assert_ne!(a, b);
        assert_ne!(macs("/run/meshd2", "mesh0").0, a);
        assert_ne!(macs("/run/meshd", "mesh1").0, a);
        assert_eq!(
            owner_of(Path::new("/run//meshd/")),
            owner_of(Path::new("/run/meshd"))
        );
    }

    #[test]
    fn only_a_pair_with_our_mark_is_deleted() {
        let links = Arc::new(Mutex::new(pair_of("/run/a", "mesh0")));
        let r = fake(&links);
        // another instance's pair, and a foreign interface, stay
        assert!(!remove_ours(&*r, "/run/b", "mesh0").unwrap());
        links
            .lock()
            .unwrap()
            .insert("eth9".into(), "02:00:00:00:00:01".into());
        assert!(!remove_ours(&*r, "/run/a", "eth9").unwrap());
        assert!(!r.lines().iter().any(|l| l.contains("link del")));
        assert!(remove_ours(&*r, "/run/a", "mesh0").unwrap());
        assert_eq!(links.lock().unwrap().len(), 1, "only eth9 is left");
        assert!(
            !remove_ours(&*r, "/run/a", "mesh0").unwrap(),
            "twice is fine"
        );
    }

    #[test]
    fn the_pairs_of_dead_probes_are_removed_and_nothing_else() {
        // names no real probe uses at the same time as this test
        let mut links = pair_of(PROBE_OWNER, "mdprfff0");
        links.extend(pair_of(PROBE_OWNER, "mdprfff1"));
        links.extend(pair_of("/run/a", "mdprfff2"));
        links.insert("mdprfff3".to_owned(), "02:00:00:00:00:01".to_owned());
        let links = Arc::new(Mutex::new(links));
        let running = probe_lock("mdprfff1").unwrap();
        remove_dead_probes(&*fake(&links));
        let left: Vec<String> = links.lock().unwrap().keys().cloned().collect();
        assert_eq!(
            left,
            ["mdprfff1", "mdprfff1p", "mdprfff2", "mdprfff2p", "mdprfff3"]
        );
        drop(running);
        remove_dead_probes(&*fake(&links));
        assert!(!links.lock().unwrap().contains_key("mdprfff1"));
    }

    #[test]
    fn a_failure_after_the_pair_exists_deletes_it() {
        // the fake `ip` makes the pair on paper only, so turning the offloads
        // off (a real ioctl) fails: a startup error half way through
        let links = Arc::new(Mutex::new(BTreeMap::new()));
        let r = fake(&links);
        let e = VethLink::create(r.clone(), "/run/a", "mdut0");
        assert!(e.is_err());
        let lines = r.lines();
        assert!(lines.iter().any(|l| l.starts_with("ip link add mdut0 ")));
        assert!(
            lines.iter().any(|l| l == "ip link del dev mdut0"),
            "{lines:?}"
        );
        assert!(links.lock().unwrap().is_empty());
    }

    #[test]
    fn a_foreign_interface_with_our_name_is_refused() {
        for taken in ["mesh0", "mesh0p"] {
            let links = Arc::new(Mutex::new(BTreeMap::from([(
                taken.to_owned(),
                "52:54:00:12:34:56".to_owned(),
            )])));
            let r = fake(&links);
            let e = VethLink::create(r.clone(), "/run/a", "mesh0")
                .err()
                .expect("refused");
            assert!(!e.permanent);
            assert!(
                e.msg.contains("not made by this meshd") && e.msg.contains(taken),
                "{}",
                e.msg
            );
            assert!(!r
                .lines()
                .iter()
                .any(|l| l.contains("link add") || l.contains("link del") || l.contains("set")));
        }
    }

    #[test]
    fn a_refused_link_add_is_permanent_only_when_retrying_cannot_help() {
        let cmd = Cmd::new("ip", &["link", "add"]);
        for why in [
            "exit 2: RTNETLINK answers: Operation not permitted",
            "exit 2: Error: Unknown device type.",
            "exit 2: RTNETLINK answers: Operation not supported",
        ] {
            assert!(VethError::command(&cmd, why).permanent, "{why}");
        }
        for why in ["exit 2: RTNETLINK answers: File exists", "exit 1: busy"] {
            assert!(!VethError::command(&cmd, why).permanent, "{why}");
        }
    }

    #[test]
    fn link_lines_are_parsed() {
        let l = "9: mesh0@mesh0p: <NOARP> mtu 1300 qdisc noqueue\\    link/ether \
                 02:ab:00:11:22:ff brd ff:ff:ff:ff:ff:ff\\    alias meshd";
        assert_eq!(parse_link_mac(l), Some([2, 0xab, 0, 0x11, 0x22, 0xff]));
        assert_eq!(parse_link_mac("1: lo: <LOOPBACK> link/loopback 00"), None);
        assert_eq!(parse_link_mac("link/ether 02:00"), None);
    }

    /// An IPv4 packet with `payload` behind a header of protocol `proto`,
    /// with the checksum field holding junk (as a half-done one does).
    fn packet(proto: u8, header: usize, payload: &[u8]) -> Vec<u8> {
        let total = 20 + header + payload.len();
        let mut p = vec![0x45, 0];
        p.extend_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&[0, 1, 0x40, 0, 64, proto, 0, 0]);
        p.extend_from_slice(&[10, 77, 0, 2, 10, 77, 0, 3]);
        p.extend_from_slice(&vec![0xab; header]);
        p.extend_from_slice(payload);
        p
    }

    /// Sum over pseudo-header and segment, which is 0xffff for a good one.
    fn verify(p: &[u8]) -> u32 {
        let mut pseudo = p[12..20].to_vec();
        pseudo.extend_from_slice(&[0, p[9]]);
        pseudo.extend_from_slice(&((p.len() - 20) as u16).to_be_bytes());
        sum16(sum16(0, &pseudo), &p[20..])
    }

    #[test]
    fn checksums_are_completed_for_tcp_and_udp() {
        // odd and even lengths
        for payload in [&b"x"[..], b"hello!", b""] {
            for (proto, header) in [(6, 20), (17, 8)] {
                let mut p = packet(proto, header, payload);
                assert_ne!(verify(&p), 0xffff, "junk before");
                assert!(complete_checksum(&mut p));
                assert_eq!(verify(&p), 0xffff, "proto {proto} {payload:?}");
            }
        }
    }

    #[test]
    fn what_cannot_be_completed_is_refused() {
        assert!(!complete_checksum(&mut packet(1, 8, b"icmp")));
        assert!(!complete_checksum(&mut packet(6, 8, b"")), "short TCP");
        let mut frag = packet(17, 8, b"data");
        frag[6] = 0x20;
        assert!(!complete_checksum(&mut frag));
        let mut long = packet(17, 8, b"data");
        long[3] = 200;
        assert!(!complete_checksum(&mut long));
        assert!(!complete_checksum(&mut [0x60; 40]));
        assert!(!complete_checksum(&mut [0x45; 10]));
    }

    #[test]
    fn frames_are_skipped_dropped_counted_or_passed() {
        let c = Counters::default();
        let n = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let udp = packet(17, 8, b"data");
        let mut buf = udp.clone();
        let len = udp.len();
        let other = libc::PACKET_OTHERHOST;
        assert_eq!(accept_frame(&mut buf, len, other, 0, &c), Some(len));
        assert_eq!(buf, udp, "a finished packet is left alone");
        assert_eq!(
            accept_frame(&mut buf, len, libc::PACKET_OUTGOING, 0, &c),
            None
        );
        assert_eq!(accept_frame(&mut buf, len + 1, other, 0, &c), None);
        assert_eq!(n(&c.oversize), 1, "not truncated: dropped");
        let partial = libc::TP_STATUS_CSUMNOTREADY;
        assert_eq!(accept_frame(&mut buf, len, other, partial, &c), Some(len));
        assert_eq!(n(&c.completed), 1);
        assert_eq!(verify(&buf), 0xffff);
        let mut icmp = packet(1, 8, b"");
        let len = icmp.len();
        assert_eq!(accept_frame(&mut icmp, len, other, partial, &c), None);
        assert_eq!(n(&c.bad_checksum), 1);
    }
}
