//! Shared helpers for the integration tests: temp dirs, a CA, a lighthouse on
//! loopback, nodes with in-memory devices, and a raw protocol client.
#![allow(dead_code)]

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use meshd::ca::{self, ApproveOpts};
use meshd::cert::{now_unix, Cert, Kind};
use meshd::config::Config;
use meshd::device::{mem_pair, MemOs};
use meshd::lighthouse::{self, LighthouseHandle, LighthouseOpts};
use meshd::node::{ExitInfo, Hooks, Node, NodeHandle, NodeOpts, RouteEntry, Timing};
use meshd::obfs::{kind_of_message, Obfs, PacketKind, PadPolicy};
use meshd::pad::PadData;
use meshd::secrets::SecretSet;
use meshd::session::{generate_static_keypair, Initiator, Session, TrustAnchor};
use meshd::wire::{Message, Packet};

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new() -> TempDir {
        let d = std::env::temp_dir().join(format!("meshd-it-{:016x}", rand::random::<u64>()));
        fs::create_dir_all(&d).unwrap();
        TempDir(d)
    }

    pub fn join(&self, p: &str) -> PathBuf {
        self.0.join(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// `send_to` that retries when the OS's send buffer is momentarily full
/// (macOS answers a fast burst of datagrams with ENOBUFS; Linux blocks).
pub fn send_to(sock: &UdpSocket, buf: &[u8], to: impl std::net::ToSocketAddrs) {
    let to: SocketAddr = to.to_socket_addrs().unwrap().next().unwrap();
    for _ in 0..200 {
        match sock.send_to(buf, to) {
            Ok(_) => return,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) || e.raw_os_error() == Some(libc::ENOBUFS) =>
            {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("send_to {to}: {e}"),
        }
    }
    panic!("send_to {to}: send buffer stayed full");
}

/// Poll `f` until it returns true; panic with `what` after `timeout`.
pub fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + timeout;
    loop {
        if f() {
            return;
        }
        assert!(Instant::now() < end, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub const WAIT: Duration = Duration::from_secs(10);

/// Short timers so the whole suite runs in seconds.
pub fn fast_timing() -> Timing {
    Timing {
        register_interval: Duration::from_millis(150),
        lighthouse_dead_after: Duration::from_millis(1500),
        handshake_retry: Duration::from_millis(100),
        handshake_tries: 5,
        ping_interval: Duration::from_millis(100),
        direct_window: Duration::from_millis(600),
        peer_dead_after: Duration::from_secs(4),
        rekey_after: Duration::from_secs(3600),
        peer_prune_after: Duration::from_secs(300),
        status_interval: Duration::from_millis(100),
        tick: Duration::from_millis(20),
        hook_debounce: Duration::from_millis(30),
        secrets_file_check: Duration::from_millis(50),
        ..Timing::default()
    }
}

pub fn fast_lh_timing() -> lighthouse::Timing {
    lighthouse::Timing {
        crl_check: Duration::from_millis(100),
        secrets_check: Duration::from_millis(50),
        rotation_stagger: Duration::from_millis(100),
        secret_copies: [
            Duration::ZERO,
            Duration::from_millis(60),
            Duration::from_millis(180),
        ],
        tick: Duration::from_millis(20),
        ..lighthouse::Timing::default()
    }
}

/// Create a CA in `dir` for 10.77.0.0/24; returns its public key. The mesh
/// secret is made by `init` like any other (see [`secret_of`]).
pub fn init_ca(dir: &Path) -> [u8; 32] {
    ca::init(dir, "10.77.0.0/24", "127.0.0.1:1").unwrap();
    ca::load_ca_pub(dir).unwrap()
}

/// The mesh secret of the lighthouse directory `ca_dir`.
pub fn secret_of(ca_dir: &Path) -> [u8; 32] {
    ca::load_mesh_secret(ca_dir).unwrap()
}

/// The secrets of the lighthouse directory `ca_dir` as they are now.
pub fn secrets_of(ca_dir: &Path) -> SecretSet {
    ca::load_secrets(ca_dir).unwrap()
}

/// The class of a plain wire packet, from its type byte: how a test that
/// builds packets by hand says what it is sending (the engine knows; the
/// layer is told).
pub fn kind_of(pkt: &[u8]) -> PacketKind {
    match pkt.first() {
        Some(0x01..=0x03 | 0x10..=0x13) => PacketKind::Handshake,
        _ => PacketKind::Data,
    }
}

/// `pkt` wrapped by `obfs` as `kind`, with the default padding.
pub fn seal_as(obfs: &Obfs, kind: PacketKind, pkt: &[u8]) -> Option<Vec<u8>> {
    obfs.seal(kind, pkt, PadPolicy::Auto { pad_data: 0 })
}

/// A socket that speaks the obfuscation layer: what a mesh member's raw
/// client does. `send_to` wraps, `recv` unwraps (skipping what does not
/// verify).
pub struct Wire {
    pub sock: UdpSocket,
    pub obfs: Obfs,
}

impl Wire {
    pub fn bind(secret: &[u8; 32]) -> Wire {
        Wire::on(UdpSocket::bind("127.0.0.1:0").unwrap(), secret)
    }

    pub fn on(sock: UdpSocket, secret: &[u8; 32]) -> Wire {
        Wire {
            sock,
            obfs: Obfs::new(secret),
        }
    }

    /// The datagram for `pkt` (a fresh one every call).
    pub fn seal(&self, pkt: &[u8]) -> Vec<u8> {
        seal_as(&self.obfs, kind_of(pkt), pkt).unwrap()
    }

    pub fn send_to(&self, pkt: &[u8], to: impl std::net::ToSocketAddrs) {
        send_to(&self.sock, &self.seal(pkt), to);
    }

    /// The next valid packet within the socket's read timeout.
    pub fn recv(&self) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buf = [0u8; 4096];
        loop {
            let (n, from) = self.sock.recv_from(&mut buf).ok()?;
            if let Some(o) = self.obfs.open(&buf[..n]) {
                return Some((o.packet, from));
            }
        }
    }
}

/// Enroll `name` straight through the CA library (no network).
pub fn issue(ca_dir: &Path, name: &str, routes: &[(Ipv4Addr, u8)], exit: bool) -> (Cert, [u8; 32]) {
    let kp = generate_static_keypair().unwrap();
    ca::write_pending(ca_dir, name, &kp.public, "127.0.0.1:1".parse().unwrap()).unwrap();
    let cert = ca::approve(
        ca_dir,
        name,
        ApproveOpts {
            routes: routes.to_vec(),
            exit,
            ..ApproveOpts::default()
        },
    )
    .unwrap();
    (cert, kp.private)
}

/// A lighthouse on loopback. Loopback endpoints are accepted (the test-only
/// switch), since every test daemon lives on 127.0.0.1.
pub fn start_lighthouse(ca_dir: &Path, port: u16, timing: lighthouse::Timing) -> LighthouseHandle {
    start_lighthouse_with(ca_dir, port, timing, true)
}

/// Like [`start_lighthouse`]; `allow_loopback = false` runs the production
/// endpoint rules.
pub fn start_lighthouse_with(
    ca_dir: &Path,
    port: u16,
    timing: lighthouse::Timing,
    allow_loopback: bool,
) -> LighthouseHandle {
    start_lighthouse_padded(ca_dir, port, timing, allow_loopback, None)
}

/// Like [`start_lighthouse_with`], with the lighthouse's `--pad-data`.
pub fn start_lighthouse_padded(
    ca_dir: &Path,
    port: u16,
    timing: lighthouse::Timing,
    allow_loopback: bool,
    pad_data: Option<PadData>,
) -> LighthouseHandle {
    let mut o = LighthouseOpts::new(
        ca_dir.to_path_buf(),
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
    );
    o.timing = timing;
    o.allow_loopback_endpoints = allow_loopback;
    o.pad_data = pad_data;
    lighthouse::start(o).unwrap()
}

pub struct Mesh {
    pub tmp: TempDir,
    pub ca_dir: PathBuf,
    pub ca_pub: [u8; 32],
    pub secret: [u8; 32],
    pub lh_addr: SocketAddr,
    lh: Option<LighthouseHandle>,
    strict: bool,
    lh_timing: lighthouse::Timing,
    lh_pad: Option<PadData>,
    lh_hold: Option<Arc<AtomicBool>>,
    /// The lighthouse also listens on TCP (loopback); its port once started.
    tcp: Option<u16>,
}

#[derive(Default)]
pub struct NodeCfg {
    pub routes: Vec<(Ipv4Addr, u8)>,
    pub exit: bool,
    pub relay_only: bool,
    pub no_accept_routes: bool,
    pub exit_node: Option<String>,
    pub forward: Option<bool>,
    pub local_subnets: Vec<(Ipv4Addr, u8)>,
    pub hooks: Option<Arc<dyn Hooks>>,
    pub timing: Option<Timing>,
    /// `host:port` to put in config.toml instead of the lighthouse's
    /// numeric address.
    pub lighthouse_host: Option<String>,
    /// Run with the production endpoint rules (loopback endpoints refused).
    pub strict_endpoints: bool,
    pub resolver: Option<meshd::node::Resolver>,
    /// The lighthouse address the node already knows at start (resolved
    /// just before, or remembered from an earlier run).
    pub lighthouse_hint: Option<SocketAddr>,
    pub local_ips: Vec<Ipv4Addr>,
    pub local_ips6: Vec<std::net::Ipv6Addr>,
    /// See `NodeOpts::wall_ahead`.
    pub wall_ahead: Option<Arc<std::sync::atomic::AtomicU32>>,
    /// A mesh secret other than the mesh's (a node that cannot talk to it).
    pub secret: Option<[u8; 32]>,
    /// `pad_data` of the node's configuration.
    pub pad_data: Option<PadData>,
    /// The node's whole secret state (wins over `secret`): a node that
    /// was enrolled at another epoch.
    pub secrets: Option<SecretSet>,
    /// `transport` of the node's configuration.
    pub transport: Option<meshd::transport::TransportMode>,
    /// `lighthouse_tcp` of the node's configuration; `Mesh::with_tcp`
    /// meshes fill in the lighthouse's TCP address when it is `None` and
    /// the transport is not `udp`.
    pub lighthouse_tcp: Option<String>,
    /// `lighthouse_web` of the node's configuration.
    pub lighthouse_web: Option<String>,
    /// `stealth` on, with this `stealth_ladder` (and the shortest gap and
    /// quiet time a configuration can ask for).
    pub stealth: Option<Vec<u64>>,
    /// `repair`.
    pub repair: meshd::config::RepairMode,
    /// `ipv6 = false`.
    pub no_ipv6: bool,
}

impl NodeCfg {
    /// A node that uses the TCP fallback only.
    pub fn tcp() -> NodeCfg {
        NodeCfg {
            transport: Some(meshd::transport::TransportMode::Tcp),
            ..NodeCfg::default()
        }
    }

    /// A node on `auto` (the default), with short fallback timers.
    pub fn auto() -> NodeCfg {
        NodeCfg {
            transport: Some(meshd::transport::TransportMode::Auto),
            ..NodeCfg::default()
        }
    }

    pub fn relay_only() -> NodeCfg {
        NodeCfg {
            relay_only: true,
            ..NodeCfg::default()
        }
    }
}

pub struct TestNode {
    pub name: String,
    pub cert: Cert,
    pub os: MemOs,
    pub handle: NodeHandle,
    pub dir: PathBuf,
    pub runtime: PathBuf,
}

impl TestNode {
    pub fn ip(&self) -> Ipv4Addr {
        self.cert.ip
    }

    /// Where to send datagrams to this node. The node binds the wildcard
    /// address, so `local_addr()` reads `0.0.0.0:<port>`; Linux delivers
    /// datagrams sent there to the local host but macOS does not ("No route
    /// to host"), so tests always target loopback explicitly.
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.handle.local_addr().port()))
    }

    pub fn v4(&self) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.handle.local_addr().port())
    }

    pub fn status(&self) -> meshd::node::Status {
        self.handle.status()
    }

    pub fn peer_path(&self, name: &str) -> Option<meshd::node::PathState> {
        self.status().peer(name).map(|p| p.path)
    }
}

impl Mesh {
    pub fn new() -> Mesh {
        Mesh::with(false)
    }

    /// A mesh whose lighthouse also listens on `[::1]` (see
    /// [`LighthouseHandle::local_addr6`]); only where there is IPv6.
    pub fn with_ipv6() -> Mesh {
        Mesh::build_opts(false, fast_lh_timing(), None, None, None, |o| {
            o.listen6 = Some("[::1]:0".parse().unwrap());
        })
    }

    /// A mesh whose lighthouse (and, with `strict_endpoints`, nodes) apply
    /// the production endpoint rules.
    pub fn strict() -> Mesh {
        Mesh::with(true)
    }

    /// A mesh whose lighthouse runs with `timing`.
    pub fn with_lighthouse_timing(timing: lighthouse::Timing) -> Mesh {
        Mesh::build(false, timing, None)
    }

    /// A mesh whose lighthouse runs with `timing` and `--pad-data pad`.
    pub fn with_lighthouse_pad(timing: lighthouse::Timing, pad: Option<PadData>) -> Mesh {
        Mesh::build(false, timing, pad)
    }

    /// A mesh whose lighthouse does not send SECRET messages while `hold`
    /// is set: a node can be looked at before it has learned of a rotation,
    /// and the test lets go when it chooses.
    pub fn with_secret_hold(hold: Arc<AtomicBool>) -> Mesh {
        Mesh::build_held(false, fast_lh_timing(), None, Some(hold))
    }

    fn with(strict: bool) -> Mesh {
        Mesh::build(strict, fast_lh_timing(), None)
    }

    /// [`Mesh::with_tcp`] whose lighthouse does not send SECRET messages
    /// while `hold` is set (see [`Mesh::with_secret_hold`]).
    pub fn with_tcp_secret_hold(hold: Arc<AtomicBool>) -> Mesh {
        let mut m = Mesh::build_tcp(
            false,
            fast_lh_timing(),
            None,
            Some(hold),
            Some(meshd::tcp::TcpLimits::default()),
        );
        m.tcp = Some(m.lh().tcp_addrs()[0].port());
        m
    }

    /// A mesh whose lighthouse also listens on TCP (127.0.0.1, any port).
    pub fn with_tcp() -> Mesh {
        Mesh::with_tcp_limits(meshd::tcp::TcpLimits::default())
    }

    /// [`Mesh::with_tcp`] with the TCP limits of the lighthouse.
    pub fn with_tcp_limits(limits: meshd::tcp::TcpLimits) -> Mesh {
        Mesh::with_tcp_custom(limits, |_| {})
    }

    /// [`Mesh::with_tcp_limits`], with the lighthouse's timers adjusted.
    pub fn with_tcp_custom(
        limits: meshd::tcp::TcpLimits,
        edit: impl FnOnce(&mut lighthouse::Timing),
    ) -> Mesh {
        let mut timing = fast_lh_timing();
        edit(&mut timing);
        let mut m = Mesh::build_tcp(false, timing, None, None, Some(limits));
        m.tcp = Some(m.lh().tcp_addrs()[0].port());
        m
    }

    /// A mesh whose lighthouse is configured for TCP, with its options
    /// edited by `edit` (listen addresses, bind retry, queue quota, ...).
    /// `tcp` is not read from the listener: the caller knows the address.
    pub fn with_tcp_opts(edit: impl FnOnce(&mut LighthouseOpts)) -> Mesh {
        let mut m = Mesh::build_opts(
            false,
            fast_lh_timing(),
            None,
            None,
            Some(meshd::tcp::TcpLimits::default()),
            edit,
        );
        m.tcp = m.lh().tcp_addrs().first().map(|a| a.port());
        m
    }

    /// A mesh with the lighthouse's options edited by `edit` (no TCP).
    pub fn with_lh_opts(edit: impl FnOnce(&mut LighthouseOpts)) -> Mesh {
        Mesh::build_opts(false, fast_lh_timing(), None, None, None, edit)
    }

    /// Where the lighthouse listens for TCP.
    pub fn tcp_addr(&self) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, self.tcp.expect("no TCP listener")))
    }

    fn build(strict: bool, lh_timing: lighthouse::Timing, lh_pad: Option<PadData>) -> Mesh {
        Mesh::build_held(strict, lh_timing, lh_pad, None)
    }

    fn lh_opts(
        ca_dir: &Path,
        port: u16,
        timing: lighthouse::Timing,
        loopback: bool,
        pad: Option<PadData>,
        hold: Option<Arc<AtomicBool>>,
    ) -> LighthouseOpts {
        let mut o = LighthouseOpts::new(
            ca_dir.to_path_buf(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
        );
        o.timing = timing;
        o.allow_loopback_endpoints = loopback;
        o.pad_data = pad;
        o.hold_secret_for_test = hold;
        o
    }

    fn build_held(
        strict: bool,
        lh_timing: lighthouse::Timing,
        lh_pad: Option<PadData>,
        lh_hold: Option<Arc<AtomicBool>>,
    ) -> Mesh {
        Mesh::build_tcp(strict, lh_timing, lh_pad, lh_hold, None)
    }

    fn build_tcp(
        strict: bool,
        lh_timing: lighthouse::Timing,
        lh_pad: Option<PadData>,
        lh_hold: Option<Arc<AtomicBool>>,
        tcp: Option<meshd::tcp::TcpLimits>,
    ) -> Mesh {
        Mesh::build_opts(strict, lh_timing, lh_pad, lh_hold, tcp, |_| {})
    }

    fn build_opts(
        strict: bool,
        lh_timing: lighthouse::Timing,
        lh_pad: Option<PadData>,
        lh_hold: Option<Arc<AtomicBool>>,
        tcp: Option<meshd::tcp::TcpLimits>,
        edit: impl FnOnce(&mut LighthouseOpts),
    ) -> Mesh {
        let tmp = TempDir::new();
        let ca_dir = tmp.join("lh");
        let ca_pub = init_ca(&ca_dir);
        let mut o = Mesh::lh_opts(
            &ca_dir,
            0,
            lh_timing.clone(),
            !strict,
            lh_pad,
            lh_hold.clone(),
        );
        if let Some(l) = tcp {
            o.listen_tcp = vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)];
            o.tcp = l;
        }
        edit(&mut o);
        let lh = lighthouse::start(o).unwrap();
        let lh_addr = lh.local_addr();
        let secret = secret_of(&ca_dir);
        Mesh {
            tmp,
            ca_dir,
            ca_pub,
            secret,
            lh_addr,
            lh: Some(lh),
            strict,
            lh_timing,
            lh_pad,
            lh_hold,
            tcp: None,
        }
    }

    pub fn lh(&self) -> &LighthouseHandle {
        self.lh.as_ref().expect("lighthouse is stopped")
    }

    pub fn stop_lighthouse(&mut self) {
        self.lh.take().expect("already stopped").shutdown();
    }

    /// Start the lighthouse again on the port it had.
    pub fn start_lighthouse_again(&mut self) {
        assert!(self.lh.is_none());
        let mut o = Mesh::lh_opts(
            &self.ca_dir,
            self.lh_addr.port(),
            self.lh_timing.clone(),
            !self.strict,
            self.lh_pad,
            self.lh_hold.clone(),
        );
        if let Some(p) = self.tcp {
            o.listen_tcp = vec![SocketAddrV4::new(Ipv4Addr::LOCALHOST, p)];
        }
        self.lh = Some(lighthouse::start(o).unwrap());
    }

    /// Issue a certificate and start a node with it.
    pub fn node(&self, name: &str, cfg: NodeCfg) -> TestNode {
        let (cert, key) = issue(&self.ca_dir, name, &cfg.routes, cfg.exit);
        self.node_with(name, cert, key, &self.ca_pub, cfg)
    }

    /// Start a node with an explicit certificate, key and CA key (to test
    /// foreign certificates).
    pub fn node_with(
        &self,
        name: &str,
        cert: Cert,
        key: [u8; 32],
        ca_pub: &[u8; 32],
        cfg: NodeCfg,
    ) -> TestNode {
        let dir = self.tmp.join(&format!("node-{name}"));
        let runtime = self.tmp.join(&format!("run-{name}"));
        fs::create_dir_all(&dir).unwrap();
        let host = cfg
            .lighthouse_host
            .clone()
            .unwrap_or_else(|| self.lh_addr.to_string());
        let mut config = Config::new(&host, ca_pub);
        config.relay_only = cfg.relay_only;
        config.accept_routes = !cfg.no_accept_routes;
        config.exit_node = cfg.exit_node;
        config.forward = cfg.forward;
        config.runtime_dir = runtime.clone();
        config.pad_data = cfg.pad_data;
        config.ipv6 = !cfg.no_ipv6;
        if let Some(t) = cfg.transport {
            config.transport = t;
        }
        config.lighthouse_tcp = cfg.lighthouse_tcp.clone().or_else(|| {
            self.tcp
                .map(|p| format!("127.0.0.1:{p}"))
                .filter(|_| config.transport != meshd::transport::TransportMode::Udp)
        });
        config.lighthouse_web = cfg.lighthouse_web.clone();
        if let Some(ladder) = &cfg.stealth {
            config.stealth = true;
            config.stealth_ladder = Some(ladder.clone());
            config.stealth_min_gap = Some(1);
            config.stealth_quiet_after = Some(1);
        }
        if cfg.repair != meshd::config::RepairMode::Auto {
            config.repair = cfg.repair;
        }
        let (dev, os) = mem_pair(&format!("mem-{name}"));
        let secrets = cfg
            .secrets
            .unwrap_or_else(|| SecretSet::initial(cfg.secret.unwrap_or(self.secret)));
        // what `meshd join` leaves behind: the node's files
        config.save(&meshd::config::config_path(&dir)).unwrap();
        meshd::config::write_secrets(&dir, &secrets).unwrap();
        let mut opts = NodeOpts::new(dir.clone(), config, cert.clone(), key, secrets, dev);
        opts.timing = cfg.timing.unwrap_or_else(fast_timing);
        opts.local_subnets = cfg.local_subnets;
        opts.wall_ahead = cfg.wall_ahead;
        opts.local_ips = cfg.local_ips;
        opts.local_ips6 = cfg.local_ips6;
        opts.resolver = cfg.resolver;
        opts.lighthouse_hint = cfg.lighthouse_hint;
        opts.allow_loopback_endpoints = !(cfg.strict_endpoints || self.strict);
        if let Some(h) = cfg.hooks {
            opts.hooks = h;
        }
        let handle = Node::start(opts).unwrap();
        TestNode {
            name: name.to_owned(),
            cert,
            os,
            handle,
            dir,
            runtime,
        }
    }

    /// Wait until every node has every other node in its peer table and a
    /// session to the lighthouse.
    pub fn wait_peers(&self, nodes: &[&TestNode]) {
        for n in nodes {
            for other in nodes.iter().filter(|o| o.name != n.name) {
                wait_until(
                    &format!("{} to learn about {}", n.name, other.name),
                    WAIT,
                    || n.status().peer(&other.name).is_some(),
                );
            }
        }
    }
}

/// A minimal IPv4 packet; `tag` makes the payload unique.
pub fn packet(src: Ipv4Addr, dst: Ipv4Addr, tag: u32) -> Vec<u8> {
    let len = 20 + 24;
    let mut p = vec![0u8; len];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    for (i, b) in p[20..].iter_mut().enumerate() {
        *b = (tag as u8).wrapping_add(i as u8) ^ (tag >> 8) as u8;
    }
    p[20..24].copy_from_slice(&tag.to_be_bytes());
    p
}

/// An IPv4 packet of exactly `total` bytes (at least 24); `tag` makes the
/// payload unique.
pub fn sized_packet(src: Ipv4Addr, dst: Ipv4Addr, total: usize, tag: u32) -> Vec<u8> {
    assert!(total >= 24);
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    for (i, b) in p[20..].iter_mut().enumerate() {
        *b = (tag as u8).wrapping_add(i as u8) ^ (tag >> 8) as u8 ^ (i >> 3) as u8;
    }
    p[20..24].copy_from_slice(&tag.to_be_bytes());
    p
}

/// Wait for exactly `pkt` to appear on `os`, skipping nothing: the next
/// packet delivered must be it.
pub fn expect_next(os: &MemOs, pkt: &[u8]) {
    let got = os
        .recv_timeout(WAIT)
        .unwrap_or_else(|| panic!("no packet delivered within {WAIT:?}"));
    assert_eq!(got, pkt, "delivered packet differs from the injected one");
}

/// Re-inject `pkt` at `from` until `to` receives it (for paths that need a
/// moment to come up). Returns once delivered.
pub fn deliver_eventually(from: &MemOs, to: &MemOs, pkt: &[u8], timeout: Duration) {
    let end = Instant::now() + timeout;
    while Instant::now() < end {
        from.inject(pkt);
        while let Some(got) = to.recv_timeout(Duration::from_millis(150)) {
            if got == pkt {
                return;
            }
        }
    }
    panic!("packet was never delivered");
}

/// Records every hook call.
#[derive(Default)]
pub struct RecordingHooks {
    pub routes: Mutex<Vec<Vec<RouteEntry>>>,
    pub exits: Mutex<Vec<Option<ExitInfo>>>,
    pub endpoints: Mutex<Vec<Vec<Ipv4Addr>>>,
}

impl Hooks for RecordingHooks {
    fn on_routes_changed(&self, r: &[RouteEntry]) {
        self.routes.lock().unwrap().push(r.to_vec());
    }
    fn on_exit_changed(&self, e: Option<&ExitInfo>) {
        self.exits.lock().unwrap().push(e.cloned());
    }
    fn on_endpoints_changed(&self, ips: &[Ipv4Addr]) {
        self.endpoints.lock().unwrap().push(ips.to_vec());
    }
}

/// Why a [`Raw`] handshake failed.
#[derive(Debug)]
pub enum ConnectError {
    /// No datagram came back within the read timeout (lost, or a stall).
    NoReply,
    Io(std::io::ErrorKind),
    /// Something came back that is no HS2.
    Undecodable(&'static str),
    /// An HS2 came back and the handshake refused it.
    Rejected(String),
}

/// A hand-driven protocol client: handshakes with a lighthouse (or node) and
/// then speaks raw messages.
pub struct Raw {
    pub sock: UdpSocket,
    pub obfs: Obfs,
    /// Every datagram this client sent or received, exactly as on the wire,
    /// for tests that look at the bytes.
    pub capture: std::cell::RefCell<Vec<Vec<u8>>>,
    pub peer: SocketAddr,
    pub sess: Session,
    pub local_idx: u32,
    pub remote_idx: u32,
    /// The serial of the certificate the other side showed.
    pub peer_serial: u64,
}

impl Raw {
    /// Does `peer` answer a first handshake message sealed under `secret`
    /// (any answer, within `wait`)? Goes no further: it leaves no session.
    pub fn answers(
        peer: SocketAddr,
        secret: &[u8; 32],
        cert: &Cert,
        key: &[u8; 32],
        wait: Duration,
    ) -> bool {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(wait)).unwrap();
        let obfs = Obfs::new(secret);
        let mut init = Initiator::new(key, cert.encode().unwrap()).unwrap();
        let hs1 = Packet::Hs1 {
            init_idx: rand::random::<u32>() | 1,
            msg: init.write_msg1().unwrap(),
        }
        .encode()
        .unwrap();
        sock.send_to(&seal_as(&obfs, PacketKind::Handshake, &hs1).unwrap(), peer)
            .unwrap();
        let mut buf = [0u8; 4096];
        sock.recv_from(&mut buf)
            .is_ok_and(|(n, _)| obfs.open(&buf[..n]).is_some())
    }

    /// Full initiator handshake; `None` if the other side never answers HS1
    /// or its certificate does not verify (see [`Raw::try_connect`]).
    pub fn connect(
        peer: SocketAddr,
        secret: &[u8; 32],
        cert: &Cert,
        key: &[u8; 32],
        ca_pub: &[u8; 32],
        expect_kind: Kind,
    ) -> Option<Raw> {
        Raw::try_connect(peer, secret, cert, key, ca_pub, expect_kind).ok()
    }

    /// [`Raw::connect`], saying why it failed. HS1 is sent once.
    pub fn try_connect(
        peer: SocketAddr,
        secret: &[u8; 32],
        cert: &Cert,
        key: &[u8; 32],
        ca_pub: &[u8; 32],
        expect_kind: Kind,
    ) -> Result<Raw, ConnectError> {
        // loopback of the peer's family
        let local = if peer.is_ipv6() {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let sock = UdpSocket::bind(local).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let obfs = Obfs::new(secret);
        let mut init = Initiator::new(key, cert.encode().unwrap()).unwrap();
        let idx = rand::random::<u32>() | 1;
        let m1 = init.write_msg1().unwrap();
        let hs1 = Packet::Hs1 {
            init_idx: idx,
            msg: m1,
        }
        .encode()
        .unwrap();
        let mut capture = Vec::new();
        let d1 = seal_as(&obfs, PacketKind::Handshake, &hs1).unwrap();
        sock.send_to(&d1, peer).unwrap();
        capture.push(d1);
        let mut buf = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        let plain = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ConnectError::NoReply);
            }
            sock.set_read_timeout(Some(left)).unwrap();
            let (n, _) = sock.recv_from(&mut buf).map_err(|e| match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                    ConnectError::NoReply
                }
                kind => ConnectError::Io(kind),
            })?;
            let plain = obfs
                .open(&buf[..n])
                .ok_or(ConnectError::Undecodable("does not open under the secret"))?
                .packet;
            // The OS may give this socket the port of one closed a moment
            // ago, whose session the lighthouse is still sending on. A node
            // ignores a transport packet for a session it does not know.
            if plain.first() == Some(&meshd::wire::PKT_DATA) {
                continue;
            }
            capture.push(buf[..n].to_vec());
            break plain;
        };
        sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let Ok(Packet::Hs2 {
            resp_idx,
            init_idx,
            msg,
        }) = Packet::decode(&plain)
        else {
            return Err(ConnectError::Undecodable("not an HS2"));
        };
        assert_eq!(init_idx, idx);
        let anchor = TrustAnchor {
            ca_pub,
            crl: None,
            now: now_unix(),
        };
        let acc = init
            .read_msg2(&msg, &anchor, |p| {
                assert_eq!(p.cert.kind, expect_kind);
                Ok(())
            })
            .map_err(|e| ConnectError::Rejected(e.into_error().to_string()))?;
        let (m3, sess, ident) = acc.write_msg3().unwrap();
        let hs3 = Packet::Hs3 { resp_idx, msg: m3 }.encode().unwrap();
        let d3 = seal_as(&obfs, PacketKind::Handshake, &hs3).unwrap();
        sock.send_to(&d3, peer).unwrap();
        capture.push(d3);
        Ok(Raw {
            sock,
            obfs,
            capture: std::cell::RefCell::new(capture),
            peer,
            sess,
            local_idx: idx,
            remote_idx: resp_idx,
            peer_serial: ident.cert.serial,
        })
    }

    /// The wire packet for `msg` on this session (a fresh counter each call).
    pub fn wire_packet(&mut self, msg: &Message) -> Vec<u8> {
        let (counter, ct) = self.sess.seal(&msg.encode().unwrap()).unwrap();
        Packet::Data {
            receiver_idx: self.remote_idx,
            counter,
            ciphertext: ct,
        }
        .encode()
        .unwrap()
    }

    /// Send `msg` on the session, padded as a node would pad it.
    pub fn send(&mut self, msg: &Message) {
        let wire = self.wire_packet(msg);
        let d = seal_as(&self.obfs, kind_of_message(msg), &wire).unwrap();
        send_to(&self.sock, &d, self.peer);
        self.capture.borrow_mut().push(d);
    }

    /// Send `msg` with no padding at all (what a hostile member does to get
    /// the biggest answer for the smallest request); the datagram's length.
    pub fn send_unpadded(&mut self, msg: &Message) -> usize {
        self.send_padded(msg, PadPolicy::None)
    }

    /// Send `msg` with exactly `pad` as its padding; the datagram's length.
    pub fn send_padded(&mut self, msg: &Message, pad: PadPolicy) -> usize {
        let wire = self.wire_packet(msg);
        let d = self.obfs.seal(kind_of_message(msg), &wire, pad).unwrap();
        send_to(&self.sock, &d, self.peer);
        self.capture.borrow_mut().push(d.clone());
        d.len()
    }

    /// Every datagram that arrives until `quiet` passes with nothing new,
    /// as `(datagram length, length without any padding)`: the second is
    /// what the packet inside would have taken on the wire unpadded.
    pub fn recv_lengths(&self, quiet: Duration) -> Vec<(usize, usize)> {
        let mut v = Vec::new();
        self.sock.set_read_timeout(Some(quiet)).unwrap();
        let mut buf = [0u8; 4096];
        while let Ok((n, _)) = self.sock.recv_from(&mut buf) {
            self.capture.borrow_mut().push(buf[..n].to_vec());
            if let Some(o) = self.obfs.open(&buf[..n]) {
                v.push((n, meshd::obfs::OVERHEAD + o.packet.len()));
            }
        }
        v
    }

    /// The datagram for an already encoded packet.
    pub fn datagram(&self, pkt: &[u8]) -> Vec<u8> {
        seal_as(&self.obfs, kind_of(pkt), pkt).unwrap()
    }

    /// Send an already encoded packet, wrapped in the obfuscation layer.
    pub fn send_packet(&self, pkt: &[u8]) {
        let d = self.datagram(pkt);
        send_to(&self.sock, &d, self.peer);
        self.capture.borrow_mut().push(d);
    }

    /// Next message for us within `timeout`.
    pub fn recv(&mut self, timeout: Duration) -> Option<Message> {
        let end = Instant::now() + timeout;
        loop {
            let left = end.checked_duration_since(Instant::now())?;
            self.sock
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .unwrap();
            let mut buf = [0u8; 4096];
            let Ok((n, _)) = self.sock.recv_from(&mut buf) else {
                return None;
            };
            self.capture.borrow_mut().push(buf[..n].to_vec());
            let Some(opened) = self.obfs.open(&buf[..n]) else {
                continue;
            };
            if let Ok(Packet::Data {
                receiver_idx,
                counter,
                ciphertext,
            }) = Packet::decode(&opened.packet)
            {
                if receiver_idx == self.local_idx {
                    if let Ok(plain) = self.sess.open(counter, &ciphertext) {
                        if let Ok(m) = Message::decode(&plain) {
                            return Some(m);
                        }
                    }
                }
            }
        }
    }

    /// Everything that arrives until `quiet` passes with nothing new.
    pub fn recv_all(&mut self, quiet: Duration) -> Vec<Message> {
        let mut v = Vec::new();
        while let Some(m) = self.recv(quiet) {
            v.push(m);
        }
        v
    }
}

/// A well-formed HS1 from a throwaway key: it parses, and answering it costs
/// the responder its Diffie-Hellman work. `idx` is the initiator index.
pub fn hs1_with_index(msg1: &[u8], idx: u32) -> Vec<u8> {
    Packet::Hs1 {
        init_idx: idx,
        msg: msg1.to_vec(),
    }
    .encode()
    .unwrap()
}

/// The msg1 of a fresh handshake from a throwaway key. Reused with a new
/// index each time it dodges the duplicate-HS1 cache.
pub fn fresh_msg1() -> Vec<u8> {
    let kp = generate_static_keypair().unwrap();
    let mut i = Initiator::new(&kp.private, vec![0u8; 8]).unwrap();
    i.write_msg1().unwrap()
}

/// Inject `pkt` at `from` once a second-ish until `to` receives it or `t`
/// passes; true if it was delivered.
pub fn try_deliver(from: &MemOs, to: &MemOs, pkt: &[u8], t: Duration) -> bool {
    let end = Instant::now() + t;
    while Instant::now() < end {
        from.inject(pkt);
        while let Some(got) = to.recv_timeout(Duration::from_millis(200)) {
            if got == pkt {
                return true;
            }
        }
    }
    false
}

/// A byte-only UDP tap: a forwarding proxy in front of `target` that records
/// every datagram in both directions and never holds the mesh secret. Each
/// client address gets a back socket of its own, so the target sees one
/// source per client.
pub struct Tap {
    pub addr: SocketAddr,
    log: Arc<Mutex<TapLog>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[derive(Default)]
struct TapLog {
    /// Client to target, in order.
    up: Vec<Vec<u8>>,
    /// Target to client, in order (including those dropped).
    down: Vec<Vec<u8>>,
    /// Datagrams from the target still to be swallowed.
    drop_down: usize,
    /// Swallow everything, both ways (a network that drops UDP).
    blocked: bool,
}

impl Tap {
    pub fn start(target: SocketAddr) -> Tap {
        let front = UdpSocket::bind("127.0.0.1:0").unwrap();
        front.set_nonblocking(true).unwrap();
        let addr = front.local_addr().unwrap();
        let log = Arc::new(Mutex::new(TapLog::default()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (log2, stop2) = (log.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut backs: Vec<(SocketAddr, UdpSocket)> = Vec::new();
            let mut buf = [0u8; 4096];
            while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
                let mut idle = true;
                while let Ok((n, client)) = front.recv_from(&mut buf) {
                    idle = false;
                    let i = match backs.iter().position(|(c, _)| *c == client) {
                        Some(i) => i,
                        None => {
                            let b = UdpSocket::bind("127.0.0.1:0").unwrap();
                            b.set_nonblocking(true).unwrap();
                            backs.push((client, b));
                            backs.len() - 1
                        }
                    };
                    let mut l = log2.lock().unwrap();
                    l.up.push(buf[..n].to_vec());
                    if l.blocked {
                        continue;
                    }
                    drop(l);
                    let _ = backs[i].1.send_to(&buf[..n], target);
                }
                for (client, back) in &backs {
                    while let Ok((n, from)) = back.recv_from(&mut buf) {
                        idle = false;
                        if from != target {
                            continue;
                        }
                        let mut l = log2.lock().unwrap();
                        l.down.push(buf[..n].to_vec());
                        if l.blocked {
                            continue;
                        }
                        if l.drop_down > 0 {
                            l.drop_down -= 1;
                            continue;
                        }
                        drop(l);
                        let _ = front.send_to(&buf[..n], client);
                    }
                }
                if idle {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        });
        Tap {
            addr,
            log,
            stop,
            thread: Some(thread),
        }
    }

    /// Swallow everything (`true`) or let it through again (`false`).
    pub fn set_blocked(&self, blocked: bool) {
        self.log.lock().unwrap().blocked = blocked;
    }

    /// Swallow the next `n` datagrams that come back from the target.
    pub fn drop_down(&self, n: usize) {
        self.log.lock().unwrap().drop_down = n;
    }

    /// Everything the clients sent so far.
    pub fn up(&self) -> Vec<Vec<u8>> {
        self.log.lock().unwrap().up.clone()
    }

    /// Everything the target sent back so far.
    pub fn down(&self) -> Vec<Vec<u8>> {
        self.log.lock().unwrap().down.clone()
    }
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A datagram as the previous wire version (meshd 0.2) built it: the same
/// layout and the same keys derived from the secret, with the labels
/// `meshd-obfs-v3`. What a node or lighthouse of the old release sends.
pub fn seal_as_previous_version(secret: &[u8; 32], packet: &[u8], ts: u32) -> Vec<u8> {
    use blake2::digest::Mac;
    use blake2::Blake2sMac256;
    use chacha20::cipher::{KeyIvInit, StreamCipher};
    let derive = |domain: &[u8]| -> [u8; 32] {
        let mut m =
            <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(*secret));
        m.update(domain);
        m.finalize().into_bytes().into()
    };
    let nonce: [u8; 24] = rand::random();
    let mut inner = ts.to_be_bytes().to_vec();
    inner.extend_from_slice(&u16::try_from(packet.len()).unwrap().to_be_bytes());
    inner.extend_from_slice(packet);
    chacha20::XChaCha20::new(
        &chacha20::Key::from(derive(b"meshd-obfs-v3 k_mask")),
        &chacha20::XNonce::from(nonce),
    )
    .apply_keystream(&mut inner);
    let mut out = nonce.to_vec();
    out.extend_from_slice(&inner);
    let mut m = <Blake2sMac256 as Mac>::new(&blake2::digest::Key::<Blake2sMac256>::from(derive(
        b"meshd-obfs-v3 k_tag",
    )));
    m.update(&out);
    out.extend_from_slice(&m.finalize().into_bytes()[..8]);
    out
}

/// A byte-only TCP tap: a forwarding proxy in front of `target` that records
/// every connection's bytes in both directions and never holds the mesh
/// secret. `stall` stops it from reading what the target sends (a reader
/// that never reads).
pub struct TcpTap {
    pub addr: SocketAddr,
    conns: Arc<Mutex<Vec<Arc<Mutex<TapConn>>>>>,
    stall: Arc<std::sync::atomic::AtomicBool>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    socks: Arc<Mutex<Vec<std::net::TcpStream>>>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

/// When each `read` of a proxy returned, and how many bytes.
pub type Chunks = Vec<(Instant, usize)>;

/// What passed through one proxied connection.
#[derive(Default)]
pub struct TapConn {
    /// Client to target.
    pub up: Vec<u8>,
    /// Target to client.
    pub down: Vec<u8>,
    /// What each `read` of the proxy returned, per direction, with the time
    /// it did: a peer with `TCP_NODELAY` makes one segment per write, so
    /// these are the segment sizes an observer on the wire sees (as long as
    /// the proxy keeps up, which loopback makes all but certain for the
    /// first flight of a connection).
    pub up_chunks: Chunks,
    pub down_chunks: Chunks,
}

impl TcpTap {
    pub fn start(target: SocketAddr) -> TcpTap {
        use std::io::{Read, Write};
        use std::net::{Shutdown, TcpListener, TcpStream};
        use std::sync::atomic::Ordering::Relaxed;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let addr = l.local_addr().unwrap();
        let conns: Arc<Mutex<Vec<Arc<Mutex<TapConn>>>>> = Arc::default();
        let stall = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tap = TcpTap {
            addr,
            conns: conns.clone(),
            stall: stall.clone(),
            stop: stop.clone(),
            socks: Arc::default(),
            threads: Mutex::new(Vec::new()),
        };
        let accept = {
            let (conns, stall, stop) = (conns.clone(), stall.clone(), stop.clone());
            let socks = tap.socks.clone();
            std::thread::spawn(move || {
                let mut workers = Vec::new();
                while !stop.load(Relaxed) {
                    let Ok((client, _)) = l.accept() else {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    };
                    // a small receive window: a reader that stops reading
                    // backs the sender up after a few kilobytes, not after
                    // the megabytes of an autotuned buffer
                    let server = {
                        use socket2::{Domain, Protocol, Socket, Type};
                        let sock =
                            Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
                        let _ = sock.set_recv_buffer_size(8192);
                        if sock.connect(&target.into()).is_err() {
                            continue;
                        }
                        TcpStream::from(sock)
                    };
                    client.set_nonblocking(false).unwrap();
                    socks.lock().unwrap().push(client.try_clone().unwrap());
                    let log = Arc::new(Mutex::new(TapConn::default()));
                    conns.lock().unwrap().push(log.clone());
                    for up in [true, false] {
                        let (mut from, mut to) = if up {
                            (client.try_clone().unwrap(), server.try_clone().unwrap())
                        } else {
                            (server.try_clone().unwrap(), client.try_clone().unwrap())
                        };
                        let (log, stall, stop) = (log.clone(), stall.clone(), stop.clone());
                        from.set_read_timeout(Some(Duration::from_millis(50)))
                            .unwrap();
                        workers.push(std::thread::spawn(move || {
                            let mut buf = [0u8; 8192];
                            while !stop.load(Relaxed) {
                                if !up && stall.load(Relaxed) {
                                    std::thread::sleep(Duration::from_millis(20));
                                    continue;
                                }
                                match from.read(&mut buf) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        {
                                            let mut l = log.lock().unwrap();
                                            if up {
                                                l.up.extend_from_slice(&buf[..n]);
                                                l.up_chunks.push((Instant::now(), n));
                                            } else {
                                                l.down.extend_from_slice(&buf[..n]);
                                                l.down_chunks.push((Instant::now(), n));
                                            }
                                        }
                                        if to.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                    Err(e)
                                        if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) => {}
                                    Err(_) => break,
                                }
                            }
                            let _ = to.shutdown(Shutdown::Both);
                            let _ = from.shutdown(Shutdown::Both);
                        }));
                    }
                }
                for w in workers {
                    let _ = w.join();
                }
            })
        };
        tap.threads.lock().unwrap().push(accept);
        tap
    }

    /// Stop reading what the target sends back (`true`), or go on.
    pub fn set_stalled(&self, stalled: bool) {
        self.stall
            .store(stalled, std::sync::atomic::Ordering::Relaxed);
    }

    /// Close every proxied connection now (both ends see a reset or EOF).
    pub fn drop_connections(&self) {
        for s in self.socks.lock().unwrap().drain(..) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    /// The chunks (see [`TapConn`]) of each connection, oldest first.
    pub fn chunks(&self) -> Vec<(Chunks, Chunks)> {
        self.conns
            .lock()
            .unwrap()
            .iter()
            .map(|c| {
                let c = c.lock().unwrap();
                (c.up_chunks.clone(), c.down_chunks.clone())
            })
            .collect()
    }

    /// A copy of what each connection carried so far, oldest first.
    pub fn connections(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.conns
            .lock()
            .unwrap()
            .iter()
            .map(|c| {
                let c = c.lock().unwrap();
                (c.up.clone(), c.down.clone())
            })
            .collect()
    }
}

impl Drop for TcpTap {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        for t in self.threads.lock().unwrap().drain(..) {
            let _ = t.join();
        }
    }
}
