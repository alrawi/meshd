//! Linux, every computer of the mesh: nothing reaches the mesh address, or
//! speaks from the mesh network, except through the mesh interface.
//!
//! Linux takes a packet for any of its addresses on any interface. Without
//! this, whoever is on the same link reaches what listens on the mesh address
//! only, and can send packets in a member's name (CVE-2019-14899 and what
//! `wg-quick` has had a rule against since 2019); and a router forwards a
//! stranger's IPv6 packet into the mesh with its own address as the source.
//!
//! So, before connection tracking (`raw` priority), an nft table
//! `inet meshd-in-<interface>`, or without nft a chain of that name in the
//! `raw` table of iptables and ip6tables, says in this order of what comes in:
//!
//! 1. on `lo`, the mesh interface, or the mesh interface of another meshd of
//!    this computer in the same mesh: it passes;
//! 2. from the address of a computer of the mesh that is known here, where a
//!    local network holds it too: dropped, but for a DHCP server's answer
//!    (UDP 67 to 68, not to our mesh address) on that network's interface;
//! 3. on an interface with a network inside the mesh network (its own, or one
//!    that a route of `main` leads to by it), from that network: it passes,
//!    but not to our mesh address (a guest's may);
//! 4. *from* the mesh network: dropped;
//! 5. on a guest's interface: it passes;
//! 6. *for* our mesh address: dropped.
//!
//! Guests are this computer's own containers and network namespaces, which go
//! on using its mesh address: a bridge that leads to nothing but virtual
//! interfaces, or a `veth` outside a container, as long as no default route
//! goes through it.
//!
//! Rule 3 is for a mesh made as wide as, say, 192.168.0.0/16: the local
//! network is then part of it, its route being the narrower one wins, and
//! without the exception the computer would be cut off from its own router.
//! Rule 2 keeps that from being a way in: whoever hands out addresses of the
//! mesh range (a café's router) still does not speak for a computer of the
//! mesh. (Where such a network is *reached* is the business of the routes: see
//! `linux_member_rule_cmd`.)
//! IPv6 has no such case: nobody has a network inside the mesh's `fd..` /48 by
//! chance. A local network that is *wider* than the mesh network needs none
//! either: the addresses they share lead into the mesh as it is.
//!
//! Interfaces, addresses and routes are looked at again as they change.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::platform::cmd::{answer, Cmd, Runner};
use crate::platform::ifaddrs::list_interfaces;
use crate::platform::net::{local_nets, network_of, IfEntry};
use crate::platform::state::{StateFile, StatusBoard};

/// What the rules are about.
#[derive(Clone, Copy, Debug)]
pub struct Protected {
    pub ip: Ipv4Addr,
    /// The mesh network: address and prefix length.
    pub net: (Ipv4Addr, u8),
    /// Our IPv6 mesh address and the mesh's /48, on a machine that has IPv6.
    pub v6: Option<(Ipv6Addr, Ipv6Addr)>,
}

/// The name of the nft table and of the iptables chain.
pub fn guard_name(mesh_if: &str) -> String {
    format!("meshd-in-{mesh_if}")
}

/// What the rules depend on besides [`Protected`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// The mesh interfaces of other meshds of this computer in the same mesh.
    pub meshes: Vec<String>,
    /// The interfaces that lead to this computer's own guests only.
    pub guests: Vec<String>,
    /// Networks behind interfaces that lie inside the mesh network.
    pub inside: Vec<(String, Ipv4Addr, u8)>,
    /// The known computers of the mesh whose address one of those holds too.
    pub held: Vec<(Ipv4Addr, String)>,
    /// Routers (interface, address) that have the address of one of them.
    pub routers: Vec<(String, Ipv4Addr, String)>,
    /// Networks of interfaces that the mesh network lies inside (no rule, but
    /// said).
    pub around: Vec<(String, Ipv4Addr, u8)>,
    /// Interfaces that give this computer itself the address of one of them
    /// (said only).
    pub own: Vec<(String, Ipv4Addr, String)>,
    /// The interfaces of other meshds of this computer whose mesh network
    /// overlaps this one's (said only).
    pub rivals: Vec<(String, Ipv4Addr, u8)>,
}

/// The nft script (replacing a table that is already there, atomically).
pub fn nft_guard_script(mesh_if: &str, p: &Protected, seen: &Seen) -> String {
    let t = guard_name(mesh_if);
    let set = |names: &mut dyn Iterator<Item = &str>| {
        let names: Vec<String> = names.map(|i| format!("\"{i}\"")).collect();
        format!("iifname {{ {} }} accept", names.join(", "))
    };
    let meshes = seen.meshes.iter().map(String::as_str);
    let mut rules = vec![set(&mut ["lo", mesh_if].into_iter().chain(meshes))];
    for (dev, ip) in dhcp_servers(seen) {
        rules.push(format!(
            "iifname \"{dev}\" ip saddr {ip} ip daddr != {} udp sport 67 udp dport 68 accept",
            p.ip
        ));
    }
    if !seen.held.is_empty() {
        let held: Vec<String> = seen.held.iter().map(|(ip, _)| ip.to_string()).collect();
        rules.push(format!("ip saddr {{ {} }} drop", held.join(", ")));
    }
    for (dev, net, len) in &seen.inside {
        let but = if seen.guests.contains(dev) {
            String::new()
        } else {
            format!(" ip daddr != {}", p.ip)
        };
        rules.push(format!(
            "iifname \"{dev}\" ip saddr {net}/{len}{but} accept"
        ));
    }
    rules.push(format!("ip saddr {}/{} drop", p.net.0, p.net.1));
    if let Some((_, prefix)) = p.v6 {
        rules.push(format!("ip6 saddr {prefix}/48 drop"));
    }
    if !seen.guests.is_empty() {
        rules.push(set(&mut seen.guests.iter().map(String::as_str)));
    }
    rules.push(format!("ip daddr {} drop", p.ip));
    if let Some((ip, _)) = p.v6 {
        rules.push(format!("ip6 daddr {ip} drop"));
    }
    let rules: String = rules.iter().map(|r| format!("\t\t{r}\n")).collect();
    format!(
        "add table inet {t}\n\
         delete table inet {t}\n\
         table inet {t} {{\n\
         \tchain prerouting {{\n\
         \t\ttype filter hook prerouting priority -300; policy accept;\n\
         {rules}\
         \t}}\n\
         }}\n"
    )
}

/// The held addresses, each with the interfaces of the networks that hold it.
fn dhcp_servers(seen: &Seen) -> Vec<(&str, Ipv4Addr)> {
    let mut v: Vec<(&str, Ipv4Addr)> = seen
        .inside
        .iter()
        .flat_map(|(dev, net, len)| {
            let held = seen.held.iter().map(|(ip, _)| *ip);
            held.filter(|ip| network_of(*ip, *len) == *net)
                .map(|ip| (dev.as_str(), ip))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

fn nft_list(mesh_if: &str) -> Cmd {
    Cmd::new("nft", &["list", "table", "inet", &guard_name(mesh_if)])
}

fn nft_delete(mesh_if: &str) -> Cmd {
    Cmd::new("nft", &["delete", "table", "inet", &guard_name(mesh_if)])
}

fn ipt(prog: &str, args: &[&str]) -> Cmd {
    let mut a = vec!["-w", "5", "-t", "raw"];
    a.extend(args);
    Cmd::new(prog, &a)
}

/// The rules of the chain for one family, in the order of the module comment.
fn chain_rules(
    mesh_if: &str,
    ip: &str,
    net: &str,
    seen: &Seen,
    inside: &[(String, Ipv4Addr, u8)],
) -> Vec<Vec<String>> {
    let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    let pass = |i: &str| s(&["-i", i, "-j", "RETURN"]);
    let meshes = seen.meshes.iter().map(String::as_str);
    let mut rules: Vec<_> = ["lo", mesh_if]
        .into_iter()
        .chain(meshes)
        .map(pass)
        .collect();
    // (IPv6 has no exception, and so nothing to hold back from one)
    if !inside.is_empty() {
        for (dev, from) in dhcp_servers(seen) {
            let from = from.to_string();
            rules.push(s(&[
                "-i", dev, "-s", &from, "!", "-d", ip, "-p", "udp", "--sport", "67", "--dport",
                "68", "-j", "RETURN",
            ]));
        }
        for (held, _) in &seen.held {
            rules.push(s(&["-s", &held.to_string(), "-j", "DROP"]));
        }
    }
    for (dev, from, len) in inside {
        let from = format!("{from}/{len}");
        let mut rule = s(&["-i", dev, "-s", &from]);
        if !seen.guests.contains(dev) {
            rule.extend(s(&["!", "-d", ip]));
        }
        rule.extend(s(&["-j", "RETURN"]));
        rules.push(rule);
    }
    rules.push(s(&["-s", net, "-j", "DROP"]));
    rules.extend(seen.guests.iter().map(|g| pass(g)));
    rules.push(s(&["-d", ip, "-j", "DROP"]));
    rules
}

/// The program and the chain's rules for each family.
fn families(mesh_if: &str, p: &Protected, seen: &Seen) -> Vec<(&'static str, Vec<Vec<String>>)> {
    let net = format!("{}/{}", p.net.0, p.net.1);
    let mut v = vec![(
        "iptables",
        chain_rules(mesh_if, &p.ip.to_string(), &net, seen, &seen.inside),
    )];
    if let Some((ip, prefix)) = p.v6 {
        let net = format!("{prefix}/48");
        v.push((
            "ip6tables",
            chain_rules(mesh_if, &ip.to_string(), &net, seen, &[]),
        ));
    }
    v
}

fn ran(runner: &dyn Runner, cmd: &Cmd) -> std::result::Result<String, String> {
    match runner.run(cmd) {
        Ok(o) if o.ok => Ok(o.stdout),
        Ok(o) => Err(format!("`{cmd}` failed: {}", o.stderr.trim())),
        Err(e) => Err(format!("cannot run `{}`: {e}", cmd.prog)),
    }
}

/// Take the chain out of one family's `raw` table. Returns whether nothing of
/// it is left.
fn remove_chain(runner: &dyn Runner, prog: &str, mesh_if: &str) -> bool {
    let chain = guard_name(mesh_if);
    let list = ipt(prog, &["-S", &chain]);
    // (no chain, or no such program: nothing to take out)
    if ran(runner, &list).is_err() {
        return true;
    }
    let jump = ipt(prog, &["-D", "PREROUTING", "-j", &chain]);
    // (more than one if something doubled it)
    for _ in 0..8 {
        if ran(runner, &jump).is_err() {
            break;
        }
    }
    let _ = ran(runner, &ipt(prog, &["-F", &chain]));
    ran(runner, &ipt(prog, &["-X", &chain])).is_ok()
}

fn install_chain(
    runner: &dyn Runner,
    prog: &str,
    mesh_if: &str,
    rules: &[Vec<String>],
) -> std::result::Result<(), String> {
    let chain = guard_name(mesh_if);
    remove_chain(runner, prog, mesh_if);
    ran(runner, &ipt(prog, &["-N", &chain]))?;
    for rule in rules {
        let mut a = vec!["-A", chain.as_str()];
        a.extend(rule.iter().map(String::as_str));
        ran(runner, &ipt(prog, &a))?;
    }
    ran(runner, &ipt(prog, &["-I", "PREROUTING", "1", "-j", &chain]))?;
    Ok(())
}

/// Remove what an earlier run left for `mesh_if`, if anything.
pub fn remove_stale_guard(runner: &dyn Runner, mesh_if: &str) {
    if ran(runner, &nft_delete(mesh_if)).is_ok() {
        crate::errln!(
            "meshd: removed a stale nft table `inet {}` from an earlier run",
            guard_name(mesh_if)
        );
    }
    remove_chain(runner, "iptables", mesh_if);
    remove_chain(runner, "ip6tables", mesh_if);
}

struct MainRoute {
    dev: String,
    net: Ipv4Addr,
    len: u8,
    gateway: Option<Ipv4Addr>,
}

/// The routes of the main table, from `/proc/net/route` (no program is run).
fn main_routes(procfs: &Path) -> Vec<MainRoute> {
    let text = std::fs::read_to_string(procfs.join("net/route")).unwrap_or_default();
    let address = |hex: &str| {
        let n = u32::from_str_radix(hex, 16).ok()?;
        Some(Ipv4Addr::from(n.to_ne_bytes()))
    };
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let gateway = address(w.get(2)?)?;
            Some(MainRoute {
                dev: w[0].to_owned(),
                net: address(w.get(1)?)?,
                len: u32::from(address(w.get(7)?)?).count_ones() as u8,
                gateway: (!gateway.is_unspecified()).then_some(gateway),
            })
        })
        .collect()
}

/// The interfaces that default routes of the main table go through.
fn default_route_devs(procfs: &Path) -> BTreeSet<String> {
    let read = |f: &str| std::fs::read_to_string(procfs.join("net").join(f)).unwrap_or_default();
    let v4 = read("route");
    let v4 = v4.lines().skip(1).filter_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask
        (w.get(1) == Some(&"00000000") && w.get(7) == Some(&"00000000")).then(|| w[0].to_owned())
    });
    let v6 = read("ipv6_route");
    let v6 = v6.lines().filter_map(|l| {
        let w: Vec<&str> = l.split_whitespace().collect();
        // destination, prefix length, ..., interface last
        let default = w.len() == 10 && w[0].bytes().all(|b| b == b'0') && w[1] == "00";
        (default && w[9] != "lo").then(|| w[9].to_owned())
    });
    v4.chain(v6).collect()
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// The `veth` interfaces, as `ip -o link show type veth` lists them.
fn veth_names(listing: &str) -> BTreeSet<String> {
    listing
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .map(|n| n.trim_end_matches(':').split('@').next().unwrap_or(n))
        .map(str::to_owned)
        .collect()
}

/// The `veth` interfaces of this machine, as `ip` last listed them. Only `ip`
/// can tell, and it is asked only when the interfaces are others than then (by
/// name and number: a name can come back): a daemon at rest starts no program.
#[derive(Debug, Default)]
pub struct Veths(Mutex<Option<Listed>>);

/// The interfaces (name, number) of the last look, and the veths among them.
type Listed = (Vec<(String, String)>, BTreeSet<String>);

impl Veths {
    fn get(&self, runner: &dyn Runner, sys_net: &Path) -> BTreeSet<String> {
        let have: Vec<(String, String)> = dir_names(sys_net)
            .into_iter()
            .map(|n| {
                let index = std::fs::read_to_string(sys_net.join(&n).join("ifindex"));
                (n, index.unwrap_or_default())
            })
            .collect();
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((of, veths)) = &*last {
            if *of == have {
                return veths.clone();
            }
        }
        let cmd = Cmd::new("ip", &["-o", "link", "show", "type", "veth"]);
        match ran(runner, &cmd) {
            Ok(listing) => {
                let veths = veth_names(&listing);
                *last = Some((have, veths.clone()));
                veths
            }
            // (asked again at the next look)
            Err(_) => BTreeSet::new(),
        }
    }
}

/// What tells this computer's own guests from what leads away from it:
/// `/sys/class/net`, `/proc`, and whether meshd runs in a container.
#[derive(Clone, Debug)]
pub struct Host {
    pub sys_net: PathBuf,
    pub procfs: PathBuf,
    pub container: bool,
    /// The `veth` interfaces, kept from one look to the next.
    pub veths: Arc<Veths>,
}

impl Host {
    pub fn real() -> Host {
        Host {
            sys_net: "/sys/class/net".into(),
            procfs: "/proc".into(),
            container: in_container(Path::new("/")),
            veths: Arc::default(),
        }
    }

    /// Of `names`, the network cards: what leads away from this computer and
    /// is no tunnel. See [`is_card`].
    pub fn cards(&self, runner: &dyn Runner, mesh_if: &str, mut names: Vec<String>) -> Vec<String> {
        let guests = self.guests(runner, mesh_if);
        let veths = self.veths.get(runner, &self.sys_net);
        names.retain(|n| !guests.contains(n) && is_card(&self.sys_net, &veths, n));
        names
    }

    /// The interfaces that lead to this computer's own guests only.
    pub fn guests(&self, runner: &dyn Runner, mesh_if: &str) -> Vec<String> {
        own_guests(
            &self.sys_net,
            &self.veths.get(runner, &self.sys_net),
            &default_route_devs(&self.procfs),
            self.container,
            mesh_if,
        )
    }
}

/// Where this computer's own guests are (see the module comment). `sys_net` is
/// `/sys/class/net`.
fn own_guests(
    sys_net: &Path,
    veths: &BTreeSet<String>,
    defaults: &BTreeSet<String>,
    container: bool,
    mesh_if: &str,
) -> Vec<String> {
    let names = dir_names(sys_net);
    let is = |name: &str, what: &str| sys_net.join(name).join(what).exists();
    // what a bridge leads to: veth and TAP stay on this computer; a network
    // card, a VLAN or a tunnel leads away from it
    let stays = |port: &String| veths.contains(port) || is(port, "tun_flags");
    names
        .into_iter()
        .filter(|n| n != mesh_if && n != "lo" && !defaults.contains(n))
        // (a name that could not stand in the rules is no guest's)
        .filter(|n| crate::config::validate_interface(n).is_ok())
        .filter(|n| {
            if is(n, "bridge") {
                dir_names(&sys_net.join(n).join("brif")).iter().all(stays)
            } else {
                // (a port of a bridge: its packets come in on the bridge. In a
                // container, the far end of a veth is the computer's link.)
                !container && veths.contains(n) && !is(n, "master")
            }
        })
        .collect()
}

/// Is `name` the mesh interface of another meshd in the same mesh? The alias
/// says which mesh, but a card that was lent to a container and came back
/// keeps one: it counts on a TUN only, or on a `veth` with the hardware address
/// that the meshd of the noted owner gives its pair.
fn is_other_mesh(sys_net: &Path, name: &str, alias: &str) -> bool {
    let dir = sys_net.join(name);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    let theirs = read("ifalias");
    let theirs = theirs.trim_end_matches('\n');
    if theirs == alias {
        return dir.join("tun_flags").exists();
    }
    #[cfg(target_os = "linux")]
    if let Some(owner) = theirs.strip_prefix(alias).and_then(|r| r.strip_prefix(' ')) {
        let (mac, _) = crate::platform::veth::macs(owner, name);
        let mac: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
        return read("address").trim() == mac.join(":");
    }
    false
}

/// The mesh network of another meshd's interface, from its alias, if `name` is
/// one by the measure of [`is_other_mesh`].
fn mesh_of(sys_net: &Path, name: &str) -> Option<(Ipv4Addr, u8)> {
    let alias = std::fs::read_to_string(sys_net.join(name).join("ifalias")).ok()?;
    let range = alias.strip_prefix("meshd ")?.split_whitespace().next()?;
    let (net, len) = crate::cert::parse_cidr(range).ok()?;
    is_other_mesh(sys_net, name, &format!("meshd {range}")).then_some((net, len))
}

/// Is this a tunnel (TUN or TAP, WireGuard, an overlay, IP in IP)? A PPP
/// link is none: it is the line to the provider as often as not.
pub(crate) fn is_tunnel(sys_net: &Path, name: &str) -> bool {
    let dir = sys_net.join(name);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap_or_default();
    // (the numbers of include/uapi/linux/if_arp.h: tunnel, tunnel6, sit,
    // gre, ip6gre, none)
    dir.join("tun_flags").exists()
        || ["768", "769", "776", "778", "823", "65534"].contains(&read("type").trim())
        || read("uevent")
            .lines()
            .any(|l| ["DEVTYPE=wireguard", "DEVTYPE=vxlan", "DEVTYPE=geneve"].contains(&l))
}

/// Is `name`, which is no guest's, a network card, or something that is one as
/// far as a stranger can tell: a VLAN, a bond, a bridge with one of them, and
/// in a container the far end of a `veth`? A port of a bridge is not looked
/// at: its packets come in on the bridge.
fn is_card(sys_net: &Path, veths: &BTreeSet<String>, name: &str) -> bool {
    let dir = sys_net.join(name);
    if is_tunnel(sys_net, name) || dir.join("brport").exists() {
        return false;
    }
    !dir.join("bridge").exists()
        || dir_names(&dir.join("brif"))
            .iter()
            .any(|port| !is_tunnel(sys_net, port) && !veths.contains(port))
}

/// Is meshd itself inside a container? `root` is `/`.
fn in_container(root: &Path) -> bool {
    let marked = ["run/systemd/container", "run/.containerenv", ".dockerenv"]
        .iter()
        .any(|p| root.join(p).exists());
    // LXC without systemd writes no file: it tells the first process
    marked
        || std::fs::read(root.join("proc/1/environ"))
            .is_ok_and(|env| env.split(|&b| b == 0).any(|v| v.starts_with(b"container=")))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Backend {
    Nft,
    Iptables,
}

struct Installed {
    backend: Backend,
    seen: Seen,
    /// How it was listed right after it went in.
    listing: Option<String>,
}

#[derive(Default)]
struct Inner {
    installed: Option<Installed>,
    failed: bool,
    overlaps: Vec<String>,
}

/// The rules of one meshd instance.
pub struct Guard {
    runner: Arc<dyn Runner>,
    mesh_if: String,
    protect: Protected,
    state: Arc<StateFile>,
    board: Arc<StatusBoard>,
    /// `/sys/class/net` and `/proc`, replaceable in tests.
    pub sys_net: PathBuf,
    pub procfs: PathBuf,
    pub container: bool,
    /// The owner of our pair (see `veth::owner_of`), where the mesh
    /// interface is one: noted in its alias for [`is_other_mesh`].
    pub veth_owner: Option<String>,
    /// The addresses of this computer's interfaces.
    pub addrs: Box<dyn Fn() -> Vec<IfEntry> + Send + Sync>,
    veths: Arc<Veths>,
    /// The other computers known here.
    members: Mutex<BTreeMap<Ipv4Addr, String>>,
    inner: Mutex<Inner>,
    repairs: AtomicU32,
}

impl Guard {
    pub fn new(
        runner: Arc<dyn Runner>,
        mesh_if: &str,
        protect: Protected,
        state: Arc<StateFile>,
        board: Arc<StatusBoard>,
    ) -> Guard {
        Guard {
            runner,
            mesh_if: mesh_if.to_owned(),
            protect,
            state,
            board,
            sys_net: Host::real().sys_net,
            procfs: Host::real().procfs,
            container: Host::real().container,
            veth_owner: None,
            addrs: Box::new(|| list_interfaces().unwrap_or_default()),
            veths: Arc::default(),
            members: Mutex::default(),
            inner: Mutex::new(Inner::default()),
            repairs: AtomicU32::new(0),
        }
    }

    /// The computers of the mesh that are known here, as they are now.
    pub fn set_members(&self, members: &[(Ipv4Addr, String)]) {
        *self.members.lock().unwrap_or_else(PoisonError::into_inner) =
            members.iter().cloned().collect();
        self.sync();
    }

    /// How many times the rules had to be installed again.
    pub fn repairs(&self) -> u32 {
        self.repairs.load(Ordering::SeqCst)
    }

    fn seen(&self) -> Seen {
        let host = Host {
            sys_net: self.sys_net.clone(),
            procfs: self.procfs.clone(),
            container: self.container,
            veths: self.veths.clone(),
        };
        let guests = host.guests(&*self.runner, &self.mesh_if);
        // the mesh interface of another meshd of this computer in the same
        // mesh: what comes in there comes from the mesh too
        let alias = self.alias();
        let mut meshes = dir_names(&self.sys_net);
        meshes.retain(|n| {
            *n != self.mesh_if
                && is_other_mesh(&self.sys_net, n, &alias)
                && crate::config::validate_interface(n).is_ok()
        });
        let (mesh, mesh_len) = self.protect.net;
        let members = self
            .members
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let within = |net: Ipv4Addr, len: u8| {
            len >= mesh_len && network_of(net, mesh_len) == network_of(mesh, mesh_len)
        };
        let elsewhere = |dev: &str| {
            dev != self.mesh_if
                && dev != "lo"
                && !meshes.iter().any(|m| m == dev)
                && crate::config::validate_interface(dev).is_ok()
        };
        let (mut inside, mut around) = (Vec::new(), Vec::new());
        // a member's address that is this computer's own on another interface
        let mut own = Vec::new();
        for entry in (self.addrs)() {
            let dev = entry.name.clone();
            if !elsewhere(&dev) {
                continue;
            }
            if let Some(name) = members.get(&entry.ip) {
                own.push((dev.clone(), entry.ip, name.clone()));
            }
            for (net, len) in local_nets(&[entry], &self.mesh_if).subnets {
                if within(net, len) {
                    inside.push((dev.clone(), net, len));
                } else if len < mesh_len && network_of(mesh, len) == net {
                    around.push((dev.clone(), net, len));
                }
            }
        }
        // and what the routes lead to by an interface: a network behind a
        // router is as local as one's own
        let mut routers = Vec::new();
        for r in main_routes(&self.procfs) {
            if !elsewhere(&r.dev) {
                continue;
            }
            if let Some(name) = r.gateway.and_then(|g| members.get(&g)) {
                let gateway = r.gateway.unwrap_or(r.net);
                routers.push((r.dev.clone(), gateway, name.clone()));
            }
            // (never one for a member's address alone)
            if r.len > 0 && within(r.net, r.len) && !(r.len == 32 && members.contains_key(&r.net)) {
                inside.push((r.dev, r.net, r.len));
            }
        }
        for list in [&mut inside, &mut around] {
            list.sort();
            list.dedup();
        }
        routers.sort();
        routers.dedup();
        own.sort();
        own.dedup();
        let held = members
            .into_iter()
            .filter(|(ip, _)| {
                inside
                    .iter()
                    .any(|(_, net, len)| network_of(*ip, *len) == *net)
            })
            .collect();
        // another meshd of this computer, with a mesh network that overlaps
        let mut rivals = Vec::new();
        for dev in dir_names(&self.sys_net) {
            if dev == self.mesh_if {
                continue;
            }
            let Some((theirs, their_len)) = mesh_of(&self.sys_net, &dev) else {
                continue;
            };
            let short = their_len.min(mesh_len);
            if network_of(theirs, short) == network_of(mesh, short) {
                rivals.push((dev, theirs, their_len));
            }
        }
        rivals.sort();
        Seen {
            meshes,
            guests,
            inside,
            held,
            routers,
            around,
            own,
            rivals,
        }
    }

    /// What a mesh interface is marked with, for [`Guard::seen`] of others.
    fn alias(&self) -> String {
        let (net, prefix) = self.protect.net;
        format!("meshd {net}/{prefix}")
    }

    /// The rules as they are listed now: `None`, a tool did not answer in
    /// time, so nothing is known; `Some(None)`, they are not all there.
    fn listing(&self, backend: Backend) -> Option<Option<String>> {
        let said = |cmd: Cmd| Some(answer(&*self.runner, &cmd)?.map(|o| o.stdout));
        match backend {
            Backend::Nft => said(nft_list(&self.mesh_if)),
            Backend::Iptables => {
                let chain = guard_name(&self.mesh_if);
                let mut all = String::new();
                for (prog, _) in families(&self.mesh_if, &self.protect, &Seen::default()) {
                    let jump = ipt(prog, &["-C", "PREROUTING", "-j", &chain]);
                    if said(jump)?.is_none() {
                        return Some(None);
                    }
                    let Some(rules) = said(ipt(prog, &["-S", &chain]))? else {
                        return Some(None);
                    };
                    all += &rules;
                }
                Some(Some(all))
            }
        }
    }

    fn put_in(&self, seen: &Seen) -> std::result::Result<Backend, String> {
        self.state
            .update(|c| c.guard = true)
            .map_err(|e| e.to_string())?;
        // (an `ip` that cannot: another meshd here then drops what we receive)
        let mut alias = self.alias();
        if let Some(owner) = &self.veth_owner {
            alias = format!("{alias} {owner}");
        }
        let mark = ["link", "set", "dev", &self.mesh_if, "alias", &alias];
        let _ = ran(&*self.runner, &Cmd::new("ip", &mark));
        let script = nft_guard_script(&self.mesh_if, &self.protect, seen);
        let nft = Cmd::new("nft", &["-f", "-"]).stdin(script);
        let Err(nft) = ran(&*self.runner, &nft) else {
            // (a chain from before, if iptables did it then)
            for (prog, _) in families(&self.mesh_if, &self.protect, &Seen::default()) {
                remove_chain(&*self.runner, prog, &self.mesh_if);
            }
            return Ok(Backend::Nft);
        };
        let _ = ran(&*self.runner, &nft_delete(&self.mesh_if));
        for (prog, rules) in families(&self.mesh_if, &self.protect, seen) {
            install_chain(&*self.runner, prog, &self.mesh_if, &rules)
                .map_err(|e| format!("{nft}; {e}"))?;
        }
        Ok(Backend::Iptables)
    }

    /// What the status says where the mesh network and a local one overlap.
    fn overlaps(&self, seen: &Seen) -> Vec<String> {
        let (net, len) = self.protect.net;
        let inside = seen.inside.iter().map(|(dev, n, l)| {
            let held: Vec<String> = seen
                .held
                .iter()
                .filter(|(ip, _)| network_of(*ip, *l) == *n)
                // (one that is this computer's own here is said below)
                .filter(|(ip, _)| !seen.own.iter().any(|(_, mine, _)| mine == ip))
                .map(|(ip, name)| format!("{ip} ({name})"))
                .collect();
            let held = match held.len() {
                0 => "none".to_owned(),
                1..=8 => held.join(", "),
                more => format!("{} and {} more", held[..8].join(", "), more - 8),
            };
            format!(
                "warning: a network of {dev} ({n}/{l}) lies inside the mesh network \
                 ({net}/{len}): what comes from it is let in. Held for the computers of the \
                 mesh, whatever is there: {held}. An address of a computer not yet known here \
                 may be answered by somebody else"
            )
        });
        let routers = seen.routers.iter().map(|(dev, ip, name)| {
            format!(
                "warning: the router on {dev} has the address {ip} of {name}: what goes through \
                 the router goes on, what is sent to {ip} goes to {name}"
            )
        });
        let around = seen.around.iter().map(|(dev, n, l)| {
            format!(
                "warning: the mesh network ({net}/{len}) lies inside the network of {dev} \
                 ({n}/{l}): the addresses they share lead into the mesh, not to that network"
            )
        });
        let own = seen.own.iter().map(|(dev, ip, name)| {
            format!(
                "warning: {dev} gives this computer itself the address {ip} of {name}: what is \
                 sent to {ip} stays here and does not reach {name}"
            )
        });
        let rivals = seen.rivals.iter().map(|(dev, n, l)| {
            format!(
                "warning: {dev} belongs to another meshd of this computer, and its mesh network \
                 ({n}/{l}) overlaps this one ({net}/{len}): one of the two gets what is meant for \
                 computers of the other. Give them different mesh networks"
            )
        });
        inside
            .chain(routers)
            .chain(around)
            .chain(own)
            .chain(rivals)
            .collect()
    }

    fn install(&self, g: &mut Inner, seen: Seen) {
        let overlaps = self.overlaps(&seen);
        if overlaps != g.overlaps {
            for line in &overlaps {
                crate::errln!("meshd: {line}");
            }
            g.overlaps.clone_from(&overlaps);
        }
        match self.put_in(&seen) {
            Ok(backend) => {
                g.installed = Some(Installed {
                    listing: self.listing(backend).flatten(),
                    backend,
                    seen,
                });
                g.failed = false;
                self.board.set("guard", overlaps);
            }
            Err(e) => {
                g.installed = None;
                if !g.failed {
                    crate::errln!(
                        "meshd: WARNING: nothing keeps the link from the mesh address: {e}"
                    );
                }
                g.failed = true;
                self.board.set(
                    "guard",
                    vec![format!(
                        "warning: the mesh address can be reached from the local network: {e}"
                    )],
                );
            }
        }
    }

    /// Follow the interfaces and routes (cheap: nothing is done while they
    /// stay as they were).
    pub fn sync(&self) {
        let seen = self.seen();
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if g.installed.as_ref().is_none_or(|i| i.seen != seen) {
            self.install(&mut g, seen);
        }
    }

    /// [`Guard::sync`], and put the rules back if something removed them.
    pub fn refresh(&self) {
        let seen = self.seen();
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = &mut g.installed {
            let intact = match self.listing(i.backend) {
                None => true,
                // not heard when they were put in: this is what they are
                Some(Some(now)) if i.listing.is_none() => {
                    i.listing = Some(now);
                    true
                }
                Some(now) => now.is_some() && now == i.listing,
            };
            if intact && i.seen == seen {
                return;
            }
            if !intact {
                crate::errln!(
                    "meshd: WARNING: the rules that keep the link from the mesh address were gone \
                     or changed (something reloaded or flushed the firewall); installing them again"
                );
                self.repairs.fetch_add(1, Ordering::SeqCst);
            }
        }
        self.install(&mut g, seen);
    }

    /// [`Guard::remove`] on the way out of a hung process: no lock is waited
    /// for.
    pub fn remove_forced(&self) {
        let _ = ran(&*self.runner, &nft_delete(&self.mesh_if));
        for prog in ["iptables", "ip6tables"] {
            remove_chain(&*self.runner, prog, &self.mesh_if);
        }
    }

    /// Take the rules out. Returns whether they are gone.
    pub fn remove(&self) -> bool {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = ran(&*self.runner, &nft_delete(&self.mesh_if));
        let mut gone = ran(&*self.runner, &nft_list(&self.mesh_if)).is_err();
        for prog in ["iptables", "ip6tables"] {
            gone &= remove_chain(&*self.runner, prog, &self.mesh_if);
        }
        g.installed = None;
        if gone {
            let _ = self.state.update(|c| c.guard = false);
        }
        gone
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::{FakeRunner, Output};

    fn protect(v6: bool) -> Protected {
        Protected {
            ip: Ipv4Addr::new(10, 77, 0, 2),
            net: (Ipv4Addr::new(10, 77, 0, 0), 24),
            v6: v6.then(|| {
                (
                    "fd12:3456:789a::a4d:2".parse().unwrap(),
                    "fd12:3456:789a::".parse().unwrap(),
                )
            }),
        }
    }

    #[test]
    fn what_is_dropped_and_what_is_let_by() {
        let seen = Seen {
            guests: vec!["br-g".to_owned()],
            ..Seen::default()
        };
        let script = nft_guard_script("mesh0", &protect(true), &seen);
        assert!(
            script.contains("priority -300"),
            "before connection tracking"
        );
        let chain: Vec<&str> = script
            .lines()
            .map(str::trim)
            .filter(|l| l.ends_with("accept") || l.ends_with("drop"))
            .collect();
        assert_eq!(
            chain,
            [
                "iifname { \"lo\", \"mesh0\" } accept",
                "ip saddr 10.77.0.0/24 drop",
                "ip6 saddr fd12:3456:789a::/48 drop",
                "iifname { \"br-g\" } accept",
                "ip daddr 10.77.0.2 drop",
                "ip6 daddr fd12:3456:789a::a4d:2 drop",
            ]
        );
        let none = Seen::default();
        assert!(!nft_guard_script("mesh0", &protect(false), &none).contains("ip6"));
        let rules = families("mesh0", &protect(true), &none);
        assert_eq!(rules[0].0, "iptables");
        assert_eq!(rules[1].0, "ip6tables");
        let text: Vec<String> = rules[1].1.iter().map(|r| r.join(" ")).collect();
        assert_eq!(
            text,
            [
                "-i lo -j RETURN",
                "-i mesh0 -j RETURN",
                "-s fd12:3456:789a::/48 -j DROP",
                "-d fd12:3456:789a::a4d:2 -j DROP",
            ]
        );
    }

    #[test]
    fn a_container_without_systemd_is_one() {
        let root = tmp();
        assert!(!in_container(&root));
        std::fs::create_dir_all(root.join("proc/1")).unwrap();
        std::fs::write(root.join("proc/1/environ"), "PATH=/bin\0container_uuid=1\0").unwrap();
        assert!(!in_container(&root));
        std::fs::write(root.join("proc/1/environ"), "PATH=/bin\0container=lxc\0").unwrap();
        assert!(in_container(&root));
        let _ = std::fs::remove_dir_all(root);
    }

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshd-guard-{:016x}", rand::random::<u64>()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn put(dir: &Path, file: &str) {
        let f = dir.join(file);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "").unwrap();
    }

    /// A card, a LAN bridge over one, a bridge over a VLAN, a bridge of
    /// containers, an empty one, a VM's bridge, veths.
    fn interfaces() -> (PathBuf, BTreeSet<String>) {
        let d = tmp();
        for name in [
            "lo", "mesh0", "eth0", "eth0.5", "br-lan", "brif/x", "br-vlan", "docker0", "br-empty",
            "virbr0", "veth1", "veth2", "vnet0", "wg0", "veth-up", "veth-own",
        ] {
            std::fs::create_dir_all(d.join(name)).unwrap();
        }
        for (bridge, port) in [
            ("br-lan", "eth0"),
            ("br-lan", "veth1"),
            ("br-vlan", "eth0.5"),
            ("docker0", "veth2"),
            ("virbr0", "vnet0"),
        ] {
            put(&d, &format!("{bridge}/bridge/id"));
            put(&d, &format!("{bridge}/brif/{port}"));
            put(&d, &format!("{port}/master"));
        }
        put(&d, "br-empty/bridge/id");
        put(&d, "vnet0/tun_flags");
        let veths = ["veth1", "veth2", "veth-up", "veth-own"];
        (d, veths.iter().map(|v| (*v).to_owned()).collect())
    }

    #[test]
    fn only_this_computers_own_guests_are_let_by() {
        let (d, veths) = interfaces();
        let defaults = BTreeSet::from(["veth-up".to_owned()]);
        assert_eq!(
            own_guests(&d, &veths, &defaults, false, "mesh0"),
            ["br-empty", "docker0", "veth-own", "virbr0"]
        );
        // in a container the far end of a veth is the link
        assert_eq!(
            own_guests(&d, &veths, &defaults, true, "mesh0"),
            ["br-empty", "docker0", "virbr0"]
        );
    }

    #[test]
    fn what_is_a_card() {
        let (d, veths) = interfaces();
        for (dev, file, text) in [
            ("wg0", "uevent", "DEVTYPE=wireguard\nINTERFACE=wg0\n"),
            ("gre1", "type", "778\n"),
            ("tun0", "tun_flags", ""),
            ("ppp0", "type", "512\n"),
            ("eth0", "brport", ""),
            ("br-over", "bridge/id", ""),
            ("br-over", "brif/vxlan0", ""),
            ("vxlan0", "uevent", "DEVTYPE=vxlan\n"),
        ] {
            put(&d, &format!("{dev}/{file}"));
            std::fs::write(d.join(dev).join(file), text).unwrap();
        }
        let cards: Vec<String> = dir_names(&d)
            .into_iter()
            .filter(|n| !["lo", "mesh0"].contains(&n.as_str()))
            // (what `only_this_computers_own_guests_are_let_by` names)
            .filter(|n| !["br-empty", "docker0", "veth-own", "virbr0"].contains(&n.as_str()))
            .filter(|n| is_card(&d, &veths, n))
            .collect();
        for card in ["br-lan", "br-vlan", "eth0.5", "ppp0", "veth-up"] {
            assert!(cards.iter().any(|c| c == card), "{card}: {cards:?}");
        }
        for none in ["wg0", "gre1", "tun0", "vnet0", "eth0", "br-over", "vxlan0"] {
            assert!(!cards.iter().any(|c| c == none), "{none}: {cards:?}");
        }
    }

    #[test]
    fn default_routes_and_veths_are_read() {
        let d = tmp();
        std::fs::create_dir_all(d.join("net")).unwrap();
        std::fs::write(
            d.join("net/route"),
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
             eth0\t00000000\t0101010A\t0003\t0\t0\t0\t00000000\n\
             docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\n",
        )
        .unwrap();
        let zero = "0".repeat(32);
        std::fs::write(
            d.join("net/ipv6_route"),
            format!(
                "{zero} 00 {zero} 00 {zero} 00000400 00000001 00000000 00000003 wlan0\n\
                 {zero} 00 {zero} 00 {zero} ffffffff 00000001 00000000 00200200 lo\n"
            ),
        )
        .unwrap();
        assert_eq!(
            default_route_devs(&d),
            BTreeSet::from(["eth0".to_owned(), "wlan0".to_owned()])
        );
        let listing = "5: veth9a@if4: <BROADCAST> mtu 1500\n7: eth0@if8: <UP> mtu 1500\n";
        assert_eq!(
            veth_names(listing),
            BTreeSet::from(["veth9a".to_owned(), "eth0".to_owned()])
        );
    }

    fn guard(r: &Arc<FakeRunner>) -> Guard {
        let mut g = Guard::new(
            r.clone(),
            "mesh0",
            protect(true),
            Arc::new(StateFile::memory()),
            Arc::new(StatusBoard::new()),
        );
        (g.sys_net, g.procfs, g.container) = (tmp(), tmp(), false);
        g.addrs = Box::new(Vec::new);
        g
    }

    /// A mesh as wide as the local network is part of: what comes from that
    /// network is let in (but not to the mesh address), and it is said.
    #[test]
    fn a_local_network_inside_the_mesh_network_is_not_cut_off() {
        let r = Arc::new(FakeRunner::new());
        let mut g = guard(&r);
        let entry = |name: &str, ip: [u8; 4], mask: [u8; 4]| IfEntry {
            name: name.to_owned(),
            ip: ip.into(),
            mask: mask.into(),
            up: true,
            loopback: false,
        };
        let have = Arc::new(Mutex::new(vec![
            entry("mesh0", [10, 77, 0, 2], [255, 255, 255, 0]),
            entry("eth1", [192, 0, 2, 1], [255, 255, 255, 0]),
        ]));
        let h = have.clone();
        g.addrs = Box::new(move || h.lock().unwrap().clone());
        let script = || {
            let log = r.log.lock().unwrap();
            log.iter().rev().find_map(|c| c.stdin.clone()).unwrap()
        };
        g.sync();
        assert!(!script().contains("eth"), "{}", script());
        assert!(g.board.lines().is_empty());
        // an address comes: in at the next look
        have.lock()
            .unwrap()
            .push(entry("eth0", [10, 77, 0, 200], [255, 255, 255, 128]));
        g.sync();
        let want = "\t\tiifname \"eth0\" ip saddr 10.77.0.128/25 ip daddr != 10.77.0.2 accept\n\
                    \t\tip saddr 10.77.0.0/24 drop\n";
        assert!(script().contains(want), "{}", script());
        assert!(g.board.lines()[0].contains("eth0 (10.77.0.128/25) lies inside"));
        let rules = &families("mesh0", &g.protect, &g.seen())[0].1;
        assert!(rules
            .iter()
            .any(|r| r.join(" ") == "-i eth0 -s 10.77.0.128/25 ! -d 10.77.0.2 -j RETURN"));
        // a wider local network needs no exception (what is in the mesh
        // network leads into the mesh), and is said
        have.lock().unwrap()[2] = entry("eth0", [10, 1, 1, 1], [255, 0, 0, 0]);
        g.sync();
        assert!(!script().contains("eth0"), "{}", script());
        assert!(g.board.lines()[0].contains("lies inside the network of eth0 (10.0.0.0/8)"));
    }

    /// Whoever holds an address of a computer of the mesh there does not
    /// speak for it, and a network behind a router is let in like one's own.
    #[test]
    fn a_computer_of_the_mesh_is_not_spoken_for_by_a_local_network() {
        let r = Arc::new(FakeRunner::new());
        let mut g = guard(&r);
        g.addrs = Box::new(|| {
            vec![IfEntry {
                name: "eth0".to_owned(),
                ip: [10, 77, 0, 50].into(),
                mask: [255, 255, 255, 192].into(),
                up: true,
                loopback: false,
            }]
        });
        // the routes: a default by 10.77.0.1, a network of the mesh range
        // behind it, and one address of a member of it
        std::fs::create_dir_all(g.procfs.join("net")).unwrap();
        let hex = |a: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(a));
        let route = |net: [u8; 4], gw: [u8; 4], mask: [u8; 4]| {
            format!("eth0 {} {} 0003 0 0 0 {}\n", hex(net), hex(gw), hex(mask))
        };
        let gw = [10, 77, 0, 1];
        let table = "head\n".to_owned()
            + &route([0; 4], gw, [0; 4])
            + &route([10, 77, 0, 128], gw, [255, 255, 255, 192])
            + &route([10, 77, 0, 4], gw, [255; 4]);
        std::fs::write(g.procfs.join("net/route"), table).unwrap();
        let script = || {
            let log = r.log.lock().unwrap();
            log.iter().rev().find_map(|c| c.stdin.clone()).unwrap()
        };
        g.sync();
        assert!(!script().contains("sport"), "{}", script());
        assert!(script().contains("ip saddr 10.77.0.128/26 ip daddr != 10.77.0.2 accept"));
        let members: Vec<(Ipv4Addr, String)> = [(1, "nas"), (4, "b"), (130, "c"), (200, "far")]
            .map(|(d, n)| (Ipv4Addr::new(10, 77, 0, d), n.to_owned()))
            .to_vec();
        g.set_members(&members);
        let text = script();
        let dhcp = "iifname \"eth0\" ip saddr 10.77.0.1 ip daddr != 10.77.0.2 udp sport 67 \
                    udp dport 68 accept";
        let drop = "ip saddr { 10.77.0.1, 10.77.0.4, 10.77.0.130 } drop";
        let at = |what: &str| text.find(what).unwrap_or_else(|| panic!("{what}\n{text}"));
        assert!(at(dhcp) < at(drop));
        assert!(at(drop) < at("ip saddr 10.77.0.0/26 ip daddr"));
        assert!(
            !text.contains("10.77.0.4/32"),
            "never an exception for a member's address"
        );
        let lines = g.board.lines().join("\n");
        assert!(!lines.contains("itself"), "{lines}");
        assert!(lines.contains("10.77.0.1 (nas), 10.77.0.4 (b)."), "{lines}");
        assert!(lines.contains("the router on eth0 has the address 10.77.0.1 of nas"));
        let rules: Vec<String> = families("mesh0", &g.protect, &g.seen())[0]
            .1
            .iter()
            .map(|r| r.join(" "))
            .collect();
        let at = |what: &str| rules.iter().position(|r| r == what).expect(what);
        let reply = "-i eth0 -s 10.77.0.4 ! -d 10.77.0.2 -p udp --sport 67 --dport 68 -j RETURN";
        assert!(at(reply) < at("-s 10.77.0.4 -j DROP"));
        assert!(
            at("-s 10.77.0.4 -j DROP") < at("-i eth0 -s 10.77.0.0/26 ! -d 10.77.0.2 -j RETURN")
        );
    }

    #[test]
    fn a_members_address_given_to_this_computer_and_another_mesh_are_said() {
        let r = Arc::new(FakeRunner::new());
        let mut g = guard(&r);
        g.addrs = Box::new(|| {
            vec![IfEntry {
                name: "eth0".into(),
                ip: [10, 77, 0, 4].into(),
                mask: [255, 255, 255, 192].into(),
                up: true,
                loopback: false,
            }]
        });
        for (dev, alias) in [
            // the same range, a wider one, another, and a card with a
            // left-over alias
            ("mesh1", "meshd 10.77.0.0/24\n"),
            ("mesh2", "meshd 10.64.0.0/10\n"),
            ("mesh3", "meshd 10.88.0.0/24\n"),
            ("eth1", "meshd 10.77.0.0/24\n"),
        ] {
            put(&g.sys_net, &format!("{dev}/ifalias"));
            std::fs::write(g.sys_net.join(dev).join("ifalias"), alias).unwrap();
        }
        for dev in ["mesh1", "mesh2", "mesh3"] {
            put(&g.sys_net, &format!("{dev}/tun_flags"));
        }
        g.set_members(&[(Ipv4Addr::new(10, 77, 0, 4), "b".to_owned())]);
        let lines = g.board.lines().join("\n");
        assert!(
            lines.contains("eth0 gives this computer itself the address 10.77.0.4 of b"),
            "{lines}"
        );
        assert!(lines.contains("whatever is there: none."), "{lines}");
        for (dev, said) in [
            ("mesh1", true),
            ("mesh2", true),
            ("mesh3", false),
            ("eth1", false),
        ] {
            let line = format!("{dev} belongs to another meshd");
            assert_eq!(lines.contains(&line), said, "{lines}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn another_meshd_in_the_same_mesh_is_let_by() {
        let r = Arc::new(FakeRunner::new());
        let g = guard(&r);
        for (dev, alias) in [
            ("mesh1", "meshd 10.77.0.0/24\n"),
            ("mesh2", "meshd 10.88.0.0/24\n"),
            ("eth0", "\n"),
            // a card that keeps the alias, and two pairs of another meshd
            ("eth1", "meshd 10.77.0.0/24\n"),
            ("mdpr", "meshd 10.77.0.0/24 /run/other\n"),
            ("fake", "meshd 10.77.0.0/24 /run/other\n"),
        ] {
            put(&g.sys_net, &format!("{dev}/ifalias"));
            std::fs::write(g.sys_net.join(dev).join("ifalias"), alias).unwrap();
        }
        put(&g.sys_net, "mesh1/tun_flags");
        put(&g.sys_net, "mesh2/tun_flags");
        let (mac, _) = crate::platform::veth::macs("/run/other", "mdpr");
        let mac: Vec<String> = mac.iter().map(|b| format!("{b:02x}")).collect();
        for (dev, mac) in [
            ("mdpr", mac.join(":")),
            ("fake", "02:00:00:00:00:01".to_owned()),
        ] {
            put(&g.sys_net, &format!("{dev}/address"));
            std::fs::write(g.sys_net.join(dev).join("address"), mac + "\n").unwrap();
        }
        g.sync();
        assert!(r
            .lines()
            .contains(&"ip link set dev mesh0 alias meshd 10.77.0.0/24".to_owned()));
        let log = r.log.lock().unwrap();
        let script = log.iter().find_map(|c| c.stdin.clone()).unwrap();
        assert!(
            script.contains("iifname { \"lo\", \"mesh0\", \"mdpr\", \"mesh1\" } accept"),
            "{script}"
        );
    }

    #[test]
    fn put_back_when_gone_followed_when_a_bridge_appears_and_removed() {
        let r = Arc::new(FakeRunner::new());
        let listed = Arc::new(Mutex::new(Some("table inet meshd-in-mesh0 {}".to_owned())));
        let l = listed.clone();
        r.on(move |c| {
            (c.to_string() == "nft list table inet meshd-in-mesh0").then(|| {
                Ok(match &*l.lock().unwrap() {
                    Some(t) => Output::success(t),
                    None => Output::failure("No such file or directory"),
                })
            })
        });
        let g = guard(&r);
        let loads = || {
            r.lines()
                .iter()
                .filter(|l| *l == "nft -f - <stdin>")
                .count()
        };
        g.sync();
        assert_eq!(loads(), 1);
        assert!(g.state.snapshot().guard);
        g.sync();
        g.refresh();
        assert_eq!((loads(), g.repairs()), (1, 0));
        *listed.lock().unwrap() = None;
        g.refresh();
        assert_eq!((loads(), g.repairs()), (2, 1));
        // a list that does not answer in time says nothing about the rules,
        // also when it is the one that should have been kept
        let slow = Arc::new(Mutex::new(true));
        let (s, l) = (slow.clone(), listed.clone());
        r.on(move |c| {
            (c.to_string() == "nft list table inet meshd-in-mesh0").then(|| {
                if *s.lock().unwrap() {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Ok(match &*l.lock().unwrap() {
                    Some(t) => Output::success(t),
                    None => Output::failure("No such file or directory"),
                })
            })
        });
        *listed.lock().unwrap() = Some("table inet meshd-in-mesh0 {}".to_owned());
        g.refresh();
        assert_eq!((loads(), g.repairs()), (2, 1));
        g.inner.lock().unwrap().installed.as_mut().unwrap().listing = None;
        *slow.lock().unwrap() = false;
        g.refresh();
        g.refresh();
        assert_eq!((loads(), g.repairs()), (2, 1));
        *listed.lock().unwrap() = None;
        put(&g.sys_net, "br0/bridge/id");
        g.sync();
        assert_eq!((loads(), g.repairs()), (3, 1));
        assert!(g.remove());
        assert!(!g.state.snapshot().guard);
        assert!(r
            .lines()
            .contains(&"nft delete table inet meshd-in-mesh0".to_owned()));
    }

    #[test]
    fn nothing_is_started_while_nothing_changes() {
        let r = Arc::new(FakeRunner::new());
        r.on(|c| (c.prog == "nft").then(|| Ok(Output::success("table"))));
        let g = guard(&r);
        put(&g.sys_net, "eth0/ifindex");
        g.sync();
        let started = r.lines().len();
        for _ in 0..10 {
            g.sync();
        }
        assert_eq!(r.lines().len(), started, "{:?}", r.lines());
        // the same name with another number is another interface
        std::fs::write(g.sys_net.join("eth0/ifindex"), "7\n").unwrap();
        g.sync();
        assert!(r.lines()[started..]
            .iter()
            .any(|l| l == "ip -o link show type veth"));
    }

    #[test]
    fn iptables_where_nft_does_not_work() {
        let r = Arc::new(FakeRunner::new());
        r.on(|c| (c.prog == "nft").then(|| Ok(Output::failure("no nf_tables"))));
        let g = guard(&r);
        g.sync();
        let lines = r.lines();
        for want in [
            "iptables -w 5 -t raw -N meshd-in-mesh0",
            "iptables -w 5 -t raw -A meshd-in-mesh0 -d 10.77.0.2 -j DROP",
            "iptables -w 5 -t raw -I PREROUTING 1 -j meshd-in-mesh0",
            "ip6tables -w 5 -t raw -A meshd-in-mesh0 -s fd12:3456:789a::/48 -j DROP",
        ] {
            assert!(lines.contains(&want.to_owned()), "{want}: {lines:?}");
        }
        assert!(g.board.lines().is_empty());
    }

    #[test]
    fn a_machine_that_cannot_have_the_rules_is_told() {
        let r = Arc::new(FakeRunner::new());
        r.on(|_| Some(Ok(Output::failure("nothing works"))));
        let g = guard(&r);
        g.sync();
        assert!(g.board.lines()[0].starts_with("warning: the mesh address can be reached"));
    }
}
