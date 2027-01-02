//! Giving the mesh interface its address, MTU and "up" state.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::config::RepairMode;
use crate::error::Result;
use crate::platform::cmd::{run_checked, Cmd, Runner};
use crate::platform::nat::Os;
use crate::platform::net::{network_of, prefix_to_netmask};
use crate::platform::tun::MTU;
use crate::wire::REPAIR_OVERHEAD;

/// The MTU of the mesh interface. With `repair = "on"`, lower by what a repair
/// adds to a packet: then nothing that TCP which ends here sends, as `FlowIp`
/// or as a repair, is longer on the wire than packets were before, and a path
/// that only just carries those still carries these.
pub fn mesh_mtu(repair: RepairMode) -> u32 {
    match repair {
        RepairMode::On => MTU - REPAIR_OVERHEAD as u32,
        RepairMode::Auto | RepairMode::Off => MTU,
    }
}

/// The IPv6 mesh address on the interface, with the mesh's /48 behind it.
pub fn ipv6_iface_cmds(os: Os, name: &str, ip: Ipv6Addr) -> Vec<Cmd> {
    let with_len = format!("{ip}/48");
    match os {
        // (`nodad`: nobody shares the link to ask, and the address is to be
        // usable at once)
        Os::Linux => vec![Cmd::new(
            "ip",
            &["-6", "addr", "add", &with_len, "dev", name, "nodad"],
        )],
        Os::MacOs => {
            let ip = ip.to_string();
            vec![Cmd::new(
                "ifconfig",
                &[name, "inet6", &ip, "prefixlen", "48"],
            )]
        }
    }
}

/// macOS: the route for the mesh's /48, in case the system did not add one
/// with the address.
pub fn macos_route6_cmd(name: &str, ip: Ipv6Addr) -> Cmd {
    let mut o = ip.octets();
    o[6..].fill(0);
    let net = format!("{}/48", Ipv6Addr::from(o));
    Cmd::new(
        "route",
        &["-n", "add", "-inet6", "-net", &net, "-interface", name],
    )
}

pub fn configure_ipv6(runner: &dyn Runner, os: Os, name: &str, ip: Ipv6Addr) -> Result<()> {
    for c in ipv6_iface_cmds(os, name, ip) {
        run_checked(runner, &c)?;
    }
    if os == Os::MacOs {
        // (there already, as a rule: that it says so is no fault)
        let _ = runner.run(&macos_route6_cmd(name, ip));
    }
    Ok(())
}

/// Linux: `ip addr add`, then `ip link set ... mtu .. up`. The kernel adds
/// the connected route for the mesh network once the address is on a live
/// link.
pub fn linux_iface_cmds(name: &str, ip: Ipv4Addr, prefix: u8, mtu: u32) -> Vec<Cmd> {
    let mtu = mtu.to_string();
    vec![
        Cmd::new(
            "ip",
            &["addr", "add", &format!("{ip}/{prefix}"), "dev", name],
        ),
        Cmd::new("ip", &["link", "set", "dev", name, "mtu", &mtu, "up"]),
    ]
}

/// Linux with a veth pair instead of a TUN: the kernel drops what arrives on a
/// link and is longer than its MTU, so the link keeps [`MTU`] and only the
/// route to the mesh is given the lower one (which is what TCP goes by).
pub fn veth_iface_cmds(name: &str, ip: Ipv4Addr, prefix: u8, mtu: u32) -> Vec<Cmd> {
    let mut cmds = linux_iface_cmds(name, ip, prefix, MTU);
    if mtu < MTU {
        let net = format!("{}/{prefix}", network_of(ip, prefix));
        let (ip, mtu) = (ip.to_string(), mtu.to_string());
        cmds.push(Cmd::new(
            "ip",
            &[
                "route", "replace", &net, "dev", name, "proto", "kernel", "scope", "link", "src",
                &ip, "mtu", &mtu,
            ],
        ));
    }
    cmds
}

/// macOS: a point-to-point address (peer = own address) with the mesh
/// netmask, so the mesh network is routable through the interface.
pub fn macos_iface_cmds(name: &str, ip: Ipv4Addr, prefix: u8, mtu: u32) -> Vec<Cmd> {
    let ip = ip.to_string();
    let mask = prefix_to_netmask(prefix).to_string();
    let mtu = mtu.to_string();
    vec![Cmd::new(
        "ifconfig",
        &[name, "inet", &ip, &ip, "netmask", &mask, "mtu", &mtu, "up"],
    )]
}

pub fn configure_interface(
    runner: &dyn Runner,
    os: Os,
    name: &str,
    ip: Ipv4Addr,
    prefix: u8,
    mtu: u32,
    veth: bool,
) -> Result<()> {
    let cmds = match os {
        Os::Linux if veth => veth_iface_cmds(name, ip, prefix, mtu),
        Os::Linux => linux_iface_cmds(name, ip, prefix, mtu),
        Os::MacOs => macos_iface_cmds(name, ip, prefix, mtu),
    };
    for c in &cmds {
        run_checked(runner, c)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::cmd::{FakeRunner, Output};

    #[test]
    fn linux_command_lines() {
        let ip = Ipv4Addr::new(10, 77, 0, 2);
        let l: Vec<String> = linux_iface_cmds("mesh0", ip, 24, mesh_mtu(RepairMode::Auto))
            .iter()
            .map(Cmd::to_string)
            .collect();
        assert_eq!(
            l,
            vec![
                "ip addr add 10.77.0.2/24 dev mesh0",
                "ip link set dev mesh0 mtu 1300 up"
            ]
        );
    }

    #[test]
    fn the_ipv6_address_and_its_route() {
        let ip: Ipv6Addr = "fd12:3456:789a::a4d:2".parse().unwrap();
        let line = |os| ipv6_iface_cmds(os, "mesh0", ip)[0].to_string();
        assert_eq!(
            line(Os::Linux),
            "ip -6 addr add fd12:3456:789a::a4d:2/48 dev mesh0 nodad"
        );
        assert_eq!(
            line(Os::MacOs),
            "ifconfig mesh0 inet6 fd12:3456:789a::a4d:2 prefixlen 48"
        );
        assert_eq!(
            macos_route6_cmd("utun4", ip).to_string(),
            "route -n add -inet6 -net fd12:3456:789a::/48 -interface utun4"
        );
    }

    #[test]
    fn macos_command_line() {
        let ip = Ipv4Addr::new(10, 77, 0, 2);
        let l: Vec<String> = macos_iface_cmds("utun4", ip, 24, MTU)
            .iter()
            .map(Cmd::to_string)
            .collect();
        assert_eq!(
            l,
            vec!["ifconfig utun4 inet 10.77.0.2 10.77.0.2 netmask 255.255.255.0 mtu 1300 up"]
        );
    }

    #[test]
    fn repair_on_lowers_the_mtu_by_what_a_repair_adds() {
        assert_eq!(mesh_mtu(RepairMode::On), 1255);
        assert_eq!(mesh_mtu(RepairMode::Auto), 1300);
        assert_eq!(mesh_mtu(RepairMode::Off), 1300);
        let ip = Ipv4Addr::new(10, 77, 0, 2);
        let line = |cmds: Vec<Cmd>| cmds.last().unwrap().to_string();
        assert_eq!(
            line(linux_iface_cmds("mesh0", ip, 24, 1255)),
            "ip link set dev mesh0 mtu 1255 up"
        );
        assert!(line(macos_iface_cmds("utun4", ip, 24, 1255)).contains(" mtu 1255 "));
        assert_eq!(
            line(veth_iface_cmds("mesh0", ip, 24, 1255)),
            "ip route replace 10.77.0.0/24 dev mesh0 proto kernel scope link src 10.77.0.2 mtu 1255"
        );
        assert_eq!(
            line(veth_iface_cmds("mesh0", ip, 24, MTU)),
            "ip link set dev mesh0 mtu 1300 up"
        );
    }

    #[test]
    fn a_failing_step_stops_the_setup() {
        let r = FakeRunner::new();
        r.script(
            "ip addr add",
            Output::failure("RTNETLINK answers: File exists"),
        );
        let e = configure_interface(
            &r,
            Os::Linux,
            "mesh0",
            Ipv4Addr::new(10, 77, 0, 2),
            24,
            MTU,
            false,
        )
        .unwrap_err();
        assert!(e.to_string().contains("File exists"));
        assert_eq!(r.lines().len(), 1, "the link was not touched");
    }
}
