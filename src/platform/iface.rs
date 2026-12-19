//! Giving the mesh interface its address, MTU and "up" state.

use std::net::Ipv4Addr;

use crate::error::Result;
use crate::platform::cmd::{run_checked, Cmd, Runner};
use crate::platform::nat::Os;
use crate::platform::net::prefix_to_netmask;
use crate::platform::tun::MTU;

/// Linux: `ip addr add`, then `ip link set ... mtu .. up`. The kernel adds
/// the connected route for the mesh network once the address is on a live
/// link.
pub fn linux_iface_cmds(name: &str, ip: Ipv4Addr, prefix: u8) -> Vec<Cmd> {
    let mtu = MTU.to_string();
    vec![
        Cmd::new(
            "ip",
            &["addr", "add", &format!("{ip}/{prefix}"), "dev", name],
        ),
        Cmd::new("ip", &["link", "set", "dev", name, "mtu", &mtu, "up"]),
    ]
}

/// macOS: a point-to-point address (peer = own address) with the mesh
/// netmask, so the mesh network is routable through the interface.
pub fn macos_iface_cmds(name: &str, ip: Ipv4Addr, prefix: u8) -> Vec<Cmd> {
    let ip = ip.to_string();
    let mask = prefix_to_netmask(prefix).to_string();
    let mtu = MTU.to_string();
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
) -> Result<()> {
    let cmds = match os {
        Os::Linux => linux_iface_cmds(name, ip, prefix),
        Os::MacOs => macos_iface_cmds(name, ip, prefix),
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
        let l: Vec<String> = linux_iface_cmds("mesh0", ip, 24)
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
    fn macos_command_line() {
        let ip = Ipv4Addr::new(10, 77, 0, 2);
        let l: Vec<String> = macos_iface_cmds("utun4", ip, 24)
            .iter()
            .map(Cmd::to_string)
            .collect();
        assert_eq!(
            l,
            vec!["ifconfig utun4 inet 10.77.0.2 10.77.0.2 netmask 255.255.255.0 mtu 1300 up"]
        );
    }

    #[test]
    fn a_failing_step_stops_the_setup() {
        let r = FakeRunner::new();
        r.script(
            "ip addr add",
            Output::failure("RTNETLINK answers: File exists"),
        );
        let e = configure_interface(&r, Os::Linux, "mesh0", Ipv4Addr::new(10, 77, 0, 2), 24)
            .unwrap_err();
        assert!(e.to_string().contains("File exists"));
        assert_eq!(r.lines().len(), 1, "the link was not touched");
    }
}
