//! Linux with systemd-resolved: a link's own name server is asked by that
//! link, whatever the routes say (resolved binds its socket to it), and so
//! beside an exit node, with the computer's own address. Nothing here changes
//! that; this finds such a server so that it can be said.
//!
//! All of it is read from files that anyone may read; no program is started.

use std::net::IpAddr;
use std::path::Path;

fn read(root: &Path, file: &str) -> String {
    std::fs::read_to_string(root.join(file)).unwrap_or_default()
}

/// Do programs ask resolved (its stub in `/etc/resolv.conf`)?
fn is_the_resolver(root: &Path) -> bool {
    read(root, "etc/resolv.conf").lines().any(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("nameserver") && matches!(w.next(), Some("127.0.0.53" | "127.0.0.54"))
    })
}

/// The words of every `key=` line of the text, where a line with none empties
/// the list, as systemd has it.
fn words<'a>(text: &'a str, key: &str, into: &mut Vec<&'a str>) {
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        if v.trim().is_empty() {
            into.clear();
        }
        into.extend(v.split_whitespace());
    }
}

/// Does resolved's own configuration name servers for every name (`DNS=` and
/// `Domains=~.`)? A link's servers are then not asked, but for the link's own
/// domains.
fn all_names_have_a_server(root: &Path) -> bool {
    // (the drop-ins in the order of their names, after the file itself)
    let mut drop_ins = std::collections::BTreeMap::new();
    for dir in [
        "usr/lib/systemd/resolved.conf.d",
        "run/systemd/resolved.conf.d",
        "etc/systemd/resolved.conf.d",
    ] {
        for entry in std::fs::read_dir(root.join(dir)).into_iter().flatten() {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            if name.to_string_lossy().ends_with(".conf") {
                drop_ins.insert(name, entry.path());
            }
        }
    }
    let mut texts = vec![read(root, "etc/systemd/resolved.conf")];
    texts.extend(
        drop_ins
            .values()
            .map(|p| std::fs::read_to_string(p).unwrap_or_default()),
    );
    let (mut servers, mut domains) = (Vec::new(), Vec::new());
    for text in &texts {
        words(text, "DNS", &mut servers);
        words(text, "Domains", &mut domains);
    }
    !servers.is_empty() && domains.contains(&"~.")
}

/// `1.1.1.1`, `1.1.1.1:53`, `[2001:db8::1]:53`, `fe80::1%2`, `1.1.1.1#name`.
fn address(server: &str) -> Option<IpAddr> {
    let s = server.split(['#', '%']).next()?;
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next()?.parse().ok();
    }
    s.parse().ok().or_else(|| s.split_once(':')?.0.parse().ok())
}

/// The name servers that resolved has from each interface below
/// `sys/class/net` (but `lo` and `mesh_if`) and asks by it, sorted.
pub fn servers_of_links(root: &Path, mesh_if: &str) -> Vec<(IpAddr, String)> {
    if !is_the_resolver(root) {
        return Vec::new();
    }
    let others_answer = all_names_have_a_server(root);
    let mut found = Vec::new();
    let links = std::fs::read_dir(root.join("sys/class/net"));
    for entry in links.into_iter().flatten().flatten() {
        let dev = entry.file_name().to_string_lossy().into_owned();
        // (another VPN's tunnel does not ask with this computer's own address)
        let sys_net = root.join("sys/class/net");
        if dev == "lo" || dev == mesh_if || super::guard::is_tunnel(&sys_net, &dev) {
            continue;
        }
        let index = read(root, &format!("sys/class/net/{dev}/ifindex"));
        let index = index.trim();
        // what was set over the bus (`resolvectl`, NetworkManager), and what
        // networkd has
        let set = read(root, &format!("run/systemd/resolve/netif/{index}"));
        let networkd = read(root, &format!("run/systemd/netif/links/{index}"));
        let (mut servers, mut domains) = (Vec::new(), Vec::new());
        words(&set, "SERVERS", &mut servers);
        words(&networkd, "DNS", &mut servers);
        words(&set, "DOMAINS", &mut domains);
        words(&networkd, "ROUTE_DOMAINS", &mut domains);
        // (`DNSDefaultRoute=no`: asked for its own domains only; what was
        // set over the bus goes before what networkd has)
        let mut default = Vec::new();
        words(&networkd, "DNS_DEFAULT_ROUTE", &mut default);
        words(&set, "DEFAULT_ROUTE", &mut default);
        let never = default.last() == Some(&"no");
        // (a link that wants every name is asked beside a global server)
        if (others_answer || never) && !domains.iter().any(|d| *d == "~." || *d == ".") {
            continue;
        }
        found.extend(
            servers
                .iter()
                .filter_map(|s| Some((address(s)?, dev.clone()))),
        );
    }
    found.sort();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn put(root: &Path, file: &str, text: &str) {
        let f = root.join(file);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, text).unwrap();
    }

    fn found(root: &Path) -> Vec<String> {
        servers_of_links(root, "mesh0")
            .iter()
            .map(|(ip, dev)| format!("{ip} {dev}"))
            .collect()
    }

    #[test]
    fn the_servers_of_the_links_are_read_from_the_files() {
        let root: PathBuf =
            std::env::temp_dir().join(format!("meshd-resolved-{:016x}", rand::random::<u64>()));
        for (dev, index) in [("lo", "1"), ("eth0", "2"), ("wlan0", "3"), ("mesh0", "4")] {
            put(&root, &format!("sys/class/net/{dev}/ifindex"), index);
        }
        put(
            &root,
            "run/systemd/netif/links/2",
            "ADMIN_STATE=configured\nDNS=198.51.100.53 10.0.0.1\n",
        );
        put(
            &root,
            "run/systemd/resolve/netif/3",
            "LLMNR=yes\nSERVERS=203.0.113.9#dns.example [2001:db8::53]:853\n",
        );
        put(
            &root,
            "run/systemd/resolve/netif/4",
            "SERVERS=198.51.100.1\n",
        );
        // somebody else is the resolver
        put(&root, "etc/resolv.conf", "nameserver 198.51.100.53\n");
        assert!(found(&root).is_empty());
        put(&root, "etc/resolv.conf", "# stub\nnameserver 127.0.0.53\n");
        let all = [
            "10.0.0.1 eth0",
            "198.51.100.53 eth0",
            "203.0.113.9 wlan0",
            "2001:db8::53 wlan0",
        ];
        assert_eq!(found(&root), all);
        // a global server alone changes nothing, with `~.` it takes the names
        put(&root, "etc/systemd/resolved.conf", "[Resolve]\n#DNS=\n");
        let drop_in = "etc/systemd/resolved.conf.d/exit.conf";
        put(&root, drop_in, "[Resolve]\nDNS=198.51.100.54\n");
        assert_eq!(found(&root), all);
        put(&root, drop_in, "[Resolve]\nDNS=198.51.100.54\nDomains=~.\n");
        assert!(found(&root).is_empty());
        // ... but not from a link that wants every name itself
        put(
            &root,
            "run/systemd/netif/links/2",
            "DNS=198.51.100.53\nROUTE_DOMAINS=.\n",
        );
        assert_eq!(found(&root), ["198.51.100.53 eth0"]);
        std::fs::remove_file(root.join(drop_in)).unwrap();
        // a link that is asked for its own domains only, unless it wants all
        let no = "DNS=198.51.100.53\nDNS_DEFAULT_ROUTE=no\n";
        put(&root, "run/systemd/netif/links/2", no);
        put(
            &root,
            "run/systemd/resolve/netif/3",
            "SERVERS=203.0.113.9\nDEFAULT_ROUTE=no\n",
        );
        assert!(found(&root).is_empty());
        let wants = format!("{no}ROUTE_DOMAINS=.\n");
        put(&root, "run/systemd/netif/links/2", &wants);
        assert_eq!(found(&root), ["198.51.100.53 eth0"]);
        // another VPN's tunnel
        put(&root, "sys/class/net/eth0/tun_flags", "0x1001");
        assert!(found(&root).is_empty());
        let _ = std::fs::remove_dir_all(root);
    }
}
