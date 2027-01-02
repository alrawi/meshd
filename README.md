# meshd

A lightweight mesh overlay for one person's computers. Each machine gets a
private mesh IP and talks to the others over UDP using meshd's own protocol
(Noise XX handshakes, certificates signed by a CA that lives on a public VPS
"lighthouse"). Direct paths are preferred; the lighthouse relays ciphertext
when NAT gets in the way. On networks that drop UDP a node falls back to a TCP
connection to the lighthouse (port 443 by default) and is relayed from there. Targets macOS and Ubuntu Linux.
Computers are reached by name (`studio.mesh`, kept in `/etc/hosts`).
Certificates renew by themselves, and computers that can reach each other
directly keep doing so while the lighthouse is away.

**New here? [docs/QUICKSTART.md](docs/QUICKSTART.md)**: a server and two
computers in ten minutes, one command at a time.

See [docs/DESIGN.md](docs/DESIGN.md) for the full design,
[docs/PROTOCOL.md](docs/PROTOCOL.md) for what goes over the wire, and
[docs/INSTALL.md](docs/INSTALL.md) for installing and running it.

## Status

Early development, but usable (all traffic is wrapped in an obfuscation layer
keyed by a mesh secret, so it looks like random bytes and nothing answers a
stranger; UDP is the primary transport, with an optional TCP/443 fallback to the
lighthouse for networks that block UDP): `meshd up` creates the interface and runs the
mesh on Ubuntu Linux and macOS, including subnet routers and exit nodes.

- certificates and revocation lists (`cert`), the file-backed CA and
  `lighthouse init`, `pending`, `approve`, `deny`, `revoke`, `list` (`ca`)
- UDP wire codecs (`wire`) and Noise sessions with replay protection (`session`)
- the protocol engine: the lighthouse daemon (`lighthouse`: enrollment,
  introductions, relay, CRL distribution), the node engine (`node`: lighthouse
  and peer sessions, direct and relayed paths, rekeying, routing and filtering
  from `routing`), and enrollment (`enroll`, `meshd join`)
- the platform layer (`platform`): the real TUN (`/dev/net/tun`, macOS `utun`),
  or on Linux without one a veth pair,
  interface enumeration, OS routes for subnet routes and the exit node
  (Linux policy routing in a table of its own, macOS interface binding),
  forwarding and NAT that let into the mesh nothing that was not started from
  it (`nft`/`iptables`, `pf`; on Linux, where meshd switched forwarding on, the
  other interfaces of that moment do not start to forward to each other),
  clean shutdown on SIGINT/SIGTERM, and recovery of
  what a killed run left behind
- packaging: systemd units for the node and the lighthouse, a launchd plist
  ([docs/INSTALL.md](docs/INSTALL.md))

The Linux end-to-end test (`tests/e2e/netns.sh`: three nodes behind two NATs,
a subnet router and an exit node, in network namespaces) and a macOS smoke test
(`tests/e2e/macos-smoke.sh`) run in CI. The Linux path has been exercised end to
end. On macOS CI runs one machine against peers on itself
(`tests/e2e/macos-peers.sh`) as well; it has seen less use than Linux. Not supported: Windows, DNS management.

**IPv6.** Every computer has an IPv6 mesh address beside the IPv4 one, and a
Linux exit node with IPv6 of its own carries IPv6 for Linux clients. Otherwise
(a macOS client or exit node, an exit node without IPv6, a release before 1.0)
IPv6 beyond the local networks is refused while an exit node is in use, so that
programs fall back to IPv4 and nothing leaves with the machine's real address
(see [docs/INSTALL.md](docs/INSTALL.md#ipv6-and-exit-nodes)). An exit node in
use that falls silent stays chosen: nothing goes out directly. If it cannot be
used at all (never came up, after a restart while it is away, no longer
allowed) the client fails open and says so (`exit_strict = true` blocks IPv4
instead, on Linux).

## Install and set up (the wizard)

One line, on every machine, installs meshd **and sets it up**: it asks what the
machine is, installs and starts the service, and checks that it works.

```sh
curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
```

(Without `curl`: `wget -qO- https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh`; BusyBox's `wget` may check no certificate at all, so use `curl` there.)
It detects the OS and CPU, downloads the matching release, verifies its
SHA-256 checksum (which finds a damaged download, not a forged one), and then walks you through the rest. Questions are read from
the terminal even though the script is piped; Enter accepts the answer in
`[brackets]`.

1. On your always-on server (Ubuntu with a public address), run it first and
   choose **the lighthouse**. It asks whether to also accept TCP on port 443,
   for networks that block UDP. At the end it can show the join string
   (`meshd://…`, a secret).
2. On each of your computers (Ubuntu or macOS), run it and choose **a node**.
   Paste the join string (it stays hidden), accept the name. It prints a
   verification code and, once the lighthouse has the request, one line to
   paste there.
3. On the lighthouse run `sudo meshd-setup` and choose **approve a computer**
   (or paste that line). The node finishes by itself, starts the service and
   checks that it is connected.

**`sudo meshd-setup`** is the installer itself, kept beside the program: run it
any time for status, approving a computer, a new join string, repair, upgrade
or uninstall. Where a normal user can write to `/usr/local/bin` (Homebrew on an
Intel Mac), the program that the service runs goes to a root-owned directory
with symlinks there, and `sudo` is best used with the full path that the wizard
prints ([why](docs/INSTALL.md#where-the-program-is)). Every setup ends in one of
three boxes:

| Box | Meaning | Exit status |
| --- | --- | --- |
| `RUNNING ✔` | the service stayed up and the checks passed | 0 |
| `SET UP BUT NOT RUNNING` | you chose no service (or there is no systemd); it prints the one command that starts it | 0 |
| `FAILED ✘` | it does not work; it prints the one thing to do next | 1 |

The lighthouse (abridged):

```text
What is this machine? [1]
Public address of this server (an IP, or a name like vps.example.com): [203.0.113.5]
UDP port: [443]
Also accept connections on TCP port 443, for networks that block UDP? [Y/n]
Mesh network (the private addresses your computers will get): [10.77.0.0/24]
Continue? [Y/n]
  ✔ created the mesh 10.77.0.0/24 (keys in /var/lib/meshd)
Run the lighthouse as a service (starts now and at every boot)? [Y/n]
  ✔ wrote /etc/systemd/system/meshd-lighthouse.service
The firewall on this server (ufw) is on. Open UDP 443 with: sudo ufw allow 443/udp ? [Y/n]
Checking that it works
  ✔ the service is running and stays up (meshd-lighthouse)
  ✔ UDP port 443 is open on this server
  ✔ no errors in the log
  | your hosting provider's firewall (security group / cloud firewall)
  | must allow inbound UDP 443 from anywhere. ...
Show the join string now? [Y/n]
  | RUNNING ✔
  | The lighthouse is ready at 203.0.113.5:443.
```

A node (abridged):

```text
What is this machine? [2]
Join string:                      (what you paste is not shown)
Name for this computer (a-z, 0-9, -): [studio]
Continue? [Y/n]
Contacting the lighthouse… (this computer's code is 0367-B22A-2162-6985)
  | The lighthouse has your request. On the LIGHTHOUSE, run this one
  | line (compare the code first):
  |     sudo meshd approve studio --code 0367-B22A-2162-6985
  ✔ Approved: studio is 10.77.0.2 on the mesh
Start meshd now and at every boot? [Y/n]
  ✔ the service is running and stays up (meshd)
  ✔ connected to the lighthouse
  ✔ mesh address 10.77.0.2 is on the network interface
  | RUNNING ✔
  | This computer is on the mesh at 10.77.0.2.
```

Containers (LXC/Proxmox, Docker, OpenVZ) often have no TUN device. On Linux
meshd then uses a veth pair instead; if the container may not make one either,
the wizard says which setting the host needs, and stops.
See [Containers and TUN](docs/INSTALL.md#containers-and-tun).

Scripting, no questions (`--yes` never asks; flags can also be set as
`MESHD_ROLE`, `MESHD_ENDPOINT`, … environment variables):

```sh
# lighthouse
curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sudo sh -s -- \
  --role lighthouse --endpoint vps.example.com --yes
# node (the join string in a file only you can read: chmod 600)
curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sudo sh -s -- \
  --role node --join-string-file "$PWD/join.txt" --name studio --yes
# remove services and the program (keys and certificates are kept)
sudo meshd-setup --uninstall
```

**Networks that block UDP.** If the lighthouse's server also serves a website of
yours with Caddy, `... | sh -s -- --web your.domain` lets your computers reach it
by HTTPS to that website
([how](docs/INSTALL.md#the-https-fallback-through-your-website)).

**Backup, and moving.** `sudo meshd-setup --backup FILE` on the lighthouse
writes everything it holds to one encrypted file, `--restore FILE` sets up a new
server from it, and `--lighthouse HOST:PORT` tells the mesh where it went
([how](docs/INSTALL.md#backup-and-restore)).

`sudo meshd-setup --help` lists every option; the full reference, what the wizard
changes on the machine, and the manual steps it automates are in
[docs/INSTALL.md](docs/INSTALL.md#the-quick-way-the-wizard).

## Install by hand

Each release has archives for Ubuntu/Linux (x86_64 and arm64, static) and
macOS (Apple Silicon and Intel), each with a `.sha256` file. To install only the
program with the script, add `--role binary`; a specific release is
`... | sh -s -- --version vX.Y.Z`. Run the same release on every machine unless
[docs/INSTALL.md](docs/INSTALL.md#upgrading) says two work together (0.5 to
1.0 do).

The repository is public, so plain `curl` works, with no GitHub
account or tools needed:

```sh
TAG=vX.Y.Z                          # the latest tag on the Releases page
TARGET=x86_64-unknown-linux-musl    # or aarch64-unknown-linux-musl,
                                    #    aarch64-apple-darwin, x86_64-apple-darwin
BASE=https://github.com/alrawi/meshd/releases/download/$TAG
curl -fLO "$BASE/meshd-$TAG-$TARGET.tar.gz" -fLO "$BASE/meshd-$TAG-$TARGET.tar.gz.sha256"
sha256sum -c "meshd-$TAG-$TARGET.tar.gz.sha256"    # macOS: shasum -a 256 -c
tar xzf "meshd-$TAG-$TARGET.tar.gz" && cd "meshd-$TAG-$TARGET"
sudo install -m 0755 meshd /usr/local/bin/meshd
```

Releases: <https://github.com/alrawi/meshd/releases>.

The service files are in `packaging/` inside the archive. Which asset fits which
machine, and the macOS note for downloads made in a browser, are in
[docs/INSTALL.md](docs/INSTALL.md#install-from-a-prebuilt-binary-by-hand). Maintainers:
see [packaging/RELEASING.md](packaging/RELEASING.md).

**Run the same release on the lighthouse and every node** unless the upgrade
notes say that two work together (0.5 to 1.0 do). The wire format changes
between some releases (0.2.0 changed it), and machines whose releases differ in
it refuse each other's datagrams. To upgrade, replace the binary on
every machine and restart, lighthouse first; keys, certificates and the join
string stay as they are, so nobody re-enrolls. See
[docs/INSTALL.md](docs/INSTALL.md#upgrading).

## Build

```sh
cargo build --release
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

Building needs a C and C++ toolchain besides Rust: the HTTPS fallback uses
BoringSSL (the `boring` crate), which needs **cmake, a C++ compiler and
libclang**.

```sh
sudo apt-get install cmake g++ libclang-dev   # Ubuntu
xcode-select --install && brew install cmake  # macOS
```

The first build compiles BoringSSL, which takes several minutes.

The release binaries for Linux are static (musl), and musl has no C++ compiler of
its own, so plain `cargo build --target ...-musl` fails. Use Zig's:

```sh
pip install ziglang cargo-zigbuild
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C link-arg=-pie" cargo zigbuild --release --target x86_64-unknown-linux-musl
```

(The flag makes the program position independent, as the released ones are.)

macOS targets can no longer be checked from Linux (BoringSSL needs Apple's SDK);
CI builds all four release targets on every pull request.

The end-to-end scripts need root: `sudo -E env "PATH=$PATH" tests/e2e/netns.sh`
on Linux (needs `ip`, `nft`, `ping`, `curl`, `python3`), `sudo
tests/e2e/macos-smoke.sh` on macOS. Build first (`cargo build`).

## Try the CA commands

```sh
meshd lighthouse init --dir ./state --network 10.77.0.0/24 --endpoint vps.example.com:4242
meshd pending --dir ./state
meshd approve studio --dir ./state --exit --code 1A2B-3C4D-5E6F-7A8B   # code shown on the machine
meshd list --dir ./state
meshd revoke studio --dir ./state
```

## Running a mesh

On the VPS (the lighthouse and certificate authority):

```sh
meshd lighthouse init --network 10.77.0.0/24 --endpoint vps.example.com:443
meshd lighthouse run --listen 0.0.0.0:443      # runs until stopped
```

Port 443 needs root (or `CAP_NET_BIND_SERVICE`). If a web server runs on the
same machine, turn off its HTTP/3, which also uses UDP 443: see
[Running the lighthouse on UDP 443 next to a website](docs/INSTALL.md#running-the-lighthouse-on-udp-443-next-to-a-website),
which also covers meshes set up on another port (they keep it).

To pad the lengths of data packets for the whole mesh, relayed ones included
(a number, or `mtu` for one constant size; see below), initialise with `meshd
lighthouse init --network 10.77.0.0/24 --endpoint vps.example.com:443
--pad-data 256` instead (or give `--pad-data 256` to `lighthouse run`).

`init` prints a join string,
`meshd://vps.example.com:443/<CA key>/<mesh secret>[/<epoch>]` (again with `meshd
lighthouse join-string`). **It is a secret**: the mesh secret makes every
datagram look like random bytes and makes meshd ignore anyone without it, so a
port scan of the lighthouse, or a replay of recorded traffic, gets no answer
(the port looks filtered, not closed; see INSTALL.md "Firewall"); whoever holds the string can
recognise the traffic and ask to join (approval with `--code` is still the
gate). The daemon never reads `ca.key`; only `approve`, `revoke` and the daily
certificate renewal do.
Clocks must agree to within two minutes (the handshake carries a timestamp).

A computer whose line loses packets (a phone, a satellite link) can be told so
(`meshd-setup --repair on`): what is lost between it and the others is then
repaired, so that downloads keep their speed, at the price of about a tenth
more data while the line loses. The other computer (0.8 or later) follows by
itself. It is not for every line: on one that loses nothing by itself, but whose
router queues less than about 10 ms, it can cost half the speed or more; then
leave it at `auto` (INSTALL.md says how to find out). It works over UDP only,
and not with `pad_data = "mtu"`. `meshd status` says what it does for each peer.
See DESIGN.md, "Adaptive repair".

A computer that should stay quiet while idle can be set to stealth mode
(`meshd-setup --stealth on`): a few hundred packets a day instead of about
130,000, and still reachable. The lighthouse needs the same version and its TCP
or HTTPS fallback on. It does not hide that the computer talks to your server.
See [Stealth mode](docs/INSTALL.md#stealth-mode-a-quiet-computer).

On each machine (as root, or give `--dir` a directory you own):

```sh
meshd join - --name studio     # paste the join string on stdin (not as an argument: it is a secret)
# Verification code: 1A2B-3C4D-5E6F-7A8B
# Waiting for approval. On the lighthouse ...
```

`join` stores the mesh secret in `secrets/mesh.secrets` (mode 0600, not in
`config.toml`) and creates `node.key` (mode 0600; an existing key is reused, so
joining again to renew keeps it), then repeats its request every 3 s for up to
an hour and prints the verification code. On the VPS compare it with
`meshd pending`, then approve:

```sh
meshd pending
meshd approve studio --code 1A2B-3C4D-5E6F-7A8B [--routes 192.168.50.0/24] [--exit]
```

The next request returns the certificate; `join` checks it against the CA key
from the join string, then writes `node.cert` and `config.toml` into the node
directory (default `/etc/meshd`). To cut a machine off: `meshd revoke studio`
on the VPS. The lighthouse reloads the list within seconds, drops the node and
sends the list to everyone.

**Rotating the mesh secret** (a leaked join string, a machine that left): `meshd
lighthouse rotate-secret [--grace 7d]` on the VPS makes a new secret and keeps
the old one accepted for the grace period; running nodes get the new one from
the lighthouse by themselves (no restart, no re-enrollment) and `meshd status`
shows the epoch. A machine that was offline for the whole grace needs `meshd
rekey` with the new join string (`meshd lighthouse join-string`; it asks the
lighthouse, so the string's epoch is not taken on trust); its key and
certificate stay. `meshd revoke NAME --rotate-secret` revokes and rotates in one
step. See docs/INSTALL.md, "Rotating the mesh secret", and docs/DESIGN.md,
"Secret rotation".

Bring the machine onto the mesh (as root; Ctrl-C or SIGTERM undoes everything):

```sh
sudo meshd up [--exit-node NAME] [--relay-only]
```

`--exit-node` sends all internet traffic through that peer (its certificate
must have been approved with `--exit`); `--relay-only` never uses direct paths.
A machine whose certificate has `--routes` or `--exit` also forwards and
masquerades for the mesh. To run at boot see [docs/INSTALL.md](docs/INSTALL.md)
(`packaging/meshd.service`, `packaging/com.meshd.plist`; the lighthouse has
`packaging/meshd-lighthouse.service`).

While a node runs the daemon writes its status every 5 seconds, and

```sh
meshd status
```

prints it: the lighthouse state and, for each peer, whether traffic goes
`direct`, `relayed` through the lighthouse or the peer is `idle`, plus its
endpoint, when it was last heard and the subnet routes or exit role in use.

Node settings live in `config.toml` (see DESIGN.md, "Commands and files"):
`relay_only`, `accept_routes`, `exit_node`, `exit_strict`, `forward`,
`listen_port`, `runtime_dir`, `interface` (Linux; default `mesh0`), `device`
(`auto`, `tun` or `veth`),
`route_table`, `fwmark` and `rule_priority` (Linux policy routing; 51900,
51900 and 31900), `refresh_secs` (how often routes and rules are re-checked; 30)
and `pad_data` (to hide packet sizes: `N`, 2 to 1472, rounds every datagram that
carries tunnel data up to a multiple of `N` bytes, `"mtu"` pads every datagram
to one constant size, `0` is off; not set, the node follows the lighthouse's
mesh-wide default, set by `meshd lighthouse init --pad-data` or `lighthouse run
--pad-data`, and with none there is no padding; the node's own setting, `0`
included, always wins). Use a bucket size such as 256 to blur sizes at the
price of about N/2 bytes per datagram; `"mtu"` hides them entirely, costs nothing for bulk
transfers of full-size packets, but 8 to 15 times the traffic for small
packets and about 47 MB a day per idle peer. `meshd status` shows the value in
use and where it came from. See DESIGN.md, "Padding and overhead".

## Security

What meshd protects and what it does not, where the keys are, what to do after
a loss and how to report a fault: [docs/SECURITY.md](docs/SECURITY.md).

## License

MIT, see [LICENSE](LICENSE). The software that is linked into the program, and
its licences, is listed in [THIRD_PARTY.md](THIRD_PARTY.md).
