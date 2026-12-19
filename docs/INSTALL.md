# Installing meshd

meshd links your own computers (Ubuntu Linux and macOS) into one private IPv4
network. One small public server, the *lighthouse*, runs the certificate
authority and introduces the machines to each other; machines talk directly
when their NATs allow it and through the lighthouse otherwise. How it works is
in [DESIGN.md](DESIGN.md); this page is the practical part.

The commands below that need root say `sudo`. Examples use the mesh network
`10.77.0.0/24` and a lighthouse at `vps.example.com`; change them to yours.

- [Build](#build)
- [Set up the lighthouse (the VPS)](#set-up-the-lighthouse-the-vps)
- [Enroll a machine on Ubuntu](#enroll-a-machine-on-ubuntu)
- [Enroll a machine on macOS](#enroll-a-machine-on-macos)
- [Approving a machine](#approving-a-machine)
- [A subnet router](#a-subnet-router)
- [An exit node](#an-exit-node)
- [Revoking a machine](#revoking-a-machine)
- [Renewing an expired certificate](#renewing-an-expired-certificate)
- [Troubleshooting](#troubleshooting)

## Build

You need a recent stable Rust toolchain (<https://rustup.rs>) on each machine,
or build once per platform and copy the binary.

```sh
git clone https://github.com/alrawi/meshd && cd meshd
cargo build --release
sudo install -m 0755 target/release/meshd /usr/local/bin/meshd
meshd --version
```

The OS tools meshd drives must be present: `ip` (and `nft`, or else
`iptables`, on a machine that routes for others) on Linux; `ifconfig`, `route`,
`sysctl` and `pfctl` on macOS (all part of the system). Nothing else is
needed at run time.

## Set up the lighthouse (the VPS)

The lighthouse needs a public IPv4 address and one open UDP port (51820 here).
Everything below runs as root on the VPS.

1. Create the certificate authority and the lighthouse identity. `--endpoint`
   is the address machines will dial, so use a name or address that stays
   put:

   ```sh
   sudo meshd lighthouse init --network 10.77.0.0/24 --endpoint vps.example.com:51820
   ```

   State goes to `/var/lib/meshd` (`ca.key`, the CA's private key, is mode
   0600). The command prints a **join string**, `meshd://vps.example.com:51820/<CA key>`.
   Keep it; every new machine needs it. It is not secret (it holds only the
   public key), but anyone who has it can *ask* to join, so approve only
   requests whose verification code you recognise.

2. Run the daemon as a service. The unit hides `ca.key` from the daemon (the
   key is only read by `meshd approve` and `meshd revoke`, which you run by
   hand) and lets it write only `pending/` and `ca.lock`, so a bug in the
   lighthouse cannot leak or change the key or the issued certificates:

   ```sh
   sudo install -m 0644 packaging/meshd-lighthouse.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now meshd-lighthouse
   systemctl status meshd-lighthouse
   journalctl -u meshd-lighthouse -f
   ```

   If you installed the binary somewhere else than `/usr/local/bin/meshd` or
   want another port, edit `ExecStart=` in the unit (the `--listen` port must
   match the one in `--endpoint`).

3. Open the UDP port in every firewall in front of the VPS: the provider's
   security group or cloud firewall, and on the machine itself:

   ```sh
   sudo ufw allow 51820/udp                                  # ufw
   sudo nft add rule inet filter input udp dport 51820 accept # plain nftables (adapt to your table)
   sudo iptables -A INPUT -p udp --dport 51820 -j ACCEPT     # iptables
   ```

   Only UDP is used. Nothing needs to be open on the machines behind NATs.

Check from any other machine that the port answers: after step 1 of enrolling
below, `meshd join` keeps retrying until it hears the lighthouse.

## Enroll a machine on Ubuntu

```sh
sudo meshd join 'meshd://vps.example.com:51820/<CA key>' --name studio
```

`--name` is the machine's name on the mesh: 1 to 32 characters of `a-z`, `0-9`
and `-`. `join` creates the machine's private key in `/etc/meshd` (mode 0700,
key 0600), prints a **verification code** such as `1A2B-3C4D-5E6F-7A8B`, and
asks the lighthouse every few seconds, for up to an hour. Leave it running and
[approve it on the VPS](#approving-a-machine). When approved it writes
`node.cert` and `config.toml` and exits.

Bring the mesh up once in the foreground to see that it works:

```sh
sudo meshd up        # Ctrl-C stops it and removes everything it set up
```

In another terminal:

```sh
meshd status
ping 10.77.0.3       # another machine's mesh address (see the list)
```

The lighthouse itself has no mesh interface and does not answer ping: test
with another enrolled machine. `meshd status` shows whether the lighthouse
session is up (`lighthouse: ... up`).

Then run it as a service:

```sh
sudo install -m 0644 packaging/meshd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now meshd
journalctl -u meshd -f
```

`systemctl stop meshd` sends SIGTERM; meshd removes its routes, policy rules and
firewall rules and restores IP forwarding before it exits. A second SIGTERM or
SIGINT makes it give up the cleanup after a short best effort and exit at once
(what is left is removed by the next start, see
[Leftovers after a crash](#leftovers-after-a-crash)). Only one meshd can run
per runtime directory (`/run/meshd`): a second `meshd up` is refused, because
two daemons would delete each other's rules.

The interface is called `mesh0`. To use another name, set `interface = "..."` in
`/etc/meshd/config.toml`.

## Enroll a machine on macOS

The same, from Terminal (the files go to `/etc/meshd`, which needs root):

```sh
sudo meshd join 'meshd://vps.example.com:51820/<CA key>' --name laptop
# approve on the VPS, then:
sudo meshd up
```

meshd makes a `utunN` interface (the number is chosen by macOS; `meshd up`
prints it). To start it at boot:

```sh
sudo install -m 0644 -o root -g wheel packaging/com.meshd.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/com.meshd.plist
tail -f /var/log/meshd.log
```

Stop it with `sudo launchctl bootout system/com.meshd`. If `meshd` lives
somewhere else than `/usr/local/bin` (Homebrew on Apple silicon uses
`/opt/homebrew/bin`), edit the path in the plist.

On macOS the first run may show a prompt to allow incoming network
connections for `meshd`; allow it, or direct paths between machines will not
work (traffic then goes through the lighthouse).

## Approving a machine

On the VPS:

```sh
sudo meshd pending
# studio   code 1A2B-3C4D-5E6F-7A8B  from 198.51.100.7:4242  12s ago
sudo meshd approve studio --code 1A2B-3C4D-5E6F-7A8B
```

Compare the code in `meshd pending` with the one `join` printed on the
machine. `--code` makes `approve` refuse if the request on the VPS is not the
one you looked at (someone could otherwise swap in their own key between your
looking and approving). Dashes and case do not matter. `approve` prints the
code of the key it signed so you can check afterwards.

Options of `approve`: `--ip 10.77.0.9` (default: the lowest free address;
`.1` is the lighthouse), `--days N` (default 730), `--routes CIDR,...` and
`--exit` (below). `meshd deny NAME` discards a request; `meshd list` shows what
has been issued.

## A subnet router

A subnet router makes a network behind one of your machines (a home LAN, say
`192.168.50.0/24`) reachable from the rest of the mesh. Give the machine's
certificate that route when approving it:

```sh
sudo meshd approve nas --code ... --routes 192.168.50.0/24
```

(Several: `--routes 192.168.50.0/24,10.9.0.0/16`.) On that machine nothing
else is needed: when its certificate grants routes, `meshd up` turns on IPv4
forwarding and masquerades mesh traffic leaving its other interfaces
(Linux: an `nft` table `ip meshd`, or tagged `iptables` rules; macOS: the pf
anchor `com.apple/meshd`), and undoes all of it on exit. Hosts on the LAN need
no route back, because their replies go to the router's own address.

The router only forwards connections that are started from the mesh (or from
the router itself). Its firewall rules accept traffic coming in from the mesh
interface, accept replies going back into it, and drop everything else that is
forwarded into the mesh, so a host on the router's LAN or on its internet side
cannot reach mesh machines through it, even if it adds a route to the mesh
network via the router. (Traffic to the router's own mesh address is not
touched: protect services on the router itself with their own firewall.)

Every other machine installs the route automatically (`accept_routes = true`,
the default) through the router, as soon as it sees the router's certificate.
`meshd status` lists the routes in use per peer. A route that overlaps one of
the machine's own networks is skipped with a warning, so a laptop sitting on
another `192.168.50.0/24` keeps using its real LAN. A route that contains the
lighthouse's address or the machine's default gateway is refused too (it would
cut the machine off from the mesh); it is listed in `meshd status` as
`skipped route ...: ...`. Set `accept_routes = false`
in `config.toml` to opt out, `forward = false` on the router to keep meshd
from touching forwarding and NAT (then you set them up yourself).

A certificate cannot be changed after it is issued. To change a node's routes,
revoke it and enroll it again (see [Revoking](#revoking-a-machine)); it gets a
new mesh address, because the revoked certificate's address stays reserved until
that certificate would have expired.

## An exit node

An exit node sends the internet traffic of the machines that choose it out of
its own connection. Give the machine the right when approving it:

```sh
sudo meshd approve gateway --code ... --exit
```

Like a subnet router it forwards and masquerades automatically. A machine uses
it with `--exit-node`:

```sh
sudo meshd up --exit-node gateway
```

or permanently with `exit_node = "gateway"` in `/etc/meshd/config.toml`.
`meshd status` shows `exit node: gateway (10.77.0.4)` and marks the peer.

**An exit node sends only IPv4 through the tunnel. IPv6 is not tunnelled**:
on a machine with IPv6 connectivity, IPv6 traffic keeps leaving directly, with
the machine's real address (see [IPv6 leak](#ipv6-leak)).

What meshd changes on the machine using the exit node (Linux): it puts the exit
route and the routes of accepted subnets into a routing table of its own
(`route_table`, default 51900) and adds two policy rules, so that

- packets meshd itself sends (the mesh's UDP socket is marked with the firewall
  mark `fwmark`, default 51900) never consult that table: they use the normal
  routing table and the real default route, so the tunnel cannot swallow its own
  packets, and the lighthouse and direct peers, including the exit node itself,
  stay reachable on the normal path with no per-host routes;
- everything else is looked up in that table first (`default dev mesh0`), after
  the main table's non-default routes (a rule with `suppress_prefixlength 0`),
  so the machine's own LAN and its other connected networks keep working.

The main routing table is never modified, which is why a flap of the uplink
(address flushed, default route re-added) cannot strand the machine: the real
default route is where it always was, and meshd re-checks its table and rules
every `refresh_secs` seconds (default 30) and puts back what someone removed.
The rules exist only while an exit route is in use; they are removed when meshd
stops and, if meshd was killed, by the next start (they are identified by their
priorities, 31900 and 31901, and by the table number). On macOS the socket is
bound to the default interface (`IP_BOUND_IF`) instead of marked, and meshd
adds `0.0.0.0/1` and `128.0.0.0/1` through the mesh interface with
`route add` (never `route change`; a route that already exists and is not
meshd's is left alone with a warning), recording each in its state file.

The settings, all in `config.toml`: `route_table` and `fwmark` (both default to
51900; change them if something else on the machine uses that table number or
mark), `refresh_secs` (30), and `exit_strict` (false, below).

If the exit node is not available the machine **fails open**: when the
configured exit node is unknown, has no exit permission, or its route cannot be
installed, traffic goes out directly, not through the tunnel. meshd says so
loudly: a log line `EXIT NODE NOT ACTIVE`, and `meshd status` shows

```
exit: NOT ACTIVE (traffic is going out directly)
```

(and `exit: ACTIVE (...)` when it works). An exit node that is enrolled but
offline is different: the route is in, and traffic has nowhere to go until the
node is back, so nothing leaks. If you would rather have no connectivity than
direct connectivity whenever the exit is not active, set `exit_strict = true`
(Linux only): meshd then keeps a `blackhole default` route in its table while
no exit route is up, status says `exit: NOT ACTIVE (strict: ...)`, and a
`kill -9` of meshd leaves the machine blocked, not open, until the next start
or until you remove the rules (see below). Local-network traffic and meshd's
own packets are unaffected. macOS refuses `exit_strict` with an error.

Other limits: IPv4 only; DNS is not managed, so lookups go wherever the
machine's resolver is reachable (through the exit node, if the resolver is on
the internet); the exit node needs its own working internet connection; and
`net.ipv4.ip_forward` is turned on only while meshd runs, and turned off again
only if it was off before and meshd was the one that enabled it. The kernel's
reverse-path filter in strict mode (`net.ipv4.conf.all.rp_filter = 1`, the
default on some distributions) drops the replies of direct peers while an exit
node is in use; meshd warns about it when the exit goes active; use `2`
(loose).

### IPv6 leak

meshd tunnels IPv4 only. While an exit node is chosen, any IPv6 traffic of the
machine (anything that resolves to an `AAAA` address and has an IPv6 route)
goes out the normal way, with your real IPv6 address, and is not protected.
meshd logs a prominent warning when the exit goes active on a host that has a
global IPv6 address or an IPv6 default route, and shows it in `meshd status`.
To stop the leak, turn IPv6 off on the machine while you use the exit
(`sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1` on Linux,
`networksetup -setv6off Wi-Fi` on macOS), or block it with your firewall.

## Revoking a machine

```sh
sudo meshd revoke studio
```

publishes a new signed revocation list. The lighthouse reloads it within
seconds, drops the node, and pushes the list to every machine, which then end
their sessions with it. The machine can no longer reach anyone, even though
it still has its files. Its mesh address stays reserved until its certificate
would have expired, because a machine that has not yet received the list still
trusts the old certificate.

To let a machine back in under the same name, run `meshd join` on it again and
approve the new request; it gets a new certificate and a new address.

## Renewing an expired certificate

Certificates last 730 days unless `approve --days` said otherwise. There is
no automatic renewal. When one expires, `meshd up` stops with a message that
the certificate is not usable. On the machine:

```sh
sudo meshd join 'meshd://vps.example.com:51820/<CA key>' --name studio
```

It keeps its private key and settings, prints a verification code and waits;
approve it on the VPS exactly as the first time (no `revoke` is needed, and
the old address is free again). Then `sudo systemctl restart meshd` (or
restart the launchd job). To renew early, `revoke` first, as an unexpired
certificate is returned to the machine unchanged by `join`.

## Troubleshooting

### Read `meshd status`

```
updated: 1766000000
node: studio 10.77.0.2/24
lighthouse: 203.0.113.1:51820 up, heard 3s ago
exit node: none
peers: 2
  laptop    10.77.0.3   direct   198.51.100.6:48552  seen 4s ago   routes -
  nas       10.77.0.4   relayed  198.51.100.9:40618  seen 2s ago   routes 192.168.50.0/24
packets: sent 1042 received 977 dropped 0
```

- `lighthouse: ... connecting` for more than a few seconds: the machine cannot
  reach the lighthouse. Check the name resolves, the UDP port is open on the VPS
  and in the provider's firewall (`sudo ss -ulnp | grep 51820` on the VPS), and
  that outgoing UDP is not blocked where you are. The log says what it tried.
- `meshd status` warns that the status is old: the daemon is not running (or is
  stuck). `systemctl status meshd` / `tail /var/log/meshd.log`.
- A peer missing from the list: it is not connected to the lighthouse, or its
  certificate was revoked or has expired.
- `idle`: no session with that peer yet or any more; one is started when
  traffic to it appears.

### `relayed` instead of `direct`

`relayed` works, just slower and through the VPS's bandwidth. A path becomes
`direct` when both machines can reach each other's public address and port,
which needs at most one of them to be behind a "hard" NAT (one that picks a new
port for every destination) and no firewall dropping the probes. Things to try:

- Wait half a minute; probes are retried every 5 seconds.
- Two machines on the same LAN should go direct over their private addresses;
  if they do not, a guest-network or "client isolation" setting on the router is
  usually the cause.
- A machine behind a carrier-grade NAT or a corporate firewall that blocks
  outgoing UDP other than DNS stays relayed. That is expected.
- An exit node does not prevent direct paths: meshd's own packets (probes and
  data to peers, including to the exit node itself) never go into the tunnel
  (Linux: firewall mark; macOS: interface binding), so they are proven direct
  like any other. If they stay `relayed` with an exit in use, check
  `rp_filter` (see [An exit node](#an-exit-node)).
- To compare, `relay_only = true` in `config.toml` (or `meshd up --relay-only`)
  forces the relay path.

### Subnet or exit traffic does not flow

1. On the router/exit node, check that forwarding and NAT are in place:

   ```sh
   cat /proc/sys/net/ipv4/ip_forward        # 1 while meshd runs
   sudo nft list table ip meshd             # or: sudo iptables -t nat -S | grep meshd
   ```

   If the table is missing, look in the log for why: meshd refuses to start
   a router whose NAT it could not set up.
2. On the client, `ip route show table 51900` and `ip rule` (Linux; the table
   number is `route_table`) should show the subnets and, for an exit node,
   `default dev mesh0`; on macOS `netstat -rn -f inet` should show the subnet,
   or `0/1` and `128.0/1`, through the mesh interface. `meshd status` lists
   `skipped route` lines for routes meshd refused, and `exit: ...`.
3. `ping` the router's mesh address first; if that fails the problem is the
   mesh itself, not the route.
4. `forward = false` in `config.toml` switches meshd's forwarding setup off.

### Forwarding is blocked by another firewall

On a subnet router or exit node, `meshd status` and the log say
`warning: another firewall drops forwarded packets` when meshd finds, at
start and on every refresh, a forward hook with a drop policy outside its own
rules: an nftables base chain `hook forward` with `policy drop`, or
`iptables -P FORWARD DROP`. meshd does not touch other firewalls; allow the
mesh interface there, as below (Docker) or in your own ruleset (for nftables,
`iifname "mesh0" accept` and `oifname "mesh0" ct state established,related accept`
in that table's forward chain, before the drop).

#### Docker

Docker sets the `FORWARD` chain's policy to `DROP` and allows only its own
bridges. meshd's rules accept mesh traffic in *its* chain, but one chain's
drop still beats another's accept, so a subnet router or exit node on a Docker
host forwards nothing. Check with `sudo iptables -S FORWARD | head -1`; if it
says `-P FORWARD DROP`, allow the mesh interface in Docker's own hook:

```sh
sudo iptables -I DOCKER-USER -i mesh0 -j ACCEPT
sudo iptables -I DOCKER-USER -o mesh0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

These rules are not persistent; add them with your firewall tooling or a
`ExecStartPost=` line in a systemd drop-in for `meshd.service`. With `ufw`
(whose routed policy is also deny): `sudo ufw route allow in on mesh0` and
`sudo ufw route allow out on mesh0`.

### macOS and pf

meshd's NAT lives in the pf anchor `com.apple/meshd`, which Apple's stock
`/etc/pf.conf` already evaluates (`nat-anchor "com.apple/*"`). Look at it with:

```sh
sudo pfctl -s info | head -1                  # Status: Enabled while meshd runs
sudo pfctl -a com.apple/meshd -s nat          # nat on en0 from 10.77.0.0/24 to any -> (en0)
sysctl net.inet.ip.forwarding                 # 1
```

The anchor also holds the filter rules: a stateful `pass in quick on <utun>
inet from <mesh network>` for traffic that comes from the mesh, and a
`block drop in quick on ! <utun> inet from any to <mesh network>` for new
connections into the mesh from elsewhere. If another tool (a VPN client, an "Internet Sharing" setup, a hand-written
`pf.conf`) replaced the main ruleset so that it no longer has the
`com.apple/*` anchors, the rule is loaded but never used: add
`nat-anchor "com.apple/*"` and `anchor "com.apple/*"` to the ruleset you load,
or restart meshd after the other tool has loaded its rules. If the Mac's
default route moves to another interface (Wi-Fi to Ethernet) meshd reloads the
rule within 30 seconds.

### Leftovers after a crash

A normal stop (SIGINT, SIGTERM, `systemctl stop`, `launchctl bootout`) leaves
nothing behind. After a `kill -9`, an out-of-memory kill, a power loss or a
panic, the interface and the routes through it are gone with the process, but
other things stay until the next start:

- Linux: the policy rules (`ip rule`: priorities 31900 and 31901) and, with
  `exit_strict`, the blackhole route in table 51900; the `ip meshd` nft table
  or the tagged iptables rules on a router; `net.ipv4.ip_forward = 1` if meshd
  had turned it on.
- macOS: the pf anchor rules and meshd's reference on pf (pf stays enabled),
  `net.inet.ip.forwarding = 1` if meshd had turned it on, and, with an exit
  node, the `0/1` and `128.0/1` routes if they were not removed with the
  interface.

meshd writes what it is about to change to a state file in its runtime directory
(`/run/meshd/state`, or `runtime_dir` in `config.toml`) before it changes it,
and the next `meshd up` undoes all of it first: it removes the stale rules and
tables, releases pf, and restores forwarding to the value it had before the
dead run, and only if that run had enabled it. It says so in the log (`a
previous run ... ended without cleaning up`). Under systemd,
`RuntimeDirectoryPreserve=yes` keeps the file across restarts of the unit; if
the machine rebooted, nothing is left to undo.

If you cannot or do not want to start meshd again, undo it by hand:

```sh
sudo ip rule del priority 31900; sudo ip rule del priority 31901    # Linux
sudo ip route flush table 51900
sudo nft delete table ip meshd                                      # router
sudo sysctl -w net.ipv4.ip_forward=0                                # if it was 0 before
sudo pfctl -a com.apple/meshd -F all; sudo sysctl -w net.inet.ip.forwarding=0   # macOS router
```

With `exit_strict` the machine is blocked after a crash until you do this (or
restart meshd): that is the point of the option.

### Other messages

- `meshd up must run as root`: use `sudo`.
- `cannot open /dev/net/tun`: load the module (`sudo modprobe tun`), or, in a
  container, give it `--device /dev/net/tun --cap-add NET_ADMIN`.
- `cannot create interface mesh0 ... already exists`: another meshd is running
  (or a previous one is stuck); `systemctl status meshd`.
- `this node's certificate is not usable`: expired, revoked or issued to
  another key; [renew it](#renewing-an-expired-certificate).
- `config: ... unknown field`: `config.toml` rejects keys it does not know, so a
  typo cannot silently leave a setting at its default.
