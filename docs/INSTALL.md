# Installing meshd

meshd links your own computers (Ubuntu Linux and macOS) into one private IPv4
network. One small public server, the *lighthouse*, runs the certificate
authority and introduces the machines to each other; machines talk directly
when their NATs allow it and through the lighthouse otherwise. How it works is
in [DESIGN.md](DESIGN.md); this page is the practical part.

Everything from "Install from a prebuilt binary" on is the manual procedure
("by hand") that the wizard automates. The commands below that need root say `sudo`. Examples use the mesh network
`10.77.0.0/24` and a lighthouse at `vps.example.com`; change them to yours.

- [The quick way: the wizard](#the-quick-way-the-wizard)
- [Install from a prebuilt binary (by hand)](#install-from-a-prebuilt-binary-by-hand)
- [Build](#build)
- [Set up the lighthouse (the VPS)](#set-up-the-lighthouse-the-vps)
- [Enroll a machine on Ubuntu](#enroll-a-machine-on-ubuntu)
- [Enroll a machine on macOS](#enroll-a-machine-on-macos)
- [Approving a machine](#approving-a-machine)
- [A subnet router](#a-subnet-router)
- [An exit node](#an-exit-node)
- [While the lighthouse is away](#while-the-lighthouse-is-away)
- [Names](#names)
- [Revoking a machine](#revoking-a-machine)
- [Certificates and their renewal](#certificates-and-their-renewal)
- [Upgrading](#upgrading)
- [Troubleshooting](#troubleshooting)

## The quick way: the wizard

```sh
curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
```

(`wget -qO- … | sh` works where there is no `curl`. To read the script first:
download it, read it, and run the downloaded file with `sh`.) The script detects the OS and
CPU, downloads the matching archive of the latest release, verifies its SHA-256
checksum, installs `meshd` to `/usr/local/bin` (see
[Where the program is](#where-the-program-is)), and then sets the machine up.
It reads your answers from the terminal, so the pipe does not matter; every
question except "what is this machine?" on an unclear machine has a default in
`[brackets]` that Enter accepts (a private address suggests *node*, a public one
*lighthouse*). It also installs **`meshd-setup`**, a copy of itself, beside the
program: run `sudo meshd-setup` at any time. It notices what is already there
and offers a menu instead of starting over. **It never overwrites an existing
CA, key or certificate**, and it never upgrades or restarts a set-up machine
unasked: when a newer release exists it asks `upgrade this machine now? [y/N]`
(upgrade the lighthouse first, then every computer).

Every setup ends in one of three boxes: **`RUNNING ✔`** (the service stayed up
for longer than its restart interval and the checks passed; exit 0), **`SET UP
BUT NOT RUNNING`** (no service was wanted or possible; it prints the one command
that starts it; exit 0) or **`FAILED ✘`** (it prints the one thing to do next;
exit 1).

### Order

1. **On the always-on server:** run it, choose *the lighthouse*. It asks for the
   public address (it proposes this server's address when that is public; if it
   is a private one, as on most clouds, it offers to look the public one up with
   a web service, only if you agree; you can always type a name), the UDP port
   `[443]`, whether to [also accept TCP](#the-tcp-fallback) on port 443, and the
   mesh network `[10.77.0.0/24]`, shows a summary, creates the
   mesh, installs and starts `meshd-lighthouse.service`, offers to open the port
   in `ufw`/`firewalld`, and checks:
   service active, UDP port bound, no errors in the log, and a test enrollment
   request sent to the advertised public address (it is denied again at once;
   a server often cannot reach its own public address, so "no answer" is
   reported as inconclusive, not as a failure). It always reminds you that the
   hosting provider's firewall / security group must allow inbound UDP on the
   port: nothing on the server can see that. It ends by offering to show the
   **join string** (a secret) and tells you the next step.
2. **On each computer** (Ubuntu or macOS): run it, choose *a node*. Paste the join
   string (hidden while typed), accept the name (the host name, lowercased and
   reduced to `a-z`, `0-9`, `-`). It first checks for a TUN device (see
   [Containers and TUN](#containers-and-tun)). It runs `meshd join`, shows the
   verification code and, once the lighthouse has the request, the single line
   to run there (`sudo meshd approve NAME --code CODE`), and waits, visibly. If the lighthouse
   does not answer within about 15 s it looks for the cause and prints the most
   likely one with its fix: the name does not resolve, this computer's clock is
   off (checked with `timedatectl`, or against a web server's `Date:` header
   only if you agree), or the lighthouse is not answering (what to look at on
   the lighthouse, the cloud firewall, the versions to compare). It keeps
   waiting meanwhile and continues by itself when the reply comes.
3. **On the lighthouse:** run `sudo meshd-setup`, choose *approve a computer*: it lists
   what is waiting with name, code and source address; you compare the code with
   the one on the new computer's screen and answer y/N. (Or paste the
   `meshd approve` line.)
4. The node then asks "start meshd now and at every boot?" and installs
   `meshd.service` (Linux) or the launchd daemon `com.meshd` (macOS), and
   verifies: service running, `meshd status` shows `lighthouse: … up` (waits up
   to ~20 s), the mesh address is on the interface. It prints the peers.

The lighthouse menu also has *show status* (service, port, last log lines,
who is waiting for approval, whether TCP is on and listening, and the
lighthouse's counters of ignored datagrams, which are information only: any
internet scan adds to them), *show the join string*, *check / repair the
service*, *TCP fallback* (turn it on, change the port, turn it off), *also join
this machine as a node* and *uninstall* (which asks first; *Quit* is `0`). The node menu has
*status*, *check / repair*, *use a new join string* (after the mesh secret was
rotated: it runs `meshd rekey`; key and certificate stay), *set the TCP port*
and *uninstall*.
`--join-string-file` on a machine that has already joined does the same, or
fails; it is never ignored.

When a service does not stay up, the wizard prints the last lines of its log
(`journalctl`, or `/var/log/meshd.log` on a Mac) and, when it recognises them,
the cause: no way to create the interface, not root, port in use, broken configuration, expired
or revoked certificate, no reply from the lighthouse.

**Repair and upgrade keep your changes to the service file where they can.**
Options you added to `ExecStart` (`--pad-data 256`, `--relay-only`) and a
changed `--listen` address are carried over. Anything else that differs from
the shipped file is shown as a diff, you are asked, and the old file is kept as
`<file>.bak-<date>` (with `--yes` it is replaced and the backup's path
printed). Drop-ins made with `systemctl edit` are never touched.

### Where the program is

The service runs as root, so nobody but root may be able to replace the file it
runs: the file and **every directory above it** must be owned by root and not
writable by group or others (a user who owns a directory can rename what is in
it and put something else there). Where `/usr/local/bin` is like that, as on a
normal Linux server or desktop, the program is installed there.

Where it is not (Homebrew on an Intel Mac gives `/usr/local/bin` to your user),
the wizard installs `meshd` and `meshd-setup` in a root-owned directory,
`/Library/meshd/bin` on a Mac, `/opt/meshd/bin` on Linux (or
`/usr/local/lib/meshd`, `/usr/lib/meshd` if that one is not safe either), points
the service there, and puts symlinks in `/usr/local/bin`. It does not change the
owner or mode of `/usr/local/bin`.

**What remains:** the symlinks are in a directory your user can write, so a
program running as you could repoint them, and the next `sudo meshd ...` typed
by name would run its file as root. The service is not affected. Use the full
path with `sudo` (the wizard's messages print it), for example
`sudo /Library/meshd/bin/meshd-setup`. Adding the directory to `/etc/paths.d`
would not help, because those entries come after `/usr/local/bin`. Running the
installer as `curl ... | sudo sh` also avoids keeping its temporary files under
your user.

**What runs as root takes nothing from your home directory or environment.**
`sudo` keeps your `HOME` on a Mac, and on a Linux system whose sudoers says so.
A program running as you could then plant a `~/.curlrc` or `~/.wgetrc` for
root's downloads to obey. That happens on such a Linux system, and on a Mac with
a `curl` other than Apple's (Homebrew's, say); Apple's `/usr/bin/curl` run as
root was seen to ignore the file (curl 8.7.1, on GitHub's macOS runner). The
wizard therefore never reads a curlrc or wgetrc (the system's `wgetrc` neither),
uses `sudo -H`, and when it runs as root replaces `HOME` and `TMPDIR` with a
fresh directory of root's own and drops variables such as `CURL_CA_BUNDLE`,
`SSL_CERT_FILE`, `SSLKEYLOGFILE` and `TAR_OPTIONS`. So a private certificate
authority has to be in the system's trust store. (It also runs no program from a
directory that others than root can write, a Homebrew `curl` included.)

Proxy variables (`https_proxy`, `ALL_PROXY`, `no_proxy`) **are** honoured, since
some networks have no other way out; `sudo` usually drops them unless you pass
them (`sudo https_proxy=http://proxy:3128 meshd-setup`, by its full path). A
proxy set only in a curlrc or wgetrc is not used. A proxy sees which hosts you
contact and can block the download, but cannot read or alter it: curl and GNU
wget check the server's certificate. The `.sha256` file comes from the same
server as the archive, so it catches a damaged download, not a forged one; TLS
is what protects against that. (BusyBox `wget`, used only where there is no
`curl`, may not check certificates at all: install `curl` there.)

One thing the wizard does not cover: `meshd` finds `ip`, `nft`, `ifconfig`,
`route` and `pfctl` through `PATH`. The services start with a system `PATH`; if
you run `sudo meshd up` by hand on a Mac, `sudo` keeps your `PATH`, so use
`sudo env PATH=/usr/bin:/bin:/usr/sbin:/sbin /Library/meshd/bin/meshd up`.

**An existing installation** with a replaceable program (for example a Mac set
up with 0.5 or older) is moved when you run the installer again, choose *check /
repair*, upgrade, or just open `sudo meshd-setup`: the wizard says so, copies
the program, changes only the program's path in the service file (your options
stay, the old file is kept as `<file>.bak-<date>`) and restarts it. Keys and
certificates stay; nothing is enrolled again. *Show status* flags such an
installation. A systemd drop-in that names the old path is reported, not edited.

`--role binary --dir DIR` installs into exactly `DIR`, which is fine for trying
the program but is not meant for a service or for `sudo`; the wizard says so.

### The TCP fallback

Some networks block UDP. The lighthouse can accept TCP as well; UDP stays on and
stays preferred.

- **A new lighthouse:** the wizard asks *Also accept connections on TCP port
  443?* The default is yes when the port is free. When something else holds it
  (a web server), it says what, and offers another port or no (default no).
  Without a terminal nothing is opened unless you give `--tcp-port N`.
- **An existing one:** `sudo meshd-setup`, *TCP fallback*; or
  `sudo meshd-setup --role lighthouse --tcp-port 443` (`off` turns it off). A run
  without the flag changes nothing. Keys, mesh secret and nodes are untouched.

The wizard writes the setting with `meshd lighthouse tcp`, gives the service
`CAP_NET_BIND_SERVICE` only while a port below 1024 is in use, offers to open the
port in `ufw`/`firewalld` (your provider's firewall needs it too), restarts the
lighthouse, and checks that the port is really listening and answers a test
request over TCP. The lighthouse keeps serving UDP when it cannot bind TCP, so a
running service alone says nothing. A test against the public address that gets
no answer is reported as "could not check", not as a success.

What it means for the computers:

- **Port 443:** nothing to do. A node with the default `transport = "auto"` tries
  the lighthouse's host on port 443 when UDP gets no answer (0.4 and later).
- **Another port:** new computers get it from the join string (`?tcp=8443`). On
  each computer already joined, run the one-line installer (or `meshd-setup`
  with `sudo`, by its full path) and choose *set the TCP
  port* (or `--role node --tcp-port 8443`).
- A 0.3 computer rejects a join string with `?tcp=`; print one without it with
  `meshd lighthouse join-string --no-tcp`.

### The HTTPS fallback (through your website)

For networks that block UDP and look closely at what is left: your computers
connect to your own website, on port 443, with the handshake Chrome makes.
Anyone else who visits sees the website.

You need: the lighthouse's server also serving your website with **Caddy** (the
Ubuntu package, its sites in `/etc/caddy/Caddyfile`), with the site's domain
pointing at that server.

1. **On the server**, run:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --web example.org
   ```

2. **On each computer** that runs an older meshd than 0.7.0, run:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --upgrade
   ```

Nobody enrolls again, and there is nothing to type on the computers about the
website: the lighthouse sends them the address over the connection they already
have. The first command says which computers have it and which do not yet. **A
computer that meets a network which blocks UDP must have reached the lighthouse
once after step 1, and after its own upgrade**, to learn the address; do this
before you travel. New computers get it from the join string.

`sudo meshd status` on a computer has a line `https fallback:`:

| It says | Meaning |
| --- | --- |
| `address known, not tried yet` | it has the address; UDP works, so HTTPS was never needed |
| `address known, trying it now` | the website has accepted the connection; nothing has been heard through it yet |
| `address known, not working yet` | a try failed (the next line says why); plain TCP is still used where there is one |
| `ready` | HTTPS has worked from this computer; `lighthouse:` says `up (https)` while it is in use |

Having the address does not show that HTTPS works from where a computer is. To
see it work, set `transport = "tcp"` in `/etc/meshd/config.toml`, restart
meshd, look for `ready`, and set it back.

**Plain TCP and HTTPS.** A computer that was using meshd's plain TCP keeps using
it until HTTPS has worked once from there, and goes back to it when HTTPS fails.
After the first success it never uses plain TCP again.

What the command changes: it upgrades meshd if needed, adds one line
(`reverse_proxy /<secret path> 127.0.0.1:9446`, with a comment) to your site's
block, keeps a copy of the old Caddyfile beside it, reloads Caddy and checks that
your website answers as before. If any check fails, or your connection to the
server drops half way, it puts everything back, and compares the files with its
copies; if one could not be restored it says which, and prints the command that
does it. If it cannot safely edit your Caddyfile (the block is in an imported
file, say), it changes nothing and prints the line for you to add; add it, then
run the command it prints, with `--path`. For a line in an imported file that
command checks with a test request that the line is in place; `--web off` leaves
such a line for you to delete. A `reverse_proxy` line of your own is
never taken for meshd's.

- **If meshd's plain TCP fallback is on port 443**, the website needs the port,
  so it is turned off; computers older than 0.7.0 then use UDP only. If a
  computer is connected over plain TCP at that moment, the command names it and
  asks first (the answer is no unless you type `y`), and with `--yes` it refuses.
  A computer that cannot use UDP where it is then needs to connect once over UDP
  from another network, or a new join string (`sudo meshd lighthouse join-string`
  on the server, `sudo meshd rekey -` there, then paste it).
- Turn it off: `sudo meshd-setup --web off`. Connected computers are told first,
  and those that did not confirm are named. meshd is turned off even if Caddy is
  gone or refuses the Caddyfile; the command then names the lines to delete.
- Another domain: `--web new.example.org` (its block must be in the Caddyfile).
  The old line stays until connected computers have the new address. A computer
  that can only use HTTPS leaves the old domain as soon as it is told: if the new
  one does not work from where it is, it is cut off until it has connected over
  UDP once or got a new join string.
- Check it: `sudo meshd-setup`, *show the lighthouse status*.
- A join string sets the address: `rekey` and `join` with a string that carries
  none remove it.
- A join string that carries the website is refused by meshd older than 0.7.0;
  `sudo meshd lighthouse join-string --no-web` prints one without it.
- **Going back to a release older than 0.7.0** on a computer that has learned the
  address. Older meshd does not start with the line `lighthouse_web = "..."` in
  `/etc/meshd/config.toml`, and deleting it first does not last: while 0.7 runs,
  the lighthouse sends the address again within seconds and meshd writes it back.
  So install the old release first (it reports that meshd does not stay running),
  then delete the line and start it. On Linux:

  <!-- back-linux -->
  ```sh
  curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/v0.6.0/install.sh | sh -s -- --version v0.6.0 --role node --yes
  sudo sed -i '/^lighthouse_web = /d' /etc/meshd/config.toml
  sudo systemctl reset-failed meshd
  sudo systemctl restart meshd
  ```

  On macOS:

  ```sh
  curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/v0.6.0/install.sh | sh -s -- --version v0.6.0 --role node --yes
  sudo sed -i '' '/^lighthouse_web = /d' /etc/meshd/config.toml
  sudo launchctl kickstart -k system/com.meshd
  ```
- Someone who had the secret path (any member, or anyone who can read the
  Caddyfile) can be shut out of it: `sudo meshd lighthouse web --new-path`, then
  `sudo meshd-setup --web example.org`. The old path works until the second
  command has told the connected computers the new one. Those it names as not
  told need one connection over UDP, or a new join string.
- **The secret path can show in Caddy's log**: when meshd does not answer (it is
  restarting, say), Caddy logs the failed request with its path, and an access
  log records every request. The path alone gives no access to the mesh; change
  it as above if that log has been read by others.
- What it does not hide is listed in
  [DESIGN.md](DESIGN.md#what-this-does-not-hide).

### Stealth mode (a quiet computer)

A computer that is doing nothing still sends about 130,000 packets a day, to
keep its paths open. With stealth on it sends a few hundred: it holds one TCP
connection to the lighthouse and says nothing on it until the lighthouse checks
in, at a random time. Other computers can still reach it. The exception: if
your router drops that connection sooner than it did when measured, the
computer is out of reach until the next check-in finds out, under 50 minutes.

```sh
sudo meshd-setup --stealth on      # off: --stealth off
```

or `stealth = true` in `config.toml` and a restart, or `meshd up --stealth` for
one run.
When the computer wakes it works as without stealth again; with UDP working, it
closes the TCP connection once the lighthouse has answered over UDP.

**Before going back to an older release** (older than 0.8.0), turn stealth off:
`sudo meshd-setup --stealth off`. Older meshd does not start with the line
`stealth = true` in `config.toml`. Nothing writes the line back.

- The lighthouse needs this version too, with the
  [TCP fallback](#the-tcp-fallback) or the
  [HTTPS fallback](#the-https-fallback-through-your-website) on. Other
  computers need no change.
- It does not work with `transport = "udp"`.
- **If Caddy is in front of the lighthouse**, turn off its TCP keepalives, or
  they make the quiet connection noisy (about 11,000 packets a day). Add the
  line to the global block at the top of the Caddyfile, then
  `sudo systemctl reload caddy`. It applies to all sites on that server:

  ```
  {
      servers {
          keepalive_interval -1s
      }
  }
  ```

- At first, and then once a week for each network, the computer measures how
  long your router keeps a silent connection. That takes up to an hour; it
  starts resting after the first few minutes. Where a proxy or firewall closes
  quiet connections, the result is kept one day instead. Two computers measure at a time:
  with many new ones, the others wait their turn and work as usual meanwhile.
- `sudo meshd status` has a `stealth:` line: `learning`, `waiting for its turn`,
  `resting`, `active`, or `unavailable` with the reason.
- It rests after a minute without traffic, and never with an exit node
  configured, whether that node is there or not. Anything that sends packets
  counts as traffic, an open SSH session with keepalives included.
- The first connection to or from a resting computer takes a moment longer. If
  your router drops the quiet connection sooner than it was measured to, the
  computer cannot be reached until it notices, within one check-in (under an
  hour).
- It does not hide that the computer talks to your server. Somebody who records
  all your traffic sees that, only less of it.

Advanced settings in `config.toml`, meant for tests; leave them out:

| Setting | Meaning |
| --- | --- |
| `stealth_ladder` | the silences tried on the router, in seconds, ascending, at most 12 steps of at most 7200 |
| `stealth_min_gap` | the shortest time between check-ins, in seconds (60) |
| `stealth_quiet_after` | seconds without traffic before resting (60) |

### Repair of lost packets

    sudo meshd-setup --repair on     # this computer's line loses packets
    sudo meshd-setup --repair auto   # the default
    sudo meshd-setup --repair off    # never, whoever asks

`on` is for the computer on the bad line, a laptop on a phone or satellite
link for example: it then repairs with every peer that can, and asks them to do
the same for what they send to it. `auto` does that only with a peer that has
it `on`, so an exit node needs no setting, and two computers left at `auto` do
not differ from 0.7. Both ends need 0.8 or later, and it needs UDP: nothing is
repaired for a peer reached through the lighthouse over TCP. With
`pad_data = "mtu"` it is off, as a repair is a little larger than the constant
size.

**Turn it on only where it helps.** It is for lines that lose packets by
themselves: mobile, satellite, weak Wi-Fi. On a line that loses nothing by
itself, but whose router can hold back very little data (less than about 10 ms),
it makes downloads slower: in our tests to between half and 85 % at 20 Mbit/s,
and to about a third at 8 Mbit/s. The line does not show which kind it is, so
measure: load a large file through the mesh for at least 30 seconds, three times
with `on` and three times with `off`, taking turns, and compare the middle
values. Keep `on` only if it is clearly faster.

The setting is the line `repair = "on"` or `repair = "off"` in `config.toml`
(`auto` is no line); `meshd repair on|off|auto` writes it, then restart meshd.
Before going back to an older release run `meshd-setup --repair auto`: an older
meshd does not start with the line.

### Containers and TUN

A node creates a network interface through `/dev/net/tun` (a lighthouse does
not). Containers often lack it. meshd (0.5.0 and newer, Linux) then makes the
interface from a veth pair by itself; nothing has to be changed on the host, and
`meshd status` shows `device: veth pair mesh0 + mesh0p`. The wizard tries
`modprobe tun` first, then asks the program whether a veth pair works
(`sudo meshd probe-device`). Only if neither does it stop with `FAILED` and
install no service.

The veth pair has been tested in unprivileged LXC containers on Ubuntu 24.04
and in Linux namespaces, not on Proxmox, Docker or OpenVZ themselves. The TUN is
still the better choice where you can grant it (less work per packet). The host of a container grants it like this:

| Where | What to do on the host |
| --- | --- |
| Proxmox 8.1 or newer | `pct set <CTID> --dev0 /dev/net/tun`, then `pct stop <CTID> && pct start <CTID>` |
| older Proxmox / LXC | in `/etc/pve/lxc/<CTID>.conf`: `lxc.cgroup2.devices.allow = c 10:200 rwm` and `lxc.mount.entry = /dev/net/tun dev/net/tun none bind,create=file`; restart the container |
| Docker / Podman | create the container with `--device /dev/net/tun --cap-add NET_ADMIN` (the veth pair needs only `--cap-add NET_ADMIN`) |
| OpenVZ | switch on TUN/TAP in the hosting control panel |
| Windows | WSL1 is not supported; use WSL2 |

`device` in `/etc/meshd/config.toml` picks it: `"auto"` (default), `"tun"` or
`"veth"`. See [DESIGN.md](DESIGN.md#without-devnettun) for how it works and
where it differs.

### Options

Every option can also be an environment variable `MESHD_<NAME>` (for example
`MESHD_ROLE`, `MESHD_ENDPOINT`, `MESHD_JOIN_STRING_FILE`). With `curl | sh`
pass options after `sh -s --`.

| Option | Meaning |
| --- | --- |
| `--role lighthouse\|node\|binary` | what this machine is; `binary` installs the program only |
| `--endpoint HOST[:PORT]` | lighthouse: the public address (IP or name) others will use; IPv6 in brackets, `[2001:db8::1]:443` |
| `--port PORT` | lighthouse: UDP port (default 443) |
| `--tcp-port PORT\|off` | lighthouse: the TCP fallback's port, or off (not given: unchanged, and off for a new one unless you answer yes); node: the port to try |
| `--network CIDR` | lighthouse: the mesh network (default `10.77.0.0/24`, prefix 8 to 30) |
| `--name NAME` | node: name on the mesh (`a-z`, `0-9`, `-`, up to 32) |
| `--stealth on\|off` | node: [stealth mode](#stealth-mode-a-quiet-computer); on a joined computer it is enough by itself |
| `--join-string-file PATH` | node: file holding the join string (not readable by others: `chmod 600`); on a joined node, the new one for `rekey` |
| `--join-string -` | node: read the join string from stdin (not with `curl \| sh`, where stdin is the script: use the file) |
| `--web DOMAIN\|off` | lighthouse: the [HTTPS fallback](#the-https-fallback-through-your-website) through your website |
| `--path /PATH` | with `--web`: the path of a `reverse_proxy` line that you added by hand |
| `--repair on\|off\|auto` | node: [repair of lost packets](#repair-of-lost-packets) |
| `--service yes\|no` | install, enable and start the service (default yes) |
| `--open-firewall yes\|no` | lighthouse: open the port in an active `ufw`/`firewalld` (default: ask; `no` when not asking) |
| `--yes` | never ask; take every default; a missing required answer is an error that names the flag |
| `--upgrade` | install the latest release, restart the services that run, and nothing else ([Upgrading](#upgrading)) |
| `--uninstall` | stop and remove the services and the program; keep the state |
| `--backup FILE`, `--restore FILE` | lighthouse: [back it up, or set up a new one](#backup-and-restore) from that file |
| `--password-file FILE` | the password for those two, from its first line (not given: asked) |
| `--lighthouse HOST:PORT` | [the lighthouse has moved](#moving-the-lighthouse) |
| `--version vX.Y.Z` | release to install (default: the latest) |
| `--dir DIR` | where to put the binary (default `/usr/local/bin`; see [Where the program is](#where-the-program-is)) |
| `--keep` | keep the unpacked archive in `./meshd-<tag>-<target>` |
| `--binary PATH`, `--packaging DIR` | use a local binary and service files instead of downloading (testing) |

Without a terminal and without `--role` the script only installs the binary and
prints how to finish the setup. Re-running with the same answers changes
nothing. The join string is never put on a command line: it is read hidden, or
from a file or stdin, and passed on stdin to `meshd join -`. The script needs
root for the setup; when it is not root it says so and uses `sudo` (or tells
you to re-run as root when there is none).

### What the wizard changes

| What | Where |
| --- | --- |
| the program | `/usr/local/bin/meshd` (`--dir`), or a root-owned directory with a symlink there ([above](#where-the-program-is)) |
| lighthouse state: CA, keys, mesh secret, issued certificates | `/var/lib/meshd` |
| node state: key, certificate, `config.toml` | `/etc/meshd` |
| lighthouse service (Linux) | `/etc/systemd/system/meshd-lighthouse.service`, the shipped unit with only the program path, port and state dir adapted; hardening unchanged, except `CAP_NET_BIND_SERVICE` while a port below 1024 is in use |
| certificate renewal (Linux) | `/etc/systemd/system/meshd-renew.service` and `meshd-renew.timer` |
| node service (Linux) | `/etc/systemd/system/meshd.service` |
| node service (macOS) | `/Library/LaunchDaemons/com.meshd.plist` (root:wheel 0644), loaded with `launchctl bootstrap` |
| the wizard itself | `meshd-setup` beside the program |
| TUN module at boot | `/etc/modules-load.d/meshd.conf`, only if it had to load `tun` |
| firewall | only if you agree: `ufw allow PORT/udp` (and `PORT/tcp`), or `firewall-cmd --add-port=...` now and `--permanent` (no reload). Hand-written nftables/iptables rules are pointed out, not edited |

Unit files are written atomically, mode 0644, owned by root. Environment
overrides for tests: `MESHD_STATE_DIR`, `MESHD_NODE_DIR`, `MESHD_UNIT_DIR`.

### Undo

`sudo meshd-setup --uninstall` (or the menu), or without it
`curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --uninstall`,
asks, then stops and disables the services and removes the unit files,
`meshd`, `meshd-setup` (both places, where there are two) and the modules-load file. The state directories are
**kept**; the interactive uninstall deletes one only if it holds meshd's keys,
is not a system or home directory, and you type its path. A firewall rule the
wizard added is not removed automatically: `sudo ufw delete allow PORT/udp`.
To delete everything: `sudo rm -rf /var/lib/meshd /etc/meshd`.

### Limits

A lighthouse needs Linux with systemd (on a Mac the wizard says so). Subnet
routes and exit nodes are not part of the wizard: see below. With `--yes` and no
terminal the firewall is left alone unless `--open-firewall yes`.

## Install from a prebuilt binary (by hand)

Releases ship static Linux binaries and ad-hoc-signed macOS binaries, so a
machine does not need a Rust toolchain. Pick the archive for the machine:

| Machine | Archive |
| --- | --- |
| Ubuntu (or any Linux), Intel/AMD 64-bit | `meshd-<tag>-x86_64-unknown-linux-musl.tar.gz` |
| Ubuntu (or any Linux), arm64 | `meshd-<tag>-aarch64-unknown-linux-musl.tar.gz` |
| Mac, Apple Silicon (M1 and later) | `meshd-<tag>-aarch64-apple-darwin.tar.gz` |
| Mac, Intel | `meshd-<tag>-x86_64-apple-darwin.tar.gz` |

The Linux builds are statically linked (musl), so they run on any distribution.
`uname -m` tells you the architecture (`x86_64`, `aarch64`/`arm64`).

## Set up the lighthouse (the VPS)

The lighthouse needs a public IPv4 address and one open UDP port (443 here,
the default; if a web server is on the same machine, read
[UDP 443 next to a website](#running-the-lighthouse-on-udp-443-next-to-a-website)
first). Everything below runs as root on the VPS.

1. Create the certificate authority and the lighthouse identity. `--endpoint`
   is the address machines will dial, so use a name or address that stays
   put:

   ```sh
   sudo meshd lighthouse init --network 10.77.0.0/24 --endpoint vps.example.com:443
   ```

   State goes to `/var/lib/meshd` (`ca.key`, the CA's private key, and
   `secrets/mesh.secrets`, the mesh secret, are mode 0600; `secrets/` is 0700).
   **Back up `secrets/mesh.secrets` together with `ca.key`**: restoring an
   older copy of the directory after a rotation puts the lighthouse on a secret
   that the nodes no longer use. The command prints a **join
   string**, `meshd://vps.example.com:443/<CA key>/<mesh secret>`; print it
   again any time with `sudo meshd lighthouse join-string`. Every new machine
   needs it.

   **Treat the join string as a secret.** The mesh secret in it is what makes
   every meshd datagram look like random bytes and makes the lighthouse and the
   nodes ignore anyone who cannot produce a fresh, validly tagged datagram (a
   port scan, or a replay of something recorded on the wire, gets no reply at
   all; the port then looks *filtered* rather than closed, see "Firewall"
   below). Whoever has the string can recognise your traffic and can *ask* to
   join, so send it over a channel you trust, do not paste it into chats or
   tickets, and approve only requests whose verification code you recognise
   (`approve --code` is still the gate; the string alone does not let anyone
   in). If it leaks, rotate the mesh secret
   (see "Rotating the mesh secret" below).

   **Clocks.** Handshakes and join requests carry a timestamp and are refused
   when it is more than two minutes off the receiver's clock, so keep NTP
   running on every machine. A node with a wrong clock looks like a node with
   a wrong secret from the node's side, but the lighthouse logs (at most once
   a minute per machine) `the clock of <ip> differs from this machine's by N s`,
   `meshd lighthouse run` prints its counters, including the stale ones, when
   it receives `SIGUSR1` (`sudo kill -USR1 $(pidof meshd)`; with systemd, `sudo
   systemctl kill -s USR1 meshd-lighthouse` and read `journalctl -u
   meshd-lighthouse`), and `join` and `up` print a hint after 15 s without a
   reply.

   **Firewall.** meshd never answers what it cannot verify, so on a host
   with no firewall a scan shows the port as `open|filtered`, whereas a port
   nothing listens on answers with ICMP port-unreachable (it looks *closed*).
   If you want the port to blend in, run a host firewall that silently drops
   unsolicited UDP by default and allows only this port to the machines that
   need it; then a closed port and the meshd port look alike.

   A lighthouse directory created before the obfuscation layer has no
   mesh secret and cannot be upgraded in place: make a new mesh with `init`
   and re-join every machine.

   **Padding (optional).** By default the lengths of data packets are not
   hidden. `--pad-data` on `init` (or `pad_data` in `/var/lib/meshd/mesh.toml`,
   or the same flag on `lighthouse run`, which wins) makes the lighthouse pad
   every datagram it sends, the ones it relays included, and tells every node
   that has no `pad_data` of its own to do the same:

   ```sh
   sudo meshd lighthouse init --network 10.77.0.0/24 --endpoint vps.example.com:443 --pad-data 256
   ```

   `--pad-data N` (2 to 1472) rounds each datagram up to a multiple of `N`
   bytes, about `N/2` bytes extra per datagram on average; `--pad-data mtu`
   makes every datagram one constant size (1404 bytes on the link between a
   node and the lighthouse, 1368 between nodes), which costs nothing for bulk
   transfers but 8 to 15 times the traffic for small packets and about 47 MB a
   day for every idle pair of peers; `0` is off. Use a bucket size of 128 to
   512 to blur the sizes of ordinary traffic cheaply, and `mtu` when sizes
   must tell nothing and the bandwidth is there. A node's own `pad_data` in
   `config.toml` (even `0`) always wins over the mesh-wide default, and
   `meshd status` shows which one is in effect. The lighthouse never pads a
   reply past the request that caused it, and pads relayed packets of its own
   accord (beyond what their sender asked) only up to 256 KiB at once and
   64 KiB/s per node, so a node that pads nothing gets small replies, and
   nobody can use a padding lighthouse to multiply traffic. See
   [DESIGN.md](DESIGN.md), "Padding and overhead". A change in `mesh.toml` or
   the flag takes effect when the lighthouse is restarted, and reaches nodes
   after about 35 to 45 seconds: a node notices that the lighthouse restarted
   only after 35 s of silence, reconnects, and learns the new default from
   the first reply.

2. Run the daemon as a service. The unit hides `ca.key` from the daemon (the
   key is only read by `meshd approve` and `meshd revoke`, which you run by
   hand, and by the daily [renewal](#certificates-and-their-renewal)) and lets it write only `pending/`, `ca.lock` and `secrets/` (the
   rest of `/var/lib/meshd` is read-only to it), so a bug in the lighthouse
   cannot leak or change the key, the revocation list or the issued
   certificates. The unit also runs `meshd lighthouse migrate` before each
   start (as root, outside the sandbox): it moves the mesh secret of an older
   meshd (`mesh.secret` or `mesh.secrets` in the top directory) into
   `secrets/`, which is the only place the daemon reads:

   ```sh
   sudo install -m 0644 packaging/meshd-lighthouse.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now meshd-lighthouse
   systemctl status meshd-lighthouse
   journalctl -u meshd-lighthouse -f
   ```

   If you installed the binary somewhere else than `/usr/local/bin/meshd` or
   want another port, edit `ExecStart=` in the unit (the `--listen` port must
   match the one in `--endpoint`). On a server with more than one address in
   the same family, give `--listen` the one that the endpoint leads to: a
   lighthouse on `0.0.0.0` answers from the address the system picks, and a
   computer that asked at another one does not take the answer. (It then
   listens on IPv4 only.)

3. Open the UDP port in every firewall in front of the VPS: the provider's
   security group or cloud firewall (a rule for TCP 443 does not cover UDP
   443), and on the machine itself:

   ```sh
   sudo ufw allow 443/udp                                  # ufw
   sudo nft add rule inet filter input udp dport 443 accept # plain nftables (adapt to your table)
   sudo iptables -A INPUT -p udp --dport 443 -j ACCEPT     # iptables
   ```

   UDP is the primary transport. Nothing needs to be open on the machines
   behind NATs.

   **IPv6.** A lighthouse that listens on every IPv4 address (`0.0.0.0`)
   also listens on IPv6, on the same UDP port. If the VPS has an IPv6
   address, give the endpoint's name an AAAA record beside the A record and
   open the port for IPv6 too (`ufw` and `firewalld` rules cover both). Nodes
   use IPv4 where they can and IPv6 where they cannot. `--endpoint` also
   takes an address in brackets, `[2001:db8::1]:443`. The TCP fallback listens
   on both and computers use either; so does the HTTPS fallback where your web
   server listens on IPv6 (Caddy does).

   **Optional TCP fallback.** For nodes on networks that block UDP, the
   lighthouse can also listen on a TCP port (443 by default for nodes):

   The wizard does all of this ([The TCP fallback](#the-tcp-fallback)). By hand:

   ```sh
   sudo meshd lighthouse init ... --tcp-port 443    # on a new mesh (writes mesh.toml)
   sudo meshd lighthouse tcp 443                    # on an existing one; `off` turns it off
   sudo ufw allow 443/tcp                           # and the provider's firewall
   sudo systemctl restart meshd-lighthouse          # mesh.toml is read at start
   ```

   Once mesh.toml offers TCP (`init --tcp-port`, or `tcp_port` /
   `listen_tcp` in the file), `meshd lighthouse run` listens on it by
   default: on `0.0.0.0:<tcp_port>`, or on the `listen_tcp` addresses.
   `--listen-tcp ADDR:PORT` (repeatable) overrides that, and `--no-tcp`
   turns the listener off while mesh.toml still offers TCP. The join string
   then ends in `?tcp=443` (`meshd lighthouse join-string` prints it;
   `meshd lighthouse join-string --no-tcp` prints one without).

   Port 443 is below 1024. The shipped systemd unit runs the daemon as root
   with `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`, which the default UDP
   port needs too (that line alone suffices; no `AmbientCapabilities` line).
   An empty `CapabilityBoundingSet=` takes away binding low ports; a port
   above 1023 needs nothing. If the TCP bind
   fails (the capability is missing, the port is taken), the lighthouse does
   not stop: it logs `ERROR: the TCP fallback is NOT available: ...` naming
   the cause, keeps serving UDP, retries the bind every 30 seconds, and says
   `tcp: NOT LISTENING` in the `kill -USR1` statistics until it succeeds.
   Nothing else may already listen on that port: a web server on 443
   of the same VPS conflicts, so pick another port (`sudo meshd lighthouse tcp
   8443`; on nodes already joined `sudo meshd lighthouse-tcp 8443`) or another host.
   The stream is random-looking, not TLS: it passes a port filter, not a
   censor that probes or classifies traffic (see DESIGN.md, "TCP fallback").

Check from any other machine that the port answers: after step 1 of enrolling
below, `meshd join` keeps retrying until it hears the lighthouse.

### Running the lighthouse on UDP 443 next to a website

The lighthouse listens on UDP 443 by default, so that at the level of
addresses and ports a computer's traffic to it looks like QUIC (HTTP/3) to a
web server. (Only there: the packets themselves are not QUIC.)

- **It needs root.** 443 is below 1024. The service runs as root, with
  `CAP_NET_BIND_SERVICE` as the one capability it keeps for this.
- **A web server on the same machine must give up HTTP/3**, which is QUIC on
  UDP 443. The site keeps working over TCP 443 (HTTPS, HTTP/1.1 and HTTP/2).
  Caddy has HTTP/3 on unless told otherwise. Put this at the very top of the
  Caddyfile, or add the `servers` part to the global block that is already
  there, then `sudo systemctl reload caddy`:

  ```
  {
      servers {
          protocols h1 h2
      }
  }
  ```

  `meshd-setup` warns when it finds UDP 443 taken, and does not change this
  itself. Or keep HTTP/3 and give the lighthouse another port (`--port`).
  If computers use [stealth mode](#stealth-mode-a-quiet-computer) through this
  Caddy, the same `servers` block takes `keepalive_interval -1s`.
- **An existing mesh keeps its port.** Upgrading changes neither the
  lighthouse's service file port nor the address the computers have. Upgrade a
  lighthouse with the one-liner (`curl ... | sh -s -- --upgrade`, under
  [Upgrading](#upgrading)): the `meshd-setup` that 0.7.0 or earlier installed
  cannot adapt the newer service file, and stops with `could not adapt the
  lighthouse service file`. If you start `meshd lighthouse run` yourself
  without `--listen`, add `--listen 0.0.0.0:OLDPORT`, because the default has
  changed; the same if you copy the shipped unit over yours.
- **To move an existing mesh to 443:** open UDP 443 in the provider's
  firewall and run `sudo meshd-setup --lighthouse HOST:443` on the lighthouse,
  then on each computer ([Moving the lighthouse](#moving-the-lighthouse), which
  also says what to do first about computers you only reach through the mesh).

## Enroll a machine on Ubuntu

```sh
# the join string is a secret: read it from stdin so it stays out of your
# shell history and out of `ps`; paste it, then press Ctrl-D
sudo meshd join - --name studio
# or from a file that only you can read (mode 0600 or stricter):
sudo meshd join --join-string-file /root/join.txt --name studio
```

Giving the string as an argument (`meshd join 'meshd://...' --name studio`)
also works, but it lands in your shell history and in `/proc/<pid>/cmdline`,
which every local user can read for as long as `join` waits for approval (up to
an hour); avoid it on a shared machine.

`--name` is the machine's name on the mesh: 1 to 32 characters of `a-z`, `0-9`
and `-`. `join` creates the machine's private key in `/etc/meshd` (mode 0700,
key 0600) and keeps the mesh secret from the join string in `secrets/mesh.secrets` there
(mode 0600; it is not in `config.toml`), prints a **verification code** such as `1A2B-3C4D-5E6F-7A8B`, and
asks the lighthouse every few seconds, for up to an hour. Leave it running and
[approve it on the VPS](#approving-a-machine). When approved it writes
`node.cert` and `config.toml` and exits. The `join` command line
contains the secret, so it can show up in shell history and `ps`; clear
the history entry on a shared machine.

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
two daemons would delete each other's rules. To run two meshes on one host, give
each its own `runtime_dir`, `interface`, `route_table`, `fwmark` and
`rule_priority` (see [An exit node](#an-exit-node)), and different mesh
networks: where two overlap, one gets what is meant for computers of the other
(on Linux `meshd status` says so). Only one of them can use an exit node.

The interface is called `mesh0` (where there is no TUN, with a peer `mesh0p`).
To use another name, set `interface = "..."` in
`/etc/meshd/config.toml`.

## Enroll a machine on macOS

The same, from Terminal (the files go to `/etc/meshd`, which needs root):

```sh
sudo meshd join - --name laptop    # paste the join string, then Ctrl-D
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

Nothing rotates that file, so it only grows; a Mac where meshd cannot run is
started again every 10 seconds and adds to it each time. To see its size:
`ls -lh /var/log/meshd.log`. To empty it: `sudo sh -c ': > /var/log/meshd.log'`
(do not delete or rename it: launchd holds it open). Uninstalling leaves it.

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
(Linux: an `nft` table `ip meshd-mesh0`, named after the interface, or
`iptables` rules tagged `meshd:mesh0`; macOS: the pf anchor `com.apple/meshd`),
and undoes all of it on exit. meshd checks its firewall rules on every refresh
and installs them again, with a warning in the log and a count in `meshd
status`, if something (a firewall reload, `nft flush ruleset`) removed them. Hosts on the LAN need
no route back, because their replies go to the router's own address.

Into the mesh, the router forwards nothing that was not asked for from there.
Its firewall rules accept traffic coming in from the mesh interface, accept
replies going back into it, and drop everything else that is forwarded into the
mesh, so a host on the router's LAN or on its internet side
cannot reach mesh machines through it, even if it adds a route to the mesh
network via the router.

**Between the router's other networks** (Linux). Forwarding is a setting of the
whole machine. Where meshd switched it on itself, a new connection that comes in
on a network card leaves only by the same card or into the mesh, unless a
firewall rule redirected it there (DNAT), so a stranger on one of the router's
links gets nowhere through it, containers included. Containers, virtual
machines and other VPNs on the router get out as before, whether started before
meshd or after it. `meshd status` says when something was dropped. Where
forwarding was already on when meshd started, meshd adds no such rule. To make
the machine forward between its own networks, put `net.ipv4.ip_forward = 1`
into a file in `/etc/sysctl.d`, or stop meshd, switch forwarding on and start it
again. On macOS there is no such rule: a Mac that is a router forwards between
all of its networks.

While meshd is stopped, forwarding is off again if it was off before meshd
started. Containers or virtual machines whose host counted on it have no network
then, until meshd, `sysctl -w net.ipv4.ip_forward=1` or a restart of Docker
switches it on; the file in `/etc/sysctl.d` makes them independent of that.

**The mesh address is reached through the mesh only** (Linux). On every
computer meshd drops, before anything else looks at it, what arrives on another
interface for its mesh address, or claims to come from the mesh network: an nft
table `inet meshd-in-mesh0`, or iptables chains of that name. So a service that
listens on the mesh address answers members, not the local network. This
computer's own containers and network namespaces may use the address (a bridge
with only virtual ports, and a `veth` outside a container), but not send in the
name of a member.

**A mesh network that holds your local network** (a mesh made with
`--network 192.168.0.0/16` while the computer is on 192.168.1.0/24, say) is best
avoided: an address that both have belongs to the computer of the mesh, if this
one knows it (the two have been in touch), and to whoever has it on the local
network otherwise. The local machine with a known computer's address cannot be
reached from here; where that is the router, what goes through it still goes on
(a Mac then leaves that one address to the router).
meshd lets the rest of the local network reach the computer (not on its mesh
address), and `meshd status` names the addresses it holds for the mesh.

A Mac that is no router needs no such rule: as tested on macOS 26.7.3 (other
versions may differ), a packet for its mesh address that arrives on another
link is not taken, over IPv4 or IPv6, also when it claims to come from a peer.
On a Mac that is a router, meshd's pf rule drops such packets over IPv4; it has
none for IPv6, which a Mac does not forward for others, and over IPv6 the
address was not reached without a rule either, as tested with forwarding off.

Every other machine installs the route automatically (`accept_routes = true`,
the default) through the router, as soon as it sees the router's certificate.
`meshd status` lists the routes in use per peer. A route that overlaps one of
the machine's own networks is skipped with a warning, so a laptop sitting on
another `192.168.50.0/24` keeps using its real LAN. A route that contains the
lighthouse's address or the machine's default gateway is refused too (it would
cut the machine off from the mesh); it is listed in `meshd status` as
`skipped route ...: ...`. Set `accept_routes = false`
in `config.toml` to opt out. `forward = false` on the router switches its routes
off there: meshd sets up neither forwarding nor NAT and takes in nothing from
the mesh for the certificate's networks, not even for the router's own address
in one of them (use its mesh address).

A certificate cannot be changed after it is issued. To change a node's routes,
revoke it and enroll it again (see [Revoking](#revoking-a-machine); the second
`approve` needs `--again`); it gets a new mesh address, because the revoked certificate's address stays reserved until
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

IPv6 goes through the exit node too where both ends are Linux and the exit node
has IPv6 of its own; otherwise it is refused on this machine while the exit is
in use, so that programs use IPv4 (see
[IPv6 and exit nodes](#ipv6-and-exit-nodes)).

What meshd changes on the machine using the exit node (Linux): it puts the exit
route and the routes of accepted subnets into a routing table of its own
(`route_table`, default 51900) and adds policy rules, all of the form `not
fwmark <fwmark>` (so that they say whose they are), at the priorities
`rule_priority - 1`, `rule_priority`, `rule_priority + 1` (default 31899, 31900,
31901) and, with `exit_strict`, `rule_priority + 2` (31902):

| priority | rule | what it does |
| --- | --- | --- |
| 31899 | `not fwmark 0xcabc lookup 51900 suppress_prefixlength 0` | the accepted subnet routes come first, even before a wider route of the main table (a `192.168.0.0/16` in main does not hide a mesh `192.168.50.0/24`) |
| 31900 | `not fwmark 0xcabc lookup main suppress_prefixlength 0` | the main table without its default route: the machine's own LAN and other connected networks keep working |
| 31901 | `not fwmark 0xcabc lookup 51900` | the table in full: the exit route (`default dev mesh0`) |
| 31902 | `not fwmark 0xcabc blackhole` | `exit_strict` only: what nothing above took is dropped |

- packets meshd itself sends (the mesh's UDP socket is marked with the firewall
  mark `fwmark`, default 51900) match none of these rules: they use the normal
  routing table and the real default route, so the tunnel cannot swallow its own
  packets, and the lighthouse and direct peers, including the exit node itself,
  stay reachable on the normal path with no per-host routes;
- with no exit node in use only the table rule (31901) exists, and only if
  there are subnet routes; the suppress rules are there while an exit route is
  wanted.

The main routing table is never modified, which is why a flap of the uplink
(address flushed, default route re-added) cannot strand the machine: the real
default route is where it always was, and meshd re-checks its table, rules and
firewall every `refresh_secs` seconds (default 30) and puts back what someone
removed. The rules are removed when meshd stops and, if meshd was killed, by the
next start. They are recognised by their table and mark together, never by the
priority alone: a rule of another program at the same priority is not touched,
and meshd refuses to start if one occupies a priority it needs (`the policy rule
priority 31900 is already used by another rule`: set another `rule_priority`).
On macOS the socket is bound to the default interface (`IP_BOUND_IF`) instead of
marked, and meshd adds `0.0.0.0/1` and `128.0.0.0/1` through the mesh interface
with `route add` (never `route change`; a route that another interface holds is
not meshd's and is left alone, and if it is one of those two, another VPN is
usually the holder and the exit is refused, naming the interface), recording
each in its state file.
Before those two it adds a default route that is *scoped to the interface*
(`route add -ifscope en0 -proto1 -net default <gateway>`; in `netstat -rn -f
inet` the `default` line with the flags `I` and `1`), and removes it after them.
Without it meshd's own sockets, which are bound to that interface, could not
send at all once the exit route is in. It also lets some other traffic go around
the exit, see "What goes around the exit on macOS" below.

The settings, all in `config.toml`: `route_table`, `fwmark` and `rule_priority`
(defaults 51900, 51900 and 31900; change them if something else on the machine
uses that table, mark or priority), `refresh_secs` (30), `exit_strict`
(false, below) and `pad_data` (not set). Padding of the lengths of
datagrams that carry tunnel data: `pad_data = 256` rounds every datagram up to
a multiple of 256 bytes (any value from 2 to 1472), `pad_data = "mtu"` pads
every datagram to one constant size (1368 bytes to a peer, 1404 to the
lighthouse), `pad_data = 0` turns it off. Not set, the node follows the
lighthouse's mesh-wide default (`--pad-data` on the lighthouse), and with none
there is no padding; whatever is set in `config.toml`, `0` included, wins.
`meshd status` shows the value in use and where it comes from (`config`,
`lighthouse` or `off`). The price is bandwidth: a bucket adds about half its
size to each datagram, the constant size costs nothing for bulk transfers of
full-size packets but 8 to 15 times the traffic for small ones and about 47 MB
a day per idle peer in each direction. Handshake and enrollment packets are
always padded into one common length range, and when `pad_data` is off
keepalives and other control messages get 0 to 63 random bytes. Padding never
takes a datagram past 1472 bytes. See DESIGN.md, "Padding and overhead". Two meshes on one host need distinct `runtime_dir`, `interface`,
`route_table`, `fwmark` and `rule_priority`, and different mesh networks. A second mesh can have subnet
routes or be a router, but not use an exit node as well: each one's table rule
would catch the other's tunnel packets.

**Strict reverse-path filtering.** With an exit route in, the replies of the
lighthouse and of direct peers arrive unmarked, and a reverse-path check of the
source address (`net.ipv4.conf.*.rp_filter = 1`, the default on some
distributions) would look for the route back to them in meshd's table, find the
tunnel, and drop them. The way `wg-quick` solves this is what meshd does while
an exit route is in use: it sets `net.ipv4.conf.all.src_valid_mark = 1` (the
original value goes into the state file and is put back when meshd stops, like
`ip_forward`) and installs connmark rules, in an nft table `ip meshd-mark-mesh0`
(or `iptables -t mangle` rules tagged `meshd:mesh0`), that copy the mark of
meshd's own UDP flows onto the replies. `rp_filter = 1` therefore works, and
meshd does not change `rp_filter`. If the connmark rules cannot be installed
(no `nft`, no `iptables`) and the effective filter (the larger of `all` and the
uplink's) is 1, meshd does not install the exit route at all: it says so in the
log and in `meshd status` (`exit: NOT ACTIVE (refused: ...)`), traffic goes out
directly, and nothing is half-installed; with `exit_strict` it refuses to start.

IPv6 has no `rp_filter` setting, but firewalls make the same check (firewalld's
`IPv6_rpfilter`). While IPv6 is refused, meshd therefore also keeps a rule that
marks what arrives for its own sockets, in an nft table
`ip6 meshd-mark-mesh0` (or `ip6tables -t raw` rules tagged `meshd:mesh0`). If
that cannot be installed, meshd logs a warning and goes on; behind such a
firewall its packets then go over IPv4 or the relay.
With a loose filter (`2`) and no way to install the rules the exit works, with a
warning. One limit remains with `rp_filter = 1`: the first packet from a peer
that this machine has never sent anything to (and so has no connection entry)
is dropped; the peer's next attempt, after this machine has sent to it, gets in.

If the exit node is not available the machine **fails open**: when the
configured exit node is unknown, has no exit permission, or its route cannot be
installed, traffic goes out directly, not through the tunnel. meshd says so
loudly: a log line `EXIT NODE NOT ACTIVE`, and `meshd status` shows

```
exit: NOT ACTIVE (traffic is going out directly)
```

(and `exit: ACTIVE (...)` when it works). An exit node that is enrolled but
offline is different: the route is in, and traffic has nowhere to go until the
node is back, so nothing leaks, for however long: once meshd has used an exit
node it does not drop it for being silent. `meshd status` then says `exit node
NAME does not answer: nothing goes out through it until it is back`. To leave
it, take `exit_node` out of `config.toml` and restart meshd. Only revoking the
exit node makes meshd let go of it by itself (and traffic then goes out
directly, as above). A restart does too: after a restart of meshd, a reboot or
a crash while the exit node is dead, traffic goes out directly until it is back,
and `meshd status` says so; `exit_strict` (Linux) prevents that once meshd runs
again.

What `exit_strict` does not cover: a stop takes its rules out with all the
others, so between a stop and the next start (`systemctl restart` too, and at
boot until meshd has started) traffic goes out directly. After a crash or a
`kill -9` the blackhole rule stays, and the next start leaves it in until its
own is in place.

(Without an address remembered from an earlier run, for example after the
lighthouse's name was changed, a start after a killed `exit_strict` run can
leave the rules out for the few seconds the lookup takes.) A
`lighthouse_tcp` or HTTPS address under another name than the lighthouse's is
not looked up outside the tunnel.

When the exit node is dead and the lighthouse has a new address, the ordinary
lookup of its name would go into the dead tunnel. meshd then asks the machine's
name servers itself: the lookup of the lighthouse's name goes outside the
tunnel, like the connection to it.

On a network with a login page, the page may not open while an exit node is in
use: switch the exit node off first. If you would rather have no connectivity than
direct connectivity whenever the exit is not active, set `exit_strict = true`
(Linux only): meshd then keeps the `blackhole` rule (priority 31902) while no
exit route is up, status says `exit: NOT ACTIVE (strict: ...)`, and a `kill -9`
of meshd leaves the machine blocked, not open, until the next start or until
you remove the rules (see below). Local-network traffic and meshd's own packets
are unaffected. meshd refuses to start `exit_strict` if it cannot also install
the connmark rules (see above). macOS refuses `exit_strict` with an error.

The lighthouse may be given by name. meshd resolves it **before** it installs
any exit route, and keeps the last address in `lighthouse.addr` in the node
directory. Whenever the name cannot be resolved (for example because the
resolver is only reachable through the exit node, and the exit node needs the
lighthouse), the handshake goes on with the last known address, and meshd keeps
trying to resolve the name in the background; the node always finds its way back
to the lighthouse, even after both the lighthouse and the exit node were lost
with the exit routes in. A node that never resolved the name and cannot now
needs the name to resolve once, before the exit routes go in.

On macOS the exit routes are only installed while the UDP socket is bound to a
default interface. With no network at all `meshd status` says `exit: waiting for
network`, and meshd installs them when there is one; if the bound interface is
lost, they are removed until the socket is bound again. meshd follows a change
of network or gateway at its next refresh (30 s), or at once when a send fails.

If a scoped default for the interface is already there (macOS makes them for
secondary interfaces, other VPNs add them, or you added one by hand), meshd uses
it and never removes it. If the network has a gateway and that route points at
another one or at none, or
meshd cannot add its own, or a bound socket still cannot send, meshd does not
install the exit route: traffic goes out directly and `meshd status` says
`exit: NOT ACTIVE (refused: ...)` with the reason. A scoped default you added by
hand to make an older release work is not needed any more; remove it, with meshd
stopped, with `sudo route -n delete -ifscope en0 -net default`. While the exit
is in, `meshd status` adds `BUT ...` to `exit: ACTIVE` if the lighthouse is not
answering or sends to it fail.

**Routes of the local network go round the exit.** A route with a next hop in
the main table is more specific than the exit route and wins over it. The
network you are on can hand such routes out (DHCP option 121, an IPv6 router
advertisement: "TunnelVision", CVE-2024-3661), and so can another VPN or you
yourself. meshd does not stop it. It looks at every refresh (30 s): while such a
route to a public address is there, `meshd status` names it, the log says it,
and neither says that all traffic goes through the exit node. Named are every
route with a next hop to a public destination and, on Linux, a public IPv4
network wider than /16 and a public IPv6 one wider than /64 that claim to be on
the link. A public network of ordinary size on the link cannot be told from the local network's own.
On Linux `exit_strict` does not stop these routes either.

**What goes around the exit on macOS.** New connections go into the tunnel, and
so do the questions of macOS's own resolver to a public name server of the
network service, encrypted or not (seen on macOS 26.7.3; one on your own network
is asked directly). Programs that bind their socket to the network interface
itself, as some VPN clients do, go out directly with your own address.

A connection that is already open when the exit comes on would keep its address
and go on outside the tunnel. meshd ends those, with `pf` rules of its own
(anchor `com.apple/meshd-exit`) on each network card, while the exit route is
in:

- **TCP** connections opened before are ended, over IPv4 and IPv6: the program
  gets a reset at its next packet and connects again, through the tunnel. On a
  network card that computes TCP checksums itself (many built-in Ethernet ports
  do) `pf` cannot send the reset: nothing leaves, and the connection stands
  still until the program gives up, which can take minutes.
- **QUIC** (UDP to port 443) beyond the local networks is blocked for the first
  90 seconds. A QUIC connection that gets no answer for that long is given up
  (30 s is usual) and the program starts a new one, in the tunnel. Another VPN
  that runs on UDP port 443 pauses for the 90 seconds and then goes on. A QUIC
  connection whose two ends agreed on an idle time longer than 90 s would go on
  directly.
- **Programs that use macOS's own network code** (Safari, Mail and others) do
  not send through `pf` as long as no rules like meshd's are loaded.
  - macOS 26: loading the rules ends their open TCP and QUIC connections by
    itself, within a quarter of a second, and what they open afterwards goes
    through `pf`. Their connections to the local network (AirPlay, screen
    sharing, a printer) are lost once too, and connect again.
  - macOS 15 and older: their open connections **may go on directly until the
    program is restarted**; what it opens afterwards goes through the tunnel.
    Restart them once the exit is on.

  This was seen on macOS 15.8.3 and 26.7.3, on a test runner's virtual network
  card; it has not been tried on a real Wi-Fi card, nor on macOS 14 and older.
  iCloud Private Relay may be off while the exit is on (not tried).
- **Other UDP** that was open before (a call, a game, a VPN on another port)
  **may go on directly**.
- **Connections from outside** to this Mac that were open before, SSH and screen
  sharing by the Mac's own address among them, **may end too**, unless they come
  from a local network. There is no exception for a port: reach the Mac by its
  mesh address, which is not touched. meshd's rules let nothing in: what comes
  in from outside is still decided by your own rules. While the exit is on, on
  a Mac that forwards (a router or exit node) a *new* connection from an
  address out there to this Mac's own address is as a rule not answered: the
  answer goes into the tunnel, with or without these rules. On any other Mac it
  is answered directly, as without meshd (seen on played network cards).
- Connections with the local networks (the private ranges, link-local addresses
  and the networks of the Mac's cards) and meshd's own, to the addresses of the
  lighthouse it uses or is about to try, are left alone. (Under a firewall of
  your own that lets in only what `pf` holds a state for, a connection to the
  local network that was already open may hang.)

Each time the exit comes on, meshd also removes the states that `pf` holds for
connections starting at the cards' addresses (`pfctl -k`), whoever made them:
another firewall's, or those of connections opened while meshd was not running.
So a restart of meshd with the exit on ends connections once more, those bound
to a card among them; what began through the tunnel is left alone.

`meshd status` says, under `exit: ACTIVE`, that TCP and QUIC connections opened
before were ended, and before macOS 26 that those of programs on macOS's own
network code were not. If the rules cannot be put in, the exit is on all the same,
status and log say why, and meshd tries again at each refresh: until then
restart or reconnect your programs. That is so when the main `pf` ruleset has no
`anchor "com.apple/*"` (see "macOS and pf" below), and when a `block` rule
**without `quick`** that can match TCP or UDP going out, or a `pass` rule
without `quick` that sends it another way (`route-to`, `reply-to`, `dup-to`,
`rtable`), is read before meshd's
anchor: above `anchor "com.apple/*"`, or in an anchor that comes before
`com.apple/meshd-exit`. meshd's `pass` rules would overrule it, so meshd loads
none; give the rule `quick`, or put it after that line. meshd's rules have no
`quick` themselves, so a rule of your own or of another firewall that stands
after `anchor "com.apple/*"` still decides; a `pass ... quick` before it lets
old connections through.

**Name lookups and the exit (Linux).** meshd changes no resolver settings, so
a name server is asked wherever the machine's routes lead: one on your own
network directly, one on the internet through the exit node. Two things break
the second half:

- **systemd-resolved** (Ubuntu and many others) asks a name server that belongs
  to a link (from DHCP, netplan or NetworkManager) by that link, whatever the
  routes say. A public one is then asked past the exit node, with this
  computer's own address, and `meshd status` and the log warn and name it.
- Whatever else binds its socket to the network card does the same, and meshd
  cannot see it. On Ubuntu Server, networkd also adds a route to a DHCP name
  server by the link; the status names that one as a route that goes round the
  exit.

Against it, give systemd-resolved a server of its own for every name, in
`/etc/systemd/resolved.conf.d/exit.conf`, and then run `sudo systemctl restart
systemd-resolved`:

```ini
[Resolve]
DNS=9.9.9.9 149.112.112.112
Domains=~.
```

Take any public server you trust, but not one that your network hands out
itself (networkd's route would lead past the exit node again). The link's
server is then asked only for the link's own domains, and everything else goes
through the exit node while it is active. It stays set while the exit is off,
so names that only your network's server knows, outside those domains, are no
longer found. Remove the file to undo it.

Other limits: the exit node needs its own working internet connection; and
`net.ipv4.ip_forward` is turned on only while meshd runs, and turned off again
only if it was off before and meshd was the one that enabled it.

### IPv6 and exit nodes

**Carried.** A Linux exit node with an IPv6 default route forwards IPv6 as it
does IPv4, masquerading it behind its own address; a Linux client sends it all
its IPv6 to the internet. `meshd status` says `ipv6: through the exit node too`
on the client and `ipv6: carried for the mesh (exit node)` on the exit node.
Nothing has to be set up.

- The source address inside the tunnel is the mesh's own (`fd..`), so programs
  that have both families usually prefer IPv4 for a site that offers both. A
  site with IPv6 only is reached over IPv6.
- The exit node turns on `net.ipv6.conf.all.forwarding`. With that on, Linux
  ignores router advertisements unless `accept_ra` is 2, so meshd sets that on
  every interface where it was 1, and as the default for new ones, looks again
  at every refresh, and puts it back when it stops. A machine that routed IPv6
  already keeps its settings.
- Clients reach the IPv6 internet through it, not the exit node's neighbours:
  the /64 of each of its own addresses is refused (its own addresses are not).
  A network behind it with another prefix is not covered by that; a firewall
  rule is.

**Refused.** So that nothing goes around the exit node with your real address,
IPv6 beyond the local networks is refused on a client that does not send it
through (macOS; an exit node without IPv6, on macOS or before 1.0) while an
exit node is in use (and, with `exit_strict`, while it is configured).
Programs get "network unreachable" at once and use IPv4. `meshd status` says
`ipv6: refused while the exit node is in use`. A Mac is the exception for what
was open before: TCP connections over IPv6 that were open when the exit came
up go on directly.

- Link-local addresses and your LAN's own IPv6 prefix go on working. A route
  shorter than /16 is no local network: a company's `fd00::/8` through another
  VPN is refused too while an exit node is in use.
- Another VPN can put routes on the machine that win over the exit node or
  over this refusal. meshd does not remove them; `meshd status` then has a
  `warning:` line that names the interface.
- macOS: between two networks (another Wi-Fi, waking up) IPv6 often comes
  before IPv4. It stays refused until IPv4 is back and the exit with it, on a
  network that gives no IPv4 at all for as long as you are on it. To have IPv6
  there, take `exit_node` out of `config.toml` and restart meshd.
- What depends on IPv6 alone stops: a site with no IPv4 address, a resolver
  that is only a global IPv6 address, an incoming SSH session over IPv6.
- Linux: two `ip -6 rule` entries. A machine that routes IPv6 for others
  refuses it for them too.
- Linux behind a 464XLAT translator (`clatd`, an IPv6-only network): IPv6 is
  **not** refused, because meshd's own packets need it to get out. `meshd
  status` has a `warning:` line that says so.
- macOS: TCP and QUIC connections over IPv6 opened before the exit came up are
  ended like those over IPv4, with the same exception before macOS 26 (see "What
  goes around the exit on macOS"); other
  UDP opened before may go on directly. New ones are refused. Programs bound to
  the interface have not been tried with IPv6.
- macOS: two reject routes to `::1`, `2000::/3` and `64:ff9b::/32` (the
  addresses by which an IPv6-only network with NAT64 reaches IPv4 sites).
  Unique local (`fd..`) addresses go on working. On such a network it is not
  tried whether meshd's own packets still get through the translator: if the
  mesh goes silent there with an exit node, switch the exit node off.
- A normal stop removes it. **After a crash or `kill -9` it stays** until meshd
  starts again (the service does that by itself). That start takes it out and
  puts it back once the exit node is up again, and until then IPv6 goes out
  directly, as IPv4 does (with `exit_strict` both stay closed).
  `meshd-setup --uninstall` removes it too. By hand:
  `sudo ip -6 rule del priority 31902; sudo ip -6 rule del priority 31900`
  (Linux), `sudo route -n delete -inet6 -net 2000::/3 ::1;
  sudo route -n delete -inet6 -net 64:ff9b::/32 ::1` (macOS).
- `warning: IPv6 could NOT be blocked` in the status: IPv6 traffic is going out
  directly. The log says why (another rule or route is in the way).

## While the lighthouse is away

Each computer keeps what it knows of the others in `peers.cache` in its
directory (`/etc/meshd`, readable by root only): their certificates, the
addresses the lighthouse listed and the last address that worked directly. When
there has been no lighthouse for 5 seconds, after a restart or at any later
time, the computer takes the others from that file, and `meshd status` marks
them `(remembered)`. It does not call them all by itself: it calls one when
something is sent to it, and exit nodes and subnet routers every 30 seconds.
A node also comes back on the UDP port it had, if it
is free, so that the others find it. (A router that still holds the mapping of
the old run can then go on using it for a couple of minutes.) A port that stays
also lets whoever watches several networks recognise a laptop by it; there is no
setting against that, but removing `peers.cache` while meshd is stopped gives
the next start a new one.

This works only between computers that can reach each other directly: on the
same network, or where one of them has a port that is open from outside. There
is no relay and no hole punching help without the lighthouse, and a computer
that moved to another network is not found until the lighthouse is back. New
computers cannot join, and revocations do not spread; one that a computer had
already received holds. As soon as the lighthouse is back, its list alone
counts. A remembered computer's subnet routes and exit node are used only once
it has answered. To forget everything, stop meshd and delete the file.

## Names

While `meshd up` runs, every computer of the mesh that this one knows has the
name `NAME.mesh`, this one included: `ssh studio.mesh`. meshd keeps the names in
a block in `/etc/hosts` between `# meshd mesh0 begin` and `# meshd mesh0 end`
(`/var/run/meshd` in place of `mesh0` on macOS);
the rest of the file is left as it is. The names come from the computers'
certificates, so they cannot be made up by anyone without the CA key. A computer
that has not been online since this one joined is not known yet; after that its
name stays (from `peers.cache`) until it is revoked, or a newer certificate has
its name or address.
The lighthouse has no name.

A name that a line of your own in `/etc/hosts` already defines is left to that
line (meshd logs it once). The block is put back if something rewrites the file
(checked every `refresh_secs`), removed when meshd stops and by uninstalling.
If another program holds a lock on the file just then, the names stay in it
until the next start or `meshd remove-device`.
To turn the names off, put `hosts = false` in
`config.toml` and restart meshd (a release before 0.9 does not start with that
line: remove it before going back). Containers and programs with their own name
resolution may not look at `/etc/hosts`.

### IPv6 inside the mesh

Each computer also has an IPv6 mesh address (`ipv6 address:` in `meshd
status`), and `NAME.mesh` gives both addresses. Nothing has to be set up.

- Another computer's IPv6 address and AAAA name appear once the two have spoken
  and it has said that it takes IPv6. A computer on a release before 1.0 has
  none, and IPv4 works with it as before.
- What listens on every IPv6 address (`::`) is reachable from the mesh, as what
  listens on `0.0.0.0` already is over IPv4. **A firewall rule of your own for
  `mesh0` written for IPv4 only does not cover IPv6** (`iptables` as against
  `ip6tables`; an nft table of family `ip` as against `inet`): add the IPv6
  one, or turn IPv6 off.
- Subnet routers carry IPv4 only.
- A container that runs meshd without `/dev/net/tun` (the veth device) has no
  IPv6 inside the mesh.
- `ipv6 = false` in `config.toml` switches meshd's IPv6 off on that computer,
  inside the mesh and outside it (restart meshd). A release before 1.0 does not
  start with that line: remove it before going back.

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
approve the new request with `--again`: it has the key that was revoked, and
`approve` refuses such a key without it. It gets a new certificate and a new
address.

## Certificates and their renewal

A computer's certificate lasts 730 days unless `approve --days` said
otherwise, the lighthouse's own 3650 days, and they renew by themselves.
Nobody has to join again, and nothing is restarted. (One issued for less than 7
days is due too short a time to be renewed; `approve` says so.)

- With less than 90 days left (a third of its life, for a certificate issued
  for less than 270 days), a computer that is connected gets noted on the
  lighthouse.
- Once a day `meshd-renew.timer` runs `meshd lighthouse renew` as root, which
  signs those certificates again: the same name, key, address, routes, exit
  flag and length of life, with a new serial number. The CA key stays out of
  reach of the running lighthouse. The lighthouse's own certificate is renewed
  the same way.
- The computer asks for its new certificate once a day and takes it into use.

So a certificate is renewed within about two days of becoming due, and only for
a computer that still connects: one that has been gone for the whole 90 days
runs out. `meshd status` on a computer and `meshd list` on the lighthouse show
each certificate's end; from 30 days before it they warn if it has not been
renewed. The installer sets up the timer with a lighthouse and on `--upgrade`.
If certificates are due and no renewal has run for two days, `meshd list`,
`meshd approve` and the lighthouse's log say so, with the command that repairs
it. After a renewal `list` also shows when the earlier certificate ends: a
computer on 0.8 or older goes on using that one.
If you installed by hand, copy `packaging/meshd-renew.service` and
`meshd-renew.timer` to `/etc/systemd/system`, then
`sudo systemctl enable --now meshd-renew.timer`. To look at what a run would do:

```sh
sudo meshd lighthouse renew --dry-run
```

`revoke` is what stops a certificate from being renewed. It also covers the
earlier certificates of that name that have not yet run out (kept in
`superseded/`).

A certificate that has run out is not renewed: `meshd up` stops with a message
that the certificate is not usable. On that machine:

```sh
sudo meshd join - --name studio    # paste the join string, then Ctrl-D
```

It keeps its private key and settings, prints a verification code and waits;
approve it on the lighthouse as the first time (no `revoke` is needed, and the
old address is free again). Then `sudo systemctl restart meshd` (or restart the
launchd job).

## Backup and restore

The lighthouse's state directory is the mesh: the CA key, the lighthouse's own
keys, the mesh secret, and what has been approved and revoked. Back it up to one
file, encrypted with a password of at least 12 characters, and copy it off the
server:

```sh
sudo meshd-setup --backup mesh.backup        # on the server
scp USER@vps.example.com:mesh.backup .       # on your computer
```

It asks for the password twice (or takes `--password-file FILE`), reads the file
back, and never overwrites one. With `sudo`, the file belongs to you, mode 0600.
Take a new one after you approve or revoke a computer or change the mesh secret.
Restore from this, not from a snapshot of the running server with its memory:
that one goes on with keys and counters it has used already.

The server's own membership of the mesh (`/etc/meshd`: it is a computer too, if
you joined it, for instance as an exit) is not in the backup. On a new server,
`sudo meshd revoke NAME` and join it again.

**Give your lighthouse a name today**, with the port it has now (`sudo
meshd-setup --lighthouse vps.example.com:PORT`, and the same on each computer);
then a move needs nothing on the computers.

### A new server, in six steps

1. If the old server still runs, back it up, copy the file off and switch the
   old lighthouse off. If it is gone, take the backup you have.

   ```sh
   sudo meshd-setup --backup mesh.backup                    # on the old server
   scp USER@OLDSERVER:mesh.backup .                         # on your computer
   sudo systemctl disable --now meshd-lighthouse            # on the old server
   ```

2. Point the lighthouse's name at the new server, and open the port in the
   provider's firewall (UDP 443, or 51820 in a mesh set up before 0.8; step 4
   tells you which).
3. On your computer:

   ```sh
   scp mesh.backup USER@NEWSERVER:
   ```

4. On the new server:

   ```sh
   curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --restore mesh.backup
   ```

5. Only where the computers know the lighthouse by an IP address and not a
   name: run on each the command that the restore prints.

   ```sh
   sudo meshd-setup --lighthouse HOST:PORT
   ```

6. On the new server, look at what is there, and revoke what should not be:

   ```sh
   sudo meshd list
   ```

**The old lighthouse must stay off:** two lighthouses of one mesh would give out
the same addresses, and what is revoked on one is still let in by the other.

The restore needs a server without a lighthouse; where one was set up there by
mistake, `sudo sh -c 'systemctl stop meshd-lighthouse; mv /var/lib/meshd
/root/meshd.old'` puts it aside (macOS: `/var/root/meshd.old`). Put it under
root's home, which the service cannot see, not beside `/var/lib/meshd`: the copy
holds the CA key, so delete it once the mesh works. Where the backup names an IP address that is
not the new server's, the restore asks for the new one (with `--yes` it takes
this server's address if that is a public one; `--endpoint HOST[:PORT]` says
which).

What happened after the backup was made is not in it:

- A computer you revoked since is let in at once: `sudo meshd revoke NAME`
  again. (Not where the name was given to another computer since: that is seen
  once the new one connects, and the earlier one is revoked again for you.)
- A computer approved or renewed since is recorded when it first connects;
  `sudo meshd list` then shows it, and it can be revoked by name. Look there
  after the computers have come back. If one of them was revoked and you do not
  see it connect, its certificate still works until it expires: when in doubt,
  start a new mesh.
- If the mesh secret was rotated since, each computer needs `meshd rekey` with a
  new join string. If the address changed too, `rekey` first.
- The HTTPS fallback needs your web server set up again (`meshd-setup --web`).

## Moving the lighthouse

To a name or to another port, run on the lighthouse:

```sh
sudo meshd-setup --lighthouse vps.example.com:443
```

New join strings give that address, and if the port differs, the service listens
on the new one (open it in the provider's firewall). It first checks that the
port is free, and if the lighthouse does not stay running there, puts the old
port and address back. **A computer you can only reach through the mesh may be
out of reach once the old port is gone:** have another way in before you move.

A computer that has joined keeps the address it has. Where that is a name that
points at the server, with the same port, there is nothing to do. Elsewhere run
the same command on the computer:

```sh
sudo meshd-setup --lighthouse vps.example.com:443
```

It tries the new address first (over UDP, then TCP) and keeps the old one if the
lighthouse does not answer there. So move the lighthouse first, then the
computers; one that cannot be reached meanwhile can be done later.

## Upgrading

`curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --upgrade`
installs the latest release on this machine, restarts what runs, and does
nothing else.

**Before going back to 0.9 from a newer release**, stop meshd normally, or run
`sudo meshd remove-device` if it was killed: 0.9 does not know the refusal of
IPv6 that a killed newer meshd leaves behind, and IPv6 would stay dead.
Nor do 0.9 and 0.8 know the policy rule for the known computers of the mesh
(priority 5099, `... lookup 51900 suppress_prefixlength 0`) that 1.0 or newer
leaves when killed on Linux. That one does no harm there; `remove-device` of the
newer release, or a start and stop of it, removes it.
On a Mac the same holds before going back to 1.0 or older from 1.0.1 or newer:
they do not know the anchor `com.apple/meshd-exit`, and rules left there by a
killed meshd would stay until a reboot.

Also take out of a computer's `config.toml` what 0.9 and 0.8 cannot read, or
they do not start: an `ipv6 = false` line, and an IPv6 address of the lighthouse
(`lighthouse = "[2001:db8::1]:443"`, also in `lighthouse_tcp`). For the second,
give the computer the lighthouse's name or IPv4 address again:
`sudo meshd lighthouse-address HOST:PORT`.

**From 0.8 or earlier, use that command**, not `meshd-setup --upgrade`: the
`meshd-setup` of 0.8 brings the new program but not the daily renewal timer of
0.9. (If that happened, running the command above puts it right.) From 0.9 on,
`sudo meshd-setup --upgrade` runs the script of the release it installs.

**0.9** renews certificates by itself. Upgrade the lighthouse first. A computer
still on an earlier release keeps working and keeps its old certificate until that runs out; its
certificate is renewed on the lighthouse, so it gets the new one when it is
upgraded before then (or with `meshd join`, without a new approval).

**Going back to 0.8** on the lighthouse: 0.8 knows nothing of the certificates
that a renewal replaced, so its `revoke` leaves them valid. Before going back,
`revoke` on 0.9 every computer that is to stay out. If you revoked a computer
on 0.8 after its certificate had been renewed, run `sudo meshd revoke NAME`
again once the lighthouse is on 0.9.

**0.5 to 1.0 work together** (the wire format is the same), so upgrade
the lighthouse and the computers in any order. What 0.8.0 adds (stealth, repair of
lost packets, a restarted computer reached again within seconds) works between
machines that both run it. 0.7.0 fixes exit nodes on macOS:
with an earlier release a Mac that used an exit node lost all connectivity (see
[An exit node](#an-exit-node)). 0.6 changes where the service's
program may live (see [Where the program is](#where-the-program-is)) and adds the
[TCP fallback](#the-tcp-fallback) to the wizard. 0.7.0 also adds the
[HTTPS fallback](#the-https-fallback-through-your-website). Run the wizard to upgrade:
`curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh`.

In general, **run the same release on the lighthouse and every node** unless
this section says that two work together. The wire format
changes between some releases (0.2.0 added a field to the relay message), and a
release that changes it also changes the names the packets are keyed with, so
machines whose releases differ in wire format do not talk to each other at all,
not even directly. They are refused, not misread: nothing half-works.

To upgrade, replace the binary on every machine and restart the service,
**the lighthouse first**, then each node:

```sh
# on each machine, with the new archive unpacked (see "Install from a prebuilt
# binary", or `cargo build --release`)
sudo install -m 0755 meshd /usr/local/bin/meshd
sudo systemctl restart meshd-lighthouse    # on the lighthouse
sudo systemctl restart meshd               # on each Ubuntu node (macOS: launchctl kickstart -k system/com.meshd)
```

Nothing else changes: keys, certificates, the mesh secret, the join string and
`config.toml` are the same (a 0.2 `mesh.secret` is read as epoch 1 and moved to `secrets/mesh.secrets` by
`meshd lighthouse migrate`, which the new unit runs at each start, or by `meshd up`
on a node), so **nobody re-enrolls**. If you wrote your own lighthouse unit,
copy `ReadWritePaths=` and the `ExecStartPre=` line from the new one (or run
`sudo meshd lighthouse migrate` once and give the unit write access to
`secrets/`). Going from 0.3 to 0.4 does **not** change the wire
version (the TCP fallback is additive): 0.3 nodes keep working over UDP against a
0.4 lighthouse, and upgrade in any order; TCP needs 0.4 on both ends. A 0.3
node does not accept a join string that ends in `?tcp=...` (it reads it as
malformed): for machines still on 0.3, print one without it with
`meshd lighthouse join-string --no-tcp`. Going from 0.2
to 0.3 changes the wire version (the secret rotation messages), so 0.2 and 0.3
machines cannot talk to each other at all; replace the binary everywhere in one
sitting, lighthouse first. Nodes reconnect on their
own once both ends run the new release. Until then, a machine that is behind
cannot reach the lighthouse (so it finds no new peers and has no relay) and
cannot talk to the upgraded nodes; machines still on the old release keep
working with each other. Upgrade them all in one sitting.

A mixed pair shows itself. An upgraded lighthouse or node logs, at most
once a minute per machine, `<ip> speaks a different meshd wire version (an
older release) ...`, and its counters (`SIGUSR1` on the lighthouse) count
"from another meshd wire version"; it never answers such a machine. An old
lighthouse or node knows nothing of the new version: it drops the new
machine's datagrams like any it cannot verify, so the new side hears nothing
and, after 15 s, prints "no reply from the lighthouse: ... and that the
lighthouse runs the same meshd release as this machine".

## Rotating the mesh secret

Rotate the mesh secret when a join string leaked, a machine that held it left
the mesh, or on a schedule. Nobody re-enrolls and nothing restarts.

```sh
sudo meshd lighthouse rotate-secret [--grace 7d] --dir /var/lib/meshd
```

It makes a new secret, keeps the old one as "previous" for the grace period
(default 7 days; `12h`, `1d12h`; `0` cuts over at once), bumps the epoch and
prints the new join string (a secret: give it to new machines, and to any that
need `rekey`). The running lighthouse notices within a second; nodes that are
online get the new secret from it within seconds, inside their authenticated
session, and keep working with each other throughout (a handshake lost in the
instant of the switch recovers by itself). `meshd lighthouse join-string` prints
the current string (the CA key in it is derived from `ca.key`; if `ca.pub` is
not the same key the command stops and says so). While a grace period runs, a
second `rotate-secret` is refused; `--force` rotates anyway and drops the older
secret (nodes that never got the secret in between must then be rekeyed).

Each node is sent its copy after a small random delay, so a rotation shows on
the wire as a short burst of one datagram per online node. An observer of the
port can tell that a rotation happened, and roughly how many nodes were online.
If that matters, rotate at a busy moment; there is no way to hide it.

**`--grace 0` has a price.** The old secret stops working at once (after a
two-second bridge for the copies in flight), so a node that is offline then, or
loses all three copies the lighthouse sends (at 0 s, 1 s and 3 s), cannot reach
the lighthouse again until `meshd rekey` is run on it with the new join string.
The command prints a warning that says so, and says whether it found the
lighthouse daemon running: if none is running (or the daemon is from before
0.3, which cannot be told), nobody is sent anything and **every** node needs
`meshd rekey`. There is no confirmation flag; read the output.

`meshd status` on a node shows `mesh secret: epoch N` and, during the grace,
`previous secret accepted until <time>`. `kill -USR1` on the lighthouse prints
its epoch, how many online nodes are on it, and how many REGISTERs claimed an
epoch above its own (a node with a wrong `mesh.secrets`, or a lighthouse restored
from an old backup: it also logs which node, once per ten minutes). If a node
still reports an old epoch, it has not reached the lighthouse since the
rotation.

**A machine that was off for the whole grace period** holds a secret nobody
accepts, so it is silent and logs "no reply from the lighthouse". Give it the
new join string, without a new enrollment, key or certificate:

```sh
sudo meshd rekey --join-string-file FILE     # or:  meshd rekey - <<< 'meshd://...'   (--dir for a non-default directory)
```

Keep the string off the command line (`meshd rekey 'meshd://...'`) on a shared
machine: every user can read it in `ps`. `rekey` does not trust the string's
epoch: it contacts the lighthouse (30 s, `--timeout SECONDS`), handshakes with
the machine's own key and certificate, and installs the secret and epoch the
lighthouse sends. If the lighthouse does not answer, nothing is changed and the
error says what to check (the string must be the current one, the clock within
two minutes, the address and the firewall). It also repairs a machine whose
stored epoch is *above* the lighthouse's: the file is replaced. It refuses a
string for another mesh (use `join` there). A running `meshd up` takes the change
up within seconds (one that was already at the higher epoch needs a restart).

`meshd rekey --offline` installs the string's secret without asking anyone, for
a lighthouse that cannot be reached. It says that nothing verified the string,
accepts only an epoch above the machine's and at most 16 above it, and a wrong
string leaves the machine cut off: run `rekey` again, without `--offline`, when
the lighthouse can be reached. (`meshd join` on an enrolled directory with a
newer string tells you to use `rekey`.)

**Revoking a machine and rotating in one step:**
`meshd revoke NAME --rotate-secret [--grace D]`. Revocation alone already stops
the machine from completing a handshake and cuts it off from the mesh: `meshd
revoke NAME` is enough for that, and it never rotates. Rotation additionally
removes its ability to produce datagrams the lighthouse or the nodes will even
look at, once the grace is over (and the lighthouse answers nothing it sends
after that), and it is never sent the new secret. During the grace it is cut off
by the revocation alone. Use `--grace 0` to do it immediately, with the
price described above.

`meshd revoke` signs a new revocation list that holds every serial of the
previous one. If `crl` is missing or older than `crl.version` says it should be
(a restored backup, a deleted file), it refuses and tells you to restore the
list; `--accept-missing-crl` goes ahead from `revoked/` and `crl.version` alone
(use it only when the list is really lost).

The previous secret is erased from memory and from `secrets/mesh.secrets` on the
lighthouse and on every node when the grace ends (and at the next start).

## Troubleshooting

### Read `meshd status`

```
updated: 1766000000
node: studio 10.77.0.2/24
lighthouse: 203.0.113.1:443 up (udp), heard 3s ago
exit node: none
peers: 2
  laptop    10.77.0.3   direct   198.51.100.6:48552  seen 4s ago   routes -
  nas       10.77.0.4   relayed  198.51.100.9:40618  seen 2s ago   routes 192.168.50.0/24
packets: sent 1042 received 977 dropped 0
```

- `lighthouse: ... connecting` for more than a few seconds: the machine cannot
  reach the lighthouse. Check the name resolves, the UDP port is open on the VPS
  and in the provider's firewall (`sudo ss -ulnp | grep 443` on the VPS), and
  that outgoing UDP is not blocked where you are. The log says what it tried.
  With `transport = "auto"` (the default) a node whose UDP gets no answer
  tries TCP after about 10 s (about 45 s when UDP stops working under a node
  that was connected: the lighthouse has to go quiet first); `up (tcp)` in the
  status line means it did. It tries UDP again every 5 minutes and goes back
  only once UDP has answered steadily for 10 s, so a network that lets a few
  packets through does not make it flap. Force
  it with `transport = "tcp"` in `config.toml` or `meshd join --transport tcp`;
  `lighthouse_tcp = "host:port"` sets the address (default: the lighthouse host,
  port 443; `sudo meshd lighthouse-tcp PORT` changes the port). The lighthouse needs
  the TCP fallback on ([above](#the-tcp-fallback)) and its TCP port open.
  With the [HTTPS fallback](#the-https-fallback-through-your-website) set up,
  "tcp" means HTTPS through your website: the status says `up (https)`, and a
  line `https fallback:` says whether the computer has the address, or why the
  last attempt failed (a refused certificate, for one: a network that inspects
  TLS).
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
  `meshd status` for `exit: NOT ACTIVE (refused ...)` and read
  [An exit node](#an-exit-node) on reverse-path filtering.
- To compare, `relay_only = true` in `config.toml` (or `meshd up --relay-only`)
  forces the relay path.

### Another VPN on the same machine

Another VPN client, with its own exit node on, may claim the networks of all
other interfaces, the mesh network among them. meshd keeps its own network out
of that, for both of its address ranges (more specific routes on macOS, a
policy rule on Linux) and
`meshd status` says so in one line:

- `mesh route: 10.77.0.0/24 leads through utun7 (another VPN?); meshd reaches
  the mesh by its two halves ...`: nothing to do, the mesh works.
- `warning: ... the mesh is NOT reachable from this computer`: the other client
  claims more than meshd can keep out. Turn its exit node off while you need the
  mesh, and please report it, with `netstat -rn -f inet` (macOS) or `ip rule;
  ip route show table all` (Linux).

The other client's "allow local network access" setting does not cure this.

If the line names a real network interface (`en0`, `eth0`), your local network
uses the same addresses as the mesh: choose another mesh network.

### Subnet or exit traffic does not flow

1. On the router/exit node, check that forwarding and NAT are in place:

   ```sh
   cat /proc/sys/net/ipv4/ip_forward        # 1 while meshd runs
   sudo nft list table ip meshd-mesh0       # or: sudo iptables -t nat -S | grep meshd
   ```

   If the table is missing, look in the log for why: meshd refuses to start
   a router whose NAT it could not set up.
2. On the client, `ip route show table 51900` and `ip rule` (Linux; the table
   number is `route_table`) should show the subnets and, for an exit node,
   `default dev mesh0`, and the rules `not from all fwmark 0xcabc ...` at 31899
   to 31901 (31902 with `exit_strict`); on macOS `netstat -rn -f inet` should show the subnet,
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
sudo pfctl -a com.apple/meshd -s nat          # nat on en0 from 10.77.0.0/24 to any -> (en0:0)
sysctl net.inet.ip.forwarding                 # 1
```

The anchor also holds the filter rules: a stateful `pass in quick on <utun>
inet from <mesh network>` for traffic that comes from the mesh, and a
`block drop in quick on ! <utun> inet from any to <mesh network>` for new
connections into the mesh from elsewhere (this Mac's own address on a local
network inside the mesh range is left out of it). Both are `quick`, and they are read
where the `anchor "com.apple/*"` line stands: a rule of your own that keeps the
mesh from a service of this Mac works only if it is `block ... quick` and
stands before that line. If another tool (a VPN client, an "Internet Sharing" setup, a hand-written
`pf.conf`) replaced the main ruleset so that it no longer has the
`com.apple/*` anchors, the rule is loaded but never used: add
`nat-anchor "com.apple/*"` and `anchor "com.apple/*"` to the ruleset you load,
or restart meshd after the other tool has loaded its rules. While an exit node
is in use there is a second anchor, `com.apple/meshd-exit` (see "What goes
around the exit on macOS"; `sudo pfctl -a com.apple/meshd-exit -s rules`), and
`pf` is on for it. If the Mac's
default route moves to another interface (Wi-Fi to Ethernet) meshd reloads the
rule within 30 seconds.

macOS loads `/etc/pf.conf` when it starts but leaves `pf` off. meshd switches it
on for a router and while an exit node is in use, and with that any rules you
once wrote there are in force: look at them before you use either.

### Leftovers after a crash

A normal stop (SIGINT, SIGTERM, `systemctl stop`, `launchctl bootout`) leaves
nothing behind. After a `kill -9`, an out-of-memory kill, a power loss or a
panic, the interface and the routes through it are gone with the process (a
veth pair, used where there is no TUN, stays with its routes, so an exit
client's traffic is dropped until meshd is back), and other things stay until
the next start:

- Linux: the policy rules (`ip rule`, the ones that say `not fwmark 0xcabc`)
  and, with `exit_strict`, the blackhole rule among them, which is what keeps
  the machine blocked; the connmark rules (`ip meshd-mark-mesh0` or the tagged
  iptables mangle rules) and `net.ipv4.conf.all.src_valid_mark = 1` if meshd
  had turned it on; the `ip meshd-mesh0` nft table or the tagged iptables rules
  on a router; `net.ipv4.ip_forward = 1` if meshd had turned it on, with
  `net.ipv4.conf.all.accept_redirects` changed by that; the table
  `inet meshd-in-mesh0` (or chains of that name) that keeps the link from the
  mesh address; on an exit node that carried IPv6, the table `ip6 meshd-mesh0`
  (or its `ip6tables` rules), `net.ipv6.conf.all.forwarding = 1` and the
  `accept_ra = 2` meshd had set; the IPv6
  rules of an exit client ([IPv6 and exit nodes](#ipv6-and-exit-nodes)); and
  the rules for the mesh networks at priority 5100, which do no harm.
- macOS: the pf anchor rules and meshd's reference on pf (pf stays enabled),
  `net.inet.ip.forwarding = 1` if meshd had turned it on, and, with an exit
  node, the scoped default route on the uplink (the `default` line with the flags
  `I` and `1`; `sudo route -n delete -ifscope en0 -net default` removes it), and the `0/1` and `128.0/1`
  routes if they were not removed with the interface; and the reject route that
  refuses IPv6. The rules for the exit node are in the anchor
  `com.apple/meshd-exit`; killed in the first 90 seconds of an exit, they go on
  blocking UDP to port 443 until the next start or a reboot.

meshd writes what it is about to change to a state file in its runtime directory
(`/run/meshd/state`, or `runtime_dir` in `config.toml`) before it changes it,
and the next `meshd up` undoes all of it first: it removes the stale rules and
tables, releases pf, and restores `ip_forward` and `src_valid_mark` to the value
they had before the dead run, and only if that run had changed them. A policy
rule is removed only if it is meshd's (its table *and* mark); a rule of another
program, even at one of meshd's priorities, is never deleted. The runtime
directory is created `0700` if it is missing, and meshd refuses to start if it
or the state file is not owned by root or is writable by group or others. A
state file that cannot be read, or that holds values meshd could not have
written, is never overwritten: it is moved to `state.corrupt`, meshd removes
what it can recognise as its own (its nft tables, tagged iptables rules, policy
rules) and logs that it cannot put the sysctl values back, so check
`net.ipv4.ip_forward` and `net.ipv4.conf.all.src_valid_mark` yourself. It says so in the log (`a
previous run ... ended without cleaning up`). Under systemd,
`RuntimeDirectoryPreserve=yes` keeps the file across restarts of the unit; if
the machine rebooted, nothing is left to undo.

On a Mac, if the state file is lost after a kill (deleted, say), the next start
cannot know what these two were: **IP forwarding stays on and pf stays
enabled**, also after meshd stops. Put them back by hand, if nothing else on the
Mac wants them:

```sh
sudo sysctl -w net.inet.ip.forwarding=0
sudo pfctl -d
```

If you do not want to start meshd again, `sudo meshd remove-device` undoes what
the state file records. Without it, undo it by hand:

```sh
sudo ip rule show | grep 'not.*fwmark 0xcabc'                        # Linux: meshd's rules
sudo ip rule del priority 31899 not fwmark 0xcabc lookup 51900 suppress_prefixlength 0
sudo ip rule del priority 31900 not fwmark 0xcabc lookup main suppress_prefixlength 0
sudo ip rule del priority 31901 not fwmark 0xcabc lookup 51900
sudo ip rule del priority 31902 not fwmark 0xcabc blackhole         # exit_strict
sudo ip -6 rule del priority 31902                                  # IPv6 refusal
sudo ip -6 rule del priority 31900
sudo ip rule del priority 5099                                      # known computers' rule
sudo ip rule del priority 5100                                      # mesh network's rule
sudo ip -6 rule del priority 5100                                   # the same, IPv6
sudo ip route flush table 51900
sudo ip link del mesh0                                             # veth pair (no TUN)
sudo nft delete table ip meshd-mark-mesh0                           # exit client
sudo nft delete table ip6 meshd-mark-mesh0                          # exit client, IPv6
sudo sysctl -w net.ipv4.conf.all.src_valid_mark=0                   # if it was 0 before
sudo nft delete table ip meshd-mesh0                                # router
sudo sysctl -w net.ipv4.ip_forward=0                                # if it was 0 before
sudo nft delete table inet meshd-in-mesh0                           # the guard
sudo nft delete table ip6 meshd-mesh0                               # exit node, IPv6
sudo sysctl -w net.ipv6.conf.all.forwarding=0                       # if it was 0 before
sudo sysctl -w net.ipv6.conf.eth0.accept_ra=1                       # each that meshd set to 2
sudo pfctl -a com.apple/meshd -F all; sudo sysctl -w net.inet.ip.forwarding=0   # macOS router
sudo pfctl -a com.apple/meshd-exit -F all                                      # macOS exit client
sudo pfctl -s References                                                       # macOS: meshd's token ...
sudo pfctl -X TOKEN                                                            # ... given back
sudo route -n delete -ifscope en0 -net default                      # macOS exit client
sudo route -n delete -inet6 -net 2000::/3 ::1                       # macOS exit client
sudo route -n delete -inet6 -net 64:ff9b::/32 ::1
```

With `exit_strict` the machine is blocked after a crash until you do this (or
restart meshd): that is the point of the option.

### Other messages

- `meshd up must run as root`: use `sudo`.
- `cannot create a network interface` (exit status 78, the service is not
  restarted): there is no TUN device and a veth pair was refused too. Do what
  the message says ([Containers and TUN](#containers-and-tun)), then
  `sudo systemctl restart meshd`.
- `cannot create interface mesh0 ... already exists`: another meshd is running
  (or a previous one is stuck); `systemctl status meshd`.
- `this node's certificate is not usable`: expired, revoked or issued to
  another key; [see renewal](#certificates-and-their-renewal).
- `config: ... unknown field`: `config.toml` rejects keys it does not know, so a
  typo cannot silently leave a setting at its default.
- `join` or `up` never connects, though the lighthouse is up: the mesh secret
  or a clock is wrong, a firewall is in the way, the join string is old, or the
  machine runs another meshd release than the lighthouse (see
  [Upgrading](#upgrading); the lighthouse logs `speaks a different meshd wire
  version` for a machine of the previous release).
  meshd never answers a datagram it cannot verify, so the machine itself gets
  no error; after 15 s `join` and `up` print "no reply from the lighthouse:
  check ...". Look at the *lighthouse*: its log (`journalctl -u
  meshd-lighthouse`) says `the clock of <ip> differs from this machine's by N
  s` when a machine with a bad clock reaches it (that line appears only for
  machines that hold the right secret), and `sudo systemctl kill -s USR1
  meshd-lighthouse` makes it print its counters: "N without a valid tag"
  (wrong secret, scanners, noise), "M stale" (a clock more than two minutes
  off, or an old recording), "replayed" (the same datagram twice). On a node,
  `meshd status` shows the same drop counters. Check `mesh.secrets` against
  `meshd lighthouse join-string` on the VPS.
- `meshd revoke` says the revocation list would not fit: a revocation list
  travels in one datagram and holds at most 163 certificates. Revoked
  certificates that have expired are dropped from it automatically; until
  some expire, or if the mesh really has that many live revocations, start a
  new mesh with `meshd lighthouse init`.
