# meshd design

A lightweight mesh overlay for one person's computers. Each machine runs `meshd`,
gets a private mesh IP on a TUN interface, and exchanges encrypted packets with
the others over plain UDP using meshd's own wire protocol. A public VPS runs the
lighthouse: it is the certificate authority, introduces peers to each other, and
relays ciphertext when a direct path cannot be established.

Targets: macOS (arm64, x86_64) and Ubuntu Linux (x86_64, arm64). Language: Rust.

## Goals

- One binary, no runtime dependencies beyond the OS's own `ip`/`ifconfig`/`route`/`nft`/`pfctl`.
- Every peer authenticated by a certificate signed by the mesh CA.
- Direct peer-to-peer paths where NAT allows; relay through the VPS otherwise.
- Subnet routers and exit nodes, permitted per node by its certificate.

## Non-goals (for now)

- Email-link approval (deferred).
- IPv6, in the overlay or the underlay.
- Windows.
- Automatic certificate renewal (after a certificate expires, re-run `join` and
  `approve` again; no `revoke` is needed, see Enrollment).
- DNS management.

## Anti-goals

- No hand-written cryptographic primitives. Wire protocol is ours; primitives come
  from audited pure-Rust crates (`snow`, `ed25519-dalek`).
- The lighthouse must never be able to read mesh traffic it relays.
- A node must never be able to grant itself routes or exit-node status.

## Approaches considered

1. **Offline CA on the owner's laptop.** Strongest: a VPS compromise cannot mint
   certificates. Rejected by the owner as too much ceremony.
2. **CA on the VPS, manual approval (chosen).** Clients send a signing request;
   the owner approves on the VPS with a command. A VPS compromise lets the
   attacker join the mesh. Mitigation: the CA key is read only by the `approve`
   and `revoke` commands, never by the long-running lighthouse daemon, and the
   shipped systemd unit makes the key file invisible to the daemon (see
   "Lighthouse service").
3. **Existing X.509 PKI.** Owner has none; heavier parser. Rejected.

Transport alternatives: true raw IP sockets (do not cross NAT) and TCP (poor
hole punching) were rejected in favour of UDP.

## Trust model

- CA: Ed25519 key pair created by `meshd lighthouse init` on the VPS.
- Node identity: X25519 static key generated on the node; never leaves it.
- Certificate: compact binary, signed by the CA.

```
version u8 (=1) | kind u8 (0 node, 1 lighthouse) | serial u64
name (u8 len + utf8) | ip [4] | prefix u8 | pubkey [32]
flags u8 (bit0 = may be exit node) | not_before u64 | not_after u64
routes (u8 count, each [4] + prefix u8) | signature [64]
```

  Signature covers `"meshd-cert-v1" || all preceding bytes`. Integers big-endian.
- Revocation list: `version u64 | count u32 | serials u64... | signature [64]`,
  signature over `"meshd-crl-v1" || preceding bytes`. Serials are strictly
  ascending (no duplicates); decoders reject anything else. Nodes keep the
  highest version they have seen and persist it.
- Certificate constraints enforced on both encode and decode: name
  `[a-z0-9-]{1,32}`, prefix <= 32, at most 32 routes, route prefix <= 32 with no
  host bits set, and a public key that is not all zero. Encoders return an error
  rather than clamp an oversized length.
- A certificate is accepted only if: signature valid, now within validity,
  serial not revoked, and its pubkey equals the Noise remote static key.

## Enrollment

1. VPS: `meshd lighthouse init --network 10.77.0.0/24 --endpoint host:port`
   prints a join string `meshd://host:port/<base64url CA public key>`.
2. New machine: `sudo meshd join <join-string> --name studio` generates a key,
   then sends an unauthenticated request every 3 s:
   `0x10 | pubkey [32] | name (u8 len + bytes)`. It prints a verification code:
   the first 8 bytes of SHA-256(name || pubkey) as `XXXX-XXXX-XXXX-XXXX`. The
   request is cleartext, so an on-path attacker can see the real code and try to
   grind a different key to the same one; 64 bits makes that infeasible where
   32 would not be.
3. Lighthouse stores `pending/<name>.req` (first request for a name wins; at
   most 64 pending; names are `[a-z0-9-]{1,32}`) and answers `0x11` (pending),
   `0x12 | cert` (issued, pubkey matches) or `0x13` (name taken by another key).
4. VPS: `meshd pending` lists name, source address and verification code.
   `meshd approve <name> [--code C] [--ip A] [--routes CIDR,...] [--exit] [--days N]`
   signs and writes `issued/<name>.cert`. `meshd deny <name>` discards.
   `--code` is the code shown on the machine (case-insensitive, dashes
   optional); `approve` refuses if the pending key's code differs, which closes
   the window where a request is denied and re-filed with another key between
   `pending` and `approve`. `approve` always prints the code of the key it
   signed so it can be compared afterwards.
   Default IP: lowest free host address (`.1` is the lighthouse). Default 730 days.
   An address is "free" only if no unexpired certificate, issued *or revoked*,
   holds it: a peer that has not yet received the newest CRL still accepts a
   revoked certificate until it expires, so its address is not reused before
   then (an explicit `--ip` is held to the same rule).
5. The node verifies the certificate against the CA key from the join string and
   writes `node.key`, `node.cert`, `config.toml`.

`meshd revoke <name>` publishes a new signed revocation list holding the old
list's serials, every serial in `revoked/`, and the new one; the lighthouse
reloads it, drops that node, and distributes the list. The list's version is
above the old list's, above a floor kept in `crl.version`, and above the number
of revocations on record, so losing or rolling back `crl` can neither un-revoke
a serial nor make a version number repeat.

An issued certificate past its `not_after` counts as absent: `join` with a new
key gets "pending" rather than "name taken", and `approve` accepts it. On
approval the expired certificate moves to `expired/<name>.<serial>.cert`; it is
not added to the revocation list because it can no longer validate. Serials are
never reused: the next one exceeds every serial in `issued/`, `revoked/`,
`expired/`, the lighthouse certificate and the CRL.

All CA mutations (`init`, enrollment writes, `deny`, `approve`, `revoke`) hold an
exclusive lock on `ca.lock` in the state directory, so concurrent commands
cannot issue the same serial or address or overwrite each other's CRL. Files and
their parent directories are fsynced after every write or rename.

## Wire protocol (UDP)

First byte is the packet type.

```
0x01 HS1   | init_idx u32 | noise msg 1
0x02 HS2   | resp_idx u32 | init_idx u32 | noise msg 2 (payload: responder cert)
0x03 HS3   | resp_idx u32 | noise msg 3 (payload: initiator cert)
0x04 DATA  | receiver_idx u32 | counter u64 | ciphertext
0x10-0x13  enrollment (above)
```

- Handshake: `Noise_XX_25519_ChaChaPoly_BLAKE2s`, prologue `"meshd-v1"`.
- The session API takes a required trust anchor (CA key, current CRL, time) and
  verifies the peer's certificate itself: static-key binding, then CA signature,
  validity and revocation, then the caller's own check. There is no way to obtain
  a `Session` without CA verification. A failed handshake step consumes the
  handshake object; start over with a new one.
- Initiator checks the responder is who it expected (lighthouse kind, or the
  expected mesh IP) before sending HS3.
- Transport: stateless mode with the explicit counter as nonce and a 128-packet
  sliding replay window, checked before and updated after decryption.
- Either side may initiate; simultaneous handshakes yield two sessions, both
  valid. Each side sends on its newest and receives on any. Liveness is per peer.
- Initiator resends HS1 (1 s, 5 tries) and HS3 until the first authenticated
  packet arrives. Responder caches HS2 per HS1 to answer duplicates and caps
  half-open handshakes at 256 for 10 s.
- Rekey: the initiator starts a fresh handshake after 1 hour.
- "5 tries" means five HS1 transmissions in total (the first plus four resends,
  1 s apart); HS3 is resent every second, at most ten times, until the first
  authenticated packet from the responder.
- A packet that fails at the Noise level (garbage, truncated, forged) is
  dropped and changes nothing: it does not cancel a pending handshake or
  discard the packets queued behind it. A genuine HS2 whose certificate is
  refused ends the handshake, except that a direct HS2 from the wrong party
  (a stale NAT mapping now held by another node) restarts the handshake at
  once, up to three times, keeping the queue. A direct HS2 is accepted only
  from an address the HS1 was sent to (so a peer that answers from another
  interface address is reached through the relay instead).
- The responder sends a PING right after accepting HS3 (the lighthouse too).
  The initiator treats its session as usable, and flushes its queue, only
  once that first packet has arrived. A repeated HS3 for a session that has
  not been heard from yet makes the responder send another PING.
- Handshake packets may arrive directly from any address (a peer reaches us
  over UDP without the lighthouse) or relayed. A relayed packet is attributed
  to the mesh IP the lighthouse names, taken from the sender's authenticated
  session, and an HS3 relayed from X (or answering an HS1 relayed from X) must
  carry a certificate for X. A direct HS2 is accepted only from an address the
  HS1 went to; HS2 from the lighthouse only directly.
- Sessions are capped per peer (8 on a node, 4 per node on the lighthouse);
  the oldest go first. A non-current session with no traffic for 60 s is
  dropped; a peer silent for 60 s loses all its sessions.
- Enrollment packets (0x10-0x13) are answered by the lighthouse only. The
  lighthouse limits them per source IP (burst 10, one per second) and overall
  (burst 100, 20 per second); excess requests get no answer, and the node
  simply asks again 3 s later. Handshake initiations are limited per source IP
  too (burst 64, 32 per second). The enrollment disk work runs on its own
  thread so a busy `ca.lock` cannot stall relaying.
- Handshake flood protection on a node (an HS1 costs three X25519 operations to
  answer, and one source must not be able to occupy every slot):
  HS1s that arrive over UDP are limited per source IP (burst 16, 4/s) and
  overall (256/s); HS1s relayed by the lighthouse are limited per relayed mesh
  IP (burst 8, 2/s). Half-open handshakes live in two tables of 128 for 10 s,
  one for each way an HS1 arrived, and one source (an IP, or one relayed mesh
  IP) may hold 4 in either, so a flood on one path cannot starve the other.
  The lighthouse also limits the handshake packets one node has relayed to
  others (burst 32, 8/s), and caps one source IP at 32 of its 256 half-open
  slots. The Diffie-Hellman work for an admitted HS1 runs with the engine
  lock released.

DATA plaintext, first byte is the message type:

```
0  PING                      1  IP packet                2  PONG
10 REGISTER  | n u8 | n x (ip [4] + port u16)      node -> lighthouse, every 10 s
11 PEER      | n u8 | endpoints | cert              lighthouse -> node
12 RELAY     | ip [4] | inner packet                to LH: destination; from LH: source
13 CRL       | revocation list
```

- The lighthouse answers REGISTER with one PEER per other node seen in the
  last 60 s, the CRL if there is one, and always a final PONG, so a node with
  no peers and no CRL still hears from it (that is what the node's 35 s
  silence timer listens for). It also pushes a node's PEER to the others when
  the node first registers or its endpoints really change, and pushes the CRL
  to everyone when the file changes, so neither waits for the next REGISTER.
- REGISTER churn is bounded: the lighthouse honours REGISTERs per session at
  a burst of 3 and then one a second, dropping the rest unanswered (a node
  sends one every 10 s); PEER pushes about one node are sent at most once a
  second, and changes that arrive sooner are coalesced into the next push (a
  change that is undone before it is sent is never sent). A node does not
  re-verify a PEER certificate it already holds, and delivers hook events
  debounced (default 500 ms, coalesced per kind, unchanged values dropped).
- The `ip` in a RELAY *from* the lighthouse is taken from the sender's
  authenticated session, never from anything the sender wrote. Inner packets
  over 1500 bytes, relays to a node that is not online, and relays to oneself
  are dropped. A RELAY is only honoured inside the node's lighthouse session
  and only once: what it carries is processed like a UDP packet, with the
  sender's mesh IP as the path.
- Endpoint hygiene, applied by the lighthouse to REGISTER (and to the observed
  address it adds) and again by every node to the endpoints in a PEER: an
  endpoint is refused if its port is 0 or its address is in 0/8 (including the
  unspecified address), loopback, link-local 169.254/16, multicast, 240/4
  (including broadcast), inside the mesh network, or the lighthouse's own
  address (any port). A node chooses what it registers, so none of these may
  reach another node's candidate list. The lighthouse's own addresses are its
  listening address (when specific) and what `mesh.toml` names. The
  lighthouse reports the observed address first, then the self-reported ones,
  at most 32 in total. Tests, which run everything on 127.0.0.1, set the
  `allow_loopback_endpoints` field of `NodeOpts` / `LighthouseOpts`; it
  defaults to false and cannot be set from `config.toml` or the command line.

## Paths

- The lighthouse records each node's observed address and its self-reported
  local addresses, and answers REGISTER with one PEER per other online node.
- Handshakes go out over the relay and to every known endpoint at once; the
  first to complete wins.
- Every 5 s a node sends PING directly to the peer's current endpoint, or to all
  candidates if it has none. A PING is answered by PONG over the path it came on.
  A peer is "direct" for 15 s after a PONG arrives directly from it (proves both
  directions). Otherwise traffic goes inside RELAY through the lighthouse.
- `relay_only = true` in the config disables direct paths: nothing is sent
  to a peer's endpoints, and HS1/HS2/HS3 or DATA arriving directly from a peer
  are ignored.
- When a peer is not direct, each 5 s round also sends a PING through the
  relay (sealed separately from the direct ones, so the receiver does not
  discard one as a replay of the other). Without it a peer reachable only
  through the lighthouse would fall silent for 60 s and be dropped.
- A peer's endpoint candidates are the PEER endpoints plus up to four
  addresses authenticated direct packets arrived from, all after the endpoint
  hygiene rules. Candidates are only probed (HS1, PING); a candidate counts for
  anything else, in particular for the platform layer, only once it is
  *proven*: an authenticated PONG arrived directly from it.
- A peer the lighthouse stops listing keeps its entry (and sessions) until it
  has had no session for 5 minutes.
- Packets for a peer with no usable session are queued (16 per peer, extra
  ones dropped) while a handshake runs; if the handshake fails the queue is
  discarded. Packets for a mesh address with no known peer are dropped.

## Routing

- Outbound from TUN: destination in the mesh network -> that peer; else longest
  match among accepted subnet routes; else the chosen exit node; else drop.
- Inbound from peer P: source must be P's mesh IP, or in P's certified routes
  (if accepted), or anything if P is my chosen exit node. Destination must be my
  mesh IP, or, when I forward, inside my certified routes or anything outside
  the mesh network if my certificate allows exit.
- Only well-formed IPv4 packets pass in either direction: version 4, header
  complete, total length within the buffer, at most 1400 bytes. Multicast,
  broadcast and unspecified destinations are never routed or forwarded.
- Equal-length routes advertised by several peers go to the lowest peer IP.
  A route that overlaps the mesh network itself is skipped like one that
  overlaps a local subnet.
- A chosen exit node must carry the exit flag; if it does not (or is not
  known) there is no exit node and traffic is dropped, not sent in the clear.
- Tightening of "anything if P is my chosen exit node": the exit node may use
  any source address *outside the mesh network*. It may not claim another
  mesh peer's address.
- `forward = true` cannot grant more than the certificate does: with no routes
  and no exit flag the destination rules still allow only our own address.
- Forwarding nodes enable IP forwarding and masquerade mesh traffic leaving any
  other interface: `nft` (fallback `iptables`) on Linux, a `pf` anchor
  (`com.apple/meshd`) on macOS. Forwarding is on when the certificate grants it,
  unless `forward = false`.
- Clients accept subnet routes by default (`accept_routes`), skipping any that
  overlap a local interface's subnet, with a warning.
- Exit node: `exit_node = "name"` or `meshd up --exit-node name`. Installs
  `0.0.0.0/1` and `128.0.0.0/1` via the mesh, plus host routes via the original
  default gateway for the lighthouse and every *proven direct* peer endpoint
  (see `Hooks::on_endpoints_changed`), never for unproven candidates. Removed
  on exit.

## Platform layer

Code lives in `src/platform/`. `unsafe` is allowed only there (the crate is
`#![deny(unsafe_code)]`), only in three small modules that carry
`#![allow(unsafe_code)]` (`tun`, `ifaddrs`, and `sys`, which holds the single
`geteuid` call), and every block has a SAFETY comment. Signals use
`signal-hook`'s safe flag API: the handler only sets an atomic flag.

- Linux: `/dev/net/tun`, `TUNSETIFF` with `IFF_TUN | IFF_NO_PI`, interface name
  from `config.toml` (`interface`, default `mesh0`; 1 to 15 characters of
  `[A-Za-z0-9_.-]`).
- macOS: a `utun` control socket (`com.apple.net.utun_control`, `sc_unit = 0`
  so the kernel picks the number, name read with `UTUN_OPT_IFNAME`). Every
  packet carries a 4-byte address-family header, added (`AF_INET`, network
  byte order) and stripped with `readv`/`writev`; anything that is not IPv4 is
  dropped. `interface` is ignored there.
- MTU 1300. Configuration is done by running the OS tools (`ip`, `ifconfig`,
  `route`, `nft`, `iptables`, `sysctl`, `pfctl`): never through a shell,
  explicit arguments, exit status checked, the command line logged on failure.
- A `Device` trait hides the TUN so tests can use an in-memory device. Besides
  `recv`/`send`/`name` it has `close()`, which the engine calls on shutdown to
  unblock a reader parked in `recv`. The real device's descriptor is
  non-blocking; `recv` waits in `poll(2)` for 200 ms, returns `TimedOut` when
  nothing came, and checks the closed flag that `close()` sets, so shutdown
  never waits on a blocked `read(2)`. The descriptor is closed (and the Linux
  interface removed by the kernel) when the last reference is dropped.
- The engine reports changes through `Hooks`, called on their own thread in
  order: the set of accepted subnet routes, the exit node, and the set of
  underlay addresses for which exit routing needs host routes: the resolved
  lighthouse address plus the endpoints of peers that are proven direct (a
  PONG sealed under the peer's session key arrived from that address within the
  direct window). Unproven candidates are never reported, so what a hostile
  node registers cannot reach the host-route set.
- `OsRoutes` implements `Hooks`. It keeps a *desired* state (last events, the
  machine's local subnets, its default gateway) and an *installed* state, and a
  pure function turns the difference into an ordered list of operations. So
  every event is idempotent, a failed operation is retried at the next event
  or refresh, and cleanup removes exactly what was installed.
  - subnet routes: `ip route replace NET dev mesh0` / `route -n add -net NET
    -interface utunN` (macOS falls back to `route change` if the route exists).
    A peer advertising a default route (prefix 0) is refused: that is what exit
    nodes are for.
  - exit node: host routes via the original default gateway for the lighthouse
    and every reported endpoint go in first, then `0.0.0.0/1` and `128.0.0.0/1`
    via the mesh interface; removal is the reverse. The real default route is
    never touched. With no default gateway the exit route is refused and the
    reason logged (it is tried again at the next refresh, so a machine that
    comes online later gets it). An endpoint inside one of the machine's own
    subnets gets no host route (the connected route already wins); one that
    becomes local later loses it.
  - every 30 s `meshd up` re-reads the interface addresses (calling
    `NodeHandle::set_local` when they changed), the default gateway (host routes
    are re-installed via a new gateway) and retries failed operations.
- Interface enumeration is `getifaddrs`: IPv4 addresses and subnets of up,
  non-loopback interfaces other than the mesh interface, sorted so snapshots
  compare equal. A `/0` or non-contiguous netmask yields an address but no
  subnet.
- Forwarding, for a node whose certificate grants routes or exit unless
  `forward = false`: IPv4 forwarding is enabled (Linux `/proc/sys/net/ipv4/
  ip_forward`, macOS `sysctl net.inet.ip.forwarding`) with the previous value
  remembered and restored, and mesh-network traffic leaving any other
  interface is masqueraded.
  - Linux: table `ip meshd` loaded with `nft -f -`: a postrouting `nat` chain
    (`ip saddr <mesh net> oifname != "<mesh if>" masquerade`) and a `forward`
    chain accepting mesh-interface traffic (and established/related return
    traffic); removed with `nft delete table ip meshd`. If `nft` is missing or
    fails, `iptables` rules tagged `--comment meshd` (a MASQUERADE rule in
    `nat` POSTROUTING and two ACCEPT rules appended to FORWARD) are used and
    deleted on shutdown.
  - macOS: `nat on <egress if> from <mesh net> to any -> (<egress if>)` in pf
    anchor `com.apple/meshd` (which the stock `pf.conf` already evaluates),
    loaded with `pfctl -a com.apple/meshd -f -`; then `pfctl -E`, whose token is
    kept and released with `pfctl -X <token>` on shutdown, after the anchor is
    flushed. The egress interface is the default route's; if it changes
    (Wi-Fi to Ethernet) the rule is reloaded at the next refresh.
  - Before installing, leftovers of a crashed earlier run are removed: the nft
    table, any iptables rule whose comment is exactly `meshd` (found by listing
    the chains, whatever interface it names), the pf anchor's rules.
  - Docker (and other firewalls) with a `DROP` policy in `FORWARD` still win
    over an accept in another chain: see INSTALL.md, Troubleshooting.
- Startup and shutdown order. `meshd up` (root only) installs the signal
  handlers first, creates the TUN, configures the address, starts forwarding,
  then the engine. Every step registers its undo in a LIFO `Teardown` that runs
  on normal exit, on an error half-way through startup and on a panic. On
  SIGINT/SIGTERM the engine is stopped first (its hook thread is drained, so
  no route is installed afterwards), then routes, NAT and forwarding are
  undone, then the interface goes away. `meshd lighthouse run` stops its
  threads the same way. A `SIGKILL` or power loss skips all this: the Linux
  interface (and routes through it) vanish with the process, NAT leftovers are
  removed by the next start, but host routes installed for an exit node stay
  until reboot or until removed by hand (they point at the real gateway and are
  harmless).
- The engine never does file or network I/O under its lock: datagrams, device
  writes and the CRL file are written after the lock is released (the CRL
  writer never replaces a file with an older version), the lighthouse name is
  resolved on its own thread, and the Diffie-Hellman work for incoming HS1s
  runs outside the lock.
- `NodeHandle::set_local(local_ips, local_subnets)` replaces the interface
  addresses and subnets given at start: a changed address list is reported to
  the lighthouse in a REGISTER at once, and a changed subnet list rebuilds the
  route table (peer routes that now overlap a local subnet are skipped, ones
  that no longer do are installed), with `on_routes_changed` reporting the
  difference. The platform layer calls it from the 30 s refresh.

## Lighthouse service

The lighthouse daemon runs as root but cannot read the CA key. The unit
`packaging/meshd-lighthouse.service` sets `InaccessiblePaths=/var/lib/meshd/
ca.key` (the file is overmounted with an inaccessible node for this service
only), `ProtectSystem=strict` with `ReadWritePaths=/var/lib/meshd`,
`CapabilityBoundingSet=` (empty), `NoNewPrivileges=yes`, `PrivateTmp=yes` and
`ProtectHome=yes`. The daemon needs `lighthouse.key`, `lighthouse.cert`,
`ca.pub` and `crl` (read), and `pending/` and `ca.lock` (write); all are owned
by root, so the owner permission bits suffice without `CAP_DAC_OVERRIDE`.
`ca::write_pending` opens neither `ca.key` nor anything outside those files;
the integration tests cover a `ca.key` that is missing and one that cannot be
opened by anyone (root included), with `ca.lock` present and absent.
`meshd approve` and `revoke`, which need the key, are run by hand outside the
service. There is no separate `meshd` user and no group-ownership scheme:
the key is hidden from the daemon by systemd instead of by file modes, so a
bug in the daemon cannot leak it.

## Commands and files

```
meshd lighthouse init|run      meshd pending|approve|deny|revoke|list   (VPS)
meshd join | up | status                                                 (nodes)
```

- VPS state dir (default `/var/lib/meshd`): `ca.key` (0600), `ca.pub`,
  `lighthouse.key` (0600), `lighthouse.cert`, `mesh.toml`, `pending/`, `issued/`,
  `revoked/`, `expired/`, `crl`, `crl.version`, `ca.lock`. Loading `ca.key` or
  `lighthouse.key` fails if the file has any group or other permission bit set.
- Node dir (default `/etc/meshd`): `node.key` (0600), `node.cert`, `config.toml`, `crl`.
  `node.key` is the base64 X25519 private key on one line, like the lighthouse
  keys; loading it fails if group or others have any access. `join` creates
  the directory with mode 0700 and the key first, with `write_new`, so an
  existing key is reused (re-join and renewal keep the key) and never
  overwritten.
- `config.toml`: `lighthouse` (`host:port`, resolved again on every handshake
  attempt, on a thread of its own so a slow resolver delays neither timers nor
  shutdown), `ca_pubkey` (base64), `listen_port` (default 0, ephemeral),
  `relay_only` (false), `accept_routes` (true), `exit_node` (none), `forward`
  (unset: on iff the certificate grants routes or exit), `runtime_dir`
  (`/var/run/meshd`), `interface` (`mesh0`; Linux only). Unknown keys are an
  error. A re-join replaces
  `lighthouse` and `ca_pubkey` and keeps everything else.
- `meshd status` prints the status file `<runtime_dir>/status`, which the
  daemon rewrites atomically every 5 s: own name and address, lighthouse
  state, the exit node, and per peer its name, address, `direct`, `relayed`
  or `idle`, endpoint, time since last heard and the routes in use, then
  packet counters. It warns if the file is more than 30 s old.
- `meshd lighthouse run [--dir D] [--listen 0.0.0.0:51820]` runs the daemon;
  it reads `ca.pub`, `lighthouse.key`, `lighthouse.cert` and `crl` and writes
  `pending/`, never `ca.key`. It stops cleanly on SIGINT/SIGTERM.
- `meshd up [--dir D] [--exit-node NAME] [--relay-only]` (root) brings the
  mesh up and runs until signalled, logging to stderr. `--exit-node` and
  `--relay-only` override `config.toml` for this run.
- Ships `packaging/meshd.service`, `packaging/meshd-lighthouse.service` and
  `packaging/com.meshd.plist`; `docs/INSTALL.md` covers installation (there is
  no install script).

## Build stages

1. Core mesh: certificates, CA commands, enrollment, sessions, lighthouse,
   relay, direct paths, status.
2. Platform layer (this document's "Platform layer"): TUN on both platforms,
   OS routes, subnet routers, exit nodes, forwarding/NAT, packaging.

## Testing

- Unit: certificate round-trip and tamper rejection, replay window, message codecs.
- Integration (in-process, loopback UDP, in-memory devices): enrollment and
  approval; two nodes exchange packets directly; same with `relay_only`;
  revoked node is refused; route and filter decisions.
- Engine (deterministic, no sockets or threads: the node engine is driven
  packet by packet with a fake clock, a hand-played lighthouse and hand-played
  peers): CRL signature and rollback; the lighthouse's CRL file (rollback,
  forged and garbled files); relayed-HS3 identity binding; `direct` moving only
  on a directly arrived PONG and what the endpoint hook then reports; HS3
  retransmission, give-up and duplicates; half-open caps and the separate
  direct and relayed pools; `relay_only`; garbage and misplaced HS2/HS3.
- Platform unit tests (any OS): the `ip route show default` and `route -n get
  default` parsers on real outputs (no default route, several defaults, `dev`
  without `via`, `gateway: link#N`), route diffing, the `OsRoutes` state machine
  over a fake routing table, nft/iptables/pf rule text and the stale-rule
  finder, `Forwarding` start/stop on a fake command runner, netmask
  conversions, interface filtering, the TUN device (timeouts, `close()`, utun
  framing) over a socket pair.
- Linux end-to-end, `tests/e2e/netns.sh` (root, run in CI): three nodes in
  network namespaces, two behind stateful masquerading NATs (so hole punching
  is real), a subnet router with a LAN and an exit node on the internet side,
  enrolled through the real CLI; checks direct and relay-only paths, the subnet
  route, the exit node (the web target sees the exit node's address), the
  iptables fallback, revocation, and that shutdown leaves no interface, route,
  firewall rule or sysctl change.
- macOS end-to-end, `tests/e2e/macos-smoke.sh` (root, run on the macOS CI
  runner): a real utun with the mesh address, routes, forwarding and the pf
  anchor, then SIGTERM and a check that everything is gone. It has one node and
  a loopback lighthouse, so it does not exercise peer paths or an exit route on
  macOS; those first run on the owner's Mac. `cargo check` for both
  `aarch64-apple-darwin` and `x86_64-apple-darwin` runs in CI.

## Open questions

- **Reflection and CPU cost of unauthenticated handshakes.** An HS1 is about
  40 bytes and the HS2 answer about 280, so a spoofed source can use a node or
  the lighthouse to reflect traffic at a victim at roughly 7:1, and every HS1
  costs two Diffie-Hellman operations. Half-open state is capped (256) and the
  lighthouse and nodes limit HS1 per source (and, on a node, overall), and a
  node keeps relayed and direct half-open handshakes apart, so a single
  source or a hostile mesh node cannot lock a node out. Spoofed sources still
  defeat the per-IP limits: they can use up a node's direct pool (peers then
  reach it through the relay) and the overall HS1 budget. A stateless cookie
  exchange would close that; it needs a wire change.
- **Certificate expiry and lighthouse restarts.** A certificate is checked when
  a session is established (and again at each rekey), not while it runs, so a
  session outlives its certificate by up to an hour. A restarted lighthouse
  has no sessions; nodes notice only after 35 s of silence and then
  re-handshake. An "unknown session" reply would shorten that.
- **Endpoint proof and probes under an exit route.** "Proven direct" means an
  authenticated PONG arrived from an address, which only the peer (holding the
  session key) can produce; but a hostile *peer* on a network without source
  address filtering could send such a PONG from a spoofed source and so get an
  address of its choice into the host-route set. A PING that carries a fresh
  nonce, echoed by the PONG, would tie the proof to the probed address; it
  needs a wire change. Separately, while an exit route is up, probes to
  not-yet-proven candidates follow the default route into the tunnel; the
  platform layer should keep the underlay socket off the tunnel (see the
  socket-marking item below) instead of relying on per-endpoint host routes.
- **Socket marking instead of host routes.** While an exit route is up, the
  underlay UDP socket relies on host routes via the original gateway for the
  lighthouse and each *proven* peer endpoint. Probes to candidates that are
  not proven yet follow the default route into the tunnel (a direct path to a
  new peer is therefore slow to appear while an exit node is in use; relayed
  traffic is unaffected), and a changing set of host routes is state to keep in
  sync. Marking the socket (`SO_MARK` plus an `ip rule` on Linux,
  `IP_BOUND_IF` on macOS) would keep all underlay traffic off the tunnel,
  remove `Hooks::on_endpoints_changed` from the platform layer and let
  unproven candidates be probed safely. It needs `unsafe` for the socket
  options and a policy-routing table to manage, so it is deferred.
- **IPv6.** Neither the overlay nor the underlay: the TUN drops IPv6 packets, a
  node with an IPv6-only default route has no gateway for the exit route, and
  IPv6 traffic bypasses an exit node (a leak, not a failure). Dual-stack needs
  a wire change (16-byte addresses in the certificate and PEER) and a second
  family in every routing step.
- **Routes left by a killed process.** Exit-node host routes survive a
  `SIGKILL` (see "Platform layer"). A small state file under the runtime
  directory listing what was installed would let the next start remove them.
- **Interference of the iptables fallback with iptables-nft.** Listing rules
  with iptables-nft creates its empty base tables as a side effect; cleaning up
  stale `meshd` rules therefore touches a machine that only uses nft. It is
  harmless but untidy.
