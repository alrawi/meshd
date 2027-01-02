# meshd design

A lightweight mesh overlay for one person's computers. Each machine runs `meshd`,
gets a private mesh IP on a TUN interface (a veth pair where there is no TUN), and exchanges encrypted packets with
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

- Windows.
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
hole punching) were rejected in favour of UDP; TCP returned as a fallback to
the lighthouse only (see "TCP fallback").

## Trust model

- CA: Ed25519 key pair created by `meshd lighthouse init` on the VPS.
- Node identity: X25519 static key generated on the node; never leaves it.
- Certificate: compact binary, signed by the CA. Its layout, the revocation
  list's and the rules for accepting them are in
  [PROTOCOL.md](PROTOCOL.md#12-certificates-and-revocation-list). Encoders
  return an error rather than clamp an oversized length.

## Enrollment

1. VPS: `meshd lighthouse init --network 10.77.0.0/24 --endpoint host:port`
   prints a [join string](PROTOCOL.md#13-mesh-secret-join-string-rotation) and
   writes the 32-byte mesh secret to `secrets/mesh.secrets` (0600, in a 0700
   directory of its own) in the state directory. **The join string is a secret**: whoever holds it can fingerprint
   the mesh's traffic and talk to the enrollment endpoint (approval, with
   `--code`, is still the gate). `meshd lighthouse join-string` prints it again.
2. New machine: `sudo meshd join <join-string> --name studio` generates a key,
   then asks the lighthouse until it has an answer
   ([PROTOCOL.md](PROTOCOL.md#11-enrollment-and-renewal)) and prints a
   verification code of 64 bits. The request is not readable on the wire, but
   anyone holding the join string can read it, and a member-level attacker could
   try to grind a different key to the same code; 64 bits makes that infeasible
   where 32 would not be.
3. Lighthouse stores `pending/<name>.req` (first request for a name wins; at
   most 64 pending).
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
   writes `secrets/mesh.secrets` (0600), `node.key`, `node.cert`, `config.toml`, in that
   order (the config last, so an interrupted join leaves no config behind).
   The secret is kept in its own file, not in `config.toml`.

`meshd revoke <name>` publishes a new signed revocation list holding the old
list's serials, every serial in `revoked/`, and the new one; the lighthouse
reloads it, drops that node, and distributes the list. The list's version is
above the old list's, above a floor kept in `crl.version`, and above the number
of revocations on record, so losing or rolling back `crl` can neither un-revoke
a serial nor make a version number repeat.

A revoked certificate moves to `revoked/<name>.<serial>.<time>.cert`, and
`approve` refuses a request whose key is in one of those files (naming it and
the time) unless `--again` is given.

An issued certificate past its `not_after` counts as absent: `join` with a new
key gets "pending" rather than "name taken", and `approve` accepts it. On
approval the expired certificate moves to `expired/<name>.<serial>.cert`; it is
not added to the revocation list because it can no longer validate. Serials are
never reused: the next one exceeds every serial in `issued/`, `revoked/`,
`expired/`, `superseded/`, the lighthouse certificate and the CRL.

**Renewal (0.9).** A certificate is due when less than 90 days remain, or a
third of its life if that is shorter than 270 days. Three parties take part,
and the CA key stays with root:

1. The lighthouse daemon, on an authenticated session of a node whose
   certificate is due, creates `pending/<name>.renew`. An enrollment request
   proves no key and causes nothing.
2. `meshd lighthouse renew` (root, `meshd-renew.timer`, daily, no network)
   trusts only the name in the marker. Under `ca.lock` it reads
   `issued/<name>.cert`, checks it against the CA and the revocation list, and
   if it is due signs the same name, key, address, routes and exit flag with a
   new serial and the same length of life. A copy of the old certificate is
   written to `superseded/<name>.<serial>.cert` before the new one replaces it
   (a copy, not a hard link: `revoke` moves both files). The
   lighthouse's own certificate is renewed by the same command; the daemon
   reads the new file without a restart.
3. A node with a due certificate sends its ordinary enrollment request (same
   key, same name) 10 minutes after start and daily; `0x12` carries the issued
   certificate. It takes it only if the CA signed it for the same key, name and
   address, with a later end and a higher serial, writes it, and starts a new
   handshake with the lighthouse; peers learn it from `PEER`. A resting node
   (stealth) asks over the connection of its check-in.

`renew` notes in `renew.ran` when it last finished. If that is more than two
days ago and a marker or a due certificate is older than that, `list`,
`approve` and the daemon's log say that renewal is not running (the timer is
missing after `meshd-setup --upgrade` from 0.8).

No wire message is new. `revoke` covers every unexpired serial of a name,
superseded ones included, and serial and address allocation count them. A
compromised daemon can at most have a due certificate renewed that would
otherwise have run out; `revoke` stops that. A node before 0.9 never asks; its
old certificate stays valid to its end.

**A session ends with the certificate.** A certificate is checked at the
handshake, and again for as long as the session lasts: when the newest
certificate an end holds for the other has passed its `not_after` (same clock,
no tolerance), it closes every session with it, at the node and at the
lighthouse. A node keeps the peer's entry, so that a clock that was wrong for
a while undoes nothing, but drops its routes; the exit node in use keeps its
route, and traffic for it waits. So a revocation serial may be dropped from
the list once the certificate has ended.

All CA mutations (`init`, enrollment writes, `deny`, `approve`, `revoke`, `renew`) hold an
exclusive lock on `ca.lock` in the state directory, so concurrent commands
cannot issue the same serial or address or overwrite each other's CRL. Files and
their parent directories are fsynced after every write or rename.

## Backup, restore and a moved lighthouse

`lighthouse backup FILE` writes every file of the state directory (not the
locks, `pending/` or `renew.ran`) under `ca.lock` into one new file of mode 0600
and reads it back. The file is a header (`meshdbak`, version, the scrypt
parameters, salt, nonce) and the AES-256-GCM encryption of the files with the
header as associated data; the key is scrypt (N = 2^17, r = 8, p = 1) of a
password of at least 12 characters, asked on the terminal or read from a file,
never taken from the command line. Both primitives are BoringSSL's.

`restore` takes only an empty state directory, and checks and decrypts
everything before it writes; it builds the directory beside the target and
renames it into place. It also writes `restored.floor` (the time of the restore,
or above the floor of an earlier one): new serials and revocation list versions
go on above it, so that a number given after the backup was made is not given
again. The restored list itself keeps its old version, which computers that hold
a newer one ignore; their revocations stand until the next list is published
above theirs, by `revoke` or by the re-revocation below. That list has only what
this lighthouse knows.

A certificate signed after the backup is accepted by its signature, and is not
on record. When a computer connects to a restored lighthouse with one, the
daemon leaves it in `pending/NAME.SERIAL.found` (it can write nowhere else);
`list`, `approve` and `revoke` verify it against the CA and file it. The daily
renewal does not: it runs with nobody there, and filing can publish a list. Of two certificates for one name, the one with the higher serial goes to
`issued/`, the other to `superseded/`. If their keys differ and the newer serial
is from before the restore, the name had been revoked and given again, and the
older key's certificates go on the revocation list, and the command says that
whatever else was revoked since the backup must be revoked again now. A lost
revocation cannot be found this way, and unknown certificates are not refused. A
restored lighthouse gives addresses from the top of the network down, since
those given after the backup came from the bottom and are not known before
their computers connect.

`lighthouse endpoint HOST:PORT` changes what join strings give.
`lighthouse-address HOST:PORT` on a node contacts the lighthouse there with the
node's own key and certificate (as `rekey` does; the website of the HTTPS
fallback left out, and UDP unless the node is set to TCP only) and writes
`config.toml` only after an authenticated answer. `meshd-setup --lighthouse`
asks again over TCP when UDP gets no answer and `config.toml` sets no
`transport`. No wire message is new.

## Wire protocol (UDP)

What is sent is written down in [PROTOCOL.md](PROTOCOL.md): packets, handshake,
sessions, messages, limits, and what may change. Here is why.

- **Wire version.** The prologue `meshd-v4` and the labels of the obfuscation
  keys name the wire format. Version 1 was never deployed. Version 3 (meshd
  0.2.0) was version 2 (0.1.x) plus the `pad` field of RELAY. Version 4 (meshd
  0.3.0) added the mesh secret epoch to REGISTER and the SECRET message: a 0.2
  program rejects a longer REGISTER outright, so the two could not work
  together, and with the labels changed they say so at the first datagram
  instead of failing in some quieter way. A program recognises datagrams of
  version 3 (their tag is valid under that key; checked only for datagrams that
  fail the current tag, at most 50 times a second), never answers them, counts
  them (`from another meshd wire version`) and logs at most once a minute per
  source. Since 0.4.0 the version has stayed 4 and releases talk to each other;
  what each added are new messages, which older programs ignore. Upgrading is
  replacing the binary, lighthouse first; keys, certificates and the mesh secret
  stay (see INSTALL.md, "Upgrading").
- The session API takes a required trust anchor (CA key, current CRL, time) and
  verifies the peer's certificate itself, so there is no way to obtain a
  `Session` without CA verification. A failed handshake step consumes the
  handshake object.
- A handshake that fails at the Noise level changes nothing, so forged or stale
  packets cannot cancel a pending one or discard the packets queued behind it.
  A direct HS2 from the wrong party (a stale NAT mapping now held by another
  node) restarts the handshake at once, up to three times, keeping the queue; the
  last time through the relay only, where no false answer can come from.
- Both ends rekey, the responder later: two nodes that call each other at the
  same moment each hold the other's session as the newest, and neither is its
  initiator.
- The initiator waits for the responder's first packet before it sends data, so
  that nothing goes into a session the other side does not have.
- A PONG proves a direct path only if it echoes a nonce sent a moment ago to the
  address it came from; a node remembers at most 8 outstanding nonces per peer,
  64 addresses each. Relayed PINGs prove nothing about a direct path.
- The lighthouse's closing PONG means that a node with no peers and no CRL still
  hears from it, which is what the node's silence timer listens for. PEER pushes
  are coalesced (a change undone before it is sent is never sent). A node does
  not re-verify a certificate it already holds, and delivers hook events
  debounced (default 500 ms).
- The lighthouse attributes a RELAY to the mesh IP of the sender's session,
  never to anything the sender wrote.
- The latest speaker wins: a second process with the same identity, or an
  earlier run that was killed, must not keep the node unreachable. The 250 ms
  for an older session is for packets reordered at a renewal. When the TCP
  connection a node is on closes, the node goes back at once to the path it was
  on before if that is still usable (another open connection, or UDP carrying
  packets in the last 10 s).
- Endpoint filtering: a node chooses what it registers, so nothing that leads to
  the receiver itself, to a group of hosts, into the mesh or to the lighthouse
  may reach another node's list. Tests, which run on 127.0.0.1, set
  `allow_loopback_endpoints`; it cannot be set from `config.toml` or the command
  line.
- The limits on enrollment requests and handshakes apply to datagrams that
  already passed the obfuscation layer: they defend against holders of the mesh
  secret (a stolen join string, a compromised member), not against outsiders,
  who never reach them. An HS1 costs three X25519 operations to answer, and one
  source must not be able to occupy every slot; a node keeps the half-open
  handshakes of the direct and the relayed path apart, so a flood on one cannot
  starve the other, and the Diffie-Hellman work runs with the engine lock
  released. The lighthouse's enrollment disk work has its own thread, so a busy
  `ca.lock` cannot stall relaying.

## IPv6 outside the tunnel

The lighthouse has a second UDP socket, IPv6 only, on the same port; a node
has one too (same port if free). The address family of a destination picks the
socket. A lighthouse name is looked up for A and AAAA; the session goes to the
IPv4 address unless there is no way there.

A node sends `REGISTER6` after each `REGISTER`, from the IPv6 socket to the
lighthouse's IPv6 address if it has one. Its source is what the lighthouse
tells others in `PEER6`, which only a node that has sent `REGISTER6` is sent.
`REGISTER6` never moves the session. meshd 0.9 and older ignore both types.

Nothing from type 29 on is sent over a session before a packet of the other
side has arrived on it: 0.8 and 0.9 do not take a session into use if the
first message on it is one they do not know. Since 1.0 an unreadable first
message confirms a session like the PING.

`REGISTER6` carries the node's own IPv6 addresses (not link-local ones) with
the port of its IPv6 socket. A node adds what `PEER6` lists to the addresses
it tries for a peer; `PEER` replaces the IPv4 ones only and `PEER6` the IPv6
ones only. Paths are proven and kept as over IPv4. `peers.cache` holds IPv4
addresses only.

The TCP fallback listens on IPv6 too: for each `listen_tcp` entry on all
addresses (or on the one UDP is on), the same port at the address UDP has over
IPv6, IPv6 only. Its limits per source count an IPv6 /64 as one, as everything
here does. A node whose TCP or HTTPS connection to the lighthouse's IPv4
address leads nowhere tries the IPv6 one, and back; where there is a plain
stream beside HTTPS, both are tried at one address first.

## IPv6 inside the tunnel

Every computer has an IPv6 mesh address that follows from the CA key and its
IPv4 mesh address (docs/PROTOCOL.md), so no certificate, no enrollment and no
lighthouse changes: a mesh of 1.0 and older computers needs no new anything.
The addresses of one mesh are a /48 of its own under `fd`.

A packet is taken only from the sender's derived address to the receiver's, so
a peer can no more forge one than an IPv4 source, and nothing is forwarded to
another computer on a peer's behalf: certified routes are IPv4 only, and the
IPv6 table of peers is the IPv4 one read through the address.

Whether a peer takes IPv6 it says itself (`CAPS`), as older releases drop such
packets: until it has, none is sent to it and it has no AAAA name. The message
is sent without an answer, again with the PINGs; the newest session that has
had one speaks, and with no session the last word stays. A client calls a
chosen exit node that it has never heard, as no IPv6 traffic would (it is
refused until the exit node has said that it carries it). A packet for a peer that has not been heard yet is dropped, so
a first connection over IPv6 may take one retry.

The interface gets the address as a /48, which makes the route to the mesh. It stays
off where the kernel has no IPv6 or refuses the address (an MTU below 1280,
`disable_ipv6`), with `ipv6 = false`, and on the veth device, which carries
IPv4 frames only.

**Through an exit node** (Linux both ends). A Linux exit node with an IPv6
default route turns on IPv6 forwarding, sets `accept_ra` to 2 first wherever it
was 1, `default` too (forwarding drops advertised routes at once otherwise),
and masquerades the /48 (`table ip6`, the same forward chain as for IPv4; or
`ip6tables`). Everything is recorded in the state file before it is changed.
Then its CAPS has bit 1. It forwards to global unicast (`2000::/3`) outside the
/64s of its own addresses, and to its own addresses; it takes nothing else from
a peer. A client whose exit node says bit 1 adds a default route through the
mesh interface to meshd's table and the rule at `rule_priority + 1`, between
the two rules of the refusal, which stay: whatever goes wrong (the word taken
back, the route removed, a killed meshd), IPv6 is refused and not direct. From
that exit node the client takes packets with any global source to its own mesh
address.

## Obfuscation

Every datagram meshd puts on its UDP socket (nodes, lighthouse, the `join`
client, enrollment included) is wrapped in a layer that makes it look like
random bytes to anyone who does not hold the **mesh secret**, and a sender who
cannot produce a fresh, never-seen, validly tagged datagram is never answered. The layer is outermost
and sits at the socket boundary (`src/obfs.rs`), outside the engine: packets
inside RELAY messages are already encrypted and are not wrapped a second time.

### Threat model

What it does:

- No fixed bytes, constant lengths or readable type field on the wire: a
  passive observer (or a DPI rule keyed on the handshake format) sees no
  meshd signature. Handshake and enrollment datagrams all draw their length
  from one common range, and control messages carry random padding (see
  "Padding and overhead").
- **No reply to anyone who cannot produce a fresh, never-seen, validly tagged
  datagram.** A port scanner, a prober that sends bytes of its own, and
  someone who replays a *recorded* datagram, get nothing back: no handshake
  answer, no error. A replay inside the 120 s window is refused by the replay
  cache (below); one outside it by the `ts` check. So a censor cannot confirm
  a meshd endpoint by replaying what it saw (the active probe used against
  Shadowsocks). A program also remembers the nonces of the requests it makes,
  and does not answer one that is sent back to it. From 1.0 an HS1 and an
  enrollment request say whom they are for (PROTOCOL.md section 2), so that
  another of the mesh does not answer one recorded on its way. What is left: a
  receiver restarted within the window has forgotten the nonce; and whoever
  holds the original back and delivers his copy first gets the one answer. 0.8
  and 0.9 send no mark and look at none.
- **The silence looks filtered, not closed.** A host with no firewall answers
  a datagram to a closed UDP port with ICMP port-unreachable; meshd's port
  stays silent, so a scan reports it as `open|filtered`, unlike a closed port.
  That is the kernel's behaviour, not meshd's. To make the port blend in,
  run a host firewall that silently drops all unsolicited UDP (default-drop),
  so a closed and an open meshd port look alike.
- No handshake reflection or amplification by outsiders: a spoofed source
  cannot use a node or the lighthouse to send HS2 packets at a victim unless
  it can produce a fresh, validly tagged HS1, which takes the secret (a
  recording is refused as a replay). The old claim that a replayed HS2 "goes
  to the spoofed address, not the attacker" was beside the point: a replayer
  need not spoof, it can send from its own address and read the answer.
- No handshake-table or rate-limiter flooding by outsiders: a datagram without
  a valid tag costs one MAC check, and touches no limiter, half-open table,
  session or Diffie-Hellman state (a test asserts it).

What it does not do:

- It does not defeat a censor that blocks all UDP it cannot identify: random-
  looking traffic is itself a signal to such a network. Unidentifiable UDP
  being blocked is outside the design; the optional TCP fallback (see "TCP
  fallback") helps where TCP/443 passes, but its stream is as random as the
  datagrams and does not look like TLS (for that, see "HTTPS fallback").
- It is not the security of the mesh. Authentication and confidentiality are
  still the Noise handshake and the CA's certificates; the layer adds no
  trust. A holder of the mesh secret (a leaked join string, any member) can
  see and send packets at this layer and is held back by the per-IP limits,
  the half-open caps and, above all, the certificate check.
- It does not hide who talks to whom (addresses, timing), nor the fact that a
  UDP flow of this shape exists, nor the packet sizes of DATA unless
  `pad_data` is set (see "Padding and overhead"). Control messages and
  handshakes are always padded. With `pad_data` set on the lighthouse (and so,
  by default, on every node) the sizes of relayed traffic are bucketed or
  constant on both legs; one node that sets `pad_data = 0` for itself still
  leaks the sizes of what it sends, and a lighthouse that pads nothing leaks
  the sizes of what nodes that pad nothing relay. A padded packet still
  shows its timing and, with a bucket size, which bucket.
- The secret is shared by the whole mesh and can be rotated (see "Secret
  rotation"). Anyone who learns it can fingerprint the traffic, and can reach the
  enrollment endpoint (a request still needs an operator's `approve --code`).
  Hence the join string is itself a secret.
- **A holder of the secret can still elicit replies**: a fresh, validly
  tagged HS1 or enrollment request is answered, as it must be. That is what
  the per-IP limits, the half-open caps and the future cookie exchange (see
  "Open questions") are for; the replay cache does not change it.

### Layout

The bytes and the steps of a receiver are in
[PROTOCOL.md](PROTOCOL.md#2-obfuscated-datagram). The masking key and the MAC key
are derived with different domain strings so that one never doubles as the
other. Anything that fails is dropped silently, added to a counter (the
lighthouse's `obfs_invalid`, the node's `drop_obfs`) and never logged per
packet. Opening allocates nothing before the tag has verified. A 24-byte random
nonce is safe with XChaCha20; the 8-byte tag gives a 2^-64 chance per forgery,
and every attempt costs the attacker a datagram, with no oracle.

### `ts` and the clock

`ts` is the sender's Unix time in seconds (low 32 bits). A receiver rejects an
**HS1** or an **enrollment request** whose `ts` is more than 120 s from its own
clock (wrapping arithmetic), counting it as stale; all other packet types
ignore `ts`. Inside the window the **replay cache** takes over: after the tag
and `ts` checks, the 24-byte nonce of every accepted HS1 or enrollment request
is remembered for 245 s (counted `obfs_replayed` when seen again, dropped with
no reply and no state change). 245 s because the window is 120 s either side
of the receiver's clock, so a datagram can be accepted for 240 s (and, the
window being inclusive and judged in whole seconds, 241): the entry outlives
the last moment the datagram could pass the `ts` check, so one datagram is
never accepted twice. The cache holds at most 131 072 nonces (about 35 MB at
the most, 40 while it grows, measured with each from another IPv6 /48); when
it is full, *new* HS1s and enrollment requests are dropped and counted
(`obfs_replay_full`) rather than evicting live entries, which would reopen
the replay. Only secret-holders can add to it, and no one source can fill it:
before a nonce is remembered its source (an IPv4 address, an IPv6 /64; over
HTTPS the forwarded one) is asked for a limit with the numbers of the HS1
limit, and may hold at most 8192 entries, an IPv6 /48 at most 16 384 in all
(a source that keeps to the limit adds at most 7904 in 245 s). A
datagram refused there is not remembered (counted among the limited); a repeat
is a repeat whatever the limit says. What is left: many sources, or addresses
made up in the UDP header, can still fill it. A first message relayed by the
lighthouse is not a datagram of this layer and never enters the cache; the
relay has limits of its own. There is one cache per socket, shared by every
thread that reads it (on the lighthouse that includes the enrollment path,
which is fed from the same socket loop). meshd's own retransmissions (HS1
retries, repeated HS3, `join` polls) are sealed afresh every time, so they
carry new nonces and are never taken for replays; only byte-identical
datagrams are. The consequence is a clock requirement: **a node's clock must be
within two minutes of the lighthouse's** for it to enroll or handshake. It
already had to be within the certificate validity window; this is tighter.
Run NTP.

### Padding and overhead

The caller tells the layer which class a datagram is (it cannot tell from
ciphertext), and the class and the `pad_data` setting decide the padding.

- **Handshake class**: HS1, HS2, HS3, the enrollment request and its replies,
  and a RELAY that carries a handshake packet (on both legs, node to
  lighthouse and lighthouse to node). Every datagram of the class is padded up
  to at least 501 bytes, the size of the largest of them without padding (a
  relayed HS2 or HS3 with the longest certificate), and then by a uniform
  0..=255 more: its length is uniform over **501..=756** whatever the type,
  so the minimum length no longer tells HS1 from HS2 from a request. A test
  checks the constant against the real encoders, and that nine classes
  (HS1/2/3, request, three replies, both relay legs) all span the range.
  `pad_data` does not touch it.
- **Control class**: PING, PONG, REGISTER, PEER, CRL, PAD_DATA (and a RELAY
  carrying a PING or PONG, see below). With `pad_data` off they get uniformly
  random padding of 0..=63 bytes, so keepalives are not a fixed-size pair
  (they were 76 bytes each way, REGISTER 69 + 6 per endpoint). Over 2000+
  steady-state datagrams captured between a node and the lighthouse and
  between a node and a peer, the most common length is about 2.5% of the
  traffic (test limit 5%). With `pad_data` set they are padded like DATA.
- **DATA class**: IP packets (and a RELAY carrying them). Unpadded by default,
  so the layer costs 38 bytes per packet.

**`pad_data`.** One setting, with three forms, for nodes (`config.toml`) and
for the lighthouse (`--pad-data`, `mesh.toml`):

| value | meaning |
|---|---|
| `0` (or not set) | off: DATA as is, control messages 0..=63 random bytes |
| `N`, 2 to 1472 | every datagram that carries DATA or a control message is rounded up to a multiple of `N` bytes |
| `"mtu"` | every such datagram is padded to one constant size |

`1`, anything above 1472, and any word but `mtu` are refused (in the files,
on the command line, and in a lighthouse's advertisement). Padding never
takes a datagram past **1472** bytes. For a bucket size that does not divide
1472 the datagrams that are longer than the last multiple of `N` are sent as
1472 bytes, a bucket of their own (with `N = 256` the buckets are 256, 512,
768, 1024, 1280 and 1472). On an IPv6 path the limit is **1452** bytes, for
the padding inside a RELAY too.

*Constant size* is the largest datagram the tunnel MTU (1300) allows on the
link: **1368 bytes** to another node (a full-MTU IP packet: 1300 + 1 message
type + 16 AEAD tag + 13 DATA header + 38) and **1404 bytes** on the link
between a node and the lighthouse, which is also what a relayed full-MTU
packet needs on both legs (the inner DATA packet inside a RELAY inside another
DATA packet, then wrapped once). The lighthouse link has one size for relayed
packets and for everything else on it (REGISTER, PING, PONG, PEER, the
lighthouse's own messages), so an observer there cannot tell a relay from a
keepalive. Datagrams that are longer than the constant even without padding
(a PEER with a certificate chain that is long, a CRL, an IP packet above the
MTU, which the TUN does not produce) keep their own length, at most 1472.
Handshakes keep their range.

**Who pads what, and the default.** A node pads what it sends, to a peer and
to the lighthouse, with its effective `pad_data`: its own `config.toml`
setting if there is one (an explicit `0` included), otherwise the mesh-wide
default, otherwise nothing. The lighthouse pads the datagrams it sends, its
own messages and the relayed ones, with its own setting, within the two bounds
described under "What a padding lighthouse can be made to send" below.
`lighthouse init
--pad-data` writes the setting into `mesh.toml`, `lighthouse run --pad-data`
overrides it for the run (`0` turns it off); the one effective value both
pads the lighthouse's datagrams and is the **mesh-wide default**: the
lighthouse advertises it in a PAD_DATA message with every REGISTER reply, so
a node with no setting of its own takes it within a REGISTER (and follows a
change after the lighthouse restarts). The message arrives inside the node's
authenticated lighthouse session, so nobody else can set a node's padding. A
node that has not heard it yet pads nothing. `meshd status` shows the value in
use and where it came from: `pad_data: 256 (source: config)`, `(source:
lighthouse)`, or `(source: off)` for none set anywhere.

**The relayed leg.** The lighthouse cannot look into a relayed packet: the
inner packet is a DATA packet of the end-to-end session, encrypted for the
destination, so the lighthouse cannot tell a relayed PING (a keepalive of
fixed size) from relayed traffic, and a padding that depends on the class
cannot be chosen there. The padding is therefore chosen by the **sender**, who
knows the class, and carried where the lighthouse can repeat it:

- RELAY has an explicit padding length. The sender puts in `pad` what its class and its
  `pad_data` call for: for a PING or PONG (control class) with `pad_data` off,
  a random 0..=63 bytes, for DATA with `pad_data` off none, for a bucket size
  or constant size the number of bytes that makes the datagram to the
  lighthouse the right length. The obfuscation layer then adds nothing to
  that datagram (the class `Sized`), so the length is exactly the sender's
  choice. The field is part of the sender's DATA packet on its session with the
  lighthouse, so it is authenticated and encrypted like the rest.
- The lighthouse repeats the amount on its leg (the RELAY it sends to the
  destination has the same `pad`), and then its own `pad_data` applies to that
  datagram: with a bucket size or constant size it rounds the whole datagram
  up (never taking padding away), as far as the sender's budget for the
  lighthouse's own padding allows (below). So with the lighthouse at default
  the second leg has the length of the first, and relayed keepalives are as
  unpredictable on it as on any direct link; with the lighthouse padding and
  the budget not spent, every datagram of either leg is a multiple of its
  bucket size, whatever the sender does.
- **A relayed packet has the same length on both legs** (at default the
  lighthouse mirrors the sender's padding; with its own padding on, the
  length out is a function of the length in). An observer who sees both legs,
  that is the lighthouse's network or its operator, can match a flow across
  the lighthouse by length and timing; padding does not hide that. It is
  inherent to mirroring the sender's choice. Padding the second leg
  independently would help only against the length half of the match (the
  timing still links the legs); it is future work.
- The final receiver gets the RELAY, checks that the last `pad` bytes are all
  zero and that a packet is left before them, and throws the padding away: what
  it passes on is the byte-exact inner packet. A padding length longer than the
  message, a non-zero byte in the padding, or no packet before it, makes the
  RELAY malformed; it is dropped like any other malformed message.
  (The inner packet itself is untouched and stays exactly the end-to-end
  ciphertext; the padding is the hop's, not the end-to-end session's.)
- A handshake packet inside a RELAY is told apart by its type and keeps its
  range, padded by the obfuscation layer on both legs as before; `pad` is 0 for
  it and the lighthouse zeroes it if a sender sets it.
- The lighthouse does not trust `pad` further than a datagram's size: a RELAY
  that fits the 1472-byte limit on the first leg has the same length on the
  second.

**Overhead.** Per datagram, without padding: 24 nonce + 6 header + 8 tag = **38
bytes** for the layer, 13 + 16 + 1 for the DATA header, tag and message type, so
an IP packet of `L` bytes becomes **`L + 68`** bytes direct and **`L + 104`**
on each leg when relayed (the second DATA packet adds 13 + 16, the RELAY header
7). A PING is 76 bytes direct, 112 per leg relayed. With a tunnel MTU of 1300
the worst-case datagram is **1368 bytes direct** and **1404 bytes relayed**,
and the largest IP packet the engine routes (`MAX_IP_PACKET`, **1368** bytes)
makes exactly 1472 relayed; the largest inner packet a RELAY may carry
(`MAX_RELAY_INNER`) is **1398**. A unit test asserts these numbers with the
real encoders, and that, for every mode and every pair of node and lighthouse
settings, direct and relayed, at every size that matters, no datagram is longer
than 1472 and each mode gives the lengths it promises.

What it costs, on the wire, for the three kinds of traffic that matter (a
bucket of 256 is shown; the rule is on average `N/2` extra bytes per datagram,
at most `N - 1`):

| traffic | off | `N = 256` | `"mtu"` |
|---|---|---|---|
| idle keepalive, a PING or PONG (direct) | 76 B (+0..63) | 256 B (3.4x) | 1368 B (18x) |
| idle peer: a PING and a PONG each way every 5 s, per direction | 43 B/s (30 B/s without the random control padding) | 102 B/s | 547 B/s (47 MB a day) |
| small packet, a 100-byte IP packet, direct | 168 B | 256 B (1.5x) | 1368 B (8.1x of the unpadded datagram) |
| same, relayed (each leg) | 204 B | 256 B | 1404 B |
| bulk, 1300-byte packets, direct | 1368 B | 1536 > 1472, so 1472 B (+8%) | 1368 B (no cost) |
| bulk, 1300-byte packets, relayed | 1404 B | 1472 B (+5%) | 1404 B (no cost) |
| bulk, 600-byte packets, direct | 668 B | 768 B (+15%) | 1368 B (+105%) |

Bucketing costs about `N/2` bytes per datagram on average (128 bytes with `N =
256`): little for full-size packets, a few times the traffic for tiny ones, and
it leaves as many distinct lengths as there are buckets. The constant size
leaves one, costs nothing for bulk transfers of full-size packets, but 8 to 15
times the traffic for small packets, and 47 MB a day per idle peer pair and
direction. The lighthouse's
bill is paid on its own uplink too: with `pad_data` set it pads what it relays,
so a relayed small packet costs the same on both legs. Use a bucket size
(128 to 512) to take the edge off the sizes of web, SSH or voice traffic at a
moderate price; use `"mtu"` when packet sizes must tell nothing, for links that
carry bulk or a steady stream anyway, or that are not metered.

**What a padding lighthouse can be made to send.** Padding makes the
lighthouse's datagrams longer than the requests behind them, so it has to be
kept from becoming a reflector for anyone with a certificate (a leaked join
string is not enough: the certificate is needed for everything below).
Two rules bound it:

- *Replies are never padded past the request.* A datagram the lighthouse
  sends because of one it received (the PONG for a PING; the PEER, CRL,
  PAD_DATA and PONG replies to a REGISTER, each datagram on its own; the PING
  that confirms a handshake; the PEER pushes a REGISTER causes) gets no
  padding from `pad_data` beyond the larger of its own unpadded length and
  the length of the datagram that caused it. A node that pads its requests as
  the mesh default says (every node that sets nothing, once it has heard the
  default) gets replies of the same size as before: in `mtu` mode a 1404-byte
  PING gets a 1404-byte PONG, in bucket mode a 256-byte one a 256-byte one.
  A node that pads nothing (an explicit `0`, or one that has not yet heard the
  default) gets unpadded replies: a small request, a small reply. Handshake
  replies are not bound (they keep the common 501..=756 range: an HS1 is
  already padded into it by every honest sender), nor is the 0..=63 random
  padding of control messages when `pad_data` is off. One consequence: a reply
  whose own unpadded length is longer than its request (a PEER for a node
  whose certificate lists many routes, answering a REGISTER of 128 bytes in
  bucket mode) is sent as it is, so in bucket mode it need not be a multiple of
  the bucket; in constant-size mode the request is the constant size and
  nothing is longer.
- *Relayed DATA gets the lighthouse's own padding only from a budget.* What
  the sender put in `pad` is mirrored as it is. Padding the lighthouse adds on
  top comes out of a per-sending-node token bucket of **256 KiB burst, refilled
  at 64 KiB/s** (`Timing::relay_pad_budget`), taken whole for a packet or not
  at all. When the budget cannot pay for a packet's padding it is relayed with
  its sender's padding only. Nothing is dropped for this reason, and each such
  packet is counted as `pad_budget_exhausted` (in the `SIGUSR1` report, as
  "relayed without the lighthouse's own padding"). Nodes that pad themselves
  (the default once the mesh default is set) add nothing and use none of it;
  a node that does not pad itself gets the full padding for its ordinary
  traffic (the bucket pays for about 50 tiny packets a second in `mtu` mode,
  or 500 a second with 256-byte buckets, indefinitely, and for far more in a
  burst), and a flood of tiny packets cannot be turned into a flood of
  1404-byte ones.

Measured against a lighthouse with `pad_data = mtu` (a member that seals its
requests without padding; the datagram lengths on the wire):

| request | padding off | `mtu` before the bounds | `mtu` now |
|---|---|---|---|
| PING (76 B) | PONG 101 B (random control padding, up to 139) | PONG 1404 B (18.5x) | PONG 76 B (1.0x) |
| REGISTER (75 B), one other node online | 3 datagrams, 465 B (6.2x) | 3 x 1404 B = 4212 B (56x) | 3 datagrams, 357 B (4.8x) |
| relayed DATA, 1-byte inner (75 B), flood of 600 in 1.6 s | 75 B each, 1.0x | 1404 B each, 18.7x | first 256 KiB of padding, then 1.0x (356 KB of padding in all: 8.9x overall in that burst) |

The factors that remain, for a member that holds a certificate and spoofs its
source address (its authenticated packets move the address the lighthouse
sends its replies to, as for any node's roaming): **replies are at most
the request or their natural size** (the REGISTER reply is one PEER of about
200 bytes per other online node, plus PAD_DATA and PONG, and that natural size
predates padding; REGISTERs are limited to a burst of 3 and 1 a second per
session), and **relayed traffic is 1:1 plus at most the first 256 KiB of
padding per certificate, then 64 KiB/s (0.5 Mbit/s) per certificate**, which is
up to 18.7x on tiny packets for the first burst and falls below 2x once the
sender passes 1000 packets a second. With padding off none of this exists.
Revoking the certificate ends it.

- A revocation list is one CRL message in one DATA datagram, never
  fragmented: at most **163 serials** (`MAX_CRL_SERIALS`; 76 + 8 per serial
  bytes inside the message), so that it fits a datagram over IPv6, 1452 bytes;
  a longer list of 0.9 or older (up to 166) is read and sent over IPv4 and TCP
  as before. `meshd revoke` drops serials of certificates
  that expired more than a day ago (their `not_after` is known from
  `revoked/`) and refuses, changing nothing, if the list would still be
  longer. A sender that cannot fit a packet in a datagram counts it
  (`oversize`, in the node's status and the lighthouse's counters) and logs
  it at most once a minute instead of dropping it silently.
- That arithmetic is also why two limits came down: `MAX_IP_PACKET` (largest
  IP packet routed, 1400 before) is **1368**, and `MAX_RELAY_INNER` (largest
  inner packet a RELAY may carry, 1500 before) is **1398**. A maximal IP
  packet relayed is then exactly 1472 bytes, so no datagram is ever sent that
  could fragment on a 1500-byte path. The default MTU of 1300 is unchanged.
- **The constant sizes assume the tunnel MTU of 1300** (`platform::tun::MTU`,
  compiled in; meshd sets it and has no setting for it). 1368 and 1404 are
  derived from that constant, not read from the interface. If an administrator
  raises the MTU of `mesh0` by hand, IP packets of 1301 to 1368 bytes (the
  engine's routing limit) are longer than the constant (up to 1436 direct, a
  few over 1404 relayed) and stand out from it; the claim that the TUN "does
  not produce" packets above the constant holds while the MTU is left alone.
  Reading the interface's MTU at run time would fix it but needs a platform
  call on both systems; not done.
- An inner packet that is neither a handshake packet nor DATA (a first byte
  the destination cannot parse) is relayed like DATA for the padding, but
  counted as a handshake and charged to the handshake limiter. It is harmless
  and predates this feature; the lighthouse could simply drop such types.

### Cost

Measured on the development VM (release build, one core): sealing a 1330-byte
packet takes about 3.1 us, opening one about 3.0 us, and rejecting a datagram
with a bad tag about 2.1 us, i.e. one core can seal or open roughly 400 000
such packets a second (about 4 Gbit/s), and a flood of untagged datagrams costs
the receiver one MAC pass over each. (`cargo test --release
obfs::tests::seal_and_open_cost -- --nocapture` reprints it.)

### Where it applies

- Node: `Shared::locked` wraps every outgoing packet; the receive loop opens
  each datagram *before* taking the engine lock, so untagged traffic never
  contends with the mesh.
- Lighthouse: the same in its receive loop, `Core::send` and the enrollment
  worker (its replies are wrapped too).
- `join`: wraps its requests and unwraps replies, skipping anything that does
  not verify.
- Timing is jittered by +-20% on PING, REGISTER, handshake retries and the
  `join` poll interval (`Timing.jitter`, seedable in tests), so a periodic
  heartbeat is not a fingerprint either. There is no separate keepalive
  timer: PING and REGISTER are the keepalives.

## TCP fallback

UDP stays the primary transport. Some networks (hotel, campus, corporate)
drop all UDP they cannot identify, or all UDP outright. For those, a node can
carry **the same sealed datagrams** (see "Obfuscation") over one TCP
connection to the lighthouse, by default port 443. Nothing else about the
protocol changes: Noise handshakes, REGISTER, RELAY, PING and DATA are the
same messages, so the **wire version stays 4** (only a new key label,
`"meshd-obfs-v4 k_stream"`, was added to the key ring). A 0.3.0 node keeps
working over UDP against a 0.4.0 lighthouse.

**Configuration.** The lighthouse listens on TCP when `mesh.toml` offers it
(`tcp_port`, or `listen_tcp` as written by `lighthouse init --tcp-port`), on
`0.0.0.0:<tcp_port>` or the `listen_tcp` addresses; `--listen-tcp` overrides
that, `--no-tcp` disables it. What the join string advertises and what the
daemon listens on are therefore the same unless an operator says otherwise.
The TCP listener is an addition, not a dependency: if it cannot bind (a
missing `CAP_NET_BIND_SERVICE`, a port in use) the lighthouse logs an error
naming the cause, keeps serving UDP, retries the bind periodically and shows
`tcp: NOT LISTENING` in the SIGUSR1 statistics. Datagrams that come from TCP
connections have a bounded share of the lighthouse's input queue of their
own, so a connection that floods valid frames cannot crowd out UDP nodes. The
share is one for all of them: such a connection does crowd out the other TCP
nodes, which lose datagrams while it lasts.

### Scope and threat model

- Node to lighthouse only. A node on TCP reaches its peers through the
  lighthouse's RELAY; there is no node-to-node TCP and no TCP hole punching.
  A TCP node is never advertised as a UDP endpoint to anyone.
- The adversary is a passive or lightly active network that lets TCP/443
  through but drops UDP. The stream must not carry a fixed header, a
  recognisable length field or a constant first byte, and the server must not
  answer a stranger.
- Out of scope: a censor that classifies by entropy, or that probes port 443
  and expects a TLS server. **An open TCP port that answers nothing and
  carries a high-entropy stream is distinguishable from real HTTPS** by an
  active prober (no TLS ServerHello comes back) or by an entropy classifier.
  This is a "simple obfuscated stream" and no more; for TLS see "HTTPS
  fallback".

### Framing

The bytes are in [PROTOCOL.md](PROTOCOL.md#10-tcp-fallback-and-its-https-form).

**The nonce never travels alone.** A bare 24-byte segment at the start of a
connection, in both directions, would be a size-only signature that needs
neither entropy tests nor probing. So each side writes its nonce in the same
`write_all` (one segment with `TCP_NODELAY`) as its first frames, and the client
adds a cover frame of random length after its HS1. `tests/tcp.rs` reads the
segment sizes of 24 connections off a recording proxy, and the netns e2e checks
a `tcpdump` of 20+ connections (`pcap_check.py tcpsegments`).

- The masked length hides the field, not the length: where a frame ends is still
  inferable from segment sizes and timing. What hides sizes is `pad_data`; the
  mask only keeps the length from being a fixed pattern in the stream.
- The stream key derives from the mesh secret and rotates with it.
- **A connection keeps its stream key until it ends**, so a rotation is carried
  through to the stream explicitly. When a node adopts a new secret epoch it
  replaces its TCP connection after a random 0.5-5 s (so a mesh does not
  reconnect in one instant): the queued writes are finished, and a new
  connection is made with a fresh lighthouse handshake as its first frame. The
  lighthouse closes every connection whose stream key derives from a secret that
  is neither current nor in its grace (`closed for a retired stream key` in the
  `SIGUSR1` report), so a retired, possibly leaked, secret stops unmasking the
  lengths within a second.

### Who speaks first, and probe resistance

The client speaks first: nonce, then a first frame that must be an HS1 or an
enrollment request, each already protected by the timestamp window and replay
cache of the datagram layer. A replayed first frame is rejected like any
replayed HS1. The server sends **nothing** (not even its nonce) until that
first frame authenticates.

A valid first frame is **not** yet a node: anyone who holds the mesh secret
(any leaked join string) can make one with a key of their own, and the server
answers it (its nonce and an HS2). The connection therefore goes on counting
against the *unauthenticated* caps, and must become one of two things within
its handshake deadline: a node's connection (a handshake with a valid
certificate completed on it) or an enrollment client's (a request was accepted
and queued, not rate limited). Only then does it count against the
authenticated caps. Anything else is closed, silently, at the deadline. An
enrollment connection has a bounded life (60 s from the first accepted
request; `join` keeps one connection and its manager reconnects when it ends,
so a `join` that waits an hour for approval holds an authenticated slot for at
most that long at a time, and the request is repeated on each new connection).

On any violation (bad length, bad tag, wrong first message, replayed first
frame) the server sends nothing and does not reset. It
keeps reading and discarding until a randomized deadline, then closes: 10-15 s
after accept for a connection that never became a node's or an enrollment's
(the deadline is fixed at accept, so a violation does not shorten it, and
trickling bytes does not extend it), and a fresh random 5-15 s after a
violation on an authenticated connection. A prober therefore sees an open port that stays silent for a
random time and then closes, whatever it sends. Random bytes, a TLS
ClientHello and an HTTP request are tested to get zero bytes back.

Limits (`TcpLimits`): unauthenticated connections (including those that sent a
valid first frame and are not bound yet) 256 in all, 8 per source IP and 32
per IPv6 /48;
authenticated (bound) 1024 and 32 per IP, of which those that only did an
enrollment exchange 64 in all, 8 per IP and 32 per IPv6 /48; 2 per node (a newer connection closes
the oldest); idle authenticated connections close after 90 s (nodes send
something every 5-10 s); a write that stalls 15 s ends the connection.
Connections above a cap are closed at accept, before any thread is made.
Known consequence: a flood of 256 unauthenticated connections from many
addresses can keep a *new* node from connecting over TCP until the deadlines
pass (existing nodes and UDP are unaffected, and a test asserts that).

### Threading model

Blocking `std` sockets and threads only. On the lighthouse: one thread
reading UDP, one accept thread per TCP listener, one reader thread per TCP
connection (256 KiB stack) and one writer thread per *authenticated*
connection. Every reader pushes events into the one packet-processing thread
(`meshd-lighthouse`), so protocol state stays single-threaded; replies leave
through `TcpHub::send`, which never blocks the packet thread. The number of
threads is bounded by the caps above. Sources are tracked as
`PathId { addr, conn }` (conn 0 is UDP); revoking or removing a node closes
its connections. On the node: one manager thread (connect with backoff and
jitter 1-60 s, nodelay, keepalive) and one writer thread.

The TCP socket must bypass the tunnel like the UDP one: `SO_MARK` with the
fwmark on Linux (the nft and iptables connmark rules cover TCP replies, see
"Platform layer"), `IP_BOUND_IF` on macOS. Each reconnect starts a fresh
lighthouse handshake; the HS1 is the first frame.

### Auto transport

`transport = "auto"` (default), `"udp"` or `"tcp"`; `lighthouse_tcp`
defaults to the lighthouse host on port 443 (a join string may carry
`?tcp=PORT` or `?tcp=host:port`; the suffix is only emitted when the
lighthouse has TCP enabled, and a 0.3 parser rejects it loudly).

- `auto` starts on UDP. With no lighthouse session for **10 s** the TCP
  connection is opened *in addition* (UDP stays in play: make before break)
  and the handshake goes out on both; the first path that authenticates
  becomes the active one. The 10 s are counted from the start of the node,
  and again from the moment a session was lost; a session is lost after
  `lighthouse_dead_after` (35 s) of silence, so when UDP stops working under
  a node that had it, TCP is in use after about **45 s**, not 10.
- While on TCP it re-probes UDP about every **5 min** (jittered): three PINGs
  in the lighthouse session over UDP. **A reply does not move the node.** UDP
  has to prove itself first: the node keeps probing (one PING every 2 s) and
  switches only after **at least 3 authenticated replies spread over at
  least 10 s**, the last of them recent. TCP is the active path, and the
  connection stays up, until then; only when UDP is confirmed is the TCP
  connection closed (make before break in both directions: a re-probe never
  costs an outage). A round that goes silent for 6 s fails and changes
  nothing; the next round comes at **twice the interval** (10 min, 20 min,
  ... capped at **1 h**, jittered), and a network change (the node's local
  addresses changed) resets the interval and probes again after 3 s. A
  re-probe over UDP also makes the lighthouse see the node's UDP address
  as its latest path, so a few relayed packets can go to a UDP path that is
  being tested and be lost; the node's REGISTER over TCP one second after
  each probe puts the lighthouse's idea right again. **Worst case to
  return to UDP** once it works again, with no network change to reset the
  back-off: the longest jittered interval (1.2 x 1 h), one silent round that
  was under way (6 s) and the confirmation (10 s + one 2 s gap), about
  **72 min** after UDP has been blocked for hours; about 6 min if no
  probe round has failed yet (5 min x 1.2 plus the confirmation). A network change brings it to about
  15 s. A node that cannot wait is restarted. A failed round is logged
  (`UDP probe not confirmed (N replies) ...`). This is what keeps a
  network that lets a few unknown UDP packets through and then throttles
  them (stateful DPI) from costing a failed return, a 45 s outage and
  another fallback every re-probe.
- `udp` never opens TCP; `tcp` never sends UDP to the lighthouse.
- `meshd status` shows `lighthouse: ADDR up (tcp)` or `(udp)`.
- `join` and `rekey` take `--transport` with the same meaning (`auto` tries
  UDP, then TCP after the same delay).

### Performance and TCP-over-TCP

Tunnelling TCP inside TCP can melt down: when the outer link loses packets,
the outer stream retransmits and stalls, the inner flows time out and
retransmit too, and old data piles up. The mitigation is a **bounded send
queue per connection (64 KiB)** that drops the oldest DATA datagram first
(control messages are kept), so inner TCP sees loss instead of unbounded
delay and slows down, and the lighthouse never blocks on a slow reader. The
kernel's send buffer can hold megabytes before the queue starts dropping;
`TcpLimits.send_buffer` (default: the kernel's) caps it for deployments that
prefer earlier drops, at the cost of throughput on long fast paths.
Expect lower and burstier throughput than UDP; that is why UDP is primary.
Everything between two TCP nodes goes through the lighthouse's relay.

Known limits: on Linux a change of the default route does not by itself make
the TCP socket rebind (it reconnects when it breaks); the lighthouse counts
queue drops and TCP connections in its `SIGUSR1` report.

### Tests

Integration tests (`tests/tcp.rs`) cover relay between TCP and UDP nodes,
auto fallback and return, join and online rekey over TCP, rotation, revocation,
the connection caps, probe silence, stalled readers, and statistics of the
stream (chi-square over 240 first-64-byte prefixes and over at least half a
megabyte in each direction, under load). The netns e2e has a phase where a node behind a
router that drops all UDP joins and operates over TCP, and checks the capture.

## Secret rotation

The mesh secret (see "Obfuscation") can be replaced while the mesh runs. Without
rotation a leaked join string meant a new mesh and re-joining every machine.

**What it is for, and what it is not.** The secret keeps strangers from
recognising or talking to the port at all. Rotating it removes the ability to
produce validly tagged datagrams from whoever had the old one (a leaked join
string, a machine that left the mesh) once the grace period is over. It is not
what keeps a revoked machine out: revocation already blocks its handshakes
(certificate checks come after the obfuscation layer, and a revoked certificate
fails them). A revoked machine that still holds the secret can no longer join a
session but can still send datagrams that pass the tag check, and the lighthouse
answers an authentic HS1 until it sees the certificate. `revoke NAME
--rotate-secret` closes that: after the grace period (immediately with `--grace
0`) nothing it sends is answered, and it never receives the new secret, because
the lighthouse sends SECRET only inside a session whose certificate is valid and
not revoked. The price of `--grace 0` is that a node which is offline at that
moment cannot be heard again until `meshd rekey`.

**Epochs.** A rotation makes a new secret and increases the epoch (1 for the
secret `init` makes). The lighthouse and every node keep the current secret and,
for the length of a grace period, the previous one (`mesh.secrets`; see
"Commands and files"). The epoch never appears on the wire in the clear: it
would tell an observer when a rotation happened. A receiver finds the right key
by trial.

**Receiving.** `open` tries the current key and then, while `now <
previous_not_after` on the receiver's own clock, the previous key. A datagram
that is valid under neither costs two tag checks, plus the existing third check
for the previous wire version, which is rate limited as before. The replay cache
and the `ts` window are shared between the keys, so a datagram replayed under
the other key is still a replay. Whichever key opened a request, the reply is
sealed under the same key: a node that still has only the old secret can read
the reply that tells it about the new one, and one that has both is never
surprised. Anything initiated is sealed under the newest secret the sender
knows.

**Distribution.** A node reports its epoch in every REGISTER. After the Noise
session with the lighthouse is up (so the lighthouse's certificate has been
checked by the node and the node's by the lighthouse), the lighthouse appends a
SECRET message (`epoch u32 | secret [32] | previous_not_after u64`) to the
REGISTER reply whenever the node's epoch is behind. When it notices a rotation it
also pushes SECRET to every online node, each after a small random delay (up to
a second: a rotation is otherwise a burst of one datagram per node, visible to
an observer of the port as an event), so that online nodes switch in a second or
two. With `--grace 0` there are three copies, spaced 0 s, 1 s and 3 s after the
push (a loss burst takes out one, not all), and the lighthouse keeps answering
the old key for about two seconds after the last copy (a *bridge*: it exists
only in memory, is never written, and is why the old secret is not refused the
very instant `rotate-secret --grace 0` returns). Nodes whose REGISTER already
says the new epoch get no copy, and a REGISTER that still names the old one
within a second of a SECRET to that session is taken to have crossed it on the
way and is not answered with a second (with a grace period, the REGISTER reply
also cancels the push still waiting for that node). When the new secret is picked up, the
lighthouse first reloads the revocation list and distributes nothing until that
load succeeds (if the list cannot be read it logs once and tries again at the
next check), so that a node revoked in the same command is never sent it. Before it sends, and at send time, it checks that the node's
certificate is not expired and not revoked (it re-reads the revocation list
first when the secrets file changed). SECRET is never logged, never part of
`status`, and never sent to a revoked or expired certificate.

A node accepts SECRET only from its lighthouse session (it is established only
after verifying a certificate of kind Lighthouse; a SECRET from a peer or over a
relayed path is dropped like any unknown message), only with a strictly higher
epoch than its own (no rollback, replays are ignored), and never a zero or
repeated secret. If the new epoch is exactly one more and the grace time is in
the future (at most 90 days), the old current secret becomes the previous one
until `previous_not_after`; otherwise it is dropped. It writes
`secrets/mesh.secrets` atomically, then seals with the new secret. A node that
never reaches the lighthouse cannot be told. The clear-text SECRET buffers (the
encoded message on the lighthouse, the decrypted datagram on the node) are
wiped after use; the message type wipes its own copy when dropped. Copies the
implementation makes elsewhere (the Noise library's buffers, the kernel's
socket buffers) are not reachable and are not wiped.

**The ordering problem.** At the moment of a rotation nodes hold different
secrets, and during the grace window all of these must keep working: an old-only
node reaching the lighthouse (it is answered under its own key and receives the
new secret), a new node talking to an old-only peer (its direct HS1 is
unreadable to the peer; the relayed handshake works, because the inner packets
are Noise, not obfuscated, and the lighthouse seals each leg with that leg's
key), and a refresh within one REGISTER interval (10 s). Direct and relayed
handshakes recover by themselves; the integration tests lose no session.

Two changes close together, the second with `--grace 0`, leave a computer that
has already taken the middle secret but was last heard under the one before:
the lighthouse answers a datagram of a session under the key that session's
last packet came in, and that key is gone. So a key older than the previous one
means the previous one, while it is held (here the bridge): the computer was
sent that secret before. A computer that never got the middle secret is cut off
by such a change (`--force` is needed for it) and comes back with `meshd
rekey`. The same sealing serves the TCP and HTTPS connections. There a
connection may still be keyed by the secret before the middle one, as the
computer moves it only some seconds after it takes a new secret, and the
copies are on their way on it: the lighthouse closes no connection for its key
while a bridge is up, and closes that one when the bridge ends.

**Expiry.** `previous_not_after` is a time on the receiver's clock. When it has
passed, the previous key is erased from memory and the key ring stops trying it.
The file is rewritten without it by a timer (the lighthouse, under `ca.lock`
without ever blocking its socket thread; each node under its node lock,
`node.lock` in the node directory, the same file lock that `join` and `rekey`
take, and never over a higher epoch: whoever holds the lock and finds a higher
epoch on disk leaves it, and the daemon adopts it) and at the next start (an expired previous secret in a file is never loaded). Key material
is wiped with `zeroize`, a best effort: transient state of the MAC
implementation is not.

**Missed window.** A node that was off for the whole grace period holds only a
secret nobody accepts any more, so it is silent and cannot be told. `meshd rekey
<join string>` brings it back without touching its key, certificate or
settings, and by default it asks the lighthouse. It handshakes with the
lighthouse under the string's secret using the node's own key and certificate,
REGISTERs with epoch 0 (which means "send me the secret"), and installs the SECRET
that comes back, which only a session authenticated by a certificate of kind
Lighthouse from the node's CA can deliver. So the epoch (and the secret) that
the node ends up with are the lighthouse's: an epoch edited into the string, or a
forged string for another lighthouse, installs nothing (it times out after
`--timeout`, 30 s by default, with an error that says what to check, and the
file is untouched). The join string's CA key must equal the node's configured CA
key (a string for another mesh is refused: use `join`). The online rekey needs
the node's certificate to be valid, and replaces the file **whatever epoch it
holds**: a node whose stored epoch is above the lighthouse's (a wrong file, or a
lighthouse restored from an older backup) is brought back by it. A `meshd up` that is
running on that directory at the higher epoch keeps it until it is restarted;
the rekey session also briefly overwrites the node's observed endpoint at the
lighthouse (until the daemon's next REGISTER, about 10 s). `meshd rekey
--offline` is for when the lighthouse cannot be reached: it installs the string's
secret without verifying anything, says so, requires the epoch to be strictly
above the node's and at most 16 above it, and refuses anything else. The
lighthouse logs (rate limited, once per node per ten minutes) when a node's
REGISTER names an epoch above its own, and counts them (`registers_ahead`). A
running node watches `secrets/mesh.secrets` and picks a change up within a few
seconds. `join` on an enrolled directory with a newer join string says to use
`rekey`. The "no reply from the lighthouse" hint names this case.

**Join string.** One without an epoch part means epoch 1, so strings from `init`
of 0.2 stay valid.
Joining with a string older than what the machine has is refused. `join`,
`rekey` and the daemon's own saves serialise on the node lock and none of them
writes a lower epoch than is on disk, except the online rekey, which is
authenticated by the lighthouse.

**The CA tools and the state directory.** `meshd lighthouse join-string` and
`rotate-secret` print the CA key *derived from `ca.key`* and refuse to go on if
`ca.pub` is not the same key (a rewritten `ca.pub` would otherwise put another
CA into every join string and rotation output). `meshd revoke` never signs a
list that drops serials of the previous one: if `crl` is missing, or its
version is below `crl.version` (the highest version ever published), or
`revoked/` lists certificates when no `crl` exists, it refuses and tells the
administrator to restore the list from a backup; `--accept-missing-crl`
overrides that. (A crash between `revoke`'s two writes can need the flag once.)
`rotate-secret --grace 0` prints a prominent warning (every node that is not
online now needs `meshd rekey`; every node, if no lighthouse daemon is running)
and looks for the daemon through a lock that the daemon holds on
`pending/.lighthouse.lock`; a daemon that does not hold it (an older meshd)
cannot be told, and the command says so instead of staying silent.

**Backups.** `secrets/mesh.secrets` must be backed up with `ca.key`: restoring
a state directory from a backup older than the last rotation puts the
lighthouse on an old epoch, with a secret that nodes no longer hold. Nodes above
the restored epoch are then logged by the lighthouse (see above) and recovered
with `meshd rekey`; the right fix is to restore the newer file.

**Diagnosis.** `meshd status` shows `mesh secret: epoch N` and, during a grace
period, `previous secret accepted until <time>`. The lighthouse's `SIGUSR1`
report gives its epoch, how many online nodes are on it, how many datagrams were
accepted under the previous key, how many SECRET messages it sent and how many
REGISTERs named an epoch above its own.

**What a hostile party can do.** A member cannot push SECRET to another node
(only the lighthouse session is accepted), roll its epoch back, or make it drop
its current secret (the previous secret is only ever dropped by expiry and the
current one only replaced by a higher epoch). A holder of the old secret can
reach the lighthouse during the grace and only then; it learns nothing new,
because SECRET goes to sessions with valid certificates. The rotating
lighthouse is trusted: a compromised lighthouse could already issue itself
certificates, read relayed metadata, and hand out any CRL, so SECRET adds no
power it lacked.

## Paths

- The lighthouse records each node's observed address and its self-reported
  local addresses, and answers REGISTER with one PEER per other online node.
- Handshakes go out over the relay and to every known endpoint at once; the
  first to complete wins.
- Every 5 s (give or take 20%) a node sends PING directly to the peer's
  current endpoint, or to all candidates if it has none. A PING is answered by
  PONG over the path it came on. A peer is "direct" for 15 s after a PONG
  arrives directly from it that echoes the nonce of a PING sent to that
  address a moment before (proves both directions, and the address). The PONG
  must be on the session our data is sent on: a peer may answer on an older one
  and have lost the newer, and would then ignore what is sent straight to it.
  Otherwise traffic goes inside RELAY through the lighthouse.
- An authenticated packet that arrives directly from a usable address other
  than the peer's current direct endpoint is answered with a PING to that
  address at once, on the session data is sent on, so a peer that moved is
  direct again about one round trip later (the PONG rule above applies). Since a source address can be
  forged, a node sends at most one such PING per peer per ping interval.
- When a node's own addresses change, its next PING round to every peer is
  due at once.
- A peer stops being direct at once when the address in use was one its PEER
  message listed and a newer message, with other addresses, no longer does:
  it has moved or restarted, and traffic goes through the relay until a new
  address is proven. An address the lighthouse never listed (seen only as the
  source of packets) is left to the 15 s. An address that still works is one of
  those the node has learned, so it is PINGed at the next tick and direct again
  with the PONG. This happens at most once per 5 s ping interval and peer, so a
  lighthouse swapping two lists cannot hold a pair on the relay. Within that
  interval an address that leaves the list is only suspected: it is PINGed at
  the next tick and, without a PONG, stops being direct 1 s later. So a peer
  that moves or restarts twice in a row is followed too.
- Data relayed by the lighthouse for a session the node does not have (it
  restarted, or the session is gone) starts a handshake with the sender, at
  most once in 3 s per peer, and none while one is under way or while the
  newest usable session is younger than 15 s: then what came is taken to be
  late, of a session just replaced. An older session does not count, as it may
  be one the sender has not got: after handshakes that crossed, each end sends
  on a different one, and an outage of about a minute can leave one of them at
  one end only. The HS1 (and the HS3) of such a handshake go through the relay
  only, the way the data came, not to the addresses the sender has listed. Once
  the node wants that session for itself (it has something to send), the
  handshake under way goes every way like any other, as the lighthouse may be
  gone while the two ends reach each other directly.
  Without this the sender goes on into the old session until it gives up on
  it, 60 s later. A PING counts here, as it cannot be told from data. Data
  that arrives directly for an unknown session starts the same handshake if
  it comes from an address listed for a peer (or last proven direct,
  `peers.cache`), and nothing otherwise; a node at rest ignores it. A source
  address can be forged, but that buys no more than the one handshake in 3 s,
  which goes through the lighthouse, or to the peer's own addresses without it.
  So a restarted node that has its old address is found at once. A restarted hub's
  relay-only handshakes all draw on the lighthouse's budget for the handshake
  packets it has relayed (32, then 8 per second), so with 60 to 100 peers in use the last
  one is heard after about 13 to 26 s.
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
  has had no session for 5 minutes. The exit node in use is the exception: it
  is kept, with or without the lighthouse, until it is revoked, because
  dropping it would take the exit route out and send the traffic directly.
- Packets for a peer with no usable session are queued (16 per peer, extra
  ones dropped) while a handshake runs; if the handshake fails the queue is
  discarded. Packets for a mesh address with no known peer are dropped.

**Remembered computers (0.9).** `peers.cache` in the node directory (0600,
text) holds the node's own UDP port and, per peer, the certificate, the listed
endpoints and the last proven direct address. It is written when its content
changed, first 10 s after the start, then at most every 5 minutes, and at a
clean stop. A file that does not parse is ignored whole. A certificate in it
counts only if it verifies against the CA and the saved revocation list, and a
newer list removes entries. The clock is left out of that: an ended certificate
keeps its computer's name and address (no connection is made with it), so that
whoever sets the clock cannot take them; such entries give way first when the
list is full.

With no lighthouse session for 5 s, the remembered peers are put in the peer
table with those addresses; handshakes and PINGs then go to them as to any
peer. They add no route and are no exit until they have a session (an exit
node once chosen stays chosen without one), so no traffic calls a remembered
exit node or router: one without a session is called
every 30 s meanwhile. When a lighthouse session comes up, those without a
session are removed, and `PEER` brings back what is listed. A `relay_only` node
does not use them.

With `listen_port = 0` the node binds the port in the file if it is free.
Without that, two restarted computers would have no address for each other.
It also means a restarted node is reached on the address its peers still use
for the old session, which it has lost: what they send there starts a handshake
(above). A node that sends nothing of its own calls nobody when it starts, so
that a restart wakes no resting node.

## Routing

- Outbound from TUN: destination in the mesh network -> that peer; else longest
  match among accepted subnet routes; else the chosen exit node; else drop.
- Inbound from peer P: source must be P's mesh IP, or in P's certified routes
  (if accepted), or anything if P is my chosen exit node. Destination must be my
  mesh IP, or, when I forward, inside my certified routes or anything outside
  the mesh network if my certificate allows exit.
- Only well-formed IPv4 packets pass in either direction: version 4, header
  complete, total length within the buffer, at most 1368 bytes
  (`MAX_IP_PACKET`; it was 1400 before the obfuscation layer, see
  "Obfuscation"). Multicast,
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
- Forwarding nodes enable IP forwarding, masquerade mesh traffic leaving any
  other interface and forward **only connections that start on the mesh**:
  traffic in from the mesh interface is accepted, traffic out to it is accepted
  only as replies (established/related), and anything else forwarded into the
  mesh is dropped. `nft` (fallback `iptables`) on Linux, a `pf` anchor
  (`com.apple/meshd`) on macOS. The rules are checked at every refresh and
  installed again if something removed them (a warning and a count in `meshd
  status`). Forwarding is on when the certificate grants it,
  unless `forward = false`. The node's own mesh address (INPUT) is left alone.
- Clients accept subnet routes by default (`accept_routes`), skipping any that
  overlap a local interface's subnet, with a warning.
- Exit node: `exit_node = "name"` or `meshd up --exit-node name`. The OS
  routes (below) send all IPv4 traffic into the tunnel except what meshd itself
  sends: its UDP socket is marked (Linux) or bound to the default interface
  (macOS), so the lighthouse, direct peers and the exit node itself are reached
  on the normal path without any per-host route.
- If the chosen exit node cannot be resolved, or its route cannot be installed,
  the node **fails open** (traffic goes out directly) and says so: an
  `EXIT NODE NOT ACTIVE` log line on every transition and `exit: NOT ACTIVE
  (traffic is going out directly)` in `meshd status`. `exit_strict = true`
  (Linux) closes it instead: a `blackhole` policy rule (below) while no exit
  route is up. An exit node that resolves but is offline is fail-closed
  by construction: the route is in and the packets have no session to go to;
  status says so once nothing was heard from it for `peer_dead_after` and it is
  unlisted or a handshake failed. Two certificates may carry the exit node's
  name once an expired one's name was issued again: the higher serial wins (a
  restored lighthouse numbers above everything it ever issued, so the newer one
  has the higher). Two cases end it otherwise: the exit node's address given to
  another computer replaces the certificate, and traffic goes out directly,
  with the log line above; an expired exit certificate stays chosen and
  blocked, and status says it does not answer.
  A start after a killed strict run leaves that run's blackhole (and the
  main-table rule ahead of it) where it is while it removes the rest, so there
  is no moment in which traffic for the internet goes out directly.
  A dead exit node is not dropped, so a lighthouse that has moved could never
  be found again where the resolver is only reachable through it. Hence meshd
  has a DNS query of its own: the system's resolver cannot be told to keep off
  the tunnel, a DNS library would be far more code, and routing the name
  servers around the tunnel would send the user's own lookups outside it. With
  an exit node configured and no lighthouse session for
  `lighthouse_dead_after`, an A and (where the node has IPv6) an AAAA query for
  the lighthouse's name alone go to the system's name servers, of either
  family, from a marked (Linux) or bound (macOS) socket, at most every 30 s (`src/dns.rs` parses, `src/node.rs` asks). Never to a server
  that is not configured; a loopback stub is passed over
  (`/run/systemd/resolve/resolv.conf`, `scutil --dns`). The address that
  last worked is tried every second time, so wrong answers cannot lock the node
  out; answers that can be no lighthouse (0/8, 127/8, 224/4, 240/4, the mesh)
  are dropped.
  While the exit route (or the strict blackhole) is in and the exit node does
  not carry IPv6 (see "IPv6 inside the tunnel"), IPv6 is refused locally, as unreachable, so that programs fall back to
  IPv4 at once. Linux: `not fwmark .. lookup main suppress_prefixlength 0` at
  `rule_priority` and `not fwmark .. unreachable` at `rule_priority + 2`, in the
  IPv6 rules; link-local and routes of /16 and longer (the LAN) go on, meshd's
  marked sockets pass. The first rule says `suppress_prefixlength 15`: a
  shorter route is no local network but a VPN's share of the internet (`::/1`,
  `2000::/3`), `fc00::/7` with them, so another VPN's unique local addresses
  are refused too while an exit is in use. macOS: reject routes for `2000::/3` and for `64:ff9b::/32`
  (NAT64, which lies outside it). One that goes to `::1` as a reject route is
  taken to be meshd's, also with no record of it (a lost state file must not
  leave IPv6 dead until a reboot); any other is left alone. They stay in while
  an exit node is in use and there is no IPv4 default route to reach it through
  (between two networks IPv6 is often back first). That lasts as long
  as the exit node is chosen. They are put back at every refresh, removed at stop and by the next
  start, and `meshd remove-device` (run by the uninstaller) removes it on
  a machine where meshd is not started again. After `kill -9` it stays: closed
  is the safe side.
  After installing, on both systems, meshd asks the kernel where an address
  nobody has leads (`192.0.2.1`; `2001:db8::1` while IPv6 is refused). Another
  program's more specific routes win over meshd's; then status and log say
  which interface, and never that all traffic goes through the exit node or
  that IPv6 is refused. meshd does not fight them.
  macOS, where meshd watches the routing table: it does not wake for its own
  changes, a route removed three times in a minute is put back only at the
  30 s refresh from then on (one line says so), and a failed check of the exit
  route is not repeated on the same uplink before that either.
- **Another VPN on the same machine.** A VPN client with its exit node on may
  take the networks of every other interface into its own tunnel, the mesh
  network with them (Tailscale does). meshd keeps the mesh out of that:
  - Linux: a policy rule `to <mesh network> lookup main
    suppress_prefixlength 0` at priority 5100 (`rule_priority` - 26800, never
    later than 5100), ahead
    of such a client's rules, which come before `main` (Tailscale: table 52 at
    5270). Where the machine has IPv6 inside the mesh, the same rule for the
    mesh's /48: the names lead to both addresses.
    A local network may hold addresses of the mesh range (a café's router
    hands them out), and its routes in `main` are narrower than the mesh's.
    Each known computer (the list the names come from) therefore has a /32
    route through the mesh interface in meshd's table, and one rule ahead of
    the one above (`to <mesh network> lookup <table>
    suppress_prefixlength 0`, 5099) looks there first. A lookup for one card
    (a DHCP client's) passes over those routes.
    On macOS each known computer has a host route through the interface; a
    router's route or a neighbour entry for that address is removed for it,
    but not where the default router has the address.
  - macOS: beside the mesh network's route meshd always has its two halves
    (`/25`, `/25` for a `/24`) through its interface. They are more specific,
    so they win when the whole route is taken over or removed. None are added
    when the interface holding the range is a real network (a LAN with the
    same addresses stays reachable). The IPv6 /48 gets its two /49 halves in
    the same way.
  `meshd status` and the log name the interface that holds the route. A client
  that takes the halves or goes ahead of the rule is not fought; status then
  says the mesh is not reachable. On macOS meshd also watches the routing
  table (`PF_ROUTE`) and looks again within 2 to 3 seconds of a change to a
  network or default route, or to a static route for one address, so the socket
  follows the default route without waiting for the refresh.

**Names (0.9).** While `meshd up` runs, `/etc/hosts` holds a block between
`# meshd <interface> begin` and `# meshd <interface> end` (on macOS, where the
system chooses the interface's name, the runtime directory takes its place)
with `NAME.mesh` for this node and every node it knows: the peers and
`peers.cache`, so only from certificates that verified and are not revoked; per
name, and per address, the newest serial.
The file is written in place (it can be a bind mount), from the first byte that
differs, without truncating first, under a lock on the file (two instances). A
block that changes goes to the end of the file, so that the lines before it are
never written; a disk that fills up leaves no half block. Where lines of the
user follow the block, they move once: what is to be written is put behind the
end of the file first, so that each of them is whole in one place whatever cuts
the write off (the next look then finds some twice). No copy is kept beside the
file. Lines outside the block are not changed; a name they define is left
out. A change of names is written within a second, and the file is looked at
again every `refresh_secs`. The block is removed at a clean stop and by
`remove-device` (uninstall), and replaced at the next start. `hosts = false`
turns it off and removes it. The same on macOS. There is no resolver and no
listening service.

## Platform layer

Code lives in `src/platform/`. `unsafe` is allowed only there (the crate is
`#![deny(unsafe_code)]`), only in four small modules that carry
`#![allow(unsafe_code)]` (`tun`, `veth`, `ifaddrs`, and `sys`, which holds `geteuid` and
`if_nametoindex`; CI fails if `unsafe` appears anywhere else), and every block has a SAFETY comment. Signals use
`signal-hook`'s safe iterator API on a thread; no handler runs arbitrary code.

- Linux: `/dev/net/tun`, `TUNSETIFF` with `IFF_TUN | IFF_NO_PI`, interface name
  from `config.toml` (`interface`, default `mesh0`; 1 to 15 characters of
  `[A-Za-z0-9_.-]`).
- macOS: a `utun` control socket (`com.apple.net.utun_control`, `sc_unit = 0`
  so the kernel picks the number, name read with `UTUN_OPT_IFNAME`). Every
  packet carries a 4-byte address-family header, added (`AF_INET` or `AF_INET6`, network
  byte order) and stripped with `readv`/`writev`; anything that is neither IPv4
  nor IPv6 is dropped. `interface` is ignored there.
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
- Where Linux has no `/dev/net/tun` the same trait is implemented on a veth
  pair (next section).
- The engine reports changes through `Hooks`, called on their own thread in
  order: the set of underlay addresses that meshd reaches outside the tunnel,
  then the set of accepted subnet routes, then the exit node. The addresses are
  the lighthouse's IPv4 address in use for UDP and the last known ones for TCP
  and HTTPS (a lost connection does not take them out; an address it has left
  is not kept) plus the endpoints of peers that are proven direct (a
  PONG sealed under the peer's session key arrived from that address within the
  direct window). Unproven candidates are never reported, so what a hostile
  node registers cannot keep a route out. The order matters: a subnet route
  that covers one of these addresses must not be installed even briefly.
- **meshd's own packets never go into the tunnel.** A route may still lead
  there (put in by hand or by another program, or a macOS socket that is not
  bound for a moment). Such a datagram would be wrapped for a peer into a
  longer one to the same address, which the same route leads back, without
  end. So the engine drops a packet from the device whose source is one of
  this machine's addresses and that is UDP from the port of its own socket, or
  TCP of its own connection to the lighthouse (with the later fragments of such
  a datagram). It counts them all. It logs and shows in `meshd status` where
  the first was going that was for the lighthouse or a proven peer: a probe of
  some other address that a subnet route covers is dropped as well, and nothing
  is wrong then. Nobody else can send from those ports at those addresses;
  forwarded packets have other sources, and a second meshd has other ports.
  A consequence on Linux: a member whose address on a local network lies in a
  range that a subnet router advertises is not proven direct at that address
  from elsewhere; it is relayed, or direct at another address.
- `OsRoutes` implements `Hooks`. It keeps a *desired* state (last events, the
  machine's local subnets, its default gateway) and an *installed* state, and
  turns the difference into operations on a `RouteNet` (Linux or macOS). Every
  event is idempotent, and every refresh re-reads the real state (the routing
  table, the rules) and repairs the difference, so what someone removed or
  flushed behind meshd's back comes back, and a failed operation is retried.
  Cleanup removes what was installed.
  - **Linux: policy routing, nothing in the main table.** All routes that meshd
    owns (accepted subnets, the exit node's `default dev mesh0`) go into table
    `route_table` (default 51900). Up to four rules wire it in, the way
    `wg-quick` does. All say `not fwmark <fwmark>` (the mark of meshd's own
    socket), which together with the table is what identifies a rule as
    meshd's; their priorities derive from `rule_priority` (default 31900) = P:

    | priority | rule | present |
    | --- | --- | --- |
    | P-1 | `lookup <table> suppress_prefixlength 0` | while an exit or blackhole is wanted |
    | P | `lookup main suppress_prefixlength 0` | while an exit or blackhole is wanted |
    | P+1 | `lookup <table>` | whenever the table has routes, or a blackhole is wanted |
    | P+2 | `blackhole` | `exit_strict` only |

    **Precedence.** The subnet routes of the table win against *any* route of
    the main table, wider ones included (P-1; the suppress rule skips the
    table's default route, so the exit does not win here). Then the main table's
    specific routes (the LAN, other connected networks, a VPN's routes) win
    against the exit (P; the main table's default route is skipped). Then
    the exit (P+1). The same order holds with and without an exit route, which
    the end-to-end test checks both ways. Without an exit only P+1 exists.
    Subnet routes then still beat a wider main route (a main `192.168.0.0/16`
    does not hide a mesh `192.168.50.0/24`) because P+1 is consulted before the
    main table's own rule at 32766. The suppress rules go in *before* the route
    they protect, and the default route only after all three rules are in.

    The blackhole is a rule, not a route: the kernel does not apply
    `suppress_prefixlength` to a blackhole route (the lookup ends with an error
    that is not a result that can be suppressed), so a `blackhole default` in
    the table would answer every lookup at P-1 and block the LAN too.

    meshd's UDP socket carries `SO_MARK = fwmark` (set with `socket2`, no
    `unsafe`), so its packets match none of the rules and follow the main table
    whatever the exit does. Consequences: the main table is never modified, so a
    flap of the uplink cannot strand the host; no per-host routes exist, so
    there is no set of endpoints to keep in sync, and direct paths to peers
    (including the exit node) work with the exit in use; if meshd dies, the
    routes in the table that point at the interface vanish with it and the
    rules fall through to the main table (only the `exit_strict` blackhole
    rule, which is not tied to the interface, stays: it fails closed).

    **Ownership.** A rule is meshd's only if it is `not` + our mark + our table
    (or `main` with the suppress), with nothing else to it. Deleting names every
    selector, never the priority alone, so another program's rule at one of
    our priorities is never removed. At start, if a foreign rule occupies one of
    the priorities meshd needs, meshd refuses to start and says to set another
    `rule_priority`; a start otherwise removes the stale rules and table of a
    dead run. Two meshes on one host need distinct `runtime_dir`, `interface`,
    `route_table`, `fwmark` and `rule_priority` (the nft table and the iptables
    comment tag carry the interface name), and different mesh networks (the
    member rules of one would take the other's); only one of them can have an exit,
    since each one's table rule would take the other's tunnel packets.

    **Reverse-path filtering and the connmark rules.** With the exit route in,
    a reply to meshd's own (marked) packet arrives unmarked; the kernel's
    reverse-path check looks up the route back to the source *with mark 0*,
    finds the tunnel (or the blackhole), and under `rp_filter = 1` drops the
    reply (the lighthouse session dies). As in `wg-quick`, meshd sets
    `net.ipv4.conf.all.src_valid_mark = 1` (the check then uses the packet's
    mark) and installs connmark rules so that replies carry it: in an nft table
    `ip meshd-mark-<if>` a prerouting chain (type filter, priority mangle)
    `udp dport <port> meta mark set ct mark` and a postrouting chain
    `udp sport <port> meta mark <fwmark> ct mark set meta mark`; else
    `iptables -t mangle` `CONNMARK --restore-mark` / `--save-mark` rules tagged
    `meshd:<if>` (`-w 5`). The original `src_valid_mark` is in the state file
    and put back like `ip_forward`. This is needed whenever an exit route or
    the blackhole is in (the blackhole needs it even with a loose filter, since
    a blackhole is no route for the check). If neither tool can install the
    rules, meshd refuses the exit when the effective `rp_filter` (the larger
    of `all` and the uplink's) is 1, with a log line and `exit: NOT ACTIVE
    (refused: ...)`, and installs nothing; with `exit_strict` it refuses to
    start; with a loose filter it goes on with a warning. The rules are
    checked at every refresh. Known limit: the restore only helps flows meshd
    has sent on; a first unsolicited packet from a peer it never contacted is
    dropped by a strict filter until meshd has sent to that peer.
    An earlier design kept a "sink" default route into the tunnel in the
    table's place of the blackhole to make the reverse-path check succeed; with
    the connmark rules it is not needed and is not used. The blackhole alone,
    with the connmark rules in place and `rp_filter` at 1 and at 2, keeps the
    lighthouse session up in the end-to-end test.

    **The same for IPv6, where only a firewall checks.** The kernel has no
    reverse-path filter for IPv6, but firewalls do (firewalld's
    `IPv6_rpfilter`, on by default: `fib saddr . mark . iif oif missing drop`,
    ahead of connection tracking in some versions). With IPv6 refused, that
    lookup for a reply to meshd's sockets ends at the refusal unless the reply
    already carries the mark. So while the refusal is in, an nft table
    `ip6 meshd-mark-<if>` (prerouting, priority -310) gives a packet for a
    socket with meshd's mark that mark (`socket mark <fwmark> meta mark set
    <fwmark>`); without `nft`, `ip6tables -t raw` rules tagged `meshd:<if>`
    with `-m socket --nowildcard --restore-skmark`, which do the same for
    whatever socket the packet is for. No conntrack entry and no port is
    involved, so it serves the UDP socket, the TCP fallback and the name
    lookup alike. It goes with the refusal, is put back at a refresh, and a
    leftover is removed by the next start. If it cannot be installed (no
    socket match in the kernel), meshd warns and goes on.
  - **macOS: interface binding.** The UDP socket is bound to the default
    interface's index (`IP_BOUND_IF`, via `socket2`), re-bound when the default
    interface changes (the 30 s refresh) and immediately after a
    `ENETUNREACH`/`EHOSTUNREACH` send error. The IPv6
    sockets are bound to the interface of IPv6's own default route
    (`IPV6_BOUND_IF`): the one IPv4 uses if that one has IPv6, else the first
    that is no tunnel, else IPv4's. A bound socket sends past the reject route
    of the IPv6 refusal. Subnet routes and the exit halves
    `0.0.0.0/1`, `128.0.0.0/1` are `route -n add` (never `change`, so a route
    that another interface holds is skipped with a warning, and for a half of
    the exit route the exit is refused), and recorded in the state file.
    Apple's `route` exits 0 when the kernel refuses a change, and a delete
    takes whatever has that destination, whichever interface it names (both
    seen on a macos-latest runner). So meshd reads every change back from
    `netstat -rn -f inet` and deletes only what that shows on its own
    interface. `netstat` too exits 0 when it fails, so an answer without its
    `Internet:` section counts as none, and a route of meshd's that it leaves
    out is only forgotten once `route -n get` agrees. Halves that cannot be
    removed are said in `meshd status`. If the table cannot be read nothing is
    added; a working exit
    stays for one failed reading (and one probe error other than
    unreachable), is read again after a second, and comes out after two.
    Stale routes from a dead
    run are deleted if they still leave through the dead run's interface, and
    only if the interface still has the address the dead run recorded (a
    reused `utun` name that now belongs to another VPN is not touched). The exit
    halves are installed only while the socket *is* bound to an interface (bind
    first, then routes): without a default interface the exit is deferred
    (`exit: waiting for network`, retried at every refresh), and when the bound
    interface is lost the halves are removed until the socket is bound again.
    `exit_strict` is refused on macOS.
  - **macOS: the scoped default.** Binding is not enough. With only the
    unscoped default route, a socket bound to `en0` cannot send at all once
    `0/1` and `128/1` are in: `connect` and `sendto` fail with `ENETUNREACH`,
    for UDP and TCP (seen on a macos-latest runner and on real hardware). So
    before the halves meshd adds `route add -ifscope <if> -proto1 -net default
    <gateway>` (`-interface <if>` for a link without a next hop, PPP or another
    `utun`), removes it once both halves are confirmed gone, and checks with a
    UDP `connect` on a bound socket that sending works, taking the halves out
    again if not (fail open, `exit: NOT ACTIVE (refused: ...)`). A scoped
    default that is there already is used and never removed; if the network
    has a gateway and that route has another one or none, the exit is refused
    (with none every address would look like a neighbour, which the probe
    cannot see). meshd's own carries the flag `1` (`-proto1`), and only a
    route with that flag, on the recorded interface, via the recorded next
    hop, is deleted: when macOS wants the scoped default itself it replaces an
    existing one with its own, which has the same gateway and no flag. One
    that could not be removed stays in the state file for the next try or
    start. Only an exit needs this: a subnet route that covers a destination
    leaves a bound socket working, unless it also contains `0.0.0.0` (a `/2`
    to `/8` at `0.0.0.0`), because macOS looks the default route up by that
    address (from Apple's `xnu` source); meshd does not install those on
    macOS. Nor is a subnet route `128.0.0.0/1`,
    which is one half of the exit route. The default route is read from `netstat -rn -f inet`, the line
    without the `I` flag, because with a scoped default present `route -n get
    default` answers with the scoped one whatever has become of the real one.
  - A peer's route that contains the lighthouse's resolved address or the
    default gateway (it would cut the node off the mesh) is refused: not
    installed, logged once and listed in `meshd status` (`skipped route`).
  - subnet routes: a peer advertising a default route (prefix 0) is refused:
    that is what exit nodes are for.
  - every 250 ms `meshd up` re-reads the interface addresses and, when they
    changed, calls `NodeHandle::set_local` and refreshes at once. A refresh
    (otherwise every `refresh_secs`: 30; shorter in tests) reads the default
    gateway, re-asserts the rules and routes, and re-checks forwarding.
    `Hooks::on_endpoints_changed` remains in the interface but installs nothing.
- Interface enumeration is `getifaddrs`: IPv4 addresses and subnets of up,
  non-loopback interfaces other than the mesh interface, sorted so snapshots
  compare equal. A `/0` or non-contiguous netmask yields an address but no
  subnet.
- Forwarding, for a node whose certificate grants routes or exit unless
  `forward = false`: IPv4 forwarding is enabled (Linux `/proc/sys/net/ipv4/
  ip_forward`, macOS `sysctl net.inet.ip.forwarding`), mesh-network traffic
  leaving any other interface is masqueraded, and forwarding is filtered (the
  firewall bullet below).
  - Linux: table `ip meshd-<if>` loaded with `nft -f -` (`add table`, `delete
    table`, then the table, in one script, so installing it again is
    idempotent): a postrouting `nat` chain
    (`ip saddr <mesh net> oifname != "<mesh if>" masquerade`) and a `forward`
    chain: `iifname "<mesh if>" accept`, `oifname "<mesh if>" ct state
    established,related accept`, `oifname "<mesh if>" counter drop`; removed
    with `nft delete table ip meshd-<if>`. Where meshd switched forwarding on,
    the `forward` chain also closes the network cards off (no guest, no tunnel,
    no bridge port; a VLAN, a bond, a bridge with a card in it, in a container
    every `veth`): after `ct state established,related accept` and `ct status
    dnat accept`, one `iifname "<card>" oifname != "<card>" counter drop` a
    card, and before it a rule that notes the pair of interfaces in a set, for
    `meshd status`. The question is where a packet comes *in*, so what appears
    behind the cards later (a container bridge, a VPN's tunnel) needs no rule,
    and gets out. A card that appears later is named at the next refresh. If
    `nft` is missing or fails, `iptables`
    rules tagged `--comment meshd:<if>` are used: the same three rules *inserted* at
    the top of FORWARD (`-I FORWARD 1..3`, so a distribution's or Docker's
    earlier accept cannot pre-empt the drop), plus a MASQUERADE rule in `nat`
    POSTROUTING; all with `-w 5`; found by tag, in every table meshd uses
    (filter, nat, mangle), and deleted on shutdown. At every refresh the
    table (a listing that is checked against the expected rules) or the
    iptables rules (`-C`) or the pf anchor are checked and installed again if
    they are not intact.
  - macOS: pf anchor `com.apple/meshd` (which the stock `pf.conf` already
    evaluates with `nat-anchor`/`anchor "com.apple/*"`), loaded with `pfctl -a
    com.apple/meshd -f -`: first the translation rule `nat on <egress if> from
    <mesh net> to any -> (<egress if>)`, then `pass in quick on <utun> inet from
    <mesh net> to any keep state` (stateful, so replies are allowed back) and
    `block drop in quick on ! <utun> inet from any to <mesh net>` (where this
    Mac has an address inside the mesh range on another interface, the block is
    to a table of the range without it, loaded again when it changes: the Mac
    is not cut off from that network); then `pfctl
    -E`, whose token is kept and released with `pfctl -X <token>` on shutdown,
    after the anchor is flushed. The egress interface is the default route's. A
    subnet router has a `nat` rule more for every other interface that one of
    its advertised networks lies behind (`route -n get`): hosts there know no
    route to the mesh. When these interfaces change (Wi-Fi to Ethernet) the
    rules are reloaded at the next refresh.
  - Other firewalls: a forward hook with a drop policy outside meshd's own
    rules (an nft base chain with `hook forward`, `policy drop`, or `iptables
    -P FORWARD DROP`) wins over meshd's accept. meshd looks for it at the start
    of a forwarding node and at every refresh, warns (log and `meshd status`)
    and points to INSTALL.md. It never modifies another table or chain.
- Connections opened before the exit (macOS): the exit route takes new
  connections only. One that is open keeps its source address and is routed by
  it, through the scoped default, past the tunnel. Routes cannot say "what was
  open before"; `pf` can, as it knows which connections it saw begin. While the
  exit route is in, `src/platform/exitpf.rs` holds an anchor of its own,
  `com.apple/meshd-exit` (the forwarding's `com.apple/meshd` is not touched),
  with rules on every network card (up, not a loopback or tunnel interface,
  with an address that is not link-local):
  - `block return-rst out` for TCP, then, as the last match wins, `pass out ...
    flags S/SA keep state` (what begins here from now on) and `flags SA/SA keep
    state` (the answer to what begins outside: a state only where the other
    rules let the SYN in, so nothing here lets anything in). An old connection's
    next packet has no state and is answered with a reset. Then, to the local
    networks (private ranges, link-local, the cards' on-link prefixes of /8 or
    /32 and longer) and to the lighthouse's addresses in use or next to be tried
    (16 at most): `no state` for what is on its way and `flags S/SA keep state`
    for what begins, so its answer gets back in under a firewall that wants a
    state.
  - for 90 s, `block return out` for UDP to port 443, but to the local
    networks and from meshd's own UDP ports, and `block drop in` for what comes
    from port 443 beyond the local networks to other ports: a server that goes
    on sending would make a state under somebody else's `pass in`. QUIC cannot
    be told old from new by a filter rule; a session that hears nothing for its
    idle time ends. Tried with real QUIC (aioquic, idle 30 s and 60 s): none
    carried data again, a new one went into the tunnel, and a WireGuard-like
    exchange on the port went on after the block.
  - on the `utun`, the same blocks for the cards' addresses: with forwarding on,
    macOS moves old connections into the tunnel, with the card's address. Only
    for what is not bound for the local networks or the mesh (the mesh's
    networks are in the same table): a computer of the mesh, or of a network
    behind one, that reaches this Mac by a card's address is answered through
    the tunnel from that address.

  The cards are those that are up with an address, and the interface of the
  default route whatever its name (`ppp0`). No rule has `quick`, so another
  firewall's rules after `anchor "com.apple/*"` still decide. Before the anchor
  they would be overruled: every `block` without `quick` that can match outgoing
  TCP or UDP and is read before meshd's (main ruleset, earlier anchors), and every
  `pass` without `quick` there that names a way (`route-to`, `reply-to`,
  `dup-to`, `rtable`), keeps
  meshd's rules out, and the status names it. That, and that the main ruleset
  still looks into `com.apple/*`, is checked at every refresh.

  Programs using Network.framework or URLSession send on a user-space path that
  `pf` does not see. Loading an anchor that is not Apple's takes that path away
  from new connections. On macOS 26.7.3 the open ones fail within a quarter of
  a second (TCP and QUIC; on a runner's virtual card and on `feth` with
  `nxattach`). On macOS 15.8.3 they failed on `feth` but not on the runner's
  card, over more than ten runs; tried there in vain: the default and the scoped
  route out and in, reject routes tied to the card, the card down and up, another
  MTU (taking the card's address away and back did it once out of two). So before
  Darwin 25, or where the version cannot be told, status and log do not say they
  were ended. An anchor is also made by a flush of one that is not there, with
  the same effect: a start flushes meshd's two anchors only if they are listed.

  The order is routes, then rules, then `pfctl -k` for each card address each
  time the exit comes on, as states bypass rules. Going out: anchor, then the
  `pfctl -E` token (its own), then the routes; also before an unreadable routing
  table takes the exit route out. Both are recorded in the state file; every
  start and `remove-device` flush the anchor by its name, if it is there. The rules follow
  cards, addresses and the lighthouse within about a second. A load or a `-k`
  that fails does not hold the exit back: status and log say it, and it is tried
  again at the next refresh.
- What reaches this computer from outside the mesh (Linux, every node): table
  `inet meshd-in-<if>`, `prerouting` at priority -300, or chains of that name
  in `raw`. It drops what is for the mesh address or claims to come from the
  mesh network; the order, with the exceptions for guests and for a local
  network that lies inside the mesh network, is written once, at the top of
  `src/platform/guard.rs`. It is in before the address is put on the interface
  and goes after the address is gone, and it follows interfaces, addresses and
  routes as they change (a new address within a quarter of a second). The other
  rules need no exception of that kind: only public routes can go round an exit
  node.
- **Crash recovery and the state file.** `<runtime_dir>/state` (TOML) records
  what a run has changed: the original forwarding and `src_valid_mark` values
  (only if meshd changed them), the nft tables, iptables rules and pf anchor
  and token, the policy-routing table and mark, the macOS routes (with the
  interface and its address) and scoped default (its interface and next hop),
  and the interface. It is written *before*
  each change and removed by a clean shutdown (last, so that a failed cleanup
  leaves it for the next start). At start, meshd first undoes what a dead run's
  state file lists: restores forwarding to the recorded value if it is still
  1 (and switches forwarding on again for the Linux interfaces that had it by
  a setting of their own, which the write takes away), releases the pf token and flushes the anchor, removes the nft table and
  tagged iptables rules, and removes the stale rules and table (or the macOS
  routes). Every value read back is validated (a table id may not be 0, 253,
  254 or 255; marks are non-zero; interface names follow the config rule;
  sysctl values are 0 or 1), because meshd acts on it as root. A file that
  cannot be parsed or holds such a value is never overwritten or trusted: it is
  moved to `state.corrupt`, and meshd removes what it can recognise as its own
  (nft tables and tagged iptables rules by the interface name, policy rules by
  table and mark) and logs that the sysctl values cannot be put back. The
  runtime directory is created `0700` if missing, and meshd refuses to start if
  it, or the state file in it, is not owned by root or is writable by group or
  others. `<runtime_dir>/lock` is an exclusive `flock` held for the life of the
  process (released by the kernel on `kill -9`), so a second `meshd up` for the
  same directory is refused: two runs would delete each other's rules.
  `<runtime_dir>/status` is removed at start and at stop, and carries the pid
  and start time, so a reader can tell a live status from an old one.
- Startup and shutdown order. `meshd up` (root only) installs the signal
  handlers first, takes the instance lock, undoes a dead run's leftovers (and
  refuses to start if a foreign rule has one of its priorities; with a
  remembered lighthouse address the name is looked up first, so that a killed
  run's rules are not gone while a slow resolver is waited for), creates the
  TUN, configures the address, binds the UDP socket, resolves the lighthouse
  name (5 s at most; the last known address is used otherwise), installs the
  routing rules, starts forwarding, then the engine. Every step registers its undo in a LIFO
  `Teardown` that runs on normal exit, on an error half-way through startup and
  on a panic; the state file's removal is registered first, so it runs last. On
  the first SIGINT/SIGTERM the engine is stopped first (its hook thread is
  drained, so no route is installed afterwards), then forwarding and NAT and the
  routing rules are undone, then the interface goes away. A *second* signal
  makes meshd run a short best-effort emergency cleanup (3 s budget, which
  covers a hung `ip` or `nft`) and exit at once with status 128+signal, leaving
  the state file for the next start. A fatal device error (the interface was
  deleted, the descriptor went bad) ends the daemon promptly with a non-zero
  status after the same cleanup, so a service manager restarts it; transient
  read/write errors are logged at most once every few seconds. `meshd
  lighthouse run` stops its threads the same way. A `SIGKILL`, OOM kill or power
  loss skips all this: the Linux interface (and the routes through it) vanish
  with the process; everything else is removed by the next start from the state
  file (see above), except that `net.ipv4.ip_forward`, the nft/iptables rules,
  the pf rules and the `exit_strict` blackhole rule stay until then. The forced
  exit of a second signal takes no lock that the first cleanup could be
  holding, and removes the routes before the forwarding rules.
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

## Without /dev/net/tun

An LXC (or Docker) container often has no `/dev/net/tun`, and only its host can
add it. Such a container usually may create a veth pair in its own network
namespace, because that needs nothing but `CAP_NET_ADMIN` there. meshd then
builds the mesh interface from one (Linux only):

```
  applications, routes, NAT         meshd
          |                           |
        mesh0  <==== veth pair ====> mesh0p  <-- AF_PACKET socket
  (mesh address, MTU 1300)        (no address)
```

`mesh0` is configured like the TUN (address, MTU, routes, firewall rules by
name), so routing, subnet routers, exit nodes and `exit_strict` are the same
code. What the system sends into `mesh0` is read from a packet socket on
`mesh0p`; what meshd sends on that socket, addressed to `mesh0`'s hardware
address, arrives on `mesh0`. The engine sees the `Device` trait and nothing
else.

**Selection** (`device` in `config.toml`): `auto` (default) opens the TUN and
uses a veth pair only if the TUN is unavailable for good: the node is missing
(`ENOENT`), there is no driver (`ENODEV`, `ENXIO`) or no permission (`EPERM`,
`EACCES`). A name that is taken (`EBUSY`, `EINVAL`) or a passing lack of
resources is reported as before and never changes the backend. `tun` and `veth`
force one. The choice is logged once and shown by `meshd status`.

**The kernel must ignore `mesh0p`.** Its IP stack sees those frames too:

- ARP is off on both ends, so a unicast packet sent into `mesh0` is addressed
  to `mesh0`'s own hardware address. At `mesh0p` that is another host's frame
  (`PACKET_OTHERHOST`), which IPv4 drops before netfilter and routing, also
  with `ip_forward = 1`.
- Broadcast and multicast frames are processed up to the route lookup, which
  refuses them: their source is one of this machine's own addresses
  (martian). A `prerouting` rule or a capture on `mesh0p` can see them.
- IPv6 is disabled on both ends and the socket takes IPv4 only, so no ARP,
  neighbour discovery or link-local traffic enters the mesh.

**Complete packets only.** A veth interface claims checksum and segmentation
offload, and a packet socket then sees half-finished packets (TCP does not even
connect). meshd turns off tx checksumming, scatter-gather, TSO, GSO and GRO with
the ethtool ioctls (no `ethtool` program needed) and refuses to start if they
stay on. As a safety net it reads `PACKET_AUXDATA`: a TCP or UDP checksum still
marked unfinished is computed, anything else unfinished is dropped and counted,
and a frame too long for the engine is dropped and counted, never truncated.

**Queueing.** The socket buffer is capped by `net.core.rmem_max` unless meshd
has `CAP_NET_ADMIN` on the host, so meshd empties it into a queue of 500
packets (a TUN's) before it works on each one. What the kernel still drops is
counted in `meshd status`.

**Ownership and cleanup.** A veth pair outlives a killed process. Its two
hardware addresses are derived from the runtime directory and the interface
name and are set by the command that creates it, so it is recognisably ours
from the first instant; a pair with those addresses is removed at a normal
stop, a startup error, a panic, and by the next start after `kill -9`. An
interface called `mesh0` or `mesh0p` that does not carry them is never touched:
`meshd up` fails and says so. The name is also written to the state file before
the pair is made, so that the next start finds it after `interface` changed.
`meshd probe-device` (used by the installer and `join`) creates a pair under a
random name and removes it; it holds back SIGINT and SIGTERM meanwhile, and the
next probe removes what a killed one left (its hardware addresses say it was a
probe's, and an abstract socket whether that probe still runs). `--uninstall`
removes a leftover pair too (`meshd remove-device`).

**When neither works**, `meshd up` exits with status 78 and says what to change
for the kind of container it is in; the service file has
`RestartPreventExitStatus=78`.

**Limits and differences from a TUN.**

- After a `kill -9` the pair and the routes into it stay until the next start,
  so an exit client's traffic is dropped meanwhile instead of going out
  directly (the service restarts meshd after 5 s).
- Every packet costs one more copy and the offloads are off.
- It needs `CAP_NET_ADMIN` and `CAP_NET_RAW` in the node's network namespace,
  iproute2's `ip`, and writable `/proc/sys/net` for a router or exit client (as
  the TUN does).
- Renaming `mesh0` while meshd runs counts as deleting it.
- A packet above 1300 bytes from a peer whose MTU was raised by hand is dropped
  (`device write failed: Message too long`); a TUN takes it.
- A process with `CAP_NET_RAW` in the same namespace can send packets on
  `mesh0p`; it could as well read the node key.
- The handling of broadcast and multicast relies on the default
  `accept_local = 0` and on no multicast routing daemon on the node; other
  settings have not been tried.

## Lighthouse service

The lighthouse daemon runs as root but cannot read the CA key, and cannot
rewrite what the administrator's tools trust. The unit
`packaging/meshd-lighthouse.service` sets `InaccessiblePaths=-/var/lib/meshd/
ca.key` (the file is overmounted with an inaccessible node for this service
only), `ProtectSystem=strict` with
`ReadWritePaths=/var/lib/meshd/pending /var/lib/meshd/ca.lock
/var/lib/meshd/secrets` (the rest of the state directory is read-only to it),
`CapabilityBoundingSet=CAP_NET_BIND_SERVICE` (for the default UDP port 443;
the wizard empties it when no port is below 1024), `NoNewPrivileges=yes`, `PrivateTmp=yes` and
`ProtectHome=yes`. The daemon reads `ca.pub`, `lighthouse.key`,
`lighthouse.cert`, `mesh.toml`, `crl`, and `secrets/mesh.secrets` (the mesh secret
is not the CA key, and is readable like the other root-owned state), and
writes only: `pending/` (enrollment requests, and the temporary files it
renames into place there, and `pending/.lighthouse.lock`, the "a daemon is
running" lock `rotate-secret` looks at), `ca.lock` (the lock it shares with the
tools) and `secrets/` (it erases the previous secret from the file when a
rotation's grace ends; a directory, not the file, because a rename cannot
replace a bind-mounted file). It never writes `crl`, `crl.version`, `revoked/`,
`issued/`, `ca.pub` or `mesh.toml`: a compromised daemon cannot plant a
revocation list, an address, or a CA key for the tools to sign and print
(the tools also check `ca.pub` against `ca.key` and the revocation list against
`crl.version`; see "Secret rotation"). All are owned by root, so the owner
permission bits suffice without `CAP_DAC_OVERRIDE`. `ca::write_pending` opens
neither `ca.key` nor anything outside those files; the integration tests cover
a `ca.key` that is missing and one that cannot be opened by anyone (root
included), with `ca.lock` present and absent, and `tests/e2e/lighthouse-confined.sh`
runs the daemon under an emulation of exactly these mounts and capabilities
(`unshare -m`, read-only bind of the state directory, writable binds of the
three paths, a mode-0 file over `ca.key`, `setpriv` with an empty bounding set)
and checks that enrollment, a rotation picked up by the running daemon, a node's
online `rekey`, and the expiry scrub all work, and that writes to the
other files fail.

**Layout and migration.** The secrets live in `secrets/` because the unit can
grant a directory and not a file. An older meshd kept them in `mesh.secrets`
(the unreleased 0.3 development layout) or `mesh.secret` (0.2, epoch 1) at the
top level. The daemon reads only the new place and refuses to start with a hint
if only an old one exists; `meshd lighthouse migrate` (the unit runs it, unconfined,
as `ExecStartPre=+`) and every command-line tool that needs the secret move it
(the highest epoch wins; an unreadable file is an error, not skipped). A node
directory is migrated by `up`, `join` and `rekey` the same way, under the node lock.

**Single daemon.** The daemon takes an exclusive lock on
`pending/.lighthouse.lock` for as long as it runs, so a second daemon on the
same directory (two writers of the secrets file) does not start.

`meshd approve` and `revoke`, which need the key, are run by hand outside the
service, and `meshd lighthouse renew` by `meshd-renew.service` (no network,
no capabilities, only the state directory writable). There is no separate `meshd` user and no group-ownership scheme:
the key is hidden from the daemon by systemd instead of by file modes, so a
daemon that merely misbehaves cannot read it. The daemon still runs as root,
and the limits are not a wall against an intruder who runs code in it
(docs/SECURITY.md): the service also hides `/run`, where the sockets are that
start programs as root (systemd, the system bus, container daemons), and other
processes, and allows no debugging calls, which makes the way out longer but
does not close it. One such way is narrowed to a moment: the
daily renewal reads `ca.key` and has fewer rights than the daemon, so every
command that may read the key first marks itself as not to be looked into
(`PR_SET_DUMPABLE` 0, which also keeps the key out of core dumps). Its
`/proc/PID/root` then takes `CAP_SYS_PTRACE`; only what was opened between the
start of the program and that call stays open.

## Commands and files

```
meshd lighthouse init|run      meshd pending|approve|deny|revoke|list   (VPS)
meshd join | up | status                                                 (nodes)
meshd lighthouse join-string                       (print the join string again)
meshd lighthouse tcp [PORT|off]                    (show or change the TCP fallback)
meshd lighthouse renew [--dry-run]                 (run daily by meshd-renew.timer)
meshd lighthouse backup|restore FILE               (the state directory, encrypted)
meshd lighthouse endpoint HOST:PORT                (the address in join strings)
meshd lighthouse-address HOST:PORT                 (node: the lighthouse moved)
meshd lighthouse-tcp [PORT]                        (node: the TCP port to try)
```

- VPS state dir (default `/var/lib/meshd`): `ca.key` (0600), `ca.pub`,
  `lighthouse.key` (0600), `lighthouse.cert`, `secrets/mesh.secrets` (0600, in
  a 0700 directory), `mesh.toml`, `pending/`, `issued/`,
  `revoked/`, `expired/`, `superseded/`, `crl`, `crl.version`, `ca.lock`,
  `renew.ran`, after a restore `restored.floor`. Loading `ca.key`,
  `lighthouse.key` or `secrets/mesh.secrets` fails if the file has any group or
  other permission bit set.
- Node dir (default `/etc/meshd`): `node.key` (0600), `secrets/mesh.secrets`
  (0600), `node.cert`, `config.toml`, `crl`, `node.lock`. `mesh.secrets` is a small TOML file
  (`epoch`, `current`, and during a grace period `previous` and
  `previous_not_after`; secrets in base64), written atomically and loaded under
  the same no-group-or-other-bits rule as the keys. The older places (`mesh.secrets` at the top level, and the bare `mesh.secret`
  of meshd 0.2: one base64 line, read as epoch 1) are read by the tools and
  moved into `secrets/`.
  `node.key` is the base64 X25519 private key on one line, like the lighthouse
  keys; loading it fails if group or others have any access. `join` creates
  the directory with mode 0700 and the key first, with `write_new`, so an
  existing key is reused (re-join and renewal keep the key) and never
  overwritten.
- `config.toml`: `lighthouse` (`host:port`, resolved before any route is
  installed and again on every handshake attempt, on a thread of its own so a
  slow resolver delays neither timers nor shutdown; the last resolved address is
  kept in `lighthouse.addr` in the node directory, written atomically with mode
  0644 and only used while the setting is unchanged. When the name cannot be
  resolved, handshakes go on with that address and the resolver keeps trying in
  the background, so a node whose resolver is only reachable through its exit
  node still finds the lighthouse), `ca_pubkey` (base64), `listen_port` (default 0: the port of the last run if it is free, else any),
  `relay_only` (false), `accept_routes` (true), `exit_node` (none), `forward`
  (unset: on iff the certificate grants routes or exit), `runtime_dir`
  (`/var/run/meshd`), `interface` (`mesh0`; Linux only), `route_table`
  (51900), `fwmark` (51900), `pad_data` (unset, which follows the lighthouse's
  default and then means off; `0`, a number from 2 to 1472, or `"mtu"`; see
  "Padding and overhead"), `rule_priority` (31900, 3 to 32763; the rules use
  P-1 to P+2) (Linux only), `refresh_secs` (30), `exit_strict` (false), `hosts` (true).
  Unknown keys are an error. A re-join replaces
  `lighthouse` and `ca_pubkey` and keeps everything else.
- `meshd status` prints the status file `<runtime_dir>/status`, which the
  daemon rewrites atomically every 5 s: own name and address, lighthouse
  state, the exit node, and per peer its name, address, `direct`, `relayed`
  or `idle`, endpoint, time since last heard and the routes in use, then the
  `pad_data` in effect and where it comes from (`config`, `lighthouse` or
  `off`) and packet counters. It warns if the file is more than 30 s old.
- `meshd lighthouse init --pad-data N|mtu` writes the mesh-wide `pad_data` into
  `mesh.toml` (`0`, 2 to 1472 or `mtu`; invalid values create nothing).
- Output to a closed pipe (`meshd approve x | head -1`) is not an error: the
  command has done its work, further output is discarded, and the exit status
  is what the work gave. (Rust ignores SIGPIPE, so a plain `println!` would
  panic on `EPIPE`; the CLI and `meshd up`/`lighthouse run` write through
  `src/out.rs`. The daemons' logging inside the library still uses `eprintln!`.)
- `meshd lighthouse run [--dir D] [--listen 0.0.0.0:443] [--pad-data N|mtu]`
  runs the daemon; `--pad-data` overrides `pad_data` of `mesh.toml` and
  prints what is in effect at start;
  it reads `ca.pub`, `lighthouse.key`, `lighthouse.cert`, `secrets/mesh.secrets` and `crl` and writes
  `pending/`, `ca.lock` and `secrets/`, never `ca.key`. It stops cleanly on SIGINT/SIGTERM.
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
- Secret rotation (`src/secrets.rs`, the key ring in `src/obfs.rs`,
  `tests/rotation.rs`, the rotation tests of `tests/cli.rs`, and the engine
  test of SECRET handling): the secret set (rotate, adopt, expire, rekey, the
  file format and a bare legacy file, strict epoch rules); the key ring (current
  then previous, never more than two MAC checks for a datagram, expiry on the
  receiver's clock, erasure, replay cache and `ts` rules identical under either
  key, replies under the request's key); the SECRET codec; and over loopback
  UDP: nodes switch without a restart, traffic across a rotation, a node
  enrolled after a rotation reaching one that has the old secret only, silence
  towards the old secret after the grace and at `--grace 0`, a node that missed
  the window rekeyed by hand, `rekey` refusing another mesh, revoke plus rotate
  (the revoked node and an expired certificate are never sent the secret), a
  peer's SECRET ignored. The e2e script has a phase for each of these
  (rotation under a running ping, a capture showing no reply to the revoked
  node, rekey).
- Obfuscation (`src/obfs.rs`, `tests/obfs.rs`): round trip for every packet
  type and padding policy; every flipped bit of a datagram is refused, as is a
  wrong or one-bit-different secret; empty, truncated, oversized and
  random-length input is refused without panicking; the `ts` window for HS1
  and enrollment requests only (including the wrap of the 32-bit counter);
  padding bounds, `pad_data` bucketing and constant size at every boundary
  (`src/pad.rs`), relayed padding that is removed byte for byte and malformed
  padding that is refused, and the worst-case datagram sizes in every mode,
  direct and relayed, for every pair of node and lighthouse settings. In
  integration: a raw client without the secret, and one with another secret,
  sends garbage, un-wrapped version-1 HS1 and enrollment packets and a replayed
  capture whose `ts` is old, to a lighthouse and to a node, and gets *zero*
  bytes back while no half-open, limiter, handshake or enrollment counter
  moves; an untagged flood from 150 source addresses leaves the limiter and
  half-open tables empty; a node with the wrong secret never connects and the
  lighthouse counts what it drops; a fresh HS1 is answered once and its 399
  copies from other sockets are not (and create nothing); a real node's HS1
  and a real `join` request, recorded by a UDP tap that never holds the
  secret, replayed from a new socket and from 60 source addresses, get zero
  bytes back and move no half-open, limiter or pending state (a denied
  enrollment stays denied), while meshd's own retransmissions still work; a node with `pad_data = 256` sends only multiples of
  256; and statistics over 2000+ datagrams of real handshakes and data (every
  one of the first 32 byte positions has at least 200 distinct values and a
  chi-square under 400, no constant byte at any offset, 150+ distinct
  handshake lengths). Engine tests cover the PING nonce (wrong, stale, missing
  or wrongly addressed PONGs do not make a peer direct; each candidate gets a
  PING with its own nonce and only that address can echo it; per-peer memory
  is bounded), the replay cache (fake clock: expiry, capacity, no early
  eviction), the clock-skew log and the "no reply" hint, and the timer
  jitter. An integration test plays the hostile member that lists an address
  it does not control and answers the PINGs from it.
- Padding (`tests/lengths.rs`, `tests/lighthouse.rs`, `tests/cli.rs`), with a
  UDP tap in front of the lighthouse that never holds the secret: with the
  lighthouse at `pad_data = 256` and nodes at default (so the mesh-wide default
  applies), every datagram of the relayed session on both legs, node to
  lighthouse and lighthouse to node, is a multiple of 256, and one that cannot
  be (too big for the last multiple) is 1472, never more; with `"mtu"` each
  leg has exactly one length (1404) in each direction; the default reaches a
  node with no setting of its own, a node's own `pad_data = 0` overrides it
  (its datagrams to the lighthouse are then unbucketed while the lighthouse's
  stay bucketed), a node pads what it sends straight to a peer; with padding
  off, relayed keepalives on the lighthouse-to-destination leg have no length
  above the 5% limit (the same test fails at 40% for 112 bytes if the
  lighthouse does not repeat the sender's padding); payloads arrive byte for
  byte in seven mixes of sender, receiver and lighthouse settings, at packet
  sizes from 24 to the 1368 maximum. The lighthouse tests cover `mesh.toml`
  against the flag, a `mesh.toml` that is not a setting (the lighthouse does not
  start), and malformed RELAY padding (dropped, session intact, the good one
  relayed with its padding). The CLI tests cover `--pad-data` validation, and
  that output into a pipe whose reader has gone (`meshd approve x | head -1`)
  does its work, exits 0 and does not panic.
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
  enrolled through the real CLI; checks direct and relay-only paths (and the
  relayed fallback behind a NAT that randomises ports; and, with the lighthouse
  restarted with `--pad-data 256` and the nodes taking the mesh-wide default,
  relay-only pings of six sizes and 3 MB TCP transfers in both directions
  through the relay, whose capture at the lighthouse holds only multiples of
  256 to and from it), the subnet route in
  meshd's own table, the exit node with its policy rules (the web target sees the
  exit node's address; peers and the exit node itself stay direct; the main table
  is untouched), the forwarding firewall (hosts on C's WAN and LAN cannot reach
  a service on A's mesh address, A still reaches both), uplink flaps and rules
  deleted behind meshd's back, exit unavailable, fail-open and `exit_strict`,
  the iptables fallback, kill -9 of an exit client and of a router (the next
  start restores `ip_forward`, `src_valid_mark`, rules and table), a second
  `meshd up`, a deleted interface, a second SIGTERM against a hung `ip`,
  another firewall's drop policy, revocation, and that shutdown leaves no
  interface, route, rule, firewall rule or sysctl change. A `tcpdump` on the
  lighthouse's side records its port from before enrollment: the script asserts
  at least 200 datagrams, no fixed byte at payload offsets 0..15, no length above 5% of the datagrams (phases 1 to 5b), and that a
  scan of the port with readable and random payloads gets no reply packet
  (`tests/e2e/pcap_check.py`). It also runs the exit
  client with `rp_filter` at 2 and at 1 (the lighthouse session survives 40 s,
  the filter drops nothing), refuses the exit without a way to mark, deletes and
  flushes the firewall (nft and iptables) and the connmark rules and waits for
  them to come back, puts foreign `ip rule`s next to and on meshd's priorities,
  runs a second enrolled instance beside the first, uses a lighthouse *name*
  with a resolver on the WAN (with `exit_strict`, with a dead resolver, and
  after both the lighthouse and the exit node were lost), and starts from a
  corrupt state file, a state file with a table id of 254 and unsafe runtime
  directory permissions. Every "connected" check requires a status
  written by the process it started.
- macOS, connections open before an exit node, `tests/e2e/macos-oldconn.sh`
  (root, CI): the real `meshd up` and a played exit node, the connections on
  played cards (`feth`), the only ones the rules go on there
  (`MESHD_TEST_PF_CARDS`, read by a debug build alone; the other macOS scripts
  name none, so that the runner's own card is never ruled). Also there:
  a 20 MB transfer to a connection from outside with window scale 7, blocks of
  the owner's before the anchor, a kill followed by a start, a replaced main
  ruleset, a card that computes checksums, and a Network.framework connection
  on a card with the user-space path.
- macOS end-to-end, `tests/e2e/macos-smoke.sh` (root, run on the macOS CI
  runner): a real utun with the mesh address, routes, forwarding, the pf main
  ruleset evaluating `com.apple/*` and the anchor's NAT and filter rules, a
  lighthouse on the primary interface address (which proves `IP_BOUND_IF`), a
  node whose `--exit-node` names a node that does not exist (healthy, `exit: NOT
  ACTIVE`, routes untouched), a second `meshd up` refused, a kill -9 followed by
  a restart that restores from the state file, and a clean SIGTERM after which
  everything is as before. A DNS query with a mesh source address, sent in
  through a `utun` of the test's own (`macos_nat.py`), comes back through the
  pf NAT. Then an exit node, a second `meshd up` on the same machine: meshd installs
  the halves and the scoped default, ordinary traffic goes into the `utun`,
  meshd's own UDP datagrams leave the uplink and its TCP connection to a server
  off the runner is answered; where a connection opened before the exit and one
  bound to the uplink's address go, with forwarding on and off; an exit route
  that another interface holds is refused and left there; a scoped default
  added by hand is used and kept;
  the gateway and the default interface change (a `feth` pair); kill -9 and the
  next start. A watchdog takes the routes out if the script gets stuck.
  `cargo check` for both `aarch64-apple-darwin` and `x86_64-apple-darwin` runs
  in CI.
- macOS round trips, `tests/e2e/macos-peers.sh`, `macos-renew.sh` and
  `macos-launchd.sh` (root, a CI job of their own with the smoke test). The
  real `meshd up` and a real lighthouse run on the runner; the other computers
  are `tests/macos/player.rs`, the engine with a virtual device, one process
  each, enrolled with `meshd join`. It answers ping, DNS and TCP from user
  space, whatever address the packet is for, and sends its own probes. So one
  program is a peer, a host behind a subnet router and everything behind an
  exit node, and every answer comes back through meshd's `utun`. Where the Mac
  is the router or the exit node, a played computer reaches a real DNS server
  through pf's NAT. The computers meet on the address of the default interface
  (which also exercises `IP_BOUND_IF`); the lighthouse has a second address,
  because meshd takes no computer's endpoint on the lighthouse's address. A
  further address must be on another network: a second alias on the same one
  gets no route of its own, and the Mac then asks on the wire for itself. The
  same scripts run on Linux in a namespace, to try a change without a Mac. What
  they cover of the Linux tests is at the end of this document. All macOS
  scripts refuse to run on a computer that has meshd installed or running.

- Without `/dev/net/tun`: `tests/e2e/veth.sh` (root; two nodes in user
  namespaces of an ordinary user with an empty `/dev/net`, one of them subnet
  router and exit node, and one node with a TUN: ping at full MTU, TCP and UDP
  with content checks, direct and relayed, exit clients, `kill -9` and restart,
  interface deleted, clean stop, foreign interfaces, exit status 78) and
  `tests/e2e/lxc.sh` (CI: two real unprivileged LXC containers on Ubuntu 24.04,
  set up by the wizard, run by systemd, rebooted). The checksum completion and
  oversize drops are covered by unit tests only, because with the offloads off
  no such frame appeared. Not tested: Proxmox, Docker, OpenVZ, arm64, busybox
  `ip`, and macOS has no veth.

## Open questions

- **Reflection and CPU cost of handshakes, now only against secret-holders.**
  An HS1 is about 40 bytes and the HS2 answer about 280, and every HS1 costs two
  Diffie-Hellman operations. Since the obfuscation layer, a datagram without a
  valid tag is dropped before any of that, so outsiders can neither reflect
  traffic nor spend a node's CPU or fill its tables. Someone *with* the secret
  (a leaked join string, a compromised member) is still bounded by the caps:
  256 half-open handshakes (of which the sources of one IPv6 /48 hold at most
  four shares: two /48s together can fill the lighthouse's table), per-source
  HS1 limits (and, on a node, an overall one). A spoofing secret-holder can still defeat the per-IP limits, use up a
  node's direct pool (peers then reach it through the relay) and the overall
  HS1 budget, and reflect: an HS1 is padded into the common handshake range
  now, so the reflection is about 1:1 rather than 7:1. A stateless cookie exchange would
  close that; it needs a wire change and now only matters against secret-holders.
- **Reflection by a member.** A member that lists addresses of a victim has
  every node PING them each round (up to 32 listed per peer). Relayed data for unknown sessions
  adds nothing to that: had its HS1 gone to the listed addresses too,
  a member naming 31 of them would have had about 24 times the bytes of the
  PINGs sent there by every node (measured in review), so it takes the relay
  only. Ordinary handshakes, on the node's own traffic, still go to every
  listed address.
- **Reflection through a padding lighthouse.** With `pad_data` set, the
  lighthouse's datagrams are longer than the requests that cause them, which a
  certificate holder (not just a secret holder) could use: replies are now
  held to the request's size and the lighthouse's own padding on relayed DATA
  to a per-sender budget of 256 KiB plus 64 KiB/s, see "What a padding
  lighthouse can be made to send". What is left is a first-burst factor of up
  to 18.7x on tiny relayed packets, bounded by that budget, per certificate;
  replies at most as large as their request or natural length (the REGISTER
  reply still grows with the number of online nodes, as it always did); and
  1:1 beyond that. The in/out length correlation of a relayed packet for an
  observer of both legs is separate and not hidden (see "The relayed leg").
- **Lighthouse restarts.** A restarted lighthouse
  has no sessions; nodes notice only after 35 s of silence and then
  re-handshake. An "unknown session" reply would shorten that.
- **Endpoint proof (resolved).** "Proven direct" used to mean only that an
  authenticated PONG arrived from an address, so a hostile peer on a network
  without source-address filtering could get an address of its choice into the
  set of endpoints meshd treats as outside the tunnel. PING carries a random
  nonce which the PONG echoes, and **every candidate address gets its own
  PING with its own nonce**, recorded as (nonce, that one address): a peer
  becomes direct only for a PONG that arrives directly, from exactly the
  address its nonce was sent to, within five seconds (see "Wire protocol").
  An earlier version sealed one PING with one nonce for all candidates, so a
  member that listed an address it does not control could read the PING at its
  real address and answer from the other; that is closed, and an integration
  test plays the attack. A spoofed source gets no PING to echo.
- **Replay inside the `ts` window (closed).** A replay cache refuses a
  datagram whose nonce was accepted before (see "`ts` and the clock"); a
  recording replayed from any address gets no reply and changes no state. What
  remains is the secret-holder case above, and, for one without the secret, the
  two in "Threat model": a receiver restarted within the window, and a copy
  delivered before the original.
- **Clock requirement.** Nodes whose clocks are more than two minutes off the
  lighthouse's cannot enroll or handshake and look, from the outside, like a
  node with the wrong secret. The lighthouse (and a node receiving such an
  HS1) logs, at most once a minute per source and only for datagrams with a
  valid tag, that a peer's clock differs by N seconds; `lighthouse run` prints
  all its counters on SIGUSR1; `join` and `up` print a hint after 15 s without
  a reply (and every 2 min after) naming the address, firewall, clock and
  join string. The status output counts stale datagrams separately
  (`drop_obfs_stale`).
- **Zeroization.** The mesh secret itself (`SecretSet`, `Obfs` keys, the
  SECRET message, the file's text, the encoded and decrypted SECRET datagram)
  is wiped; `JoinInfo`, the node key and the strings a join string passes
  through are not. Copies inside the Noise library, in kernel buffers and in the
  command line of `rekey <join string>` (visible in `ps`; the help says to use
  `--join-string-file` or standard input) are out of reach.
- **IPv6 on macOS through an exit node**, both as the client and as the exit:
  refused today.
- **What goes around an exit node on macOS.** New sockets bound to nothing go
  into the tunnel. A connection open before the exit came up, and a socket bound
  to the uplink's address, would go on by the card (the system routes by source
  address, through the scoped default) or, with forwarding on, into the `utun`
  with the card's address as source (seen on macOS 26.7.3). `pf` ends them, see
  "Connections opened before the exit (macOS)". Left: other UDP that was open
  before, QUIC with an idle time over 90 s, and sockets bound to the interface
  itself (`IP_BOUND_IF`, as meshd's are).
- **What has not run on macOS.** A second machine: the other computers are
  played on the runner, so there is no NAT between them, no hole punching and
  no real uplink that loses or changes anything. A change of the uplink's own
  address, changes that `configd` makes itself (the tests change routes with
  `route`), sleep and wake, real Wi-Fi/Ethernet switching and PPP uplinks. A
  subnet router whose network is not behind its default interface. Packets
  between the computers never cross the uplink (they go through the loopback
  interface), so the round trips cannot show meshd's own packets looping into
  the exit route, nor MTU trouble on the way; only the smoke test looks at where
  meshd's packets leave.
- **DNS under an exit node** is not managed on either OS (a resolver on the LAN
  keeps being used; macOS per-interface scoped resolvers may too).
- **`rp_filter = 1` and peers never contacted.** With the connmark rules a
  strict reverse-path filter is no problem for the lighthouse and for peers
  meshd has sent to, but a first packet from a peer that it has never sent to
  is dropped until it has (hole punching sends first, so in practice both
  sides do). meshd does not change `rp_filter`; it sets `src_valid_mark` for
  as long as an exit or blackhole is in.
- **Two exit clients on one host** cannot work: each one's table rule would
  catch the other's tunnel packets. Subnet routes and routers can coexist.
- **Crash leftovers that need a start.** The state file lets the next `meshd
  up` undo a crash, but a machine that is never started again keeps
  `ip_forward = 1`, the firewall rules and (Linux) the policy rules until
  someone removes them; INSTALL.md lists the commands. After a reboot there is
  nothing to undo.
- **Interference of the iptables fallback with iptables-nft.** Listing rules
  with iptables-nft creates its empty base tables as a side effect; cleaning up
  stale `meshd` rules therefore touches a machine that only uses nft. It is
  harmless but untidy.

## Future work

- **TLS mimicry for the TCP fallback**: 0.7.0, see "HTTPS fallback" below.
- **Cookie exchange** (stateless, before the lighthouse or a node does any
  Diffie-Hellman for an HS1), against spoofing secret-holders; see Open
  questions.
- **CRL fragmentation**, if a mesh ever needs more than 163 live revocations
  (today `revoke` refuses, see "Padding and overhead").

## HTTPS fallback (0.7.0)

Status: built as approved (own domain, a real website, Caddy in front).

### Intent

When a network blocks UDP, a node's connection to the lighthouse should look
like a Chrome user on an ordinary website, to someone watching the wire and to
someone who connects to the server to see what is there.

### Approaches

1. **Caddy in front, chosen.** Caddy owns 443, the certificate and the site,
   and hands one secret path to meshd on localhost. Strangers talk to a real web
   server because it is one. Costs a second program on the lighthouse.
2. meshd in front, with its own ACME client and static file server. One program,
   but a hand-made HTTP/2 server is recognisable, and it is far more code.
3. REALITY-style borrowing of another site's handshake. No domain needed, but the
   server then answers for a site its address does not belong to.

### What was measured first (2026-12-23)

- Chrome for Testing 158 opens a WebSocket on its own TLS connection with ALPN `http/1.1`
  only. BoringSSL through the `boring` 5.7.2 crate reproduces that ClientHello:
  every extension, cipher, group and signature algorithm, and the total size
  (1726 bytes), with the extension order shuffled per connection as Chrome does.
  **Correction:** that was Chrome for Testing 158, under a managed policy that
  turns Encrypted Client Hello off. Branded Chrome 159 differs: it sends a
  GREASE `encrypted_client_hello` extension (payload length drawn per
  connection, so there is no one total size) and no server padding request
  (extension 4832, an experiment according to BoringSSL's header). meshd follows
  the current stable branded Chrome.
- Caddy 2.6.2 (Ubuntu 24.04's package) passes raw bytes both ways after a
  `101 Switching Protocols`, does not cut an idle connection within 100 s,
  replaces a client's own `X-Forwarded-For`, and answers 404 for a path that
  does not exist, with or without upgrade headers.

### On the wire

The node speaks TLS 1.3 as Chrome does, makes one WebSocket upgrade on a secret
path, and then sends the stream of "TCP fallback"
([PROTOCOL.md](PROTOCOL.md#10-tcp-fallback-and-its-https-form)).

- Inside, nothing changes: a wrong certificate, a TLS-inspecting proxy or Caddy
  itself still sees only obfuscated Noise traffic. TLS is the disguise, not the
  security. The certificate is still verified, as Chrome would (the name must be
  in the subjectAltName): a failure is reported and there is no "ignore" switch.
- No WebSocket framing: after the 101 nobody but Caddy handles the bytes, and it
  does not parse them. A TLS-inspecting proxy that does parse WebSockets will
  break the connection; that is documented, not solved.
- The node dials the lighthouse's address it already knows and uses the domain
  only as SNI and Host, so a stale or blocked DNS answer does not matter.
- Path: `/` + 128 random bits in a URL-safe alphabet, made by the lighthouse.

### Lighthouse

- `[web]` in `mesh.toml`: `domain`, `path`, `listen` (loopback only; refused
  otherwise), and when not the default `port` (a web server that is not on 443),
  `announce = false` (on, but nodes are not told yet) and `off = true`. The
  section stays when turned off, so that nodes are told to forget the address; a
  mesh that never had it is sent nothing new. `previous_path` holds the path
  the web server has while a new one is not in it yet.
- It reads one HTTP request head (at most 8 KiB, 5 s), requires the exact path and
  an upgrade, answers 101 with the right `Sec-WebSocket-Accept`, then hands the
  socket to the existing stream code. Anything else: 404 and close.
- **A change of address keeps the old way until the new one is out.** After
  `--new-path` the old path is still accepted and is still what nodes and join
  strings are given (`previous_path`, so that a restart or a failed setup does
  not lose it) until `--announce`, which `meshd-setup --web` does once the web
  server has the new one.
- All connections come from 127.0.0.1, so the per-address limits use the last
  `X-Forwarded-For` entry, which Caddy sets. It is believed only on this listener.
  Without one, or with anything but an address, the request is refused. IPv6
  addresses count per /64.
- **A local user of the server can connect to the listener directly and forge that
  entry.** What this gets them is what a stranger gets: they still need the path
  to be upgraded and the mesh secret to be answered. The waiting room of
  unauthenticated connections evicts the oldest instead of refusing the newest,
  so forged addresses keep nobody out.
- The node's address seen this way is never advertised as a UDP endpoint.
- It uses BoringSSL's SHA-1 for the accept key; that is the lighthouse's only use
  of the TLS library.

### Caddy

`meshd-setup` (menu, and `--web DOMAIN|off`) finds the site block for the domain
in `/etc/caddy/Caddyfile` and adds two lines, a marker comment and

```
	reverse_proxy /<path> 127.0.0.1:<port>
```

It turns the fallback on without announcing it, validates the new file with Caddy
(as Caddy's user, so that no log file ends up root's), keeps a copy of the old
one, reloads, and checks on the server itself, with the domain and its real
certificate: the site answers as before, the secret path upgrades, a random path
is answered as before (a 404 on a plain static site). Only then are the nodes
told. On any failure before that, and on an interrupted run, the Caddyfile,
`mesh.toml` and the service file are put back and Caddy reloaded; restarted only
if it would otherwise run the new file or the site does not answer. Nothing is
called restored without comparing it with its copy. What it cannot edit (no
block for the domain, two of them, an imported file, braces that do not match) it
leaves alone, printing the line to add and the command to run afterwards. A line
without meshd-setup's comment is its own only if path and port are what
`mesh.toml` says, or the path is given with `--path`. When the address of a mesh
that has one changes (domain or path), the file holds both lines until the
connected nodes have acknowledged the new one (bounded), those that did not are
named, and then the old line goes. `--web off` tells the connected nodes first in
the same way, and turns meshd's side off whatever state Caddy is in. No Caddy:
`--web DOMAIN` says so; it does not install a web server.
It does not check the provider's firewall, or reachability from another network.

The plain listener and Caddy cannot share 443: `--web` turns `listen_tcp` off when
it holds the port. The lighthouse's statistics name the nodes connected over it
(after a restart it is given time for them to return): if there are any,
`meshd-setup` names them and asks, with "no" as the default, and refuses when it
cannot ask. A node that is not connected at that moment cannot be named.

### Nodes

- `lighthouse_web = "DOMAIN[:PORT]/PATH"` in `config.toml`. New joins get it in the
  join string (`web=`). Nodes already joined get it from the lighthouse over their
  encrypted session (`WEB`, acknowledged with `WEB_ACK`, which carries the same value so that a late answer to an earlier setting is not counted) and save it, the way
  rotated secrets are delivered, so turning this on needs no command on any node.
  An older node ignores the message; the lighthouse's statistics name the nodes
  that have the address, which says nothing about whether HTTPS works from where
  they are. The value is checked like user input, and a bad one never replaces a
  good one. A join string is authoritative: `join` and `rekey` set the address to
  what it says, or remove it. A running node follows a change in `config.toml`.
- A node must reach the lighthouse once over UDP (or plain TCP) after the address
  is announced. Until then its status says it has none. An address that was never
  used is "known, not tried yet".
- **0.6 and older** refuse a join string with `web=` (`join-string --no-web`), and
  do not start with `lighthouse_web` in `config.toml`, so a downgrade needs that
  line removed.
- `transport`: `auto` (UDP first, then HTTPS after 10 s), `udp`, `tcp`.
- **Once HTTPS has worked from a node**, `tcp` means HTTPS and the plain stream is
  not tried: falling back to a detectable stream would defeat the purpose.
  "Worked" is an authenticated answer of the lighthouse through it, noted beside
  `config.toml` (`https_worked`, per domain and port).
- **Until then** a plain stream that the node knows (on another port than the web
  server) is kept: announcing an address that does not work from where a node is
  (TLS inspection, a wrong clock, a blocked name) must not cost it the path it
  has. A node on that stream tries HTTPS beside it, and moves when the website
  has accepted the upgrade. The move is at the upgrade, not at the authenticated
  answer: one connection at a time carries the session, and proving HTTPS beside
  the plain stream would take a second handshake. So a website that accepts and
  then carries nothing costs the node its stream for `web_proof_timeout` (5 s),
  after which it is back on the plain one; `status` says `connecting` meanwhile.
  Tries that fail come further and further apart (1 min, doubling up to 1 h,
  jittered), and start over when the network changes.
- `status` says `https` instead of `tcp`, and reports the last failed attempt.
- The socket is bound or marked like every other socket of meshd's, so it stays
  outside an exit route.

### Build

`boring` brings C and C++ into the build (cmake, a C++ compiler, bindgen) and
about 2.4 MB into the binary. It is used by nodes only, in one module. All four
release targets must build and stay static on Linux. Measured: with `musl-gcc` the
musl build fails (no C++ compiler for musl); with `cargo zigbuild` (Zig as the C and
C++ compiler) x86_64 musl builds, is static, 2.2 MB for the test client, and sends
the same ClientHello. CI builds all four targets on every pull request and runs
the TLS tests on each. Zig and cargo-zigbuild compile the shipped Linux binaries
and are pinned by hash (`.github/zig-requirements.txt`). The program grew by
about 2 MB (x86_64 Linux: 3.3 to 5.5 MB; arm64 macOS: 2.7 to 4.5 MB).
A clean build of BoringSSL takes 4-8 minutes on two cores, so CI caches it. The crate wraps everything the handshake needs, so there
is no new `unsafe`. The other new dependencies are `brotli-decompressor`
(certificate compression, bounded to 128 KiB) and `webpki-root-certs` (the
built-in web roots). The Linux binaries are static-pie (Zig's linker makes them
position-independent only when asked; the release job checks it), and every
release archive carries `THIRD-PARTY-NOTICES.txt` (`.github/notices.py`).

### Keeping up with Chrome

The handshake is right for one Chrome version, and it ages. A CI job
(`tests/e2e/fingerprint.py`, `.github/workflows/fingerprint.yml`) captures the
ClientHello of the current stable Chrome on the runner, over several launches
with fresh profiles and with a used one, and of meshd, and compares them field
by field; meshd must send one of the variants Chrome sent. A difference blocks a
release and a pull request that changes `src/webtls.rs`; on other pull requests
and on the weekly run it is a warning. The same job compares the upgrade request
(header names, order and values) and makes one verified handshake with a real
public site through the built-in roots (a certificate or TLS failure blocks, an
unreachable network warns). A field trial that only a small share of
Chrome users are in may not show in such a sample.

### What this does not hide

- **Whoever blocks HTTPS from the start** keeps a node that has never got
  through by it on the plain stream, which is recognisable as such (where the
  lighthouse has a plain listener on another port). `status` shows it: `up
  (tcp)`, `not working yet`, and the reason.
- The address and the domain, and that this address talks to that site for days.
- Traffic shape: a VPN inside TLS has a recognisable rhythm (Xue et al., USENIX
  Security 2024), and `pad_data` covers only part of it. No page load goes before
  the WebSocket.
- That all the mesh's nodes visit the same small site.
- Anyone who was ever a member knows the path. `meshd lighthouse web --new-path`
  changes it; connected nodes are told, others need it by a new join string.
- The site and the mesh share one address: blocking one blocks both.
- **No session resumption.** meshd makes a full handshake every time, like a fresh
  profile. A returning Chrome is expected to resume (offer `pre_shared_key`); this
  was not measured: the capture server's handshakes with a test certificate
  never led Chrome to offer it.
- The connection is HTTP/1.1 from the start, one request, then bytes. No WebSocket
  framing follows the upgrade, which whoever can see inside TLS (an inspecting
  proxy, the server) can tell.

### Tests

Unit and integration (`tests/web.rs`, `tests/webtls.rs`): request-head parsing
(split reads, oversize, wrong path, missing or forged forwarded address), accept
key, TLS with a test authority behind a stand-in web server, config and join
string. `tests/e2e/https.sh`: namespaces with Ubuntu's Caddy and UDP dropped;
a node joined earlier learns the address by itself; TLS with the domain as SNI on
the wire; an exit node that comes up after the HTTPS connection; a join with UDP
dropped; a prober; a changed path. `tests/install/web.sh`: `meshd-setup --web`
against a real Caddy, recognised, unrecognised and broken Caddyfiles, failed
reloads and interruption. `tests/e2e/lxc_web.sh` and `tests/e2e/lxc_upgrade.sh`:
Ubuntu 24.04 containers with Ubuntu's own `caddy.service`, and the upgrade from
the published 0.6.0. Trusting a test authority is possible in debug builds
only. Not tested: the HTTPS link on macOS against a real server or with an exit
node active there (it is the same socket, with the same options, as the plain
TCP stream), networks that inspect TLS, and a public certificate authority's
certificate from a node.

## Stealth

### Intent

An idle node is noisy: a REGISTER every 10 s and a PING to every peer every
5 s, about 130,000 packets a day. With `stealth = true` an idle node sends a
few hundred, and can still be reached (but see Costs for a router that drops the
doorbell early). Off by default; off, nothing on the wire or in behaviour
changes. An older meshd does not start with `stealth` in `config.toml`: turn it
off before a downgrade.

It rests on one silent TCP connection to the lighthouse, the doorbell. No UDP,
no PING or PONG to peers, no REGISTER. The lighthouse checks in at a time the
node chose at random.

### What was measured

On one real network (router limits differ, and can change with load):

- an idle UDP mapping is forgotten after 55 to 75 s;
- an idle TCP connection after 30 minutes (30.0 min of silence survived, 31 did
  not, day and night);
- after that the router drops what comes in either direction, silently: no RST,
  no FIN, and a packet from the node does not re-open the path.

So a dead path shows only as silence. A write into a dead connection succeeds;
only a ring that arrives says the path works, and a ring overdue by more than
10 s is how a dead doorbell is found.

### Why the lighthouse rings, not the node

Some NATs re-open a dropped mapping for a packet from inside. A check-in sent
by the node would then report a healthy path although nobody could have reached
the node. (The one router measured was not seen doing this: it drops.) A ring
from outside tests the direction that matters.

### States

- **Active:** as without stealth. Whenever the doorbell cannot be used, the
  node is active. A doorbell that died without a word is known only when its
  ring is overdue. After waking, a node on UDP sends on both until UDP answers,
  then says so over UDP alone and keeps the TCP connection 2 s longer, to
  receive what was still on its way. It sends nothing on it: that would take the
  lighthouse back to a connection about to close.
- **Profiling**, beside Active (and later Resting): one TCP connection per
  step of a ladder of silences, all at once, started a few seconds apart. Each
  asks to be rung after its step. The limit is the longest step that was rung
  with every shorter one. The ladder is 4.5, 6.5, 9.5, 14, 19, 24, 29, 42 and
  59 minutes, each just under a round limit that routers use; a probe asks for
  up to 5% less, at random, and the limit kept is what was really tried. The
  node may rest on the first steps while longer ones still run. The result is kept per
  network (`stealth.toml`, a hash of the default route's subnet and next hop,
  so that a container bridge or a VPN changes nothing) for 7 days. A step
  whose connection was lost early, or never came up, is made again 3 minutes
  later, as often as it takes: silence says something about the router, a
  lost connection by itself does not. The exception: a step lost three times
  after about the same silence (within 20 %) has failed, since something on
  the way, a proxy or a firewall, closes idle connections. A limit found that
  way is kept 1 day, not 7. If it is the first step, stealth is unavailable,
  and `meshd status` says after how long the connections are closed.
- **Turns:** at most two nodes profile at a time, so that a network full of new
  nodes behind one router does not open a hundred connections. A node that
  asks while both places are taken is told when to ask again (within 5
  minutes) and roughly how long the wait is; it stays an ordinary active node
  meanwhile, and `meshd status` says so. First come, first served; nothing is
  held open for a place in the queue, and a place is lost 3 minutes after the
  node should have asked: a waiting node whose ask fails once asks again a
  minute later, not giving the place up. A turn ends when the node says it has
  measured, after 5 minutes without a probe connection of it (the word may be
  lost; between two probes it is 3 minutes and a few seconds at most), and
  after 65 minutes at the latest. The queue is empty after a lighthouse
  restart; the nodes ask again.
- **Resting:** entered after 60 s without user traffic, never on a node
  with an exit node configured. The TCP connection is brought up beside UDP first (make
  before break), then UDP stops and the node asks to rest.

User traffic means IP packets. PINGs and handshakes alone do not count, but an
SSH session with keepalives does: its keepalives are IP packets.

A resting node wakes for a packet of its own for a peer or for a mesh address
it does not know (it may not hear of a new one before its next check-in), for a
handshake or a packet from a peer that is relayed to it (a PING in a session it has does not
count), and when its addresses change.

### Peer sessions around a rest

A node going quiet sends no more PINGs or PONGs, and its peers give up on it
after 60 s (`peer_dead_after`). It stops sending on those sessions after 50 s,
so as not to send into one the peer has dropped, but receives on them until
75 s: the peer may use one until its own 60 s are up. Data that comes in that
window wakes the node, is delivered, and starts a new handshake at once; the
answer goes on the new session.

With stealth on, relayed data for a session the node has given up (see
"Paths") also wakes it.

### Waking onto a dead doorbell

A packet that has just come down the doorbell proves it alive. A wake for any
other reason does not: the router may have dropped the connection silently.
Until the lighthouse is heard, packets that would be relayed are held. With
nothing heard after 1 s it is pinged over TCP alone; after 2 s a second
connection is made beside the first, without backoff, and taken over as soon as
it is up. With UDP working the answer comes over UDP within a round trip and
nothing is replaced.

### The gap

Each gap is uniform between 60 s and a ceiling that starts at 0.8 of the
limit. With only a range fixed, the uniform distribution has the highest
entropy: no gap is more expected than another. A ring that comes widens a
shrunken ceiling by 5%, up to where it started. A lost one (overdue, or the
connection gone when it was due) leaves the lower 40% of the range, with a
floor of 2 minutes; three losses at the floor give up for an hour. A connection
closed well before the ring was due (a lighthouse restart, a rotation) does not
shrink the range unless it happens three times running, and neither does a
sleep of the machine.

### Messages

The messages (REST, RING, PEER_LIST and the rest) are in
[PROTOCOL.md](PROTOCOL.md#9-resting-nodes).

A check-in is three packets: Ring, Rest, TCP ACK. A resting node whose
connection closes before its ring is due (a new stream key, a router that
resets) counts as heard then, and has the usual time to make another. The
lighthouse switches TCP keepalives off on a resting node's connection. A datagram
sent before the Rest that arrives after it does not end the rest. Profile
connections never carry relayed traffic, do not count against the two
connections a node may have nor against the listener's caps for nodes
(`auth_per_ip`, `max_auth`), and two nodes measure at a time.

### Catching up at a check-in

A quiet node can miss what is pushed: its doorbell may be dead without anyone
knowing yet, or the lighthouse restarted. So every `Rest` (the first of a rest,
the one after a reconnect, each answer to a ring) says what the node has: the
mesh secret's epoch, the revocation list's version and a digest of the node
list (SHA-256, cut to 16 bytes, over each other node's certificate and
endpoints as in its PEER message, in address order). The node computes it over
the PEER messages as they arrived, one it refused (an expired certificate, an
endpoint it will not use) included, so that what it refuses does not differ for
ever. The lighthouse sends down the doorbell what differs and nothing else: the
PEER messages followed by `PeerList`, the CRL, the SECRET. The next check-in
shows what arrived. One thing it remembers: a node list that still does not
match at the next check-in (more nodes than the node holds, or more than a
`PeerList` names) is not sent again until the lighthouse's own list changes, or
an hour has passed. All of this is within a limit like the REGISTER one, which
comes before the list is worked out. None of it wakes the node or ends the
rest. A new secret or revocation list is still pushed at once; news of other
nodes is not pushed to a resting one, with one exception below. Traffic for a
mesh address the node does not know still wakes it at once.

A node that wakes says where it is over UDP and over the doorbell at once. For
5 s after a rest, the doorbell's copy arriving first is not taken to mean that
the node has lost its UDP address, so nothing is pushed for it. A node whose
UDP is in fact blocked is announced at its next REGISTER.

**What is away and comes back.** A resting node's system has no route to a
subnet router or exit node that is not in its list, so no packet would ever wake
it for one.

- With `exit_node` configured a node does not rest, whether that node is there
  or not. It hears of it like any active node, with the answer to its next
  REGISTER.
- When a node with routes comes (back), the lighthouse sends its PEER to the
  resting nodes at once, at most one such a minute to each; anything more waits
  for the check-in.
- A packet the system does hand to the mesh interface for a destination with no
  owner (an unknown mesh address, or no route) wakes the node, once in 5 minutes
  for each destination. Multicast, broadcast and link-local never do.

A node that rests does not reconnect for a new secret (that would wake it):
the connection keeps its stream key until the node wakes or the old secret
ends. For its first 60 s a lighthouse sends no `PeerList`, not having heard
from every node yet; neither when there are more than 300. With `--grace 0` a
node whose doorbell was dead at that moment still needs `meshd rekey`.

### Keepalives from a web server

Behind Caddy, the doorbell's far end is Caddy, and Go sends TCP keepalives
every 15 s: about 11,000 packets a day. `servers { keepalive_interval -1s }`
ends that (checked against Caddy 2.6.2: no keepalive timer on new connections,
and a `reload` is enough). A node on Linux counts incoming TCP segments between
rings and says so in its log and status when there are far more than a
check-in brings.

Keepalives during a profile would make every step ring, whatever the router
does. A probe counts its segments too: a ladder that any step was kept alive in
is used but not saved, and when the doorbell shows that the keepalives have
stopped, the node forgets it and measures again.

### Costs, and what this does not hide

- The first connection after a quiet spell takes one more round trip (a new
  handshake through the relay).
- A node whose router drops the doorbell early is unreachable until the next
  check-in fails, at most one gap and 10 s.
- Peers go on pinging a node that has just gone quiet until they give up on it
  (60 s).
- Random gaps hide no packets. Somebody who samples traffic sees how many there
  are; somebody who records every flow still sees two addresses talking, and
  the sizes are those of small encrypted messages.

### Tests

Unit (`src/stealth.rs`, including a seeded simulation of weeks behind a router
whose limit drops for part of each day; `src/node.rs`, `src/lighthouse.rs`),
integration (`tests/stealth.rs`: a real lighthouse and nodes, with a proxy that
forgets idle TCP silently) and `tests/e2e/stealth.sh` (the binary behind a NAT
namespace whose connection tracking forgets idle TCP, packets counted on the
wire).

## Adaptive repair (0.8)

Goal: TCP and other bulk traffic through the mesh, above all through an exit
node over a phone or satellite link, keeps its speed on a link that loses
packets, and nothing changes on a link that does not. TCP takes every loss for
a full queue and slows down; a radio loses packets without one.

Code: `src/repair.rs` and `src/repair/` (the rules, as two state machines
without I/O), `src/gf256.rs` (the arithmetic), `src/node/coding.rs` (the
engine's side).

### Rules

1. Between two nodes, end to end inside their session, so it works directly and
   through the lighthouse, which forwards it like any data and is no party to
   it.
2. UDP only: nothing is coded, and no report is sent, for a peer reached
   through the lighthouse over TCP.
3. Both ends need 0.8. An older node ignores the messages. `FlowIp` and
   `Repair` go only to a peer that has sent a report on the session. Reports
   are sent for data received; a peer that never shows that it knows them gets
   only a few per session (at least 3, over at least 3 s).
4. `repair = "on"`, `"auto"` (default) or `"off"`. `on` says that this
   computer's line may lose packets: it reports, and so repairs both ways, with
   every peer that can. A node at `auto` sends no report before a report, a
   `FlowIp` or a `Repair` of the peer has come on the session, so only a peer
   that has it `on` starts anything, and two `auto` nodes exchange what 0.7
   would. With `off`, or `pad_data = "mtu"`, a node sends nothing that 0.7
   would not. (Data that only goes out from the `on` side, with nothing at all
   coming back, gets no report and so no repair; TCP always has
   acknowledgements.)
5. Nothing is sent and no timer runs without traffic. A report or a repair is
   no traffic for stealth, wakes no resting node and keeps no session alive; a
   resting node sends neither.
6. What is learned about a path (loss, round trip, the guard) is per peer,
   survives a new session, and starts afresh when the path changes (direct or
   relayed, another direct address, another network). Buffers come with the
   first data and are freed after 30 s without.

**MTU.** With `on`, the mesh interface has an MTU of 1255 instead of 1300: 45
bytes less, which is what the longest repair adds to a packet. TCP that ends on
this computer then sends nothing, as `FlowIp` or `Repair`, that is longer on the
wire than a full packet was before, so a path that only just carries those
(1396 bytes of IP direct) still carries these. With a veth pair in place of a
TUN the interface keeps 1300, as the kernel would drop longer packets that
arrive, and only the route to the mesh network gets the 1255; TCP to subnets
behind a peer is not lowered there.

### Messages

The messages (FLOW_IP, REPAIR, REPORT) and the code are in
[PROTOCOL.md](PROTOCOL.md#8-repair). The session's packet counter is the sequence
number, so none is sent: every sealed message uses one up, and the sender knows
which carried a protected packet.

The longest repair fits the 1472 bytes of the relayed path; a packet too long
for that (only with a raised MTU) is sent but not repaired.
A repair is up to 45 bytes longer than any datagram without repairing, so a
path can pass the packets and drop the repairs. The sender counts both from the
reports: it judges 20 repairs and 20 packets at a time, and when twice in a row
more than 40 % of the repairs are lost and more than twice the share of the
packets (or, on a path that has delivered no repair yet, 8 of 8), it stops
repairing on that path for 30 s, then 1 min, up to 10 min.
A full packet as `FlowIp` is 3 bytes longer than as `Ip`, and on a path that
only just carries the latter it is lost with its repairs, which the comparison
above does not show. So packets that are longer on the wire than an `Ip` of
1300 bytes are held to a time, as TCP all but stops when they vanish: 8 of them
sent and none known to have arrived for 500 ms (or 4 round trips) on a path that
has delivered none yet, for 10 s on one that has, stops repairing in the same
way. TCP that loses its first window so is slowed for a while; with the lower
MTU above it never sends such packets.

### Sender

- Protected: every IP packet except pure TCP acknowledgements. Held in order at
  the receiver: TCP, and bulk UDP that looks like QUIC (port 443 on one side,
  bit 0x40 of the first byte set; 100 packets a second, mostly over 1000
  bytes). Everything else is delivered at once, repaired packets late. (A TURN
  relay's channel data on port 443 has that bit too, and is held like QUIC.)
- Loss is taken from the reports, dropouts excluded. Before need, a repair goes
  every few packets at a little over the loss rate, and one or two after the
  last packet of a burst. What a report shows missing is repaired in groups of
  at most 32, and no more than was sent since the last report (16 every 8 ms
  if less). A packet is not asked for again within 1.1 round trips, or 10 ms.

### The guard

It decides open (`FlowIp`, repairs) or closed (`Ip`, none), so that a loss a
full queue caused still reaches TCP.

- It starts open, assuming the link loses `base` = 2 % by itself.
- It closes when the round trip has grown by half its minimum (15 to 150 ms),
  or when over at least 300 packets and one round trip clearly more is lost
  than `base` explains, but not within 3 round trips of a loss TCP saw.
- While closed, the first loss is one TCP sees; half a round trip later it is
  open again. Without a loss for 3 round trips and with the queue empty it
  opens too.
- `base` is measured over what was sent from 2 to 7 round trips after a loss
  TCP saw, when TCP has slowed down; one such measurement counts at most 10 %.
  It counts only if the sender was slower than the link while it ran (at most
  0.85 of the most that arrived in a round trip in the last 5 to 10 s):
  otherwise it may only lower `base`, and more than 3 % lost closes the guard.
  Below 0.3 % the guard stays closed until more is measured.
- A path can grow longer under the same address (a cell or satellite
  handover), which looks like a queue until the minimum is forgotten, 10 to
  20 s later. A queue of our own would shorten when TCP slows down, by about
  what TCP cuts off its window: 30 % (CUBIC) or half. So at a loss TCP saw
  while the queue flag is set the fast round trip is remembered, and judged when
  the guard would next close for the queue: still above 0.9 of it, with the flag
  set all the while, is "did not help". The second in a row does not close: the
  lowest round trip since the first of the two losses becomes the minimum, and
  the flag is cleared. With several flows, or a BBR sender, this can happen
  although the queue is ours; the rule "more is lost than the link loses" still
  holds then. On a simulated link a handover at 2 % loss is over within 2 s, and
  a queue of usual length under one flow never triggers it.

### Receiver

It keeps the protected packets of the last 4096 counters and solves for lost
ones as repairs arrive (at most 256 rows; a repair that would cost more than
288 row operations is dropped). Restored packets pass the same checks as
received ones. A flow is held for the time the repair says (2.5 round trips and
40 ms, at most 2.5 s; its own round trip before the first repair, at least
300 ms), not counting time in which nothing arrives, and never more than 3 s
beyond that; then the gap is skipped. At most 1024 packets a flow and 4 MB a
peer are held. Reports: every eighth of a round trip (8 to 25 ms) while coded
data arrives and 4 ms after a gap; every 250 ms for plain data; the first data
of a session at once, so that the sender can repair from the start of a
download.
While something is missing and no more data comes, the report is repeated after
half a round trip (10 ms at least), at most 4 times. The round trip is the first
sample's, then smoothed.
A report covers 1024 counters from the oldest missing one, or, if that does not
reach the newest, the last 1024. 16 packets of the session before with none of
the newer one between move the receiver back to it.

### Engine

One `Tx` and `Rx` per peer, made at the first data. A thread of its own,
`meshd-repair`, sleeps on a condition variable until the next deadline (tail
repair, report, end of a hold) and without one until woken. Repairs are made
under the engine lock, one per message.
At most 16 repairs go at once and the rest 1 ms later each: a report that asks
for hundreds would otherwise hold the engine's lock, overflow short queues and
send repairs that the data sealed meanwhile overtakes beyond the replay
window.

`meshd status` has a line under a peer while data goes to or from it and for a
minute after: what was lost on the way, restored (where this end receives most)
and sent extra over the last one to two minutes, or `not needed`. It says when
nothing is being repaired and why: `the peer does not repair` (an older meshd,
or `off` there), `held off: longer packets do not get through here` (this
computer's packets), or `held off by the peer` (all that was downloaded came
plain: the peer sees a queue, or its longer packets are lost).

### What it costs

While a link loses, roughly 5 to 15 % extra data. CPU: about 40 us for a repair
over 240 full-size packets, to make it or to restore one of them with it, and
under 200 us for the worst repair to absorb. At most 16 repairs are made while
the engine is locked once, so they hold it for under 1 ms. The arithmetic is
safe code on whole blocks, left to the compiler to vectorize (x86-64 figures).
Memory, only while data flows: up to about 6 MB per peer and direction, plus at
most 4 MB of held packets. All peers together: with 64 MB in use (counted once a
tick), peers without buffers get and send plain `Ip` until some are freed, and
those there are stop growing (what finds no room goes unrepaired). Nothing is
kept for a peer until it has asked (or this computer has repair `on`). What the
packets took is given back when nothing has been repaired for 30 s.

### What it does not do

- Nothing over the TCP or HTTPS fallback: TCP repairs its own losses, and what
  is inside waits for it.
- No rate control: it neither paces nor limits what the tunnel carries.
- It is measured on emulated links with up to 600 ms round trip; a
  geostationary or other satellite link beyond that was not.
- It cannot restore what is lost at the very end of a transfer together with
  its tail repairs, or in a dropout longer than a hold: TCP does.

### Tests

Unit tests of the arithmetic, the messages, both state machines and every guard
rule; a simulated link with TCP-like senders (`src/repair/sim.rs`);
`tests/repair.rs` (real nodes over lossy loopback; an old peer; the setting
off; a resting node); `tests/e2e/repair.sh` (the program in namespaces with
the kernel's TCP and netem). `cargo test --release --lib repair::tests::cost --
--ignored --nocapture` prints the costs.

## The Mac beside Linux

What each Linux end-to-end test has on macOS (CI, one machine; see Testing).
"Engine" means the integration tests of `cargo test`, which run on macOS too,
without the system's routes, firewall or interface.

| Linux | macOS | not on macOS, and why |
| --- | --- | --- |
| netns 1: mesh, subnet route, a node killed and started again | peers direct and relayed, subnet route, restart and `kill -9` with traffic (10 s), `.mesh` names | hole punching through two NATs: one machine. Precedence within meshd's routing table: Linux only |
| netns 2: exit node, both ends | played exit node: traffic there and back, nothing leaves the uplink, peers still reached, restart, `kill -9`, the exit route's halves deleted and put back, IPv6 refused while the exit is on (smoke test). The Mac as exit node: DNS and TCP through pf NAT. Over the Mac's exit node a played client gets the answer to its SYN only; no data is sent over that connection | "nothing from outside gets in": the pf rule is checked, no outside computer can send. A route covering the lighthouse, a peer or the gateway: unit test only (`os_routes_refuse_a_route_that_covers_the_lighthouse_a_peer_or_the_gateway`), the lighthouse here is this machine. A subnet router with a network on a second interface: pf translates on every interface an advertised subnet lies behind, unit test only (`macos_translates_on_every_interface_an_advertised_subnet_lies_behind`) |
| netns 2b: strict reverse-path filtering | none | Linux only |
| netns 2c: rules removed behind meshd's back | pf anchor and a subnet route put back | |
| netns 2d: foreign rules, two instances | second `meshd up` refused; an exit route another interface holds is left alone | rule priorities: Linux only. |
| netns 3: exit node unavailable | never online; goes away: nothing leaks for 75 s, past the 60 s after which its session is given up, and it comes back | what happens after more than 5 minutes: an engine test, not this one. `exit_strict` is not offered on macOS. An exit node coming back while the client rests: left out |
| netns 3b: lighthouse by name, resolver off the LAN | lighthouse by name, moved while meshd runs | resolver only reachable through the tunnel: left out, needs a resolver on a played computer set as the system's |
| netns 4: iptables | none | Linux only |
| netns 5, 5b: relay only, unpunchable NAT | `relay_only` | a NAT with random ports: one machine |
| netns 5c: padding lighthouse | engine | |
| netns 5d: TCP fallback | UDP blocked by pf: over TCP and back to UDP, a new computer joins | rekey and exit node over TCP, probes and captures: engine or not done |
| netns 6: crashes and kills | `kill -9`, a second signal while the stop hangs, corrupt and implausible state, runtime directory, second instance | interface deleted under meshd: a `utun` cannot be removed from outside |
| netns 7, 7a, 7b: rotation, revocation | both, together, `meshd rekey` after two missed rotations; a revoked computer gets no datagram (capture) | TCP towards a revoked computer: not captured |
| netns 8: clean stop | the smoke test compares after each part; the round trips after some blocks | |
| netns F1: another VPN takes the mesh route | a second `utun` takes the route and the default route, in both orders | |
| away | both restarted with the lighthouse gone | |
| stealth | rests, a peer reaches it, its own traffic wakes it | a router that forgets idle connections, and what it sees: needs a NAT |
| repair | most of what a lossy line drops is restored (dummynet) | speed with and without: needs the system's TCP at both ends |
| renew | renewed while meshd runs, join again | a revocation covering both certificates of a name: engine |
| move | the installer with the real launchd; the lighthouse moves to another port and another address; uninstall | backup, restore, a wrong address refused: engine |
| https, veth, lxc | none | TLS part is engine; Caddy, veth and LXC are Linux |
| (roaming) | the default route moves to another network and back | the uplink's own address changing: the runner has one uplink |
