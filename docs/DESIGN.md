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
   and `revoke` commands, never by the long-running lighthouse daemon, which can
   therefore run unprivileged.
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

DATA plaintext, first byte is the message type:

```
0  PING                      1  IP packet                2  PONG
10 REGISTER  | n u8 | n x (ip [4] + port u16)      node -> lighthouse, every 10 s
11 PEER      | n u8 | endpoints | cert              lighthouse -> node
12 RELAY     | ip [4] | inner packet                to LH: destination; from LH: source
13 CRL       | revocation list
```

## Paths

- The lighthouse records each node's observed address and its self-reported
  local addresses, and answers REGISTER with one PEER per other online node.
- Handshakes go out over the relay and to every known endpoint at once; the
  first to complete wins.
- Every 5 s a node sends PING directly to the peer's current endpoint, or to all
  candidates if it has none. A PING is answered by PONG over the path it came on.
  A peer is "direct" for 15 s after a PONG arrives directly from it (proves both
  directions). Otherwise traffic goes inside RELAY through the lighthouse.
- `relay_only = true` in the config disables direct paths.

## Routing

- Outbound from TUN: destination in the mesh network -> that peer; else longest
  match among accepted subnet routes; else the chosen exit node; else drop.
- Inbound from peer P: source must be P's mesh IP, or in P's certified routes
  (if accepted), or anything if P is my chosen exit node. Destination must be my
  mesh IP, or, when I forward, inside my certified routes or anything outside
  the mesh network if my certificate allows exit.
- Forwarding nodes enable IP forwarding and masquerade mesh traffic leaving any
  other interface: `nft` (fallback `iptables`) on Linux, a `pf` anchor
  (`com.apple/meshd`) on macOS. Forwarding is on when the certificate grants it,
  unless `forward = false`.
- Clients accept subnet routes by default (`accept_routes`), skipping any that
  overlap a local interface's subnet, with a warning.
- Exit node: `exit_node = "name"` or `meshd up --exit-node name`. Installs
  `0.0.0.0/1` and `128.0.0.0/1` via the mesh, plus host routes via the original
  default gateway for the lighthouse and every peer endpoint. Removed on exit.

## Platform layer

- Linux: `/dev/net/tun`, `IFF_TUN | IFF_NO_PI`, interface `mesh0`.
- macOS: `utun` control socket; 4-byte address-family header added and stripped.
- MTU 1300. Configuration by shelling out to the OS tools.
- A `Device` trait hides the TUN so tests can use an in-memory device.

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
- `meshd status` prints a status file the daemon rewrites every few seconds:
  each peer, direct or relayed, last seen, routes in use.
- Ships `packaging/meshd.service`, `packaging/meshd-lighthouse.service` and
  `packaging/com.meshd.plist`.

## Build stages

1. Core mesh: certificates, CA commands, enrollment, sessions, lighthouse,
   relay, direct paths, TUN on both platforms, status.
2. Subnet routes.
3. Exit nodes.

## Testing

- Unit: certificate round-trip and tamper rejection, replay window, message codecs.
- Integration (in-process, loopback UDP, in-memory devices): enrollment and
  approval; two nodes exchange packets directly; same with `relay_only`;
  revoked node is refused; route and filter decisions.
- Linux end-to-end where the environment allows: network namespaces and real TUN.
- macOS: `cargo check --target aarch64-apple-darwin` in CI plus a macOS CI build;
  first real-hardware run is the owner's.

## Open questions

- **File ownership and the unprivileged lighthouse daemon.** The daemon is meant
  to run without access to `ca.key`, but today `init` creates every file owned by
  whoever ran it (normally root), with `lighthouse.key` at 0600 and `pending/`,
  `ca.lock` and the rest using the default umask. An unprivileged daemon could
  therefore neither read its own key nor write `pending/` or take `ca.lock`.
  Only the permission check on key files is done so far. The ownership model
  (for example `ca.key` root:root 0600 with `lighthouse.key`, `pending/` and the
  lock under a `meshd` group, or a separate directory for the CA) is deferred to
  the daemon change, where it can be settled together with the service units.
