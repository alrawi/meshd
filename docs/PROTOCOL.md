# meshd protocol

What two computers running meshd send each other, and the files and strings one
version makes and another reads. It is enough to write a second implementation.
Why things are so is in [DESIGN.md](DESIGN.md).

Conventions:

- All integers are unsigned and big-endian unless stated.
- `x[n]` is n bytes. `||` is concatenation.
- "Dropped" means: the receiver ignores it, sends no answer, and keeps its state.
- BLAKE2s-MAC(key, data) is keyed BLAKE2s with a 32-byte key and a **32-byte
  output**. Where 8 bytes are wanted, the output is cut. (A BLAKE2s made for an
  8-byte output gives different bytes.)

**Test vectors.** [`tests/vectors/protocol.toml`](../tests/vectors/protocol.toml)
holds keys, secrets, nonces and times, and the exact bytes that follow from them:
a datagram, the handshake, enrollment, one of every message in its DATA packet,
29 and 30 with bytes after their fields, a repair of a whole span and one with a
bitmap, the digest of a list of two nodes, both directions of the TCP stream, the
HTTPS upgrade, certificates, revocation list, join strings (one with an IPv6
address), `mesh.secrets`, a backup file, and a section `refused` with a byte
string for each of several layers that a program must not take. It is made from
the code (`tests/vectors.rs`), and
[`tests/vectors.py`](../tests/vectors.py) reads it with Python's standard library
alone, so it can start a second implementation. `tests/e2e/formats.sh` passes the
files and strings between the released programs and this one.

Contents:

1. [Parts and layers](#1-parts-and-layers)
2. [Obfuscated datagram](#2-obfuscated-datagram)
3. [Packets](#3-packets)
4. [Handshake](#4-handshake)
5. [Sessions](#5-sessions)
6. [Messages](#6-messages)
7. [Lighthouse, relay and paths](#7-lighthouse-relay-and-paths)
8. [Repair](#8-repair)
9. [Resting nodes](#9-resting-nodes)
10. [TCP fallback and its HTTPS form](#10-tcp-fallback-and-its-https-form)
11. [Enrollment and renewal](#11-enrollment-and-renewal)
12. [Certificates and revocation list](#12-certificates-and-revocation-list)
13. [Mesh secret, join string, rotation](#13-mesh-secret-join-string-rotation)
14. [Backup file](#14-backup-file)
15. [Limits and timings](#15-limits-and-timings)
16. [Compatibility](#16-compatibility)

## 1. Parts and layers

A mesh has one **lighthouse** (public address, holds the CA's signed records) and
**nodes**. Each node has a mesh IPv4 address and a certificate from the CA.
Nodes talk to each other directly over UDP, or through the lighthouse.

```
UDP datagram (or one TCP frame)
  obfuscation layer (key: mesh secret)
    packet: handshake, enrollment, or DATA
      DATA ciphertext (key: Noise session)
        message: PING, IP packet, REGISTER, RELAY, ...
          RELAY carries a whole packet, without an obfuscation layer of its own
```

Each program has one UDP socket for IPv4 and, where the machine has IPv6, a
second one for IPv6. Everything goes over them. The tunnel MTU is 1300.

## 2. Obfuscated datagram

Every UDP datagram and every TCP frame has this form.

```
datagram = nonce[24] || masked || tag[8]
masked   = XChaCha20(k_mask, nonce) XOR (ts u32 || len u16 || packet[len] || padding)
tag      = BLAKE2s-MAC(k_tag, nonce || masked), first 8 bytes

k_mask   = BLAKE2s-MAC(secret, "meshd-obfs-v4 k_mask")
k_tag    = BLAKE2s-MAC(secret, "meshd-obfs-v4 k_tag")
k_stream = BLAKE2s-MAC(secret, "meshd-obfs-v4 k_stream")     (section 10)
k_for    = BLAKE2s-MAC(secret, "meshd-obfs-v4 k_for")        (the mark, below)
```

`secret` is the 32-byte mesh secret. The XChaCha20 block counter starts at 0.

| | bytes |
| --- | --- |
| overhead (nonce, ts, len, tag) | 38 |
| largest datagram | 1472 |
| largest packet | 1434 |

The sender chooses a fresh random nonce for every datagram, also for a
retransmission. `ts` is its Unix time in seconds, low 32 bits.

The receiver does, in this order:

1. Drop if the length is below 38 or above 1472.
2. Check the tag, first with the current secret, then with the previous one while
   its grace time runs. Drop if neither fits.
3. Unmask. Drop if `len` is 0 or does not fit. Bytes after `packet` are padding.
   Except for the mark below, their value is not looked at: they are free for a
   later version. meshd sends zeros.
4. Only for HS1 and ENROLL_REQUEST: drop if `ts` differs from the own clock by
   more than 120 s (wrapping 32-bit difference). Drop if the nonce was accepted
   before. Accepted nonces are remembered for 245 s, at most 131 072 of them;
   when the cache is full, new HS1s and requests are dropped. Before a nonce is
   remembered the source is asked (per /64 for IPv6; over HTTPS the forwarded
   address): a lighthouse takes 64 at once from one, then 32 a second, HS1s and
   requests together; a node takes direct HS1s, 16 at once, then 4 a second. One
   source holds at most 8192 of the entries, the sources of an IPv6 /48 16 384.
   What is refused here is not remembered.

**The mark: whom a request is for.** From 1.0, a sender may say in an HS1 or
ENROLL_REQUEST whom it is for, in the first 8 bytes of the padding:

```
mark = BLAKE2s-MAC(k_for, receiver), first 8 bytes
receiver = "lighthouse" (10 bytes), or the computer's mesh IPv4 address (4 bytes)
```

`k_for` comes from the secret the datagram is sealed under. A receiver takes a
request whose 8 bytes are zero (0.8 and 0.9, or a sender that does not know) or
are its own mark, and drops every other one without an answer and without
remembering its nonce. A datagram with less than 8 bytes of padding has no mark.
meshd always has the room: see Padding. So a request recorded on its way to one
is not answered by another of the mesh.

An answer is sealed with the same secret as the datagram it answers. A
lighthouse seals everything it sends to a node on a session, asked for or not,
with the secret of the latest authenticated datagram of that session, for as long
as it accepts that secret: a node that has not heard of a new secret must be able
to read the SECRET that brings it. Everything else is sealed with the newest
secret the sender has.

### Padding

Padding is the sender's choice and the receiver accepts any amount. meshd sends:

| datagram carries | padding |
| --- | --- |
| HS1, HS2, HS3, enrollment | to at least 501 bytes, plus 0 to 255 random bytes |
| control message, `pad_data` = 0 | 0 to 63 random-length bytes |
| IP packet, `pad_data` = 0 | none |
| anything in DATA, `pad_data` = N | up to the next multiple of N, at most 1472 |
| anything in DATA, `pad_data` = mtu | to the largest datagram the link needs |

`pad_data` = N or mtu does not apply to handshake datagrams.

A link of 1500 bytes carries 1452 bytes in one datagram over IPv6. No padding of
meshd's takes a datagram past that on an IPv6 path: random padding stops there on
any path, and padding to a multiple of N, `mtu` and the padding inside a RELAY
stop there where the leg they are sent on is IPv6. A receiver accepts up to 1472
on either.

## 3. Packets

The first byte of the packet is its type.

| type | name | from → to | body |
| --- | --- | --- | --- |
| 0x01 | HS1 | initiator → responder | `init_idx u32 \|\| noise1` (not empty) |
| 0x02 | HS2 | responder → initiator | `resp_idx u32 \|\| init_idx u32 \|\| noise2` (not empty) |
| 0x03 | HS3 | initiator → responder | `resp_idx u32 \|\| noise3` (not empty) |
| 0x04 | DATA | both | `receiver_idx u32 \|\| counter u64 \|\| ciphertext` (16 bytes or more) |
| 0x10 | ENROLL_REQUEST | node → lighthouse | `pubkey[32] \|\| name_len u8 \|\| name` |
| 0x11 | ENROLL_PENDING | lighthouse → node | empty |
| 0x12 | ENROLL_ISSUED | lighthouse → node | `certificate` (the rest) |
| 0x13 | ENROLL_TAKEN | lighthouse → node | empty |

A packet with an unknown type, or too short, is dropped.

`init_idx` and `resp_idx` are numbers each side picks at random to find its own
session again. DATA carries the number the *receiver* picked.

A **cover frame** is a packet of the single byte 0xFE, padded like a handshake.
It is used on TCP (section 10). Like any unknown type it is dropped.

## 4. Handshake

`Noise_XX_25519_ChaChaPoly_BLAKE2s`, prologue the 8 bytes `meshd-v4`. The
static keys are the X25519 keys named in the certificates.

| message | Noise payload |
| --- | --- |
| noise1 (`e`) | empty. A non-empty payload is refused |
| noise2 (`e, ee, s, es`) | the responder's certificate, nothing else |
| noise3 (`s, se`) | the initiator's certificate, nothing else |

Each side accepts the other only if all of these hold:

- the certificate decodes (section 12) and its `pubkey` is the Noise static key;
- the CA's signature verifies, the time is within validity, and the serial is not
  on the revocation list;
- the initiator: the responder is what it called (a lighthouse certificate, or a
  node certificate with the mesh IP it wanted);
- the responder: a node certificate whose IP is inside the mesh network and is not
  the responder's own. If HS1 or HS3 came through the lighthouse, the IP is the
  one the RELAY named.

Order of events:

1. The initiator sends HS1, again every second, 5 times in all. Each time a new
   datagram with the same packet.
2. The responder answers HS2. For an HS1 it has seen (same `init_idx` and Noise
   bytes) it sends the same HS2 again. It keeps the half-open handshake 10 s.
3. The initiator sends HS3 and repeats it every second, at most 10 times, until
   an authenticated DATA packet arrives on the session.
4. The responder sends a **PING as its first message** at once. On a repeated HS3
   for a session it has not heard on, it sends another PING.

The initiator sends nothing but HS3 on the session before it has heard on it. The
responder may send at once, though nothing from type 29 on before a packet of the
initiator has arrived ([section 16](#16-compatibility)). Whatever packet arrives
first on a session, also with a message of a type the receiver does not know,
takes the session into use.

A message that fails in Noise itself (forged, cut, stale) changes nothing: the
handshake stays open for the real one. A responder lets it go after 4 third
messages that failed. A genuine message with a bad certificate ends the
handshake. (An initiator whose HS2 came with a certificate it cannot take may
start again at once; meshd does so 3 times.)

Where an HS2 is accepted from: a direct one only from an address the HS1 was sent
to; a relayed one only from the peer that was called; a lighthouse's HS2 never
through a relay.

## 5. Sessions

After the handshake each direction has its own key, as Noise `Split` gives them.
A DATA packet is one Noise transport message with `counter` as its nonce, sent in
the clear before it, and no associated data. The plaintext is one message.

- The counter starts at 0 and goes up by one per sealed message. 2^64-1 is never
  used.
- The receiver keeps a sliding window of **128** counters. A counter seen before,
  or older than the window, is dropped. The window moves only after the packet
  decrypted.
- DATA for an unknown `receiver_idx` is dropped.

Which session is used:

- Either side may start a handshake, and two at once give two sessions. A side
  **receives on all** of its sessions with a peer and **sends on the newest
  usable** one.
- Sessions per peer: a node keeps 8, the oldest going first. The lighthouse
  keeps 4 per node: besides the newest and the one it sends on, what goes first
  is the one that has been in use for the shortest time.
- A session ends with the certificate: when the newest certificate an end holds
  for the other is past its `not_after`, judged as in a handshake, or its serial
  is on a newly taken revocation list, the end drops all sessions with it at
  once. A newer certificate taken in time cuts nothing. A node drops the
  lighthouse's session in the same way. It goes on knowing a peer whose
  certificate has ended, without sessions or routes; only the routes of the exit
  node in use stay, so that nothing goes out directly. The lighthouse forgets
  such a node and closes its TCP connections. 0.8 and 0.9 look at `not_after` in
  the handshake only.
- The initiator of the newest session starts a new one after 1 hour. The
  responder does so about 15 minutes later if that session is still its newest.
  A session has no greatest age: where no new handshake succeeds the old one
  goes on, to the end of the certificate. So whoever can block the handshakes
  (on the way, and able to tell them from the rest: with the join string) can
  block every change of keys, and what is sent meanwhile hangs on one.
- A node drops all sessions of a peer it has heard nothing from for 60 s, and a
  session that is not the current one after 60 s without traffic. The lighthouse
  drops a session after 120 s without traffic.
- A node whose DATA from a relayed peer names an unknown session may start a
  handshake to that peer through the lighthouse (at most one every 3 s).

## 6. Messages

The first byte of the DATA plaintext is the message type.

| type | name | from → to |
| --- | --- | --- |
| 0 | PING | any → any |
| 1 | IP | node → node |
| 2 | PONG | any → any |
| 3–9 | unused | |
| 10 | REGISTER | node → lighthouse |
| 11 | PEER | lighthouse → node |
| 12 | RELAY | node ↔ lighthouse |
| 13 | CRL | lighthouse → node |
| 14 | PAD_DATA | lighthouse → node |
| 15 | SECRET | lighthouse → node |
| 16 | WEB | lighthouse → node |
| 17 | WEB_ACK | node → lighthouse |
| 18 | REST | node → lighthouse |
| 19 | REST_ACK | lighthouse → node |
| 20 | RING | lighthouse → node |
| 21 | REST_PROBE | node → lighthouse |
| 22 | PROBE_RING | lighthouse → node |
| 23 | PEER_LIST | lighthouse → node |
| 24 | PROBE_WAIT | lighthouse → node |
| 25 | PROBE_DONE | node → lighthouse |
| 26 | FLOW_IP | node → node |
| 27 | REPAIR | node → node |
| 28 | REPORT | node → node |
| 29 | REGISTER6 | node → lighthouse |
| 30 | PEER6 | lighthouse → node |
| 31 | CAPS | node → node |
| 32 | SIGNED_LIST | **Reserved for 1.1**: what the CA says about computers, signed by the CA. No 1.0 program sends it; 1.0 drops it. How it is divided over messages is not said here. It will also tell a node of every computer of the mesh: 1.0 holds an address against a local network only for a computer it has been in touch with |
| 33–255 | unused | |

An unknown type, or a message that does not have the form below, is dropped. The
session goes on. A node does not count it as a sign of life from a peer. (The
lighthouse counts any authenticated DATA as a sign of life.)

A receiver acts on a message only from the right side: what a lighthouse sends is
taken only on a session made with a lighthouse certificate, never from a peer and
never from inside a RELAY.

In the layouts, offsets count from the type byte at 0.

### 0 PING, 2 PONG (9 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 8 | nonce |

A PING is answered with a PONG with the same nonce, on the path it came by. The
lighthouse also sends PONG with nonce 0 as the end of its answer to a REGISTER.

### 1 IP

| offset | size | field |
| --- | --- | --- |
| 1 | 1 or more | one IPv4 packet |

The receiving node delivers it only if the addresses are allowed:

- source: the sender's mesh IP; or inside a subnet route of the sender's
  certificate that the receiver accepts; or, if the sender is the receiver's
  chosen exit node, an address outside the mesh that no route of another peer
  covers;
- destination: the receiver's mesh IP; or, if it forwards, a host in its own
  routes, or (exit node) an address outside the mesh that is not private or
  special.

**IPv6 inside the mesh.** Every computer has an IPv6 mesh address that no
certificate names, since it follows from what both ends know: `fd`, the first 5
bytes of BLAKE2s-256 of the ASCII text `meshd-ula-v1` followed by the CA's 32-byte
public key, 6 zero bytes, and the computer's 4-byte mesh IP. The first 6 bytes
are the mesh's /48. An IPv6 packet goes in IP (or FLOW_IP) like an IPv4 one,
told apart by its version nibble, and only to a peer whose CAPS says it takes
it. The receiver takes it if the source is the sender's IPv6 mesh address and the
destination its own, and drops it otherwise. A sender's own address in the /48
is never taken for an underlay address.

### 10 REGISTER

| offset | size | field |
| --- | --- | --- |
| 1 | 4 | secret epoch the node has. 0: "I have nothing", used by `meshd rekey` |
| 5 | 1 | n, 0 to 32 |
| 6 | 6·n | endpoints: IPv4[4], port u16 |

Total 6 + 6n bytes.

### 29 REGISTER6

| offset | size | field |
| --- | --- | --- |
| 1 | 1 | n, 0 to 32 |
| 2 | 18·n | endpoints: IPv6[16], port u16 |

Total 2 + 18n bytes. n = 0 means: no address to report. A node that has an IPv6
socket sends one after every REGISTER (none while it rests, [section
9](#9-resting-nodes)). It lists the addresses of its interfaces that are up, the
mesh interface and link-local and loopback addresses left out, each with the port
of its IPv6 socket, 31 at most. When they change it sends REGISTER and REGISTER6
at once.

It goes over UDP: to the lighthouse's IPv6 address if the node knows one,
otherwise to its usual address. The lighthouse also notes the source address if
the datagram came over IPv6 UDP. It does **not** move the session to that
address.

The lighthouse tells the others the source address first, then the listed ones
that are of use (below). It keeps what the last REGISTER6 said until it has taken
5 REGISTERs with no REGISTER6 among them, however long that takes, and then drops
it. Over which family, or TCP, a REGISTER comes makes no difference.

### 11 PEER

| offset | size | field |
| --- | --- | --- |
| 1 | 1 | n, 0 to 32 |
| 2 | 6·n | endpoints: IPv4[4], port u16 |
| 2+6n | the rest | the peer's certificate |

First comes the address the lighthouse saw, if the node speaks to it over IPv4
UDP (not for one on TCP or with its session over IPv6), then those the node
reported. n = 0 is valid. The receiver verifies the certificate itself.

### 30 PEER6

| offset | size | field |
| --- | --- | --- |
| 1 | 4 | the peer's mesh IPv4 address |
| 5 | 1 | n, 0 to 32 |
| 6 | 18·n | endpoints: IPv6[16], port u16 |

Total 6 + 18n bytes. Sent only to a node that has sent REGISTER6: after each PEER
it belongs to (with n = 0 if there is no address), and once for every peer that
has some, when the first REGISTER6 arrives. The lighthouse sends it only on a
session on which a packet of the node has arrived: on the one before the newest
if the newest has carried none yet, and not at all without such a session.

A node takes it from the lighthouse session only. The listed addresses replace
the IPv6 addresses it holds for the peer with that mesh IP, and leave the IPv4
ones; PEER in turn replaces the IPv4 ones only. It ignores a PEER6 for a peer it
does not hold. It leaves out addresses that are of no use: port 0, unspecified,
loopback, multicast, link- or site-local, anything in `::/96`, IPv4-mapped, the
lighthouse's own; and all of them if it has no IPv6 socket. With n = 0 the peer
has no address now, and a direct path already proven is kept until it falls
silent, as after a PEER with no endpoint.

### 12 RELAY

| offset | size | field |
| --- | --- | --- |
| 1 | 4 | mesh IP. To the lighthouse: destination. From it: source |
| 5 | 2 | pad |
| 7 | L | inner: one whole packet (section 3), L ≥ 1 |
| 7+L | pad | zeros. A non-zero byte here makes the message invalid |

L is the message length less 7 and `pad`. The lighthouse relays an inner packet
of at most **1398** bytes.

### 13 CRL

| offset | size | field |
| --- | --- | --- |
| 1 | the rest | the revocation list (section 12) |

### 14 PAD_DATA (3 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 2 | 0 = off; 2 to 1472 = bucket size; 0xFFFF = mtu. Other values are refused |

The mesh-wide default. A node's own setting goes before it.

### 15 SECRET (45 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 4 | epoch, 1 or more |
| 5 | 32 | the secret, not all zero |
| 37 | 8 | Unix time until which the previous secret is good; 0 = not at all |

### 16 WEB, 17 WEB_ACK

| offset | size | field |
| --- | --- | --- |
| 1 | 0 to 324 | UTF-8 text: the web address `DOMAIN[:PORT]/PATH` (section 10). Empty: the HTTPS fallback is off |

The node answers WEB with WEB_ACK holding the same text, once it has stored it.
Text that is not a web address changes nothing.

### 18 REST (49 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 8 | nonce |
| 9 | 8 | answers: the nonce of the RING it answers; 0 to begin |
| 17 | 4 | ring_in: seconds, 1 to 7200 (the lighthouse ignores others) |
| 21 | 4 | secret epoch the node has |
| 25 | 8 | version of the CRL the node has; 0 = none |
| 33 | 16 | digest of the node list the node has |

The digest is the first 16 bytes of SHA-256 over, for every node of the list in
order of mesh IP:

```
u64 length of certificate || certificate || u64 number of endpoints || (IPv4[4] || port u16)*
```

with certificate and endpoints exactly as the last PEER gave them. IPv6
addresses are not part of it.

### 19 REST_ACK, 20 RING, 22 PROBE_RING (9 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 8 | nonce of the REST or REST_PROBE |

### 21 REST_PROBE (13 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 8 | nonce |
| 9 | 4 | ring_in, seconds, 1 to 7200 |

### 23 PEER_LIST

| offset | size | field |
| --- | --- | --- |
| 1 | 4·n | the mesh IPs of all the other nodes there are, n ≤ 300 |

### 24 PROBE_WAIT (17 bytes)

| offset | size | field |
| --- | --- | --- |
| 1 | 8 | nonce of the REST_PROBE |
| 9 | 4 | ask again in, seconds |
| 13 | 4 | the turn is expected in about, seconds |

### 25 PROBE_DONE (1 byte)

No body.

### 26 FLOW_IP

| offset | size | field |
| --- | --- | --- |
| 1 | 1 | flow |
| 2 | 2 | fseq: number within the flow |
| 4 | 1 or more | one IPv4 packet |

### 27 REPAIR

| offset | size | field |
| --- | --- | --- |
| 1 | 4 | base: low 32 bits of the first counter covered |
| 5 | 1 | span, 1 to 240 |
| 6 | 1 | kind of set: 0 = all of the span, 1 = bitmap. Other values are refused |
| 7 | 2 | seed |
| 9 | 2 | hold_ms |
| 11 | 0, or ⌈span/8⌉ | kind 1: bitmap; bit i (least significant first) = counter base+i |
| then | 6 to 1328 | repair symbol |

In a bitmap, bits past the span are 0, and it names at least one counter and not
all of them.

### 28 REPORT

| offset | size | field |
| --- | --- | --- |
| 1 | 8 | highest: highest counter received on this session |
| 9 | 8 | received: datagrams received on it |
| 17 | 8 | silent: counters lost in gaps of silence |
| 25 | 2 | age_ms: how long ago `highest` arrived |
| 27 | 8 | missing: lowest counter not received |
| 35 | 0 to 128 | bitmap: bit i (least significant first) = counter missing+1+i arrived |

Refused unless: highest < 2^64-1; received, silent and missing are each at most
highest+1; and the bitmap is at most ⌈(highest − missing)/8⌉ bytes.

`missing` is the lowest counter the receiver still waits for (highest + 1 if
none). One that a REPAIR restored counts as received. One it has given up on does
not count: it gives up after the hold time, after an IP, and on what is more than
1024 below `highest`, where the bitmap could not reach the newest. `silent`
counts the counters lost while nothing arrived for more than 80 ms, if 8 or more
were lost in that gap.

A REPORT is about the session it is sealed in.

### 31 CAPS

| offset | size | field |
| --- | --- | --- |
| 1 | 4 | flags, u32 |

Bytes after these 5 are ignored, and so are bits that are not known.

| bit | value | meaning |
| --- | --- | --- |
| 0 | 1 | IPv6 packets may be sent to me |
| 1 | 2 | as an exit node, I carry IPv6 as well |

A node that takes IPv6 sends it to a peer when the first packet of the peer
arrives on a session, and again with the PINGs it sends that peer (never before a
packet of the peer has arrived on the session). There is no answer. It says what
holds for the sender now: the latest one on the newest session counts; while
that session is less than 10 s old and none has come on it, the one of an earlier
session; with no session, the last one. A peer that never sends one takes no IPv6 (0.8, 0.9, and `ipv6 =
false`), and nothing else changes towards it.

## 7. Lighthouse, relay and paths

**Registration.** A node sends REGISTER every 10 s (±20 %), and at once when a
lighthouse session comes up or its addresses change. The lighthouse honours 3 in
a burst and then 1 a second per session, and the same, separately, for
REGISTER6. The answer, on the session and path the REGISTER came by:

1. a PEER (then PEER6, see above) for every other node heard from in the last 60 s;
2. CRL, if there is one;
3. PAD_DATA;
4. WEB, if the lighthouse announces an address;
5. PONG with nonce 0, always;
6. SECRET last, if the node's epoch is behind.

The lighthouse also sends on its own: PEER (to the others, when a node appears or
its addresses change, at most once a second per node), CRL (when it changes),
SECRET (on rotation), WEB (when it changes). A node that hears nothing from the
lighthouse for 35 s starts a new handshake with it.

**Where the lighthouse sends.** To the session and address of the node's latest
authenticated packet. A packet of an older session within 250 ms of data on a
newer one does not move it. REGISTER6 never moves it. The source address of a
datagram is not authenticated: a copy that arrives first moves the node's path
until its next packet.

**Relaying.** A node sends RELAY with the destination's mesh IP. The lighthouse
drops it if the destination is the sender, is not online (60 s), or inner is over
1398 bytes. It sends RELAY on with the sender's mesh IP taken from the sender's
session, never from the message. Inner packets whose first byte is not 0x04 are
handshakes: 32 in a burst, then 8 a second per sender. A node handles the inner
packet like a datagram from that peer. There is one hop only. A RELAY in a late
packet of an older session is carried all the same.

**Endpoints.** Lighthouse and node both drop an endpoint with port 0, or an
address in 0.0.0.0/8, loopback, 169.254/16, multicast, 240/4, the mesh network,
or the lighthouse's own address. For the lighthouse those are the address it
listens on, if it is a specific one, and what the endpoint in `mesh.toml` names,
both IPv4: the lighthouse does not look for its own IPv6 addresses (a node
drops the one it knows the lighthouse by).

**Direct paths.** A node PINGs a peer's endpoints every 5 s (±20 %). The peer is
direct only after a PONG arrives **directly**, from an address a PING was sent
to, with that PING's nonce, within 5 s, on the session the data uses. That lasts
15 s after each such PONG. Otherwise traffic goes through RELAY, and each round
also sends one PING that way: without it an idle relayed pair would lose its
sessions after 60 s. A node must
therefore answer every PING promptly, on the session and path it came by.

**Handshake to a peer** goes to its endpoints and through the lighthouse.

## 8. Repair

Repair is optional. A program that does none of it drops types 26, 27 and 28 as
unknown, so:

- send FLOW_IP or REPAIR only to a peer that has sent a REPORT on that session;
- accept a plain IP message at any time.

meshd sends REPORTs unasked only with `repair = "on"`; with `auto` (the default)
it sends them once the peer has used the new messages; with `off`, never. It does
not repair over TCP, or with `pad_data = "mtu"`.

FLOW_IP: flow 0 is delivered at once. Flows 1 to 255 are delivered in `fseq`
order; the receiver holds what follows a gap for a limited time, then goes on.
`fseq` counts per flow and wraps. How packets are grouped into flows is the
sender's choice.

IP says: nothing before this will be repaired. The receiver hands over all it
holds. An IP whose counter is below that of the newest FLOW_IP or REPAIR was only
late and says nothing. A restored packet passes the same address checks as one
that arrived.

**The code.** Symbols over GF(2^8), polynomial 0x11d. The symbol of an IP packet
sent as FLOW_IP in the datagram with counter c is

```
u16 packet length || flow u8 || fseq u16 || packet
```

and the REPAIR symbol is the sum, over the counters c of its set, of
`coefficient(seed, c) · symbol(c)`, shorter symbols padded with zeros.

```
coefficient(seed, c):                      all arithmetic modulo 2^32
    x = seed * 2654435761  XOR  (low 32 bits of c) * 2246822519
    x = x XOR (x >> 15)
    x = x * 2654435761
    x = x XOR (x >> 13)
    return (x mod 255) + 1
```

`hold_ms` is how long the receiver is to hold what follows a gap, at most 2500.

`base` is read against the counter r of the REPAIR's own datagram: with
`back = (low 32 bits of r) − base` (modulo 2^32), the first counter is r − back.
The receiver drops a REPAIR with back < span or back ≥ 4096.

Longest packet in FLOW_IP: 1365. Longest packet that can be repaired: 1323.

## 9. Resting nodes

Optional (`stealth`). Only over the TCP stream; over UDP, REST and REST_PROBE are
ignored.

1. A node with no traffic sends REST with `answers` = 0. The lighthouse replies
   REST_ACK. No REST_ACK: it cannot do this, and the node does not rest.
2. The lighthouse sends RING after `ring_in` seconds. The node answers with a new
   REST, `answers` = the ring's nonce.
3. For each REST the lighthouse first sends what the node lacks by its three
   fields: PEERs (and PEER6) if the digest differs, then PEER_LIST; CRL if newer;
   SECRET if the epoch is behind. REST_ACK comes after these. PEER_LIST is left
   out in the lighthouse's first 60 s and when there are more than 300 nodes; a
   list that did not change the node's digest is not sent again for an hour.
4. The lighthouse counts a resting node as online until 30 s after the ring was
   due and keeps its session and connection. If nothing came by then it closes
   the connection; the session goes 120 s later.
5. A resting node is not sent address changes, except that a subnet router which
   comes back is told at once (at most once a minute to each resting node). It is
   sent relayed packets, revocations and secrets at once.
6. After the REST, a REGISTER (epoch not 0) or RELAY ends the rest, and so does
   anything that arrives on the resting session by another path than the resting
   connection.

A resting node drops the peers that PEER_LIST does not name (but its chosen exit
node).

A node may open extra connections, each with its own session, to measure how long
a silent connection lives: it sends REST_PROBE and nothing else. The lighthouse
sends PROBE_RING after `ring_in` seconds, or PROBE_WAIT at once if it is another
node's turn. The lighthouse closes a probe connection 5 s after its ring.
PROBE_DONE ends a node's turn and counts only on the node's ordinary session,
not on a probe connection. A node that was told to wait loses its place 3 minutes
after the time given. At most 12 such connections a node.

A node that stops sending for a long time must reckon with peers dropping its
sessions after 60 s: meshd stops sending on peer sessions after 50 s of rest and
goes on receiving on them.

## 10. TCP fallback and its HTTPS form

One TCP connection from node to lighthouse, by default port 443, carrying the
datagrams of section 2.

```
node → lighthouse:  nonce_c[24] frame frame ...
lighthouse → node:  nonce_s[24] frame frame ...
frame = masked_len[2] || datagram[len]
```

- `masked_len` = len XOR the next 2 bytes of a key stream. The stream is XChaCha20
  with the sender's `nonce_c` or `nonce_s` as nonce and the key
  BLAKE2s-MAC(k_stream, `"meshd-stream c2s"`) for node → lighthouse,
  BLAKE2s-MAC(k_stream, `"meshd-stream s2c"`) for the other way. Two bytes per
  frame, in order.
- len is 38 to 1472.
- Both directions use the secret with which the node's first length was masked,
  to the end of the connection; the datagrams inside follow section 2. After a
  rotation the node makes a new connection, and the lighthouse closes those of a
  secret it no longer accepts.
- The node's first frame is an HS1 or an ENROLL_REQUEST. It is checked like a
  datagram (tag, `ts`, nonce cache). The lighthouse tries the current secret and
  the previous one.
- The lighthouse sends nothing, not even `nonce_s`, before that frame is accepted.
- meshd puts a cover frame after the first frame, in the same write. It also
  writes each nonce together with the first frame that follows it. Neither is
  required.
- A wrong length or a wrong tag ends the connection, and so does a later HS1 or
  ENROLL_REQUEST whose `ts` is out or whose nonce was accepted before. One that
  is refused for its source's limit, because the nonce cache is full, or because
  it is for somebody else is dropped, and the connection goes on. (A first frame
  refused for any of these ends it.)
- At most 2^32 frames in one direction.
- Only the lighthouse session, enrollment, and RELAY use it. There is no TCP
  between nodes.
- The lighthouse listens over IPv6 too, on the same port at the address it has
  UDP on over IPv6 (for a `--listen-tcp` address that is for all addresses or is
  the one of its UDP). A node that knows both addresses of the lighthouse and
  gets nowhere at one tries the other, and back. 0.8 and 0.9 use IPv4 only.

Times and caps: a connection must authenticate within 10 to 15 s; an
authenticated connection that sends nothing for 90 s is closed (resting ones
excepted); enrollment connections live 60 s; a node has 2 connections.

**HTTPS form.** The same byte stream inside TLS, after one WebSocket upgrade:

```
TLS to the lighthouse's address, SNI = DOMAIN, certificate verified
GET /PATH HTTP/1.1
Host: DOMAIN[:PORT]
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: <16 random bytes, base64>

HTTP/1.1 101 Switching Protocols     with Sec-WebSocket-Accept as RFC 6455
then: the stream above, raw. No WebSocket frames.
```

DOMAIN is a name of two or more labels, not an IP address. PATH is 22 to 64
characters of `A-Z a-z 0-9 _ -`. More headers are allowed. A web server in front
passes the connection to the lighthouse on the loopback and must add
`X-Forwarded-For` with the client's address, IPv4 or IPv6, without brackets, zone
or port; the last entry counts. (0.8 and 0.9 take an IPv4 address, or one written
as IPv4-mapped IPv6.) The head is at most 8192 bytes. Anything else gets 404.

## 11. Enrollment and renewal

```
meshd join                               lighthouse
  ENROLL_REQUEST (every 3 s ± 20 %)  →
                                     ←   ENROLL_PENDING   not approved yet
                                     ←   ENROLL_ISSUED    cert for this name and key
                                     ←   ENROLL_TAKEN     name belongs to another key
```

- `name` matches `[a-z0-9-]{1,32}` and does not begin with `-`. A request with any other name, or with bytes
  after the name, is dropped. The name `lighthouse` is reserved: no answer.
- Each request is a new datagram. The node gives up after 1 hour, and on
  3 polls in a row that brought ENROLL_TAKEN and no ENROLL_PENDING.
- Both ends show a code: the first 8 bytes of SHA-256(name || pubkey), in
  upper-case hex as `XXXX-XXXX-XXXX-XXXX`. The operator compares it.
- The node takes a certificate only if the CA signed it, it is a node
  certificate, and name and key are its own.
- The lighthouse limits requests: per source address 10 then 1 a second, in all
  100 then 20 a second. Over that there is no answer.

**Renewal** uses no message of its own. A node whose certificate is due (less
than 90 days left, or a third of its life if the life is under 270 days) sends
ENROLL_REQUEST with its own name and key: 10 minutes after start, then daily, on
the lighthouse's address or TCP stream. The answer ENROLL_ISSUED holds the newest
certificate. The node takes it only if kind, key, name, mesh IP and prefix are
unchanged, `not_after` and `serial` are higher, and it verifies. It then starts a
new lighthouse handshake; peers get it by PEER.

## 12. Certificates and revocation list

The CA key is Ed25519. Signatures are checked strictly (no malleable or
small-order forms).

**Certificate**

| offset | size | field |
| --- | --- | --- |
| 0 | 1 | version = 1 |
| 1 | 1 | kind: 0 node, 1 lighthouse |
| 2 | 8 | serial |
| 10 | 1 | name length n |
| 11 | n | name, `[a-z0-9-]{1,32}` |
| 11+n | 4 | mesh IPv4 address |
| 15+n | 1 | prefix length of the mesh network, ≤ 32 |
| 16+n | 32 | X25519 public key, not all zero and none of low order |
| 48+n | 1 | flags: bit 0 = may be exit node. Other bits must be 0 |
| 49+n | 8 | not_before, Unix seconds |
| 57+n | 8 | not_after, Unix seconds |
| 65+n | 1 | number of routes r, ≤ 32 |
| 66+n | 5·r | routes: IPv4[4], prefix u8 ≤ 32, no host bits |
| 66+n+5r | 64 | Ed25519 signature over `"meshd-cert-v1" \|\| all bytes before` |

No byte may follow. At most 322 bytes. Valid from `not_before` to `not_after`,
both included. The CA sets `not_before` 300 s in the past.

**Revocation list**

| offset | size | field |
| --- | --- | --- |
| 0 | 8 | version |
| 8 | 4 | count c |
| 12 | 8·c | serials, strictly ascending |
| 12+8c | 64 | Ed25519 signature over `"meshd-crl-v1" \|\| all bytes before` |

The length must be exactly 76 + 8c. The CA makes c ≤ 163, so that the list fits
one datagram over IPv6 too. 0.8 and 0.9 allow 166, which fits IPv4 and TCP: such
a list is read and sent as it is. A node takes a list only if the signature verifies and its version
is higher than the one it has.

A node that takes a list keeps it on disk, so that it still counts after a
restart, and at once drops every peer whose certificate is on it, with all
sessions. A lighthouse drops sessions, node and TCP connections and sends the
list to all others.

**Which certificate counts.** Serials order certificates. Of two valid
certificates for one mesh address the one with the higher serial counts: an end
refuses one with another key and a serial that is not higher, also in a
handshake, and when
the key changes it drops the sessions made with the old one. Serials are never
used twice.

## 13. Mesh secret, join string, rotation

**Join string**

```
meshd://HOST:PORT/CAKEY/SECRET[/EPOCH][?tcp=T[&web=W] | ?web=W]
```

| part | form |
| --- | --- |
| HOST:PORT | lighthouse, UDP. HOST is a name or IPv4 address (letters, digits, `.`, `-`), or an IPv6 address in brackets without zone (0.8 and 0.9 refuse that); PORT 1–65535 |
| CAKEY, SECRET | 32 bytes each, base64url without padding |
| EPOCH | decimal, ≥ 1. Absent = 1 |
| tcp=T | `PORT` or `HOST:PORT` of the TCP fallback. Absent = port 443 on HOST |
| web=W | `DOMAIN[:PORT]/PATH` of the HTTPS fallback |

A string with any other part, or with `tcp=` after `web=`, is refused.

**Rotation.** The secret has an epoch, 1 at first, one higher with each change.
Both ends keep the current one and, until a given time, the previous one. The
grace time is 7 days by default, 90 at most, and may be 0. The epoch never goes
on the wire in the clear. A receiver finds the key by trying.

A lighthouse sends SECRET only to a node whose certificate is valid at that
moment and not on its newest list, and reads that list again before it sends a
new secret to anybody. `meshd rekey`, which says epoch 0, takes whatever epoch
the lighthouse sends.

A node takes a SECRET only if its epoch is higher than its own and the secret
differs from those it has. It keeps the old one as previous only if the epoch is
one higher and the time given is in the future (cut to 90 days from now).

**`mesh.secrets`** (in `secrets/` of the state directory, mode 0600) is TOML:

```
epoch = 2
current = "<base64, standard, with padding>"
previous = "<base64>"            # optional
previous_not_after = 1800000000  # optional, Unix seconds
```

Other keys are refused. `previous` and `previous_not_after` come together or not
at all, and not with epoch 1. A `mesh.secret` file of one base64 line, from 0.2, is
read as epoch 1.

## 14. Backup file

Written and read by the lighthouse only.

```
"meshdbak" || version u8 = 1 || log_n u8 || r u8 || p u8 || salt[16] || nonce[12]
|| AES-256-GCM(plain, aad = the 40 bytes before) || tag[16]
```

Key: scrypt(password, salt, N = 2^log_n, r, p), 32 bytes. Written with log_n 17,
r 8, p 1; read with log_n 10–17, r 1–8, p 1–4.

```
plain = created u64 || entry*
entry = name_len u8 || name || mode u16 || data_len u32 || data
```

`name` is a file or directory of the state directory, at most one level down
(`issued/studio.cert`), a directory ending in `/`. At most 16 MiB in all.

A name of more than one level below the directory, or with a part that begins
with a dot, is refused. A file that `restore` does not know is put back as it is,
and named; `format` ([section 16](#16-compatibility)) says when that is not
enough.

## 15. Limits and timings

What one side relies on from the other. "±20 %" is random jitter. "Per source
address" means per /64 for IPv6, everywhere.

| what | value |
| --- | --- |
| longest IP packet | 1368 |
| peers a node knows at most | 1024 |
| HS1 retransmission | every 1 s ±20 %, 5 in all |
| HS3 retransmission | every 1 s, at most 10 |
| responder keeps a half-open handshake | 10 s, or until the 4th third message that fails |
| half-open: lighthouse | 256, 32 per source address, 128 per IPv6 /48 |
| half-open: node | 128 direct and 128 relayed, 4 per source, 16 per IPv6 /48 |
| HS1 accepted by the lighthouse, per source address | 64, then 32/s |
| nonces remembered | for 245 s, 131 072 in all, 8192 per source address, 16 384 per IPv6 /48 |
| entries to the nonce cache, per source address | lighthouse 64, then 32/s; node (direct HS1) 16, then 4/s |
| enrollment requests the lighthouse answers | per source address 10, then 1/s; in all 100, then 20/s |
| HS1 accepted by a node, direct | per address 16 then 4/s; in all 256/s |
| HS1 accepted by a node, relayed, per peer | 8 then 2/s |
| relayed handshake packets, per sending node | 32 then 8/s |
| replay window | 128 counters |
| new session | after 1 h |
| sessions kept | node 8 per peer; lighthouse 4 per node |
| REGISTER | every 10 s ±20 %; at most 3 then 1/s are honoured |
| lighthouse counts a node online | 60 s after its last packet |
| node gives up on the lighthouse | 35 s without a packet from it |
| lighthouse drops an idle session | 120 s |
| PING | every 5 s ±20 % |
| direct after a PONG | 15 s |
| peer dead | 60 s without a packet |
| `ts` window | ±120 s: clocks must agree to within 2 minutes |
| TCP: authenticate within | 10–15 s |
| TCP: idle connection closed | 90 s |
| TCP: connections not yet authenticated | 256 in all, 8 per source address, 32 per IPv6 /48 |
| TCP: authenticated | 1024 in all, 32 per source address; 2 per node |
| TCP: of those, for enrollment | 64 in all, 8 per source address, 32 per IPv6 /48; each 60 s |
| node turns to TCP (`auto`) | 10 s without the lighthouse over UDP |

## 16. Compatibility

**The promise.** Every 1.x talks to every 1.x, and to 0.8 and 0.9.

0.8 and 0.9 do not know the messages from 29 up, and drop them.

### What is frozen

These never get longer and get no new flags or values in 1.x:

- **messages 0 to 28**;
- **the handshake**: the Noise pattern, the prologue `meshd-v4`, and the three
  payloads (empty, certificate, certificate);
- **the certificate** and **the revocation list**, byte for byte.

0.8 and 0.9 drop anything longer, so a softer reader in 1.0 would help nobody.

Also unchanged in 1.x: the datagram form, the three key labels, the mark and its
label, the TCP framing and its two labels, the existing packet types, the meaning of every message number, and
that the responder's first message on a new session is a PING. (A node learns
from the first message that the session works; if it cannot read that one, it
does not switch to the session as it should.) The replay window may grow, not
shrink.

### From message 29 on

This holds for REGISTER6 (29), PEER6 (30), CAPS (31), the signed list (32) and
every later message:

- a receiver **ignores what follows the fields it knows**;
- a receiver **ignores bits it does not know**.

So such a message may get new fields at its end, and new flags, and can be sent
to any peer that takes the message at all.

- What the CA signs is an exception: the signature covers every byte of the
  signed part, also those a receiver does not know, begins with a label of its
  own (as `meshd-cert-v1` and `meshd-crl-v1` do), carries a version that only
  goes up, and is checked before anything in it is used.
- An ignored field or bit may only add something. What takes a right away, or
  turns a protection on, must not be sent in a form that an older program may
  ignore. The absence of CAPS or of any other new message must never turn a
  protection off: anybody on the way can make a datagram get lost.

### How something new is added

1. A **new message type**. Unknown types are dropped and the session goes on,
   also in 0.8 and 0.9. Send it only where it may safely be lost, or after the
   peer has shown that it takes it (as REGISTER6 before PEER6, REPORT before
   FLOW_IP). Never send a message from 29 on over a session before a packet of
   the other side has arrived on that session: the PING that goes first can be
   lost or overtaken, and 0.8 and 0.9 do not take a session into use properly if
   the first message to arrive is one they do not know.
2. An **entry in the signed list** (32), for what the CA says about a computer.
3. A **new packet type**, for a new handshake only. Unknown packet types are
   dropped; a lighthouse relays them like handshakes (32, then 8 a second).
   Whatever handshake made a session, its data goes as 0x04 with the receiver's
   index: 1.0 relays no other type at speed. Over TCP the first frame stays an
   HS1 or ENROLL_REQUEST. A program must not go back to an older handshake with a
   computer that is known to have the newer one because of silence alone.

**CAPS** is new in 1.0. 0.8 and 0.9 drop it and say nothing, so a 1.0 node sends
them no IPv6 and speaks IPv4 with them as before.

### Strings and files

The join string and `mesh.secrets` go on **refusing a part they do not know,
with a message that says so**: better than half understood. A new part needs a
new minor version on both ends (where it is used by one end only, on that one).
So that every 1.x still talks to every 1.x, a lighthouse can always give a join
string without the new part (as `--no-web` does). The message for an unknown key in `config.toml` or `mesh.secrets`
adds that a newer meshd may have written it.

### The state directories

The lighthouse directory may hold a file `format`: one integer, the layout of
the directory; absent means 1. 1.0 reads it and writes none. If the number is
higher than the program knows, every command that opens the directory stops and a
running lighthouse ends, and both say that a newer meshd wrote it. If the file
holds no number (white space around it aside), they stop too, and say that it
cannot be read. The exit status is then 78. The one command that goes through is `lighthouse migrate` with nothing
to move, which does and says nothing: the service runs it before the daemon. A
backup holds the file like any other, and `restore` refuses it in the same way.

**The number is raised only when an older program would do harm** in the
directory, such as handing out a number twice or accepting what was revoked,
and then by the release that first writes such a directory, and its service file
must stop restarts at status 78 (that file stays installed when somebody goes
back). 1.0's does not, so there the daemon is started again every 5 seconds and
logs one line each time. 0.8 and 0.9 do not read the file.

A computer's directory has no such mark.

### What a 1.0 program does with more than it knows

| what | more bytes at the end | unknown value or flag |
| --- | --- | --- |
| datagram padding | any bytes, ignored; the first 8 of an HS1 or ENROLL_REQUEST are the mark (section 2) | another mark: dropped |
| packet type | — | dropped |
| message type | — | dropped, session unharmed |
| HS1, HS2, HS3 and their payloads | refused | — |
| DATA | refused (does not decrypt) | — |
| ENROLL_REQUEST, _PENDING, _TAKEN | refused | — |
| ENROLL_ISSUED, certificate | refused | version, kind, flags: refused |
| revocation list | refused | — |
| PING, PONG, REGISTER, PAD_DATA, SECRET, REST, REST_ACK, RING, REST_PROBE, PROBE_RING, PROBE_WAIT, PROBE_DONE | refused | PAD_DATA value, epoch 0: refused |
| PEER | refused (read as part of the certificate) | as for the certificate |
| RELAY | taken for padding or inner packet: a non-zero byte in the padding is refused | — |
| CRL | refused | — |
| WEB, WEB_ACK | read as part of the text, which is then no address: no effect | — |
| PEER_LIST | read as more addresses; a length that is not a multiple of 4 is refused | — |
| IP, FLOW_IP | part of the packet; meshd cuts an IPv4 packet at its own length | — |
| REPAIR | read as part of the symbol | kind of set: refused |
| REPORT | read as part of the bitmap; refused if too long | — |
| REGISTER6, PEER6, CAPS, SIGNED_LIST and later | **ignored** (but n over 32 in REGISTER6 or PEER6: refused) | **ignored** |
| join string | — | unknown query or path part: refused |
| `mesh.secrets` | — | unknown key: refused |
| backup file | refused | version other than 1, a name that leads elsewhere: refused. An unknown file is put back |
| `format` in the lighthouse directory | white space: ignored | above 1, or no number: refused |

"Refused" means the whole message, packet, string or file.
