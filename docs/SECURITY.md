# Security

What meshd protects, what it does not, and what to do when something is lost.
The wire details are in [PROTOCOL.md](PROTOCOL.md).

meshd has had no review by an independent outside party.

## What the protection rests on

- **The CA key** (on the lighthouse, `ca.key`) signs every certificate and the
  revocation list. Whoever has it *is* the mesh.
- **A computer's own key** (`node.key`) and certificate say who it is. All
  traffic between two computers is encrypted and authenticated between those
  two (Noise XX), also when the lighthouse relays it.
- **The mesh secret**, one for everybody, wraps every datagram so that it looks
  like random bytes, and keeps meshd silent towards anyone without it. It is
  not what keeps a member out or traffic private.

## Against whom

**Somebody on the way** (the café's router, a provider). Cannot read or change
what you send, pose as a computer of the mesh, or usefully replay what they
recorded. They do see which addresses talk to each other, when and how much,
and they can slow, drop or block it. Packet sizes are hidden only with
`pad_data`. A network that blocks all unrecognised traffic blocks meshd's UDP;
the HTTPS fallback looks much like a browser, but is no promise against a
determined censor, and your domain name is visible in it.

A network you are on can also hand out addresses of the mesh's own range
(`10.77.0.0/24` unless you chose another; it is no secret). The address of a
computer of the mesh that this one knows stays that computer's: what is sent to
it goes into the mesh, whatever that network says. A computer is known once the
two have been in touch, and until it is revoked, also after its certificate has
ended: a clock that somebody else sets changes nothing about it. Every other
address of that network is as it was. All of this holds while meshd runs.

- **Linux** also takes nothing from that network in such a computer's name, but
  for a DHCP server's answer (UDP from port 67 to port 68) where one there has
  the address. What only goes *through* a router with that address goes on.
- **macOS** has no such rule: a datagram from that network can reach the Mac's
  local address in a computer's name (an answer to it goes to that computer).
  And where the Mac's router itself has a computer's address, meshd puts in no
  route, which would take the Mac off the internet: what is sent there goes to
  the router and not to that computer, and `meshd status` says so.

**A stranger who scans your server.** Gets no answer on the UDP port. With the
TCP fallback the port is seen to be open, but nothing is sent before a valid
first message. With the HTTPS fallback they see your web server and its
ordinary answers. None of this stops someone from flooding the server.

**Someone who holds the join string** but is no member (it leaked). Can
recognise the mesh's traffic, get the lighthouse's certificate (its name and the
mesh network), and the same from every computer whose UDP port they reach: its
name, mesh address, the routes it offers and whether it is an exit node. They
can also disturb new connections, and ask to join, also under a name you are
about to use. A join string with the old secret does this for the grace time of
a rotation (7 days), so also a laptop that was stolen and revoked. They join
only if you approve them: always compare the verification code and pass it
(`meshd approve NAME --code ...`). Then rotate the secret.

**A member of the mesh that turned hostile.** It cannot pose as another member,
read what two others send each other, or give itself routes or the exit role:
those are in the certificate. But **meshd has no rules between members**: it can
reach every service every other member offers on its mesh address, as on a
shared LAN, so keep passwords and firewalls on those services. It learns the
names and addresses of the others, and it can load them and the lighthouse with
traffic. If it is your exit node or a subnet router, it sees what you send
through it, as any router does. Revoke it.

**Someone who controls the project's GitHub account.** Whoever can push to
`main`, publish a release or change a workflow runs code as root on every
computer that installs or upgrades from then on. Computers already set up are
not touched until somebody upgrades them: meshd does not update itself. The
checksum comes from the same place as the download, so it finds a damaged one,
not a forged one. All of this rests on two-factor sign-in on the account and on
nobody else having write access.

**A stolen laptop.** The keys are files that only root can read, **without a
password**. Whoever can read the disk is that computer until you revoke it:
encrypt your disks.

**A server that was broken into.** Two cases.

- *Only the lighthouse program misbehaves.* With the packaged systemd service
  it cannot read `ca.key` or change what was issued. It can see who talks to
  whom, stop relaying, list false requests to join (another reason to compare
  the code) and confuse computers with a false mesh secret. It cannot read
  relayed traffic. But it runs as root, and the service's limits are not a wall
  against an intruder who can run code in it (abstract sockets, for one, cannot
  be hidden by any mount: `multipathd` and `iscsid` have one on Ubuntu): after a
  real break-in, assume the next case.
- *Root on the server* (the intruder, or the provider itself). **The whole mesh
  is lost**: `ca.key` lies there so that certificates can be renewed. The
  intruder can issue a certificate for any name and address, stand between any
  two computers and read and change their traffic, and give themselves routes
  that pull your traffic to them. There is no way to replace the CA key of a
  running mesh: make a new one.

**Somebody on the same network as a computer** (Linux) does not reach its mesh
address, nor send packets in a member's name: they are dropped unless they came
through the mesh. A Mac does not have this rule yet.

## What meshd does not protect against

- Someone with root on one of your computers.
- A local network inside the mesh range, for the computers this one has not been
  in touch with yet (one that has just joined knows none): whoever holds such an
  address there answers for it. Any other `.mesh` name, and every one while
  meshd does not run, is asked of the network's name server, which can answer
  what it likes. Nor is IPv6 guarded that way, but to use that takes the mesh's
  `fd..` prefix, which nobody gets without the join string.
- A route of a local network that is narrower than a subnet route you use
  through the mesh takes that traffic on macOS (`meshd status` says so), as the
  same network at a café does on either system.
- Anything an exit node's destination or provider sees: from there on, traffic
  is as unprotected as it would be from that machine.
- Hiding that you use a server, or traffic analysis by someone who watches it.
- A revoked certificate on a computer whose clock is set back: a certificate
  leaves the revocation list a day after it has ended, and a computer that then
  believes an earlier date takes it again. That needs the revoked computer's
  key and control of the other's clock. A computer that was off from before a
  revocation until the certificate had left the list also keeps that computer's
  name and address (it makes no connection with it); deleting `peers.cache`
  while meshd is stopped ends that.
- With an exit node: IPv6 goes through it only from a Linux client through a
  Linux exit node that has IPv6 of its own; otherwise it is refused while the
  exit is in use. DNS is not managed: a name server on your own network is asked
  directly, and on Linux systemd-resolved asks a public one that belongs to a
  link past the exit node too (`meshd status` warns; INSTALL.md says what to
  set). An exit that was in use and falls silent stays chosen, and nothing
  goes out directly. Traffic does go out directly if the exit never came up,
  after a restart or stop of meshd, or when it is no longer allowed
  (`exit_strict = true`, Linux, blocks that while meshd runs). On a Mac, meshd ends the TCP
  connections opened before the exit came up (`pf` rules; QUIC is blocked for
  90 s so that its connections are given up), but **other UDP opened before may
  go on directly**, and so may, before macOS 26, connections of programs on
  macOS's own network code (Safari, Mail) until these are restarted; so do
  programs that bind to the network interface and,
  where `pf` cannot be used (status says so), everything opened before. The
  rules are no firewall: they let nothing in, and where they would overrule a
  `block` of another firewall meshd does not load them.
- Reaching a Mac's mesh address from its local network: meshd puts in no rule
  for it on a Mac that is no router and relies on macOS, which, as tested on
  macOS 26.7.3, takes no packet for that address from another link (IPv4 and
  IPv6). On a Mac that is a router, a pf rule of meshd's drops them over IPv4;
  over IPv6 it is macOS alone (see INSTALL.md). Linux has meshd's own rule;
  where the mesh network holds a computer's local network, that network is let
  in, and whoever is on it can send with any address in it that is not a known
  computer's.
- With an exit node, a hostile local network: a route it hands out (DHCP, IPv6
  router advertisement) wins over the exit route, `exit_strict` included, and
  that traffic leaves past the tunnel, where the network sees and can answer it.
  meshd names such routes in `meshd status` and the log at its next refresh; it
  does not remove or block them, and a route that looks like the local network
  itself is not noticed.
- A firewall rule of your own for `mesh0` that is written for IPv4 only: the
  mesh carries IPv6 too (`ipv6 = false` switches it off).
- Revocation reaching a computer that cannot reach the lighthouse. Until it gets
  the new list it still trusts the old certificate.
- Flooding and other ways of simply stopping it.

Other users of a computer that runs meshd can read its status file
(`/run/meshd/status`: the peers' names and addresses, inside and outside the
mesh, and the routes) where the runtime directory is open to them, as the Linux
service makes it: `meshd status` needs no root there.

## Which key lies where

| what | where | if somebody else gets it | if you lose it |
| --- | --- | --- | --- |
| `ca.key` | lighthouse, `/var/lib/meshd` | the mesh is theirs: new mesh | nothing can be approved, renewed or revoked: restore, or new mesh |
| `lighthouse.key` | same | they can pose as your lighthouse if they also get its traffic: treat as `ca.key` | restore, or new mesh |
| mesh secret | lighthouse and every member, `secrets/`; in every join string | they can recognise and knock: rotate | members ask again with `meshd rekey` |
| `node.key`, `node.cert` | each member, `/etc/meshd` | they are that computer: revoke | join again |
| backup file and its password | where you put it | the file alone: they can guess the password at their leisure. Both: new mesh | make a new backup now |

A certificate lasts 730 days (the lighthouse's 3650) and is renewed by itself
while the computer connects. The backup password needs at least 12 characters;
use a long random one, since it is all that protects `ca.key` in the file.

## What to do

**A computer is lost or stolen.** On the server:

1. `sudo meshd revoke NAME --rotate-secret`. With `--grace 0` the old secret
   stops at once; computers that are off just then need `meshd rekey` later.
2. `meshd lighthouse join-string` gives the new string for computers you add.
3. Make a new backup.
4. Change whatever else was on that computer: passwords, other keys.

A computer that cannot reach the lighthouse learns of the revocation only when
it next does.

**The join string leaked.** `sudo meshd lighthouse rotate-secret`, then look at
`meshd pending` and `meshd deny` what you do not know.

**The server is gone, but not in other hands.** Restore the backup on a new one
([INSTALL.md](INSTALL.md#backup-and-restore)). Revoke again whatever you revoked
after the backup was made. Without a backup: a new mesh, as below.

**The server or `ca.key` is in other hands.**

1. Stop meshd on every computer at once (`sudo systemctl stop meshd`; on a Mac,
   unload the launchd job). Switch the old lighthouse off if you still can.
2. On a clean server, `meshd lighthouse init`. Do **not** restore a backup of
   the old mesh: it holds the same CA key.
3. On every computer, move `/etc/meshd` away, then `meshd join` with the new
   join string, and approve it with its code.
4. Change the passwords that crossed the old mesh.

## Reporting a fault

Please report a security fault privately: on the repository's **Security** tab,
**Report a vulnerability**. If that button is not there, open an issue that says
only that you have a security report, without details, and ask how to send it.
Say which version (`meshd --version`), what you did and what happened.
