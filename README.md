# meshd

A lightweight mesh overlay for one person's computers. Each machine gets a
private mesh IP and talks to the others over UDP using meshd's own protocol
(Noise XX handshakes, certificates signed by a CA that lives on a public VPS
"lighthouse"). Direct paths are preferred; the lighthouse relays ciphertext
when NAT gets in the way. Targets macOS and Ubuntu Linux.

See [docs/DESIGN.md](docs/DESIGN.md) for the full design.

## Status

Early development. Working today, on loopback and in tests:

- certificates and revocation lists (`cert`), the file-backed CA and
  `lighthouse init`, `pending`, `approve`, `deny`, `revoke`, `list` (`ca`)
- UDP wire codecs (`wire`) and Noise sessions with replay protection (`session`)
- the protocol engine over real UDP sockets: the lighthouse daemon
  (`lighthouse`: enrollment, introductions, relay, CRL distribution), the node
  engine (`node`: lighthouse and peer sessions, direct and relayed paths,
  rekeying, routing and filtering from `routing`), and enrollment (`enroll`,
  `meshd join`)
- the TUN is hidden behind the `Device` trait (`device`), with an in-memory
  implementation for tests

Not there yet: the real TUN device, OS routes, forwarding/NAT setup and
interface enumeration (the platform layer, next). `meshd up` loads the node's
configuration and then reports that. Until then the engine runs only inside
tests (`tests/mesh.rs`).

## Build

```sh
cargo build --release
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

All dependencies are pure Rust, so macOS can be checked from Linux:

```sh
rustup target add aarch64-apple-darwin
cargo check --target aarch64-apple-darwin
```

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
meshd lighthouse init --network 10.77.0.0/24 --endpoint vps.example.com:51820
meshd lighthouse run --listen 0.0.0.0:51820      # runs until stopped
```

`init` prints a join string, `meshd://vps.example.com:51820/<CA key>`. The
daemon never reads `ca.key`; only `approve` and `revoke` do.

On each machine (as root, or give `--dir` a directory you own):

```sh
meshd join 'meshd://vps.example.com:51820/...' --name studio
# Verification code: 1A2B-3C4D-5E6F-7A8B
# Waiting for approval. On the lighthouse ...
```

`join` creates `node.key` first (mode 0600; an existing key is reused, so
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

Once a node is running (`meshd up`, when the platform layer lands) the daemon
writes its status every 5 seconds, and

```sh
meshd status
```

prints it: the lighthouse state and, for each peer, whether traffic goes
`direct`, `relayed` through the lighthouse or the peer is `idle`, plus its
endpoint, when it was last heard and the subnet routes or exit role in use.

Node settings live in `config.toml` (see DESIGN.md, "Commands and files"):
`relay_only`, `accept_routes`, `exit_node`, `forward`, `listen_port`,
`runtime_dir`.
