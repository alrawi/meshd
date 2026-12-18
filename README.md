# meshd

A lightweight mesh overlay for one person's computers. Each machine gets a
private mesh IP and talks to the others over UDP using meshd's own protocol
(Noise XX handshakes, certificates signed by a CA that lives on a public VPS
"lighthouse"). Direct paths are preferred; the lighthouse relays ciphertext
when NAT gets in the way. Targets macOS and Ubuntu Linux.

See [docs/DESIGN.md](docs/DESIGN.md) for the full design.

## Status

Early development. This repository currently contains the foundation only:

- certificates and revocation lists (`cert`)
- the file-backed CA and `lighthouse init`, `pending`, `approve`, `deny`,
  `revoke`, `list` commands (`ca`)
- UDP wire codecs (`wire`) and Noise sessions with replay protection (`session`)

Not implemented yet (the commands exist and report this): `lighthouse run`,
`join`, `up`, `status`. There is no networking, TUN, routing or NAT code yet.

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
