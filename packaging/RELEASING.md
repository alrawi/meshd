# Cutting a release

Releases are built by `.github/workflows/release.yml` when a tag `vX.Y.Z` is
pushed. It builds `meshd` for four targets (x86_64 and aarch64 Linux musl,
aarch64 and x86_64 macOS), smoke-tests them, and publishes a GitHub Release with
the archives, their `.sha256` files, `install.sh` and a combined `SHA256SUMS`.
The Rust version it builds with is `RUST_VERSION` in that file.

1. Bump `version` in `Cargo.toml` to `X.Y.Z`, then refresh the lock file so the
   `meshd` entry in `Cargo.lock` matches (`cargo update -p meshd --offline`, or
   any `cargo build`).
2. Commit and merge to `main` through a PR; wait for `ci` to be green.
3. Tag the merge commit and push the tag:

   ```sh
   git tag vX.Y.Z
   git push origin vX.Y.Z
   ```

The build fails if the tag (without the `v`) differs from the version in
`Cargo.toml`. Watch the run under the repository's Actions tab; the `publish
release` job only runs for tags. A pull request that edits `release.yml` builds
the same matrix with the version `0.0.0-<short sha>` and uploads workflow
artifacts without publishing.

**Third-party list.** After a change of dependencies run
`python3 packaging/third_party.py > THIRD_PARTY.md` (CI checks it). The archives
carry it, `LICENSE` and the full licence texts.

**The installer.** `meshd-setup` is the `install.sh` of the release's tag; keep
its `# meshd-setup-layout:` line, without which a newer wizard does not accept
the copy. `meshd-setup --upgrade` runs the `install.sh` that the new release's
archive carries. Say in `docs/INSTALL.md`, "Upgrading", that two releases work together
only after checking it (0.5 to 0.9 do: the wire format is the same).

**Same release everywhere.** Unless that section says otherwise, the lighthouse
and all nodes run the same release: a release that changes the wire format (a packet layout, a field)
must also bump the wire version, that is the labels `meshd-obfs-vN` in
`src/obfs.rs` (keep the old tag label as `DOMAIN_TAG_PREVIOUS`, so the new
release can name its predecessor in its log) and the Noise prologue
`meshd-vN` in `src/session.rs`, so that a mixed pair fails at the first
datagram instead of silently losing relayed packets. Say in the release notes
that upgrading means replacing the binary on every machine, **lighthouse
first**, and that nobody re-enrolls (keys, certificates and the mesh secret
are unchanged); the procedure is in `docs/INSTALL.md`, "Upgrading".

To redo a failed release, delete the release and the tag
(`gh release delete vX.Y.Z --cleanup-tag --repo alrawi/meshd`), fix the problem
and tag again.

## Without a local clone

Prefer pushing a tag where you can. A release made on the web page is "latest"
at once, before it has any file: until the build is through, every install and
upgrade fails. If the fingerprint job blocks the build (a new Chrome on the
runner), that lasts until the TLS client is mended, also for a security fix.
Nothing asks whether the tag is on `main` or `ci` was green: check both before
you publish.

On GitHub: Releases, "Draft a new release", type the new tag `vX.Y.Z` (target
`main`), publish. Creating the tag starts the release workflow, which builds
every target and attaches the archives and `SHA256SUMS` to that release a few
minutes later.
