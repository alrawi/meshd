# Cutting a release

Releases are built by `.github/workflows/release.yml` when a tag `vX.Y.Z` is
pushed. It builds `meshd` for four targets (x86_64 and aarch64 Linux musl,
aarch64 and x86_64 macOS), smoke-tests them, and publishes a GitHub Release with
the archives, their `.sha256` files and a combined `SHA256SUMS`.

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

To redo a failed release, delete the release and the tag
(`gh release delete vX.Y.Z --cleanup-tag --repo alrawi/meshd`), fix the problem
and tag again.

## Without a local clone

On GitHub: Releases, "Draft a new release", type the new tag `vX.Y.Z` (target
`main`), publish. Creating the tag starts the release workflow, which builds
every target and attaches the archives and `SHA256SUMS` to that release a few
minutes later.
