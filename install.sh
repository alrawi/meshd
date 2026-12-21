#!/bin/sh
# meshd installer: detects the OS and CPU, downloads the matching prebuilt
# archive from the GitHub release, verifies its checksum and installs the
# binary.
#
#   curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
#
# Options (as arguments after `sh -s --`, or as environment variables):
#   --version vX.Y.Z   MESHD_VERSION      release to install (default: latest)
#   --dir DIR          MESHD_INSTALL_DIR  where to put the binary (default: /usr/local/bin)
#   --keep             MESHD_KEEP=1       keep the unpacked archive (service files,
#                                         INSTALL.md) in ./meshd-<tag>-<target>
#   --help
#
# Every machine of one mesh must run the same release.

set -eu

REPO="alrawi/meshd"
BASE_URL="${MESHD_BASE_URL:-https://github.com/$REPO}"
VERSION="${MESHD_VERSION:-}"
INSTALL_DIR="${MESHD_INSTALL_DIR:-/usr/local/bin}"
KEEP="${MESHD_KEEP:-}"

say() { printf '%s\n' "$*"; }
die() { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'USAGE'
meshd installer: downloads the prebuilt binary for this machine and installs it.

  curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
  curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh -s -- --version vX.Y.Z

  --version vX.Y.Z   release to install (default: the latest)   [MESHD_VERSION]
  --dir DIR          where to put the binary (default: /usr/local/bin)   [MESHD_INSTALL_DIR]
  --keep             keep the unpacked archive (service files, INSTALL.md)   [MESHD_KEEP=1]
USAGE
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --dir) [ $# -ge 2 ] || die "--dir needs a value"; INSTALL_DIR="$2"; shift 2 ;;
    --dir=*) INSTALL_DIR="${1#*=}"; shift ;;
    --keep) KEEP=1; shift ;;
    -h|--help) usage ;;
    *) die "unknown option: $1 (try --help)" ;;
  esac
done

have() { command -v "$1" >/dev/null 2>&1; }

# --- what machine is this ---------------------------------------------------
os=$(uname -s)
arch=$(uname -m)
case "$os" in
  Linux)
    case "$arch" in
      x86_64|amd64) target="x86_64-unknown-linux-musl" ;;
      aarch64|arm64) target="aarch64-unknown-linux-musl" ;;
      *) die "no prebuilt binary for Linux on $arch; build from source (see docs/INSTALL.md)" ;;
    esac ;;
  Darwin)
    case "$arch" in
      arm64|aarch64) target="aarch64-apple-darwin" ;;
      x86_64)
        # A shell running under Rosetta on Apple Silicon reports x86_64.
        if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
          target="aarch64-apple-darwin"
        else
          target="x86_64-apple-darwin"
        fi ;;
      *) die "no prebuilt binary for macOS on $arch" ;;
    esac ;;
  *) die "no prebuilt binary for $os; meshd supports Linux and macOS" ;;
esac

# --- tools --------------------------------------------------------------------
if have curl; then
  fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
  # Prints the URL a redirect chain ends at, without downloading the page.
  final_url() { curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$1"; }
elif have wget; then
  fetch() { wget -q -O "$2" "$1"; }
  final_url() { wget -q -S --spider "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r'; }
else
  die "need curl or wget"
fi
# MESHD_BASE_URL may point at a plain-http test server; the https-only flags
# above would refuse it.
case "$BASE_URL" in
  http://*)
    if have curl; then
      fetch() { curl -fsSL -o "$2" "$1"; }
      final_url() { curl -fsSLI -o /dev/null -w '%{url_effective}' "$1"; }
    fi ;;
esac

if have sha256sum; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
elif have shasum; then
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  die "need sha256sum or shasum to verify the download"
fi
have tar || die "need tar"

# --- which release ------------------------------------------------------------
if [ -z "$VERSION" ]; then
  latest=$(final_url "$BASE_URL/releases/latest") || latest=""
  case "$latest" in
    */releases/tag/*) VERSION="${latest##*/releases/tag/}" ;;
    */releases|*/releases/)
      die "$REPO has no published release yet, so there is nothing to download. Publish one on $BASE_URL/releases (see packaging/RELEASING.md), then run this again." ;;
    *) die "could not reach $BASE_URL to find the latest release; check the network and try again" ;;
  esac
fi
case "$VERSION" in
  v[0-9]*) ;;
  [0-9]*) VERSION="v$VERSION" ;;
  *) die "not a release tag: $VERSION (expected vX.Y.Z)" ;;
esac
case "$VERSION" in
  *[!A-Za-z0-9._-]*) die "not a release tag: $VERSION" ;;
esac

name="meshd-$VERSION-$target"
url="$BASE_URL/releases/download/$VERSION/$name.tar.gz"

# --- download, verify, unpack ---------------------------------------------------
tmp=$(mktemp -d 2>/dev/null || mktemp -d -t meshd-install)
cleanup() { rm -rf "$tmp"; }
trap cleanup EXIT
trap 'cleanup; exit 130' INT TERM

say "meshd $VERSION for $target"
say "downloading $url"
fetch "$url" "$tmp/$name.tar.gz" || die "could not download $url
If release $VERSION was published in the last few minutes, its binaries are still being built: wait about five minutes and run this again. Otherwise check $BASE_URL/releases/tag/$VERSION."
fetch "$url.sha256" "$tmp/$name.tar.gz.sha256" || die "download failed: $url.sha256"

want=$(awk 'NR==1{print $1}' "$tmp/$name.tar.gz.sha256")
got=$(sha256 "$tmp/$name.tar.gz")
[ -n "$want" ] || die "empty checksum file"
[ "$want" = "$got" ] || die "checksum mismatch for $name.tar.gz (expected $want, got $got); not installing"
say "checksum ok"

tar -xzf "$tmp/$name.tar.gz" -C "$tmp"
bin="$tmp/$name/meshd"
[ -f "$bin" ] || die "archive does not contain $name/meshd"
chmod 0755 "$bin"
"$bin" --version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine"

# --- install --------------------------------------------------------------------
as_root() {
  if [ "$(id -u)" = "0" ]; then "$@"
  elif have sudo; then say "(using sudo to write to $INSTALL_DIR)"; sudo "$@"
  else die "cannot write to $INSTALL_DIR and sudo is not available; re-run as root or pass --dir"
  fi
}
if [ -d "$INSTALL_DIR" ] && [ -w "$INSTALL_DIR" ]; then
  install -m 0755 "$bin" "$INSTALL_DIR/meshd"
else
  [ -d "$INSTALL_DIR" ] || as_root mkdir -p "$INSTALL_DIR"
  as_root install -m 0755 "$bin" "$INSTALL_DIR/meshd"
fi

if [ -n "$KEEP" ]; then
  rm -rf "./$name"
  cp -R "$tmp/$name" "./$name"
  say "kept the archive contents in ./$name (packaging/ has the service files)"
fi

say "installed $("$INSTALL_DIR/meshd" --version) to $INSTALL_DIR/meshd"
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *) say "note: $INSTALL_DIR is not on your PATH" ;;
esac
say "next: https://github.com/$REPO/blob/$VERSION/docs/INSTALL.md"
