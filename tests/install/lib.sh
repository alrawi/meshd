# Test helpers, sourced by run.sh. POSIX sh.
# shellcheck disable=SC2034,SC2154,SC2329,SC2317,SC2015,SC2086,SC2143,SC2153,SC1091
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# the version of this tree, which a meshd built from it reports
THIS=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/Cargo.toml" | head -n 1)
[ -n "$THIS" ] || { echo "no version in $ROOT/Cargo.toml"; exit 2; }
FAKE_BIN="$HERE/fakes"
export FAKE_BIN
PASS=0; FAIL=0; TESTNO=0

: "${MESHD_REAL:?set MESHD_REAL to a real meshd binary (the v0.3.0 release)}"
REAL_MESHD="$MESHD_REAL"; export REAL_MESHD
SHIM="$FAKE_BIN/meshd-shim"
PKG="${PKG:-$ROOT/packaging}"
BASEPATH="$PATH"
# the script under test (another copy can be named, to see a test fail on it)
SCRIPT="${MESHD_TEST_SCRIPT:-$ROOT/install.sh}"
# (resolved: on a Mac $TMPDIR is behind a link, and the tests name exact paths)
WORK=$(cd "$(mktemp -d)" && pwd -P)
BGPIDS=""
trap 'for p in $BGPIDS; do kill "$p" 2>/dev/null; done; rm -rf "$WORK"' EXIT

pass() { PASS=$((PASS + 1)); printf '  ok   %s\n' "$1"; }
fail() { FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/       | /' | head -n 40; }

# assertions look at $OUT (installer output), $RC, $T (test dir)
a_rc() {
  if [ "$RC" != "$1" ]; then fail "$2 (exit $RC, wanted $1)" "$(tail -n 25 "$T/out")"; return; fi
  if [ "$1" = 0 ] && ar_bad=$(stray_stderr); then fail "$2 (unexpected lines on stderr)" "$ar_bad"; return; fi
  pass "$2"
}
# lines on stderr of the last run that are not the installer's own messages
stray_stderr() {
  [ -s "$T/err" ] || return 1
  grep -Ev '^(warning:|  |$)' "$T/err"
}
a_out() { if grep -Fq -- "$1" "$T/out"; then pass "$2"; else fail "$2 (output lacks: $1)" "$(tail -n 25 "$T/out")"; fi; }
a_noout() { if grep -Fq -- "$1" "$T/out"; then fail "$2 (output has: $1)" "$(grep -F -- "$1" "$T/out")"; else pass "$2"; fi; }
a_asked() { # N what: the number of yes/no questions that were asked
  aa_n=$(grep -Eo '\[(Y/n|y/N)\]' "$T/out" | wc -l | tr -d ' ')
  if [ "$aa_n" = "$1" ]; then pass "$2"; else fail "$2 (asked $aa_n, wanted $1)" "$(tail -n 25 "$T/out")"; fi
}
a_log() { if grep -Fq -- "$1" "$FAKE_LOG"; then pass "$2"; else fail "$2 (tool log lacks: $1)" "$(cat "$FAKE_LOG")"; fi; }
a_nolog() { if grep -Fq -- "$1" "$FAKE_LOG"; then fail "$2 (tool log has: $1)" "$(grep -F -- "$1" "$FAKE_LOG")"; else pass "$2"; fi; }
a_file() { if [ -e "$1" ]; then pass "$2"; else fail "$2 (missing $1)"; fi; }
a_nofile() { if [ -e "$1" ]; then fail "$2 (exists: $1)"; else pass "$2"; fi; }
a_grep() { if grep -Eq -- "$1" "$2"; then pass "$3"; else fail "$3 (no match for /$1/ in $2)" "$(tail -n 15 "$2")"; fi; }
a_nogrep() { if grep -Eq -- "$1" "$2"; then fail "$3 (found /$1/ in $2)"; else pass "$3"; fi; }

PORTN=0
# Every port the tests listen on stays below the ephemeral ranges (Linux from
# 32768, macOS from 49152), where any outgoing connection may hold one:
# P is 20001 to 22995 (P + 2000 at most 24995), the TCP tests' P + 6000 is
# 26001 to 28996. That is room for 1000 tests.
next_port() { PORTN=$((PORTN + 1)); P=$((20000 + ($$ % 400) * 5 + PORTN)); }

new_test() { # name
  TESTNO=$((TESTNO + 1))
  printf '\n[%s] %s\n' "$TESTNO" "$1"
  T="$WORK/t$TESTNO"; mkdir -p "$T/bin" "$T/units" "$T/fake"; : > "$T/err"
  FAKE_STATE="$T/fake"; FAKE_LOG="$T/fake/calls.log"; : > "$FAKE_LOG"
  export FAKE_STATE FAKE_LOG
  MESHD_STATE_DIR="$T/lh"; MESHD_NODE_DIR="$T/node"; MESHD_UNIT_DIR="$T/units"
  export MESHD_STATE_DIR MESHD_NODE_DIR MESHD_UNIT_DIR
  MESHD_TEST_SYSTEMD=1; MESHD_POLL_SLEEP=0; MESHD_PROBE_TRIES=6; export MESHD_PROBE_TRIES; MESHD_TTY=/nonexistent/tty
  export MESHD_TEST_SYSTEMD MESHD_POLL_SLEEP MESHD_TTY
  # the machine's TUN device, /proc and friends are stand-ins
  MESHD_TUN_DEV="$T/tun"; : > "$MESHD_TUN_DEV"
  MESHD_MODULES_DIR="$T/modules-load.d"; MESHD_PROC="$T/proc"; MESHD_DOCKERENV="$T/dockerenv"
  MESHD_LOG_FILE="$T/meshd.log"; mkdir -p "$T/proc/1" "$T/proc/sys/kernel"
  MESHD_RAW_BASE="http://127.0.0.1:1/raw"; export MESHD_RAW_BASE
  export MESHD_TUN_DEV MESHD_MODULES_DIR MESHD_PROC MESHD_DOCKERENV MESHD_LOG_FILE
  # who owns what is the fake ls's say; the safe directory is a test one
  MESHD_LS="$FAKE_BIN/ls-owner"; MESHD_SAFE_DIR="$T/safe/meshd/bin"
  export MESHD_LS MESHD_SAFE_DIR
  unset FAKE_PROBE FAKE_LEFTOVER FAKE_DUMP_ENV MESHD_BASE_URL FAKE_VIRT FAKE_RUN FAKE_JOIN FAKE_LEFT_OUT FAKE_REVOKED FAKE_SUDO_CLOUD FAKE_SUDO_DENY FAKE_UID FAKE_UNAME_S FAKE_UNAME_M FAKE_DNS_FAIL FAKE_NTP FAKE_SKEW FAKE_SRC FAKE_HOSTNAME FAKE_PUBLIC_IP NO_COLOR
  LANG=C.UTF-8; export LANG
  next_port
  BGPIDS_T=""
}

# stderr is kept apart too: a run that succeeds prints nothing on it but its own
# warnings (a_rc 0 checks), so a failing command inside it cannot go unnoticed.
# The output file has stdout first, then stderr.
split_run() { # stdinfile command...
  sr_in="$1"; shift
  "$@" >"$T/out" 2>"$T/err" <"$sr_in" || RC=$?
  cat "$T/err" >>"$T/out"
}
# run the installer: --binary/--packaging/--dir point at test doubles
run_installer() {
  RC=0
  split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@"
}
# with stdin from a file (for --join-string -)
run_installer_in() { # stdinfile args...
  RC=0; ri_in="$1"; shift
  split_run "$ri_in" env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@"
}
# TTY from an answers file: one answer per line
run_answers() { # answersfile args...
  RC=0; ra_in="$1"; shift
  split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY="$ra_in" sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@"
}
# on a pseudo-terminal: SCRIPTFILE then args
run_pty() {
  RC=0; rp_s="$1"; shift
  env PATH="$FAKE_BIN:$BASEPATH" MESHD_TTY=/dev/tty python3 -I "$HERE/pty_run.py" "$T/out" "$rp_s" -- \
    sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@" || RC=$?
}

# a real lighthouse in the background: init (unless done) and run on loopback
start_lighthouse() { # dir port
  "$REAL_MESHD" lighthouse init --network 10.77.0.0/24 --endpoint "127.0.0.1:$2" --dir "$1" >/dev/null
  "$REAL_MESHD" lighthouse run --dir "$1" --listen "127.0.0.1:$2" >"$T/lh.log" 2>&1 &
  BGPIDS="$BGPIDS $!"; LH_PID=$!
  sleep 1
}
stop_bg() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }
join_string() { "$REAL_MESHD" lighthouse join-string --dir "$1" | grep -o 'meshd://[^ ]*'; }

# approves every request that appears, with the code the node shows
start_approver() { # lhdir
  (
    while :; do
      "$REAL_MESHD" pending --dir "$1" 2>/dev/null | sed -n 's/^\([a-z0-9-]*\) *code \([0-9A-F-]*\).*/\1 \2/p' | while read -r n c; do
        case "$n" in meshd-selftest) continue ;; esac
        "$REAL_MESHD" approve "$n" --code "$c" --dir "$1" >/dev/null 2>&1
      done
      sleep 1
    done
  ) &
  BGPIDS="$BGPIDS $!"; APPROVER=$!
}

# sample every process's argv while a command runs; fails if $2 appears
snapshot_ps() { while :; do ps -eo args >> "$1"; sleep 0.2; done; }
tree_sum() { find "$@" -type f 2>/dev/null | sort | while read -r f; do printf '%s %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done; }

# run the installer in its own process group for SECS seconds, then stop it
run_installer_for() { # secs args...
  rf_s="$1"; shift
  env PATH="$FAKE_BIN:$BASEPATH" python3 -I -c 'import os,sys; os.setsid(); os.execvp(sys.argv[1], sys.argv[1:])' sh "$SCRIPT" --binary "$SHIM" --packaging "$PKG" --dir "$T/bin" "$@" \
    >"$T/out" 2>&1 </dev/null &
  rf_pid=$!
  sleep "$rf_s"
  /bin/kill -TERM -- "-$rf_pid" 2>/dev/null || kill -TERM "$rf_pid" 2>/dev/null
  wait "$rf_pid" 2>/dev/null; RC=$?
}

# a local release server; files go under $T/srv (see fake_release.py)
start_release_server() {
  mkdir -p "$T/srv"
  python3 -I "$HERE/fake_release.py" "$T/srv" "$T/srv.port" >"$T/srv.err" 2>&1 &
  BGPIDS="$BGPIDS $!"
  sr_n=0
  while [ ! -f "$T/srv.port" ] && [ "$sr_n" -lt 300 ]; do sleep 0.1; sr_n=$((sr_n + 1)); done
  [ -f "$T/srv.port" ] || fail "the local release server did not start" "$(cat "$T/srv.err")"
  SRV="http://127.0.0.1:$(cat "$T/srv.port")"
  MESHD_BASE_URL="$SRV"; MESHD_RAW_BASE="$SRV/raw"; export MESHD_BASE_URL MESHD_RAW_BASE
}
serve_raw() { mkdir -p "$T/srv/raw/$1"; cp "$2" "$T/srv/raw/$1/install.sh"; } # ref file
# the script piped into sh, from directory $T/cwd
run_piped() {
  RC=0; mkdir -p "$T/cwd"
  # shellcheck disable=SC2016
  (cd "$T/cwd" && env PATH="$FAKE_BIN:$BASEPATH" sh -c 'cat "$1" | { shift; sh -s -- "$@"; }' sh "$SCRIPT" --dir "$T/bin" "$@") \
    >"$T/out" 2>&1 </dev/null || RC=$?
}

# releases v0.3.0 and v0.3.1 (the same program, another version number)
make_release() { # tag
  target=x86_64-unknown-linux-musl; n="meshd-$1-$target"; d="$T/build/$n"
  mkdir -p "$d/packaging" "$T/srv/dl/$1"; cp "$PKG"/meshd.service "$PKG"/meshd-lighthouse.service "$PKG"/meshd-renew.service "$PKG"/meshd-renew.timer "$PKG"/com.meshd.plist "$d/packaging/"
  # shellcheck disable=SC2016
  printf '#!/bin/sh\n[ "$1" = --version ] && { echo "meshd %s"; exit 0; }\nexec "%s" "$@"\n' "${1#v}" "$SHIM" > "$d/meshd"
  chmod 755 "$d/meshd"
  (cd "$T/build" && tar -czf "$T/srv/dl/$1/$n.tar.gz" "$n")
  (cd "$T/srv/dl/$1" && sha256sum "$n.tar.gz" 2>/dev/null || shasum -a 256 "$n.tar.gz") > "$T/srv/dl/$1/$n.tar.gz.sha256"
}
run_dl() { # args: the installer as a user runs it, downloading
  RC=0; split_run /dev/null env PATH="$FAKE_BIN:$BASEPATH" sh "$SCRIPT" --dir "$T/bin" "$@"
}

# who owns what, as the fake ls tells it
mark_user() { printf '%s 501 rwxr-xr-x\n' "$1" >> "$T/fake/unsafe"; }   # someone else's
mark_group() { printf '%s 0 rwxrwxr-x\n' "$1" >> "$T/fake/unsafe"; }    # group-writable
mark_user_file() { # until it is replaced
  # shellcheck disable=SC2012  # (only the inode number is read)
  printf '%s 501 rwxr-xr-x %s\n' "$1" "$(PATH=/bin:/usr/bin ls -di "$1" | awk '{print $1}')" >> "$T/fake/unsafe"
}
mark_clear() { rm -f "$T/fake/unsafe"; }
a_link() { # LINK TARGET WHAT
  if [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ]; then pass "$3"; else fail "$3 ($1 is not a link to $2)" "$(ls -l "$1" 2>&1; tail -n 25 "$T/out")"; fi
}
mode_of() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
owner_of() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }

# a release with a REAL meshd in it (the tag it reports is its own)
make_real_release() { # tag binary
  target=x86_64-unknown-linux-musl; n="meshd-$1-$target"; d="$T/build/$n"
  mkdir -p "$d/packaging" "$T/srv/dl/$1"; cp "$PKG"/meshd.service "$PKG"/meshd-lighthouse.service "$PKG"/meshd-renew.service "$PKG"/meshd-renew.timer "$PKG"/com.meshd.plist "$d/packaging/"
  cp "$2" "$d/meshd"; chmod 755 "$d/meshd"
  (cd "$T/build" && tar -czf "$T/srv/dl/$1/$n.tar.gz" "$n")
  (cd "$T/srv/dl/$1" && sha256sum "$n.tar.gz" 2>/dev/null || shasum -a 256 "$n.tar.gz") > "$T/srv/dl/$1/$n.tar.gz.sha256"
}
