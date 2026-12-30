#!/usr/bin/env bash
# Files and strings between the released programs and this build, both ways:
# certificates, revocation list, join string, mesh secrets, the lighthouse's
# state directory and its backup. On the loopback interface; needs no root and
# makes no network interface.
#
#     cargo build && tests/e2e/formats.sh [0.8.0] [0.9.0]    (default: both)
#
# Needs: python3 and what `compat.sh fetch` needs (curl, sha256sum, tar).
#
# 1 the files of the test vectors (tests/vectors/), as the release reads them
#   and as this build reads them;
# 2 a lighthouse set up, used and backed up by one program, taken over by the
#   other: the release first, then this build.
#
# What a computer keeps in its own directory is tried by compat.sh, which
# upgrades computers in place and goes back.
#
# Prints PASS/FAIL per assertion; exits non-zero if any failed. What a release
# cannot do is said (SKIP) and counted; 0.8.0 alone lacks something.
set -u

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
MESHD=${MESHD:-$HERE/../../target/debug/meshd}
CACHE=${COMPAT_CACHE:-$HERE/../../target/compat}
PORT=${FORMATS_PORT:-47820}

OLDS=("$@")
[ ${#OLDS[@]} -gt 0 ] || OLDS=(0.8.0 0.9.0)
"$HERE/compat.sh" fetch "${OLDS[@]}" || { echo "cannot get the released programs" >&2; exit 2; }
if [ ! -x "$MESHD" ]; then echo "no meshd binary at $MESHD (cargo build first, or set MESHD)" >&2; exit 2; fi
command -v python3 >/dev/null || { echo "missing tool: python3" >&2; exit 2; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/meshd-formats.XXXXXX")
LH_PID=""
PASSES=0
FAILS=0
SKIPS=0
skip() { echo "SKIP: $*"; SKIPS=$((SKIPS + 1)); }
pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
ok() { # desc cmd...
  local d=$1; shift
  if "$@" >>"$WORK/log" 2>&1; then pass "$d"; else fail "$d"; fi
}
same() { # desc expected actual
  if [ -n "$2" ] && [ "$2" = "$3" ]; then pass "$1"; else
    fail "$1"; printf '  expected: %s\n  got:      %s\n' "$2" "$3"
  fi
}
stop_lh() {
  [ -n "$LH_PID" ] || return 0
  kill -TERM "$LH_PID" 2>/dev/null
  wait "$LH_PID" 2>/dev/null
  LH_PID=""
}
cleanup() {
  local rc=$?
  trap - EXIT
  stop_lh
  if [ "$FAILS" != 0 ] || [ "$rc" != 0 ]; then echo "----- log"; tail -n 60 "$WORK/log" "$WORK"/*.lh.log 2>/dev/null; fi
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM HUP

join_string_in() { grep -o 'meshd://[^ ]*' | head -1; }
# name, mesh IP and serial of every computer of `meshd list` (the releases word
# the rest of the line differently)
computers() { "$1" list --dir "$2" 2>>"$WORK/log" | awk '{ print $1, $2, $3, $4 }'; }
# Backup and restore came with 0.9.0. Told by the number and not by asking the
# program: a build that lost the command must fail, not be left out.
has_backup() { [ "$1" != 0.8.0 ]; }

enroll() { # lighthouse-program joining-program approving-program dir join-string name
  local lh=$1 joiner=$2 approver=$3 dir=$4 string=$5 name=$6 j code=""
  "$lh" lighthouse run --dir "$dir/lh" --listen "127.0.0.1:$PORT" >>"$dir.lh.log" 2>&1 &
  LH_PID=$!
  "$joiner" join "$string" --name "$name" --dir "$dir/$name" --poll-ms 200 --timeout-secs 40 >>"$WORK/log" 2>&1 &
  j=$!
  for _ in $(seq 100); do
    code=$("$approver" pending --dir "$dir/lh" 2>/dev/null | awk -v n="$name" '$1 == n { print $3 }')
    [ -n "$code" ] && break
    sleep 0.2
  done
  "$approver" approve "$name" --code "$code" --dir "$dir/lh" >>"$WORK/log" 2>&1
  wait "$j"
  local rc=$?
  stop_lh
  return "$rc"
}

takeover() { # label maker reader
  local t=$1 maker=$2 reader=$3 dir string made read
  dir=$WORK/$(echo "$t" | tr -c 'a-z0-9.\n' '-')
  mkdir -p "$dir"
  string=$("$maker" lighthouse init --dir "$dir/lh" --network 10.78.0.0/24 \
    --endpoint "127.0.0.1:$PORT" --tcp-port 8443 2>>"$WORK/log" | join_string_in)
  ok "$t: the maker enrolls a computer" enroll "$maker" "$maker" "$maker" "$dir" "$string" one
  ok "$t: and a second one" enroll "$maker" "$maker" "$maker" "$dir" "$string" two
  ok "$t: and revokes it" "$maker" revoke two --dir "$dir/lh"
  ok "$t: the maker sets the HTTPS fallback" "$maker" lighthouse web mesh.example.com --dir "$dir/lh"
  ok "$t: the maker rotates the secret" "$maker" lighthouse rotate-secret --dir "$dir/lh"

  made=$("$maker" lighthouse join-string --dir "$dir/lh" 2>>"$WORK/log" | join_string_in)
  read=$("$reader" lighthouse join-string --dir "$dir/lh" 2>>"$WORK/log" | join_string_in)
  same "$t: the reader gives the same join string (epoch, TCP and HTTPS parts)" "$made" "$read"
  case $made in */2\?*web=mesh.example.com/*) pass "$t: the string has those parts" ;; *) fail "$t: the string has those parts: $made" ;; esac
  same "$t: the reader lists the same computers" \
    "$(computers "$maker" "$dir/lh")" "$(computers "$reader" "$dir/lh")"
  # the reader serves the maker's directory: certificates, the list and the
  # secrets are taken, and a computer of the reader's version joins
  ok "$t: a computer of the reader joins at the maker's lighthouse directory" \
    enroll "$reader" "$reader" "$reader" "$dir" "$made" three
  same "$t: its certificate takes the next address" 10.78.0.4 \
    "$(computers "$reader" "$dir/lh" | awk '$1 == "three" { print $2 }')"
  ok "$t: the reader revokes the maker's computer" "$reader" revoke one --dir "$dir/lh"
  same "$t: and the maker reads the reader's list" \
    "$(computers "$reader" "$dir/lh")" "$(computers "$maker" "$dir/lh")"

  if ! has_backup "$v"; then
    skip "$t: backup and restore: $v has neither"
    return
  fi
  printf 'formats test password\n' >"$dir/password"
  chmod 600 "$dir/password"
  ok "$t: the maker writes a backup" "$maker" lighthouse backup "$dir/backup" --password-file "$dir/password" --dir "$dir/lh"
  ok "$t: the reader restores it" "$reader" lighthouse restore "$dir/backup" --password-file "$dir/password" --dir "$dir/restored"
  same "$t: the restored directory lists the same computers" \
    "$(computers "$maker" "$dir/lh")" "$(computers "$reader" "$dir/restored")"
  same "$t: and gives the same join string" "$made" \
    "$("$reader" lighthouse join-string --dir "$dir/restored" 2>>"$WORK/log" | join_string_in)"
}

python3 -I "$HERE/../vectors.py" --files "$WORK/vectors" || exit 1
chmod 600 "$WORK/vectors/password"

for v in "${OLDS[@]}"; do
  old=$CACHE/meshd-v$v-$(uname -m)-unknown-linux-musl/meshd
  for who in "$v:$old" "new:$MESHD"; do
    name=${who%%:*}
    prog=${who#*:}
    t="vectors read by $name"
    dir=$WORK/vectors-$v-$name
    if [ "$name" = new ] || has_backup "$v"; then
      ok "$t: the backup is restored" "$prog" lighthouse restore "$WORK/vectors/backup" \
        --password-file "$WORK/vectors/password" --dir "$dir"
    else
      # this build unpacks it, the release reads the directory
      skip "$t: the backup file: $v cannot restore; it reads the directory"
      ok "$t: the directory is laid out" "$MESHD" lighthouse restore "$WORK/vectors/backup" \
        --password-file "$WORK/vectors/password" --dir "$dir"
    fi
    same "$t: the join string" "$(head -1 "$WORK/vectors/join-strings")" \
      "$("$prog" lighthouse join-string --no-tcp --dir "$dir" 2>>"$WORK/log" | join_string_in)"
    same "$t: the computers" "alpha 10.77.0.2" \
      "$(computers "$prog" "$dir" | awk '$1 == "alpha" { print $1, $2 }')"
    ok "$t: the certificate in it is revoked" "$prog" revoke alpha --dir "$dir"
  done
  takeover "$v makes, new reads" "$old" "$MESHD"
  takeover "new makes, $v reads" "$MESHD" "$old"
done

# the comparison can fail
case $(same control a b) in
  FAIL:*) pass "control: a difference is noticed" ;;
  *) fail "control: a difference is noticed" ;;
esac

echo "formats: $PASSES passed, $FAILS failed, $SKIPS skipped"
[ "$FAILS" = 0 ]
