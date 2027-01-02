#!/usr/bin/env bash
# Every fuzz target (or those named) for a fixed time each, one after another.
#
#     fuzz/run.sh SECONDS [target...]
#
# Needs a nightly toolchain and cargo-fuzz. Exits non-zero if a target found
# something; the input is then in fuzz/artifacts/<target>/. A line per target
# says how much was run. TIMEOUT_EXITCODE=0 (CI, a shared machine): an input
# that took too long is kept but does not fail the run. FUZZ_TOOLCHAIN: another
# toolchain than "nightly".
#
# Run it as a normal user, as CI does: backup_restore and enrollment write
# files, and root is stopped by no file mode, so a run as root does not see what
# goes wrong over one.
set -u
[ "$(id -u)" != 0 ] || echo "note: as root, what goes wrong over file modes is not seen (backup_restore, enrollment)" >&2
TOOLCHAIN=+${FUZZ_TOOLCHAIN:-nightly}

FUZZ=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
cd "$FUZZ/.." || exit 2
SECONDS_EACH=${1:?usage: fuzz/run.sh SECONDS [target...]}
shift
TARGETS=("$@")
[ ${#TARGETS[@]} -gt 0 ] || mapfile -t TARGETS < <(cargo "$TOOLCHAIN" fuzz list)
[ ${#TARGETS[@]} -gt 0 ] || { echo "no targets" >&2; exit 2; }

python3 fuzz/seeds.py || exit 2
cargo "$TOOLCHAIN" fuzz build || exit 2

FAILED=()
for t in "${TARGETS[@]}"; do
  # the longest input worth trying
  case $t in
    certificate | ip_packet) max=2048 ;;
    backup_* | tool_output | tcp_framing | repair | handshake) max=8192 ;;
    *) max=4096 ;;
  esac
  log=$FUZZ/target/$t.log
  cargo "$TOOLCHAIN" fuzz run "$t" -- -max_total_time="$SECONDS_EACH" -max_len="$max" \
    -timeout=60 -timeout_exitcode="${TIMEOUT_EXITCODE:-70}" -rss_limit_mb=4096 \
    -print_final_stats=1 >"$log" 2>&1
  rc=$?
  runs=$(sed -n 's/^stat::number_of_executed_units: *//p' "$log" | tail -n 1)
  cov=$(grep -o 'cov: [0-9]* ft: [0-9]*' "$log" | tail -n 1)
  echo "$t: rc $rc, ${runs:-?} executions, ${cov:-no coverage line}"
  if [ "$rc" != 0 ]; then
    FAILED+=("$t")
    grep -E 'panicked|SUMMARY|ERROR|Test unit written' -A2 "$log" | head -n 40
  fi
done
[ ${#FAILED[@]} = 0 ] || { echo "found something: ${FAILED[*]}"; exit 1; }
