#!/bin/sh
# For the time of a search only: what the runner's own logs say about its hold
# on the job. Long strings, addresses and queries are left out.
f=$(find /Users/runner /opt /usr/local -name 'Worker_*.log' 2>/dev/null | head -1)
[ -n "$f" ] || { echo "no _diag found"; ps -axo pid,command | grep -i '[r]unner\.'; exit 0; }
dir=$(dirname "$f")
echo "in: $dir"; ls -l "$dir" | head -20
for log in "$dir"/Runner_*.log "$dir"/Worker_*.log; do
  [ -f "$log" ] || continue
  echo "=== $(basename "$log")"
  grep -iE 'renew|lock|cancel|retry|retri|error|exception|shutdown|timeout|timed out|unreach|lost|signal' "$log" |
    sed -E -e 's/\?[^ "]+/?<query>/g' -e 's/[A-Za-z0-9+\/_=-]{32,}/<long>/g' -e 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g' -e 's/[^ "<>]+@[^ "<>]+/<addr>/g' |
    cut -c1-260 | tail -n 300
  echo "--- every renewal line of $(basename "$log")"
  grep -iE 'renewjob|renew.*job|job.*renew|cancellation' "$log" | cut -c1-200 |
    sed -E -e 's/\?[^ "]+/?<query>/g' -e 's/[A-Za-z0-9+\/_=-]{32,}/<long>/g' -e 's/[0-9]{1,3}(\.[0-9]{1,3}){3}/<ip>/g'
done
