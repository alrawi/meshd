#!/bin/sh
# A port below 1024 for a test on a machine that is not ours alone: 443 if
# nothing holds it, otherwise another that is free. (A hosted runner may have a
# program of its own on 443, which the tests leave alone.) The port goes to
# stdout, who holds one that was passed over to stderr.
#
#     tests/e2e/free-port.sh tcp|udp
case "${1:-}" in
  tcp) proto=-t ;;
  udp) proto=-u ;;
  *) echo "usage: $0 tcp|udp" >&2; exit 2 ;;
esac
for port in 443 943 944 945 946; do
  held=$(ss -H "$proto" -ln "sport = :$port") || exit 2
  if [ -z "$held" ]; then echo "$port"; exit 0; fi
  who=$(sudo -n ss -H "$proto" -lnp "sport = :$port" 2>/dev/null || printf '%s\n' "$held")
  echo "note: $1 port $port is taken on this machine: $who" >&2
done
echo "no free port below 1024 found" >&2
exit 1
