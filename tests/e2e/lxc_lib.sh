# shellcheck shell=bash
# shellcheck disable=SC2015,SC2016 # commands for the containers: expanded there
# What the LXC tests of the HTTPS fallback share: unprivileged Ubuntu 24.04
# containers without /dev/net/tun, a website served by Ubuntu's own
# caddy.service in one of them, and the checks. Sourced; run as root on an
# Ubuntu 24.04 machine that may be changed (a CI runner).

HOST_IP=10.0.3.1
SITE=mesh.example.org
CT=()
PASSES=0
FAILS=0

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
WORK=$(mktemp -d /tmp/meshd-lxcweb.XXXXXX)

pass() { echo "PASS: $*"; PASSES=$((PASSES + 1)); }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
info() { echo "---- $*"; }
die() { echo "ERROR: $*" >&2; exit 1; }
ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
eventually() { # desc seconds cmd...
  local d=$1 t=$2; shift 2
  local end=$((SECONDS + t))
  while ((SECONDS < end)); do
    if "$@" >/dev/null 2>&1; then pass "$d"; return 0; fi
    sleep 1
  done
  fail "$d (gave up after ${t}s)"; return 1
}
in_ct() { # container command...
  local c=$1; shift
  lxc-attach -n "$c" --clear-env -- env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root sh -c "$*"
}
put() { # container file path [mode]
  lxc-attach -n "$1" -- sh -c "cat >'$3' && chmod ${4:-644} '$3'" <"$2" || die "cannot copy $2 to $1"
}
ct_ip() { lxc-info -n "$1" -iH | grep '^10\.0\.3\.' | head -n 1; }

lxc_cleanup() {
  local rc=$? c
  if ((rc != 0)) || ((FAILS != 0)); then
    for c in "${CT[@]}"; do
      echo "===== $c"
      in_ct "$c" 'journalctl -u meshd -u meshd-lighthouse -u caddy -n 60 --no-pager; meshd status' 2>&1
    done
  fi
  [ -z "${APPROVER:-}" ] || kill "$APPROVER" 2>/dev/null
  # shellcheck disable=SC2086 # a list of process ids
  [ -z "${SERVERS:-}" ] || kill $SERVERS 2>/dev/null
  for c in "${CT[@]}"; do
    lxc-stop -n "$c" -k >/dev/null 2>&1
    lxc-destroy -n "$c" >/dev/null 2>&1
  done
  rm -rf "$WORK"
  exit "$rc"
}
trap lxc_cleanup EXIT

lxc_setup() {
  if ! command -v lxc-create >/dev/null; then
    apt-get update -qq && apt-get install -y -qq lxc lxc-templates uidmap >/dev/null || die "cannot install lxc"
  fi
  grep -q '^root:100000:' /etc/subuid || echo 'root:100000:65536' >>/etc/subuid
  grep -q '^root:100000:' /etc/subgid || echo 'root:100000:65536' >>/etc/subgid
  systemctl start lxc-net || die "lxc-net does not start"
  ip -4 addr show lxcbr0 | grep -q "$HOST_IP" || die "lxcbr0 does not have $HOST_IP"
  if iptables -S DOCKER-USER >/dev/null 2>&1; then
    iptables -I DOCKER-USER -i lxcbr0 -j ACCEPT
    iptables -I DOCKER-USER -o lxcbr0 -j ACCEPT
  fi
  chmod 755 /var/lib/lxc
  cat >"$WORK/lxc.conf" <<CONF
lxc.include = /etc/lxc/default.conf
lxc.idmap = u 0 100000 65536
lxc.idmap = g 0 100000 65536
lxc.apparmor.profile = generated
lxc.apparmor.allow_nesting = 1
CONF
}
booted() { in_ct "$1" 'systemctl is-system-running' 2>/dev/null | grep -Eq 'running|degraded'; }
has_addr() { [ -n "$(ct_ip "$1")" ]; }
new_ct() { # name packages...
  local c=$1; shift
  CT+=("$c")
  lxc-create -n "$c" -f "$WORK/lxc.conf" -t download -- -d ubuntu -r noble -a amd64 >"$WORK/create-$c.log" 2>&1 ||
    { cat "$WORK/create-$c.log"; die "cannot create $c"; }
  lxc-start -n "$c" || die "cannot start $c"
  eventually "$c boots systemd" 90 booted "$c" || die "$c did not boot"
  eventually "$c has an address" 60 has_addr "$c" || die "$c has no network"
  in_ct "$c" "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $*" >"$WORK/apt-$c.log" 2>&1 ||
    { tail -n 20 "$WORK/apt-$c.log"; die "cannot install packages in $c"; }
}
reboot_cts() {
  local c
  for c in "${CT[@]}"; do
    lxc-stop -n "$c" || die "cannot stop $c"
    lxc-start -n "$c" || die "cannot start $c"
    eventually "$c boots again" 90 booted "$c"
    eventually "$c has an address again" 60 has_addr "$c"
  done
}

# the domain, as the container sees it
resolves() { in_ct "$1" "echo '$2 $SITE' >>/etc/hosts" || die "hosts"; }

# Ubuntu's own caddy.service with a one-block Caddyfile; its certificate
# authority is made one that this container's curl trusts
website() { # container
  resolves "$1" 127.0.0.1
  in_ct "$1" "mkdir -p /var/www/site && echo '<h1>the website</h1>' >/var/www/site/index.html &&
    printf '%s {\n\ttls internal\n\troot * /var/www/site\n\tencode gzip\n\tfile_server\n}\n' $SITE >/etc/caddy/Caddyfile &&
    systemctl restart caddy" || die "cannot set up the website"
  local root=/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt
  eventually "Caddy made its certificate authority" 60 in_ct "$1" "curl -ks --resolve $SITE:443:127.0.0.1 https://$SITE/ >/dev/null; test -s $root"
  in_ct "$1" "cp $root /usr/local/share/ca-certificates/caddy-test.crt && update-ca-certificates >/dev/null" || die "cannot trust Caddy's authority"
  lxc-attach -n "$1" -- cat "$root" >"$WORK/root.pem"
}
site_ok() { [ "$(in_ct "$1" "curl -s -o /dev/null -w '%{http_code}' --max-time 5 --resolve $SITE:443:127.0.0.1 https://$SITE/")" = 200 ]; }

# approves whatever asks, the name in $1 as an exit node
approver() { # lighthouse-container [exit-node-name]
  ( while :; do
      in_ct "$1" 'meshd pending' 2>/dev/null | awk '$2 == "code" { print $1, $3 }' | while read -r n code; do
        e=""; [ "$n" != "${2:-}" ] || e=--exit
        in_ct "$1" "meshd approve $n --code $code $e" </dev/null >/dev/null 2>&1
      done
      sleep 1
    done ) &
  APPROVER=$!
}
ip_of() { in_ct "$1" 'meshd list' | awk -v n="$2" '$1 == n { print $2 }'; } # lighthouse name
status_has() { in_ct "$1" 'meshd status' 2>/dev/null | grep -Eq -- "$2"; }
summary() {
  echo
  echo "$PASSES passed, $FAILS failed"
  ((FAILS == 0))
}
