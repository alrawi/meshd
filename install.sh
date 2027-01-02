#!/bin/sh
# meshd installer and setup wizard.
#
#   curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh
#
# It installs (or upgrades) the meshd binary for this machine, then asks what
# this machine is and sets it up: the lighthouse (the always-on server) or a
# node (one of your computers), including the service, the firewall question
# and a check that everything works. Questions are read from the terminal, so
# the one-liner above is interactive. Without a terminal, or with --role and
# friends, it is scriptable (see --help).
#
# Every machine of one mesh must run the same release.
#
# meshd-setup: the guided installer. A copy of this script is installed beside
# the program under that name. (That line is how a copy is recognised.)
# meshd-setup-layout: root-owned

# shellcheck disable=SC2317,SC2329
# (functions called through trap and poll look unreachable to shellcheck)
set -eu
# Variables that will hold the join string. A name the caller exported would
# stay exported when assigned here, and hand the secret to every child.
set +a
unset JOIN_STRING REPLY sj_js lv_js

REPO="alrawi/meshd"
BASE_URL="${MESHD_BASE_URL:-https://github.com/$REPO}"
RAW_URL="https://raw.githubusercontent.com/$REPO/main/install.sh"
RAW_BASE="${MESHD_RAW_BASE:-https://raw.githubusercontent.com/$REPO}"
SELF_MARK='^# meshd-setup: the guided installer'
# a downloaded copy of a release's own wizard must know where to put the files
LAYOUT_MARK='^# meshd-setup-layout: root-owned'

VERSION="${MESHD_VERSION:-}"
INSTALL_DIR="${MESHD_INSTALL_DIR:-/usr/local/bin}"
KEEP="${MESHD_KEEP:-}"
LOCAL_BIN="${MESHD_BINARY:-}"
PKG_DIR="${MESHD_PACKAGING:-}"
ROLE="${MESHD_ROLE:-}"
ENDPOINT="${MESHD_ENDPOINT:-}"
PORT="${MESHD_PORT:-}"
TCP_OPT="${MESHD_TCP_PORT:-}"
STEALTH_OPT="${MESHD_STEALTH:-}"
REPAIR_OPT="${MESHD_REPAIR:-}"
TCP_WANT=off
TCP_LISTEN=""
TCP_ADV=""
TCP_CHANGED=0
ND_TCP_CHANGED=0
ND_RESTARTED=0
NETWORK="${MESHD_NETWORK:-}"
NAME="${MESHD_NAME:-}"
JOIN_FILE="${MESHD_JOIN_STRING_FILE:-}"
JOIN_STDIN=0
SERVICE="${MESHD_SERVICE:-}"
OPEN_FW="${MESHD_OPEN_FIREWALL:-}"
YES="${MESHD_YES:-}"
UNINSTALL=""
UPGRADE=""
BACKUP_FILE=""
RESTORE_FILE=""
PW_FILE=""
MOVE_ADDR=""
STATE_DIR="${MESHD_STATE_DIR:-/var/lib/meshd}"
NODE_DIR="${MESHD_NODE_DIR:-/etc/meshd}"
UNIT_DIR="${MESHD_UNIT_DIR:-}"
TTY_DEV="${MESHD_TTY:-/dev/tty}"
POLL_SLEEP="${MESHD_POLL_SLEEP:-1}"
# seconds a service must stay up: longer than the units' RestartSec=5
SETTLE="${MESHD_SETTLE:-8}"
# (the paths below are overridden by the tests only)
TUN_DEV="${MESHD_TUN_DEV:-/dev/net/tun}"
MODULES_DIR="${MESHD_MODULES_DIR:-/etc/modules-load.d}"
PROC_DIR="${MESHD_PROC:-/proc}"
DOCKERENV="${MESHD_DOCKERENV:-/.dockerenv}"
MAC_LOG="${MESHD_LOG_FILE:-/var/log/meshd.log}"
LS="${MESHD_LS:-/bin/ls}"
# where the program goes when --dir can be changed without root (first usable)
SAFE_DIR_GIVEN="${MESHD_SAFE_DIR:-}"
DIR_GIVEN=${MESHD_INSTALL_DIR:+1}

LH_UNIT="meshd-lighthouse"
RENEW_UNIT="meshd-renew"
NODE_UNIT="meshd"
MAC_LABEL="com.meshd"

# runtime state
INTERACTIVE=0
ROOT_OK=0
MY_UID=""
JOIN_STRING=""
STTY_SAVED=""
POLLER_PID=""
PROBE_PID=""
tmp=""
DONE=""
CHECK_HINTS=""
UNDO_HINTS=""
MESHD=""
OS=""
HAVE_SYSTEMD=0
CHANGED=0
REPLY=""
MENU=""
CHOICE=""
# How the hints tell the user to run this again. Never "sh install.sh": whoever
# used the one-liner has no such file.
CURL_CMD="curl -fsSL $RAW_URL | sh"
SETUP_CMD="$CURL_CMD"
UNINSTALL_CMD="$CURL_CMD -s -- --uninstall"
HELPER=""
# The program: real files in BIN_DIR, which only root can change when a service
# runs it; "meshd" and "meshd-setup" in LINK_DIR (--dir) link there when the two
# differ. UNSAFE_PLACE: a by-hand copy in a place others can change.
LINK_DIR=""
BIN_DIR=""
UNSAFE_PLACE=0
UNSAFE_AT=""
UNSAFE_WHY=""
ORIG_PATH=""
# how it ended, printed in the last box: running | stopped | failed
SETUP_STARTED=0
END_STATE=""
END_WHAT=""
END_NEXT=""

# --- output ---------------------------------------------------------------------
C_B=""; C_G=""; C_R=""; C_Y=""; C_D=""; C_0=""
OKM="[ok]"; BADM="[FAIL]"; WAITM="..."
setup_ui() {
  if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != "dumb" ]; then
    esc=$(printf '\033')
    C_B="${esc}[1m"; C_G="${esc}[32m"; C_R="${esc}[31m"; C_Y="${esc}[33m"
    C_D="${esc}[2m"; C_0="${esc}[0m"
  fi
  case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
    *UTF-8*|*utf-8*|*UTF8*|*utf8*) OKM="✔"; BADM="✘"; WAITM="…" ;;
  esac
}

say() { printf '%s\n' "$*"; }
head1() { printf '\n%s%s%s\n' "$C_B" "$*" "$C_0"; }
note() { printf '%s%s%s\n' "$C_D" "$*" "$C_0"; }
ok() { printf '  %s%s%s %s\n' "$C_G" "$OKM" "$C_0" "$*"; }
bad() { printf '  %s%s%s %s\n' "$C_R" "$BADM" "$C_0" "$*"; }
warn() { printf '%swarning:%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
did() { DONE="${DONE}  - $1
"; }
check_hint() { CHECK_HINTS="${CHECK_HINTS}  $1
"; }
undo_hint() { UNDO_HINTS="${UNDO_HINTS}  $1
"; }

# die MESSAGE [THE ONE NEXT ACTION]
die() {
  printf '%sinstall.sh:%s %s\n' "$C_R" "$C_0" "$1" >&2
  [ -z "${2:-}" ] || END_NEXT="$2"
  if [ -n "$DONE" ]; then
    printf '\nAlready done before this failed:\n%s' "$DONE" >&2
    printf 'To undo it: %s   (your keys and certificates are kept)\n' "$UNINSTALL_CMD" >&2
  fi
  exit 1
}

end_state() { END_STATE="$1"; END_WHAT="$2"; END_NEXT="$3"; }

# The last thing printed: one of three states, never anything in between.
final_box() {
  case "$END_STATE" in
    running)
      if [ -z "$END_NEXT" ]; then box "${C_B}${C_G}RUNNING $OKM${C_0}" "$END_WHAT"
      else # (a restored lighthouse: what is left to do is on the computers)
        box "${C_B}${C_G}RUNNING $OKM${C_0}" "$END_WHAT" "" \
          "Computers that know it by name come back by themselves." \
          "On each of the others run:" "  $END_NEXT" \
          "Then, here:  sudo meshd list   and revoke what should not be there"
      fi ;;
    stopped) box "${C_B}${C_Y}SET UP BUT NOT RUNNING${C_0}" "$END_WHAT" "" "Start it with:" "  $END_NEXT" ;;
    failed) box "${C_B}${C_R}FAILED $BADM${C_0}" "$END_WHAT" "" "Do this next:" "  $END_NEXT" ;;
  esac
  [ -z "$HELPER" ] || say "Run '$SETUP_CMD' any time to check status, approve a computer, repair or uninstall."
  [ -z "$END_STATE" ] || BOXED=1
  END_STATE=""
}
BOXED=0

# A box for things the user must not miss.
box() {
  printf '\n  %s+----------------------------------------------------------+%s\n' "$C_Y" "$C_0"
  for b_line in "$@"; do printf '  %s|%s %s\n' "$C_Y" "$C_0" "$b_line"; done
  printf '  %s+----------------------------------------------------------+%s\n\n' "$C_Y" "$C_0"
}

have() { command -v "$1" >/dev/null 2>&1; }
trim() { printf '%s' "$1" | tr -d '\r' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//'; }

usage() {
  cat <<'USAGE'
meshd installer: installs the program, then walks you through setting it up.

  curl -fsSL https://raw.githubusercontent.com/alrawi/meshd/main/install.sh | sh

Run it on the always-on server first (choose "lighthouse"), then on each of
your computers (choose "node"). Afterwards "sudo meshd-setup" (or the full
path that the wizard prints) is this same program: status, approving a computer,
repair, uninstall.

Scripting (no questions are asked when every answer is given):
  --role lighthouse|node|binary   what this machine is   [MESHD_ROLE]
  --endpoint HOST[:PORT]          lighthouse: public address of this server
  --port PORT                     lighthouse: UDP port (default 443)
  --tcp-port PORT|off             lighthouse: also accept TCP, for networks that
                                  block UDP (usually 443). On an existing
                                  lighthouse: change it; without the flag nothing
                                  changes. node: the port to try (a number)
  --web DOMAIN|off                lighthouse: also accept connections through your
                                  website on this server (Caddy): a network that
                                  blocks UDP sees HTTPS to your website
  --path /PATH                    with --web: the path of a reverse_proxy line
                                  that you added to the Caddyfile by hand
  --network CIDR                  lighthouse: mesh network (default 10.77.0.0/24)
  --name NAME                     node: this computer's name (a-z, 0-9, -)
  --stealth on|off                node: while idle, send nothing but a rare
                                  check-in over one TCP connection (off unless
                                  set). The lighthouse needs this version too
  --repair on|off|auto            node: send extra data so that lost packets
                                  are repaired. on if this computer's line
                                  loses packets; auto (the default) only with a
                                  peer that has it on
  --join-string-file PATH         node: file that holds the join string
  --join-string -                 node: read the join string from stdin
                                  (not with `curl | sh`: use the file)
  --service yes|no                install and start the service (default yes)
  --open-firewall yes|no          lighthouse: open the port(s) in ufw/firewalld
                                  (default: ask; no when not asking)
  --yes                           never ask; accept every default
  --upgrade                       install the latest release, restart the
                                  services that run, and do nothing else
  --uninstall                     remove services and the program; keep keys
  --backup FILE                   lighthouse: write its keys and certificates to
                                  FILE, encrypted with a password
  --restore FILE                  set up a new lighthouse from such a file
                                  (the old one must stay off)
  --password-file FILE            the password for --backup and --restore, from
                                  the first line of FILE (default: ask)
  --lighthouse HOST:PORT          the lighthouse has moved: on a computer, look
                                  for it there (kept only if it answers); on the
                                  lighthouse, give this address in join strings
Other:
  --version vX.Y.Z   release to install (default: the latest)   [MESHD_VERSION]
  --dir DIR          where to put the binary (/usr/local/bin)   [MESHD_INSTALL_DIR]
                     If others than root can change DIR, a service gets the
                     files in /opt/meshd/bin (Mac: /Library/meshd/bin) and DIR
                     gets links. --role binary --dir DIR installs into DIR as
                     it is, which is not meant for a service or for sudo.
  --keep             keep the unpacked archive in ./meshd-<tag>-<target>
  --binary PATH      use this meshd binary instead of downloading (testing)
  --packaging DIR    use the service files in DIR instead of the archive's
  -h, --help

Each option also has an environment variable, MESHD_<NAME> (see above).
Files read by the setup: state dirs MESHD_STATE_DIR (/var/lib/meshd),
MESHD_NODE_DIR (/etc/meshd), MESHD_UNIT_DIR (the service file directory).
USAGE
  exit 0
}

# --- arguments ----------------------------------------------------------------
parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --version|--dir|--binary|--packaging|--role|--endpoint|--port|--tcp-port|--web|--path|--network|--name|--join-string-file|--join-string|--service|--open-firewall|--stealth|--repair|--backup|--restore|--password-file|--lighthouse)
        [ $# -ge 2 ] || die "$1 needs a value"
        pa_opt="$1"; pa_val="$2"; shift 2 ;;
      --version=*|--dir=*|--binary=*|--packaging=*|--role=*|--endpoint=*|--port=*|--tcp-port=*|--web=*|--path=*|--network=*|--name=*|--join-string-file=*|--join-string=*|--service=*|--open-firewall=*|--stealth=*|--repair=*|--backup=*|--restore=*|--password-file=*|--lighthouse=*)
        pa_opt="${1%%=*}"; pa_val="${1#*=}"; shift ;;
      --keep) KEEP=1; shift; continue ;;
      --upgrade) UPGRADE=1; shift; continue ;;
      --yes|-y) YES=1; shift; continue ;;
      --uninstall) UNINSTALL=1; shift; continue ;;
      -h|--help) usage ;;
      *) die "unknown option: $1 (try --help)" ;;
    esac
    case "$pa_opt" in
      --version) VERSION="$pa_val" ;;
      --dir) INSTALL_DIR="$pa_val"; DIR_GIVEN=1 ;;
      --binary) LOCAL_BIN="$pa_val" ;;
      --packaging) PKG_DIR="$pa_val" ;;
      --role) ROLE="$pa_val" ;;
      --endpoint) ENDPOINT="$pa_val" ;;
      --port) PORT="$pa_val" ;;
      --tcp-port) TCP_OPT="$pa_val" ;;
      --stealth) STEALTH_OPT="$pa_val"; [ -n "$pa_val" ] || die "--stealth takes on or off" ;;
      --repair) REPAIR_OPT="$pa_val"; [ -n "$pa_val" ] || die "--repair takes on, off or auto" ;;
      --web) WEB_OPT="$pa_val"; [ -n "$pa_val" ] || die "--web needs a domain, or off" ;;
      --path) WEB_PATH_OPT="$pa_val"; web_path_ok "$pa_val" || die "--path takes the path of the reverse_proxy line that you added" ;;
      --network) NETWORK="$pa_val" ;;
      --name) NAME="$pa_val" ;;
      --join-string-file) JOIN_FILE="$pa_val" ;;
      --join-string)
        [ "$pa_val" = "-" ] || die "--join-string only accepts - (read it from stdin): a secret on the command line shows up in ps and shell history; use --join-string-file"
        JOIN_STDIN=1 ;;
      --service) SERVICE="$pa_val" ;;
      --open-firewall) OPEN_FW="$pa_val" ;;
      --backup) BACKUP_FILE="$pa_val"; [ -n "$pa_val" ] || die "--backup needs the file to write" ;;
      --restore) RESTORE_FILE="$pa_val"; [ -n "$pa_val" ] || die "--restore needs the backup file" ;;
      --password-file) PW_FILE="$pa_val" ;;
      --lighthouse) MOVE_ADDR="$pa_val"; [ -n "$pa_val" ] || die "--lighthouse needs HOST:PORT" ;;
    esac
  done
}

# --- validators -----------------------------------------------------------------
valid_port() {
  case "$1" in ''|*[!0-9]*|0*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}
valid_ipv4() {
  case "$1" in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
  vi_old=$IFS; IFS=.
  # shellcheck disable=SC2086
  set -- $1
  IFS=$vi_old
  [ $# -eq 4 ] || return 1
  for vi_o in "$@"; do
    [ "${#vi_o}" -le 3 ] && [ "$vi_o" -le 255 ] || return 1
  done
}
valid_hostname() {
  case "$1" in ''|-*|.*|*.|*..*|*[!A-Za-z0-9.-]*) return 1 ;; esac
  [ "${#1}" -le 253 ]
}
# an IPv6 address, written in brackets where a port may follow
valid_ipv6_bracketed() {
  case "$1" in "["*:*:*"]") ;; *) return 1 ;; esac
  v6b=${1#"["}; v6b=${v6b%"]"}
  case "$v6b" in *[!0-9A-Fa-f:.]*) return 1 ;; esac
  return 0
}
# HOST, HOST:PORT, [V6] or [V6]:PORT, into HP_HOST and HP_PORT (empty: none)
split_hostport() {
  HP_HOST=$1; HP_PORT=""
  case "$1" in
    "["*"]") ;;
    "["*"]":*) HP_HOST=${1%:*}; HP_PORT=${1##*:} ;;
    "["*|*:*:*) return 1 ;;
    *:*) HP_HOST=${1%:*}; HP_PORT=${1##*:}; [ -n "$HP_PORT" ] || return 1 ;;
  esac
  [ -n "$HP_HOST" ]
}
valid_host() {
  case "$1" in
    "["*) valid_ipv6_bracketed "$1"; return ;;
  esac
  case "$1" in
    *[!0-9.]*) valid_hostname "$1" ;;
    *) valid_ipv4 "$1" ;;
  esac
}
valid_cidr() {
  case "$1" in */*) ;; *) return 1 ;; esac
  vc_ip="${1%/*}"; vc_len="${1#*/}"
  valid_ipv4 "$vc_ip" || return 1
  case "$vc_len" in ''|*[!0-9]*|0*) return 1 ;; esac
  [ "$vc_len" -ge 8 ] && [ "$vc_len" -le 30 ]
}
valid_name() {
  # (not "-" first: a command would read it as an option)
  case "$1" in ''|-*|*[!a-z0-9-]*) return 1 ;; esac
  [ "${#1}" -le 32 ]
}
valid_yesno() { case "$1" in yes|no) return 0 ;; *) return 1 ;; esac; }
valid_join() {
  case "$1" in
    meshd://?*/?*) ;;
    *) return 1 ;;
  esac
  # ("]" first and "-" last in the list: an IPv6 address comes in brackets)
  case "$1" in *[!]A-Za-z0-9._:/+=?\&[-]*) return 1 ;; esac
  return 0
}
# directories that go into service files: a plain absolute path only.
valid_unit_path() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "$1" in *[!A-Za-z0-9._/+-]*) return 1 ;; esac
  return 0
}
is_public_v4() {
  case "$1" in
    10.*|127.*|0.*|169.254.*|192.168.*|172.1[6-9].*|172.2?.*|172.3[01].*) return 1 ;;
    100.6[4-9].*|100.[7-9]?.*|100.1[01]?.*|100.12[0-7].*) return 1 ;;
    22[4-9].*|23?.*|24?.*|25?.*) return 1 ;;
  esac
  valid_ipv4 "$1"
}

# --- questions ------------------------------------------------------------------
tty_usable() { ( exec 3<"$TTY_DEV" ) 2>/dev/null; }

restore_tty() {
  if [ -n "$STTY_SAVED" ]; then
    stty "$STTY_SAVED" <&3 2>/dev/null || true
    STTY_SAVED=""
  fi
}

# ask_line PROMPT DEFAULT -> REPLY. Enter takes the default. Without a
# terminal the default is the answer (callers made sure that is allowed).
ask_line() {
  if [ "$INTERACTIVE" != 1 ]; then REPLY="$2"; return 0; fi
  if [ -n "$2" ]; then printf '%s%s%s [%s] ' "$C_B" "$1" "$C_0" "$2"
  else printf '%s%s%s ' "$C_B" "$1" "$C_0"; fi
  if ! IFS= read -r REPLY <&3; then printf '\n'; die "no more input from the terminal; run again, or use --yes and the flags (--help)"; fi
  REPLY=$(trim "$REPLY")
  [ -n "$REPLY" ] || REPLY="$2"
}

# ask_secret PROMPT -> REPLY, typed text is not shown.
ask_secret() {
  printf '%s%s%s ' "$C_B" "$1" "$C_0"
  if STTY_SAVED=$(stty -g <&3 2>/dev/null); then
    stty -echo <&3 2>/dev/null || STTY_SAVED=""
  else
    STTY_SAVED=""
  fi
  if ! IFS= read -r REPLY <&3; then restore_tty; printf '\n'; die "no more input from the terminal"; fi
  restore_tty
  printf '\n'
  REPLY=$(printf '%s' "$REPLY" | tr -d '\r[:space:]')
}

# ask_yn QUESTION DEFAULT(y|n): returns 0 for yes.
ask_yn() {
  if [ "$INTERACTIVE" != 1 ]; then [ "$2" = y ]; return; fi
  if [ "$2" = y ]; then ay_d="Y/n"; else ay_d="y/N"; fi
  while :; do
    printf '%s%s%s [%s] ' "$C_B" "$1" "$C_0" "$ay_d"
    if ! IFS= read -r REPLY <&3; then printf '\n'; die "no more input from the terminal"; fi
    REPLY=$(trim "$REPLY")
    case "$REPLY" in
      '') [ "$2" = y ]; return ;;
      y|Y|yes|YES|Yes) return 0 ;;
      n|N|no|NO|No) return 1 ;;
      *) say "  please answer y or n" ;;
    esac
  done
}

# choose PROMPT DEFAULT_KEY, items in MENU as lines "key:label" -> CHOICE.
choose() {
  ch_n=1; ch_def=""; ch_quit=""
  while IFS= read -r ch_l; do
    [ -n "$ch_l" ] || continue
    # "quit" (always last) is 0, so that no slip of one digit lands on it or from it
    if [ "${ch_l%%:*}" = quit ]; then ch_quit="${ch_l#*:}"; continue; fi
    printf '  %s) %s\n' "$ch_n" "${ch_l#*:}"
    [ "${ch_l%%:*}" = "$2" ] && ch_def=$ch_n
    ch_n=$((ch_n + 1))
  done <<EOF
$MENU
EOF
  ch_n=$((ch_n - 1))
  [ -z "$ch_quit" ] || printf '  0) %s\n' "$ch_quit"
  while :; do
    ask_line "$1" "$ch_def"
    if [ -n "$ch_quit" ] && [ "$REPLY" = 0 ]; then CHOICE=quit; return 0; fi
    case "$REPLY" in
      ''|*[!0-9]*|0*) ;;
      *) if [ "$REPLY" -le "$ch_n" ]; then
           CHOICE=$(printf '%s\n' "$MENU" | grep . | sed -n "${REPLY}p")
           CHOICE="${CHOICE%%:*}"
           return 0
         fi ;;
    esac
    say "  please type a number from 1 to $ch_n"
  done
}

# A required answer that was not given by a flag: ask, or fail naming the flag.
need_flag() { die "$1 is required here ($2); there is no terminal to ask on"; }

# --- privileges -------------------------------------------------------------------
SUDO_H=""
# Run as root, take nothing from the caller's home or environment. sudo keeps
# HOME on a Mac, and on Linux where sudoers says so: without this, ~/.curlrc,
# ~/.wgetrc or the user's Python packages (ufw is Python) could steer programs
# that run as root. (Apple's curl, run as root, was seen to ignore the caller's
# curlrc; other curls obey it.) Proxy variables stay (networks need them; TLS is
# still checked).
scrub_env() {
  unset CURL_HOME XDG_CONFIG_HOME XDG_DATA_HOME WGETRC SYSTEM_WGETRC \
    CURL_CA_BUNDLE CURL_SSL_BACKEND SSL_CERT_FILE SSL_CERT_DIR SSLKEYLOGFILE \
    OPENSSL_CONF OPENSSL_MODULES OPENSSL_ENGINES \
    TAR_OPTIONS TAR_READER_OPTIONS TAR_WRITER_OPTIONS GZIP GREP_OPTIONS \
    PERL5LIB PERL5OPT PERL5DB PERLLIB PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE \
    MODPROBE_OPTIONS XTABLES_LIBDIR IPTABLES_LIBDIR SYSTEMD_PAGER PAGER BASH_ENV ENV
  HOME="$1"; TMPDIR="$1"; PYTHONNOUSERSITE=1
  export HOME TMPDIR PYTHONNOUSERSITE
}
ensure_root() {
  [ "$ROOT_OK" = 1 ] && return 0
  if [ "$MY_UID" = 0 ]; then ROOT_OK=1; return 0; fi
  have sudo || die "this needs administrator rights and sudo is not installed; run it as root instead"
  say "Setting up meshd changes system files and services, so it needs administrator"
  say "rights. I will run those steps with sudo (it may ask for your password)."
  # Not `sudo -v`: it wants a password unless EVERY rule that matches the user is
  # NOPASSWD, and the default user of a cloud server has no password. Run a
  # command instead: without a prompt when sudo allows it, else with one.
  sudo -n true 2>/dev/null || sudo true || die "sudo did not work" "run it again as root, or as a user that may use sudo"
  # (not every sudo knows -H; the ones that do not set HOME themselves)
  ! sudo -n -H true 2>/dev/null || SUDO_H=1
  ROOT_OK=1
}
# priv CMD ARGS...: run as root. Call ensure_root first (never in a $(...)).
priv() {
  # -H: programs run through sudo get root's HOME, not the caller's
  if [ "$MY_UID" = 0 ]; then "$@"; else sudo ${SUDO_H:+-H} "$@"; fi
}

# --- who can replace a file -------------------------------------------------------
# A service runs meshd as root: whoever can replace that file, or rename a
# directory above it, becomes root.
test_p() { # -e|-L PATH, asked as root when a closed directory hides it
  test "$1" "$2" && return 0
  [ "$ROOT_OK" = 1 ] && [ "$MY_UID" != 0 ] && priv test "$1" "$2"
}
long_list() { # PATH -> its `ls -ld` line, with the owner's number
  LC_ALL=C "$LS" -ldn "$1" 2>/dev/null ||
    { [ "$ROOT_OK" = 1 ] && [ "$MY_UID" != 0 ] && priv env LC_ALL=C "$LS" -ldn "$1" 2>/dev/null; }
}
# Is PATH itself root's and closed to group and others? (No tools from PATH
# here: this is what decides which PATH directories are used.)
root_only() { # PATH
  UNSAFE_AT=$1
  ro_line=$(long_list "$1") || ro_line=""
  [ -n "$ro_line" ] || { UNSAFE_WHY="it cannot be examined"; return 1; }
  set -f
  # shellcheck disable=SC2086
  set -- $ro_line
  set +f
  [ "$3" = 0 ] || { UNSAFE_WHY="it belongs to user number $3, not to root"; return 1; }
  case "$1" in
    ?????w*|????????w*) UNSAFE_WHY="others than root may write to it"; return 1 ;;
  esac
  # an access list on a Mac does not show in the mode
  if [ "$OS" = Darwin ] && "$LS" -lde "$UNSAFE_AT" 2>/dev/null |
    command -p grep -Eq ' allow .*(write|add_file|add_subdirectory|delete|append|chown)'; then
    UNSAFE_WHY="an access list lets others change it"; return 1
  fi
  UNSAFE_AT=""
}
# PATH and everything above it, links followed one by one, is root's alone.
# What does not exist yet will be made by root. Sets UNSAFE_AT and UNSAFE_WHY.
safe_path() { # absolute PATH
  UNSAFE_AT=""; UNSAFE_WHY=""
  sp_rest=${1#/}; sp_cur=""; sp_links=0
  root_only / || return 1
  while [ -n "$sp_rest" ]; do
    case "$sp_rest" in
      */*) sp_part=${sp_rest%%/*}; sp_rest=${sp_rest#*/} ;;
      *) sp_part=$sp_rest; sp_rest="" ;;
    esac
    case "$sp_part" in
      ''|.) continue ;;
      ..) sp_cur=${sp_cur%/*}; continue ;;
    esac
    sp_next="$sp_cur/$sp_part"
    if test_p -L "$sp_next"; then
      # the link is as safe as the directory it is in (just checked)
      sp_links=$((sp_links + 1))
      sp_to=$(command -p readlink "$sp_next" 2>/dev/null || priv readlink "$sp_next" 2>/dev/null) || sp_to=""
      if [ -z "$sp_to" ] || [ "$sp_links" -gt 32 ]; then
        UNSAFE_AT=$sp_next; UNSAFE_WHY="its link cannot be followed"; return 1
      fi
      case "$sp_to" in /*) sp_cur=""; sp_to=${sp_to#/} ;; esac
      sp_rest="$sp_to${sp_rest:+/$sp_rest}"
      continue
    fi
    test_p -e "$sp_next" || return 0
    root_only "$sp_next" || return 1
    sp_cur=$sp_next
  done
}
# What this script runs as root (ufw, ip, curl, ...) must not come from a
# directory that others can change either (macOS: Homebrew's /usr/local/bin is
# first in the PATH that sudo keeps).
safe_search_path() {
  ORIG_PATH=$PATH
  ss_new=""
  ss_ifs=$IFS; IFS=:; set -f
  # shellcheck disable=SC2086
  set -- $PATH
  IFS=$ss_ifs; set +f
  for ss_d in "$@"; do
    case "$ss_d" in /*) if safe_path "$ss_d"; then ss_new="$ss_new${ss_new:+:}$ss_d"; fi ;; esac
  done
  for ss_d in /usr/sbin /usr/bin /sbin /bin; do
    case ":$ss_new:" in *":$ss_d:"*) ;; *) ss_new="$ss_new${ss_new:+:}$ss_d" ;; esac
  done
  PATH=$ss_new
}

safe_dirs() {
  if [ -n "$SAFE_DIR_GIVEN" ]; then printf '%s\n' "$SAFE_DIR_GIVEN"
  elif [ "$OS" = Darwin ]; then printf '%s\n' /Library/meshd/bin /opt/meshd/bin
  else printf '%s\n' /opt/meshd/bin /usr/local/lib/meshd /usr/lib/meshd; fi
}
# the safe directory that already holds the program, if any
relocated_dir() {
  for rd_d in $(safe_dirs); do
    if { test_p -e "$rd_d/meshd" || test_p -e "$rd_d/.linkdir"; } && safe_path "$rd_d"; then
      printf '%s' "$rd_d"; return 0
    fi
  done
  return 1
}

# --- what the installed services run ------------------------------------------------
service_files() {
  if [ "$OS" = Darwin ]; then printf '%s\n' "$UNIT_DIR/$MAC_LABEL.plist"
  else printf '%s\n' "$UNIT_DIR/$LH_UNIT.service" "$UNIT_DIR/$NODE_UNIT.service" "$UNIT_DIR/$RENEW_UNIT.service"; fi
}
services_exist() {
  for se_f in $(service_files); do [ ! -f "$se_f" ] || return 0; done
  return 1
}
# the programs a service file (and its drop-ins) starts
service_programs() { # FILE
  if [ "$OS" = Darwin ]; then plist_args "$1" | head -n 1
  else
    cat "$1" "$1".d/*.conf 2>/dev/null |
      sed -n 's/^Exec[A-Za-z]*=[-+!@:]*\(\/[^[:space:]]*\).*/\1/p' | sort -u
  fi
}
# A line for every program that can be replaced without being root.
unsafe_programs() {
  for up_f in $(service_files); do
    [ -f "$up_f" ] || continue
    for up_p in $(service_programs "$up_f"); do
      safe_path "$up_p" || printf '%s (%s: %s)\n' "$up_p" "$UNSAFE_AT" "$UNSAFE_WHY"
    done
  done
}
# for the status screens; returns 1 when something is wrong
layout_status() {
  ly_list=$(unsafe_programs)
  [ -n "$ly_list" ] || return 0
  bad "a service runs a file that can be replaced without being root:"
  printf '%s\n' "$ly_list" | sed 's/^/        /'
  say "      fix: run  $CURL_CMD  (it moves the service; keys and settings stay)"
  return 1
}

# --- polling --------------------------------------------------------------------
poll() {
  po_n=$1; shift
  while :; do
    if "$@"; then return 0; fi
    po_n=$((po_n - 1))
    [ "$po_n" -gt 0 ] || return 1
    sleep "$POLL_SLEEP"
  done
}

# EXIT trap: whatever stopped a setup half way, it ends in the FAILED box.
on_exit() {
  oe_rc=$?
  cleanup
  case "$oe_rc" in 0|129|130|143) return 0 ;; esac
  [ "$SETUP_STARTED" = 1 ] && [ "$BOXED" = 0 ] || return 0
  if [ -z "$END_STATE" ]; then
    END_STATE=failed
    END_WHAT="Setup did not finish; the reason is above."
    [ -n "$END_NEXT" ] || END_NEXT="fix that, then run:  $SETUP_CMD"
  fi
  final_box
}

cleanup() {
  restore_tty
  web_rollback
  if [ -n "$POLLER_PID" ]; then kill "$POLLER_PID" 2>/dev/null || true; POLLER_PID=""; fi
  if [ -n "$PROBE_PID" ]; then kill "$PROBE_PID" 2>/dev/null || true; PROBE_PID=""; fi
  JOIN_STRING=""
  if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
}

# --- platform ---------------------------------------------------------------------
detect_platform() {
  OS=$(uname -s)
  case "$OS" in
    Linux)
      [ -n "$UNIT_DIR" ] || UNIT_DIR=/etc/systemd/system
      if [ -d /run/systemd/system ] || [ -n "${MESHD_TEST_SYSTEMD:-}" ]; then
        have systemctl && HAVE_SYSTEMD=1
      fi ;;
    Darwin)
      [ -n "$UNIT_DIR" ] || UNIT_DIR=/Library/LaunchDaemons ;;
    *) die "meshd supports Linux and macOS, not $OS" ;;
  esac
}

# --- fetch tools and the download -------------------------------------------------
# No curlrc or wgetrc, the system's neither: -q must be curl's first argument.
# Proxies come from the usual environment variables only. (An empty file, not
# /dev/null, which GNU wget refuses as WGETRC.)
wget_clean() { WGETRC="$tmp/wgetrc" SYSTEM_WGETRC="$tmp/wgetrc" wget ${WGET_NOCONF:+"$WGET_NOCONF"} "$@"; }
# before the first download
fetch_ready() { :; }
setup_fetch() {
  if have curl; then
    fetch() { curl -q -fsSL --connect-timeout 20 --speed-limit 1 --speed-time 30 --proto '=https' --tlsv1.2 -o "$2" "$1"; }
    final_url() { curl -q -fsSLI --max-time 15 --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "$1"; }
  elif have wget; then
    # (BusyBox wget has no --no-config, and reads no wgetrc)
    : > "$tmp/wgetrc"
    WGET_NOCONF=""
    ! WGETRC="$tmp/wgetrc" SYSTEM_WGETRC="$tmp/wgetrc" wget --no-config --version >/dev/null 2>&1 || WGET_NOCONF=--no-config
    fetch() { wget_clean -T 30 -q -O "$2" "$1"; }
    final_url() { wget_clean -T 15 -t 2 -q -S --spider "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -n 1 | tr -d '\r'; }
    # BusyBox's wget may check no certificate at all (it has nothing to do it
    # with), and says so only as a note while it goes on: whoever is on the way
    # could answer. Asked once, before the first download (a run that downloads
    # nothing asks nothing); and the question has to get there: a connection
    # that fails, which somebody on the way can see to, tells nothing.
    fetch_ready() {
      case "${WGET_ASKED:-}$BASE_URL" in https://*) ;; *) return 0 ;; esac
      wget --help 2>&1 | grep -q BusyBox || return 0
      fr_rc=0
      wget_clean -T 30 --spider "$BASE_URL" > "$tmp/wget.probe" 2>&1 || fr_rc=$?
      ! grep -q 'certificate validation not implemented' "$tmp/wget.probe" ||
        die "the only download tool here is a wget that does not check whom it talks to" "install curl, then run this again"
      [ "$fr_rc" = 0 ] || die "could not reach $BASE_URL to see whether this wget checks certificates" "check the network and try again, or install curl"
      WGET_ASKED=1
    }
  else
    die "need curl or wget"
  fi
  # MESHD_BASE_URL / MESHD_RAW_BASE may point at a plain-http test server.
  case "$BASE_URL $RAW_BASE" in
    *http://*)
      if have curl; then
        fetch() { curl -q -fsSL --connect-timeout 20 --speed-limit 1 --speed-time 30 -o "$2" "$1"; }
        final_url() { curl -q -fsSLI --max-time 15 -o /dev/null -w '%{url_effective}' "$1"; }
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
}

pick_target() {
  arch=$(uname -m)
  case "$OS" in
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
  esac
}

resolve_version() {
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
}

ARCHIVE_BIN=""
# Downloads and verifies the archive; sets ARCHIVE_BIN and, unless --packaging
# was given, PKG_DIR.
fetch_archive() {
  [ -z "$ARCHIVE_BIN" ] || return 0
  fetch_ready
  pick_target
  fa_name="meshd-$VERSION-$target"
  fa_url="$BASE_URL/releases/download/$VERSION/$fa_name.tar.gz"
  say "downloading $fa_url"
  fetch "$fa_url" "$tmp/$fa_name.tar.gz" || die "could not download $fa_url
If release $VERSION was published in the last few minutes, its binaries are still being built: wait about five minutes and run this again. Otherwise check $BASE_URL/releases/tag/$VERSION."
  fetch "$fa_url.sha256" "$tmp/$fa_name.tar.gz.sha256" || die "download failed: $fa_url.sha256"
  fa_want=$(awk 'NR==1{print $1}' "$tmp/$fa_name.tar.gz.sha256")
  fa_got=$(sha256 "$tmp/$fa_name.tar.gz")
  [ -n "$fa_want" ] || die "empty checksum file"
  [ "$fa_want" = "$fa_got" ] || die "checksum mismatch for $fa_name.tar.gz (expected $fa_want, got $fa_got); not installing"
  say "checksum ok"
  tar -xzf "$tmp/$fa_name.tar.gz" -C "$tmp" || die "could not unpack $fa_name.tar.gz (a damaged download?); nothing was installed"
  ARCHIVE_BIN="$tmp/$fa_name/meshd"
  [ -f "$ARCHIVE_BIN" ] || die "archive does not contain $fa_name/meshd"
  chmod 0755 "$ARCHIVE_BIN"
  "$ARCHIVE_BIN" --version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine" \
    "if the temporary directory is mounted noexec: not as root, give another one with TMPDIR=DIR; as root, /tmp or /var/tmp must allow programs to run"
  [ -n "$PKG_DIR" ] || PKG_DIR="$tmp/$fa_name/packaging"
  if [ -n "$KEEP" ]; then
    rm -rf "./$fa_name"
    cp -R "$tmp/$fa_name" "./$fa_name"
    say "kept the archive contents in ./$fa_name (packaging/ has the service files)"
  fi
}

# Service files come from the release archive; fetch it if we have not yet.
ensure_packaging() {
  if [ -z "$PKG_DIR" ]; then
    [ -z "$LOCAL_BIN" ] || die "the service files are needed: also pass --packaging DIR with --binary"
    resolve_version
    fetch_archive
  fi
  [ -d "$PKG_DIR" ] || die "no service files in $PKG_DIR"
}

# --- step a: the binary ---------------------------------------------------------------
# Never run as root a file that others can replace, not even for its version.
version_of() { # FILE
  [ -x "$1" ] || return 1
  if [ "$MY_UID" != 0 ] || safe_path "$1"; then "$1" --version 2>/dev/null
  elif have sudo; then sudo -n -u nobody "$1" --version 2>/dev/null
  fi | awk 'NR==1{print $2}'
}
# the installed program: ours, else the one in --dir, else what a service runs
installed_program() {
  for ip_f in "$MESHD" "$LINK_DIR/meshd" \
    $(for ip_s in $(service_files); do [ ! -f "$ip_s" ] || service_programs "$ip_s"; done); do
    case "$ip_f" in */meshd) if [ -x "$ip_f" ]; then printf '%s' "$ip_f"; return 0; fi ;; esac
  done
  return 1
}
installed_version() {
  iv_f=$(installed_program) || return 1
  iv_v=$(version_of "$iv_f") || return 1
  [ -n "$iv_v" ] && printf '%s\n' "$iv_v"
}

can_be_root() {
  [ "$MY_UID" = 0 ] || [ "$ROOT_OK" = 1 ] || [ "$INTERACTIVE" = 1 ] || sudo -n true 2>/dev/null
}
# the program only, to be run by hand
binary_only() {
  [ "$ROLE" = binary ] || { [ -z "$ROLE" ] && [ "$INTERACTIVE" != 1 ] && ! join_given; }
}
links_to() { # LINK TARGET
  [ -L "$1" ] && [ "$(command -p readlink "$1")" = "$2" ]
}
# Sets LINK_DIR, BIN_DIR, MESHD: where the program belongs on this machine.
choose_bin_dir() {
  case "$INSTALL_DIR" in /*) ;; *) INSTALL_DIR="$(pwd)/$INSTALL_DIR" ;; esac
  LINK_DIR="$INSTALL_DIR"; BIN_DIR="$INSTALL_DIR"; UNSAFE_PLACE=0
  cb_moved=$(relocated_dir) || cb_moved=""
  if [ -n "$cb_moved" ] && [ "$cb_moved" != "$LINK_DIR" ] &&
    { links_to "$LINK_DIR/meshd" "$cb_moved/meshd" || ! safe_path "$LINK_DIR"; }; then
    BIN_DIR="$cb_moved"
  elif ! safe_path "$LINK_DIR"; then
    cb_why="$UNSAFE_AT: $UNSAFE_WHY"
    if binary_only && ! services_exist && { [ -n "$DIR_GIVEN" ] || ! can_be_root; }; then
      UNSAFE_PLACE=1
    else
      cb_to=""
      for cb_d in $(safe_dirs); do
        if safe_path "$cb_d"; then cb_to="$cb_d"; break; fi
      done
      [ -n "$cb_to" ] || die "nowhere safe to put the program: $LINK_DIR can be changed without root ($cb_why), and so can $UNSAFE_AT" \
        "make one of these root's alone (owner root, no group/other write): $(safe_dirs | tr '\n' ' ')"
      BIN_DIR="$cb_to"
      say "  $LINK_DIR can be changed without root ($cb_why)."
      say "  meshd runs as root, so its files go to $BIN_DIR; $LINK_DIR gets links."
    fi
  fi
  MESHD="$BIN_DIR/meshd"
}
# is the installed file the one to keep?
in_place() { # FILE
  [ -x "$1" ] && [ ! -L "$1" ] && { [ "$UNSAFE_PLACE" = 1 ] || safe_path "$1"; }
}

make_link() { # TARGET LINK
  links_to "$2" "$1" && return 0
  [ ! -d "$2" ] || die "$2 is a directory; move it away, then run this again"
  if [ -d "$LINK_DIR" ] && [ -w "$LINK_DIR" ]; then
    ln -s "$1" "$2.new.$$" && mv -f "$2.new.$$" "$2"
  else
    ensure_root
    priv mkdir -p "$LINK_DIR" && priv ln -s "$1" "$2.new.$$" && priv mv -f "$2.new.$$" "$2"
  fi || die "could not link $2 to $1"
  did "linked $2 -> $1"
}
# The names people type. Never chown or chmod LINK_DIR: it is not ours.
link_programs() {
  [ "$BIN_DIR" != "$LINK_DIR" ] || return 0
  for lp_n in meshd meshd-setup; do
    [ ! -e "$BIN_DIR/$lp_n" ] || make_link "$BIN_DIR/$lp_n" "$LINK_DIR/$lp_n"
  done
  printf '%s\n' "$LINK_DIR" > "$tmp/linkdir"
  put_file "$tmp/linkdir" "$BIN_DIR/.linkdir" || die "could not write $BIN_DIR/.linkdir"
}

install_bin() { # SRC [NAME]: atomic, so that a running copy is not overwritten
  ib_dir="$BIN_DIR"
  ib_dst="$ib_dir/${2:-meshd}"
  if [ -d "$ib_dir" ] && [ -w "$ib_dir" ]; then
    install -m 0755 "$1" "$ib_dst.new.$$" && mv -f "$ib_dst.new.$$" "$ib_dst"
  else
    ensure_root
    [ -d "$ib_dir" ] || priv mkdir -p "$ib_dir"
    priv install -m 0755 "$1" "$ib_dst.new.$$" && priv mv -f "$ib_dst.new.$$" "$ib_dst"
  fi
}

# --- meshd-setup: a local copy of this script ----------------------------------------
# Is $0 a file holding this script? Piped into a shell, $0 is the shell's name,
# and a file of that name in the current directory must not be taken for us.
self_file() {
  case "${0##*/}" in ''|sh|dash|bash|ash|ksh|zsh|busybox|-*) return 1 ;; esac
  [ -f "$0" ] && [ -r "$0" ] && grep -q "$SELF_MARK" "$0" 2>/dev/null
}
whole_script() { # FILE: this script, complete
  [ "$(head -n 1 "$1")" = '#!/bin/sh' ] && grep -q "$SELF_MARK" "$1" &&
    [ "$(tail -n 1 "$1")" = 'main "$@"' ] && sh -n "$1" 2>/dev/null
}
# Piped in, there is nothing to copy: download it again, from the installed
# release's tag if that release has this wizard, else from main.
download_self() { # OUT
  # (no copy, and no end of the run, where nothing can be downloaded safely)
  (fetch_ready) >/dev/null 2>&1 || return 1
  ds_v=$(installed_version || true)
  for ds_ref in ${ds_v:+"v$ds_v"} main; do
    if fetch "$RAW_BASE/$ds_ref/install.sh" "$1" 2>/dev/null && whole_script "$1" &&
      { [ "$ds_ref" = main ] || grep -q "$LAYOUT_MARK" "$1"; }; then return 0; fi
  done
  return 1
}
can_write_dir() {
  { [ -d "$BIN_DIR" ] && [ -w "$BIN_DIR" ]; } || can_be_root
}
use_helper() {
  HELPER="$BIN_DIR/meshd-setup"
  # sudo finds it by name only in the usual directories, and a name in a
  # directory others can change is not one to give to sudo
  case "$BIN_DIR:$LINK_DIR" in
    "$LINK_DIR:/usr/local/bin"|"$LINK_DIR:/usr/bin"|"$LINK_DIR:/usr/sbin"|"$LINK_DIR:/usr/local/sbin") SETUP_CMD="sudo meshd-setup" ;;
    *) SETUP_CMD="sudo $HELPER" ;;
  esac
  UNINSTALL_CMD="$SETUP_CMD --uninstall"
}
install_helper() {
  if [ "$UNSAFE_PLACE" = 1 ]; then return 0; fi  # it is for sudo: not here
  ih_dst="$BIN_DIR/meshd-setup"
  ih_src=""
  # a meshd-setup that others can change is not copied: download instead
  if self_file && { [ "${0##*/}" != meshd-setup ] || safe_path "$(cd "$(dirname "$0")" && pwd)/meshd-setup"; }; then
    ih_src="$0"
  elif download_self "$tmp/meshd-setup"; then ih_src="$tmp/meshd-setup"
  fi
  if [ -n "$ih_src" ] && { ! cmp -s "$ih_src" "$ih_dst" || ! in_place "$ih_dst"; }; then
    if can_write_dir && install_bin "$ih_src" meshd-setup; then did "installed $ih_dst"; fi
  fi
  if [ -x "$ih_dst" ] && safe_path "$ih_dst"; then use_helper
  else note "  (could not install meshd-setup; to run this again use:  $CURL_CMD)"; fi
}

BIN_CHANGED_FROM=""
# something of meshd is already set up here (visible without root)
setup_exists() {
  [ -e "$UNIT_DIR/$LH_UNIT.service" ] || [ -e "$UNIT_DIR/$NODE_UNIT.service" ] ||
    [ -e "$UNIT_DIR/$MAC_LABEL.plist" ] || [ -e "$STATE_DIR" ] || [ -e "$NODE_DIR" ]
}
# the newest release's tag; quietly nothing when it cannot be found out
latest_release() {
  lr=$(final_url "$BASE_URL/releases/latest" 2>/dev/null) || return 1
  case "$lr" in */releases/tag/v[0-9]*) ;; *) return 1 ;; esac
  lr=${lr##*/releases/tag/}
  case "$lr" in *[!A-Za-z0-9._-]*) return 1 ;; esac
  printf '%s' "$lr"
}
version_newer() { # A B: is A newer than B
  awk -v a="${1#v}" -v b="${2#v}" 'BEGIN { split(a, x, /[.-]/); split(b, y, /[.-]/)
    for (i = 1; i <= 3; i++) { if (x[i] + 0 > y[i] + 0) exit 0; if (x[i] + 0 < y[i] + 0) exit 1 }
    exit 1 }'
}
# A machine that is set up is never upgraded by merely running this again: that
# is asked for. Sets VERSION to what should be installed.
offer_upgrade() { # INSTALLED
  VERSION="v$1"
  ou_new=$(latest_release) || return 0
  version_newer "$ou_new" "$1" || return 0
  # asked for the website: that needs a release that can do it
  if [ -n "$WEB_OPT" ] && [ "$WEB_OPT" != off ] && ! "$(installed_program)" lighthouse web --help >/dev/null 2>&1; then
    say "meshd v$1 is installed here; the HTTPS fallback needs a newer one, so I upgrade to $ou_new."
    VERSION="$ou_new"
    return 0
  fi
  say "A newer release, $ou_new, is available (this machine has v$1)."
  if [ "$INTERACTIVE" = 1 ]; then
    say "All machines of a mesh must run the same release: upgrade the LIGHTHOUSE first,"
    say "then every computer."
    if ask_yn "Upgrade this machine now?" n; then VERSION="$ou_new"; fi
  else
    say "  not upgraded. To upgrade:  $CURL_CMD -s -- --version $ou_new --role $ROLE"
  fi
}

# A new program is in place and the services still run the old one: remembered
# until they were restarted, so that a run that is stopped in between is made
# good by the next one.
upgrade_begins() { # OLD VERSION
  [ -n "$1" ] && services_exist && [ "$UNSAFE_PLACE" = 0 ] || return 0
  printf '%s\n' "$1" > "$tmp/upgrading"
  ensure_root
  put_file "$tmp/upgrading" "$BIN_DIR/.upgrading" || die "could not write $BIN_DIR/.upgrading"
}
# UNIT's process was started from a file that has been replaced since (by hand,
# or by a run with another --dir)
runs_replaced() {
  [ "$HAVE_SYSTEMD" = 1 ] && [ -f "$UNIT_DIR/$1.service" ] && svc_active "$1" || return 1
  rr_pid=$(systemctl show -p MainPID --value "$1" 2>/dev/null) || return 1
  case "$rr_pid" in ''|0|*[!0-9]*) return 1 ;; esac
  rr_exe=$(readlink "$PROC_DIR/$rr_pid/exe" 2>/dev/null) ||
    { can_be_root && rr_exe=$(priv readlink "$PROC_DIR/$rr_pid/exe" 2>/dev/null); } || return 1
  case "$rr_exe" in *" (deleted)") return 0 ;; esac
  return 1
}
upgrade_left() {
  [ -z "$BIN_CHANGED_FROM" ] || return 0
  if ! test_p -e "$BIN_DIR/.upgrading"; then
    if runs_replaced "$LH_UNIT" || runs_replaced "$NODE_UNIT"; then
      BIN_CHANGED_FROM=unknown
      say "  a service still runs a program that has been replaced; it is restarted now"
    fi
    return 0
  fi
  BIN_CHANGED_FROM=$(head -n 1 "$BIN_DIR/.upgrading" 2>/dev/null) || BIN_CHANGED_FROM=""
  [ -n "$BIN_CHANGED_FROM" ] || BIN_CHANGED_FROM=unknown
  say "  an earlier upgrade was stopped before the services were restarted; going on with it"
}

step_binary() {
  head1 "1. The program"
  choose_bin_dir
  sb_prog=$(installed_program) || sb_prog=""
  sb_old=""
  [ -z "$sb_prog" ] || sb_old=$(version_of "$sb_prog") || sb_old=""
  if [ -n "$LOCAL_BIN" ]; then
    [ -f "$LOCAL_BIN" ] || die "--binary: no such file: $LOCAL_BIN"
    sb_new=$("$LOCAL_BIN" --version 2>/dev/null | awk 'NR==1{print $2}') || die "--binary does not run here"
    if in_place "$MESHD" && cmp -s "$LOCAL_BIN" "$MESHD"; then
      ok "meshd $sb_new is already installed in $BIN_DIR"
    else
      [ -z "$sb_old" ] || cmp -s "$LOCAL_BIN" "$sb_prog" || { upgrade_begins "$sb_old"; BIN_CHANGED_FROM="$sb_old"; }
      install_bin "$LOCAL_BIN"
      ok "installed meshd $sb_new to $MESHD"
      did "installed $MESHD"
    fi
    binary_notes
    return 0
  fi
  # never replace a version that cannot be told by "the latest" unasked
  [ -z "$sb_prog" ] || [ -n "$sb_old" ] || [ -n "$VERSION" ] || ! setup_exists ||
    die "cannot tell the version of $sb_prog" "say which release to install:  $CURL_CMD -s -- --version vX.Y.Z"
  if [ -n "$sb_old" ] && [ -z "$VERSION" ] && setup_exists && [ "$ROLE" != binary ] && [ -z "$UPGRADE" ] &&
    { [ "$INTERACTIVE" = 1 ] || [ -n "$ROLE" ] || [ -n "$WEB_OPT" ]; }; then
    offer_upgrade "$sb_old"
  fi
  sb_given=$VERSION
  resolve_version
  # a release that was withdrawn must not take the machine back
  if [ -z "$sb_given" ] && [ -n "$sb_old" ] && version_newer "$sb_old" "$VERSION"; then
    say "  the newest release is $VERSION, older than what is installed (v$sb_old): kept."
    say "  To go back all the same:  $CURL_CMD -s -- --version $VERSION --upgrade"
    VERSION="v$sb_old"
  fi
  if [ -n "$sb_old" ] && [ "$sb_old" = "${VERSION#v}" ] && [ -z "$KEEP" ] &&
    in_place "$MESHD" && [ "$(version_of "$MESHD")" = "$sb_old" ]; then
    ok "meshd $VERSION is already installed in $BIN_DIR"
    binary_notes
    return 0
  fi
  say "meshd $VERSION"
  # downloaded and checked again, never copied from where it could be changed
  fetch_archive
  hand_over "$@"
  [ "$sb_old" = "${VERSION#v}" ] || upgrade_begins "$sb_old"
  install_bin "$ARCHIVE_BIN"
  if [ -z "$sb_old" ]; then
    ok "installed $("$MESHD" --version) to $MESHD"
  elif [ "$sb_old" = "${VERSION#v}" ]; then
    ok "installed meshd $sb_old again, to $MESHD"
  else
    ok "upgraded meshd $sb_old -> ${VERSION#v}"
    BIN_CHANGED_FROM="$sb_old"
  fi
  did "installed $MESHD"
  binary_notes
}
# `meshd-setup --upgrade` leaves the rest to the new release's own script: an
# upgrade can need steps that this copy does not know. The script comes in the
# archive, whose checksum was just checked. (Releases before 0.9 have none.)
hand_over() { # the arguments of this run
  [ -n "$UPGRADE" ] && [ -z "${MESHD_HANDED_OVER:-}" ] && [ "${0##*/}" = meshd-setup ] || return 0
  ho_sh="${ARCHIVE_BIN%/meshd}/install.sh"
  [ -f "$ho_sh" ] || return 0
  if ! whole_script "$ho_sh"; then
    warn "the install.sh in the release's archive is damaged or not this script; going on with this one"
    return 0
  fi
  ho_rc=0
  HOME="$CALLER_HOME" MESHD_HANDED_OVER=1 MESHD_INSTALL_DIR="$INSTALL_DIR" \
    sh "$ho_sh" "$@" --version "$VERSION" || ho_rc=$?
  BOXED=1  # it has said how it ended
  exit "$ho_rc"
}
binary_notes() {
  if [ "$UNSAFE_PLACE" = 1 ]; then
    warn "$LINK_DIR can be changed without root."
    say "  This copy is for running by hand as yourself. It is NOT meant for a service,"
    say "  and do not run it with sudo. To set up a service:  $CURL_CMD"
  fi
  case ":$ORIG_PATH:" in
    *":$LINK_DIR:"*) ;;
    *) say "  note: $LINK_DIR is not on your PATH" ;;
  esac
}

# --- services that run a file others can replace -----------------------------------
# Change only the program's path in the installed service file: options,
# drop-ins and everything else stay. Restarts what was running.
secure_services() {
  [ "$UNSAFE_PLACE" = 0 ] || return 0
  services_exist || return 0
  for mv_f in $(service_files); do
    [ -f "$mv_f" ] || continue
    mv_new="$tmp/secure.unit"
    cp "$mv_f" "$mv_new"
    mv_from=""
    for mv_p in $(service_programs "$mv_f"); do
      if [ "${mv_p##*/}" != meshd ] || [ "$mv_p" = "$MESHD" ] || safe_path "$mv_p"; then continue; fi
      mv_from="$mv_p"
      OLD="$mv_p" NEW="$MESHD" awk '
        /^Exec[A-Za-z]*=/ || /<string>/ {
          out = ""; rest = $0
          while (i = index(rest, ENVIRON["OLD"])) {
            after = substr(rest, i + length(ENVIRON["OLD"]), 1)
            word = (after == "" || after == " " || after == "<") ? ENVIRON["NEW"] : ENVIRON["OLD"]
            out = out substr(rest, 1, i - 1) word
            rest = substr(rest, i + length(ENVIRON["OLD"]))
          }
          $0 = out rest
        }
        { print }' "$mv_new" > "$mv_new.n" && mv "$mv_new.n" "$mv_new"
    done
    if [ -z "$mv_from" ] || cmp -s "$mv_f" "$mv_new"; then continue; fi
    ensure_root
    say "  The service ran $mv_from, which can be replaced without being root."
    say "  It now runs $MESHD (your options stay; nothing to enroll again)."
    mv_bak="$mv_f.bak-$(date +%Y%m%d-%H%M%S)"
    priv cp -p "$mv_f" "$mv_bak" || die "could not back up $mv_f"
    put_file "$mv_new" "$mv_f" || die "could not write $mv_f"
    did "moved the service in $mv_f to $MESHD (old file: $mv_bak)"
    restart_moved "$mv_f"
  done
  mv_left=$(unsafe_programs)
  [ -z "$mv_left" ] || {
    warn "a service still runs a file that can be replaced without being root:"
    printf '%s\n' "$mv_left" | sed 's/^/        /'
    say "      fix it (a drop-in: sudo systemctl edit NAME), then run:  $SETUP_CMD"
  }
}
restart_moved() { # FILE
  if [ "$OS" = Darwin ]; then
    mac_loaded || return 0
    mark_start; FRESH=1
    mac_load "$1" 1
    check_restarted "$MAC_LABEL" "from its new place"
    return 0
  fi
  [ "$HAVE_SYSTEMD" = 1 ] || return 0
  priv systemctl daemon-reload || die "systemctl daemon-reload failed"
  rm_u=${1##*/}; rm_u=${rm_u%.service}
  svc_active "$rm_u" || return 0
  [ -z "$BIN_CHANGED_FROM" ] || return 0  # restarted by the upgrade step
  mark_start
  priv systemctl restart "$rm_u" || warn "could not restart $rm_u"
  check_restarted "$rm_u" "from its new place"
}

# --- files meshd trusts as root ------------------------------------------------------
own_back() { # PATH (one of ours)
  test_p -e "$1" || return 0
  ! root_only "$1" || return 0
  say "  $1: $UNSAFE_WHY; making it root's alone"
  { priv chown 0 "$1" && priv chmod go-w "$1"; } || die "could not change $1" "sudo chown root $1 && sudo chmod go-w $1"
  did "made $1 root's alone"
}
# The service file and the state directories, when they are ours to fix.
secure_files() {
  [ "$ROOT_OK" = 1 ] || return 0
  for sf_f in $(service_files); do
    [ -f "$sf_f" ] || continue
    own_back "$sf_f"
    # a service that was told to run as another user keeps its files
    ! grep -q '^User=' "$sf_f" || return 0
  done
  for sf_d in "$STATE_DIR" "$NODE_DIR"; do
    test_p -d "$sf_d" || continue
    deletable_state "$sf_d" || continue
    own_back "$sf_d"
    for sf_n in ca.pub ca.key lighthouse.key lighthouse.cert mesh.toml crl issued revoked pending \
      config.toml node.key node.cert secrets secrets/mesh.secrets; do
      own_back "$sf_d/$sf_n"
    done
    if ! safe_path "${DEL_DIR%/*}"; then
      warn "$sf_d is under $UNSAFE_AT ($UNSAFE_WHY): whoever controls that can swap it out."
      say "      The default place (/var/lib/meshd, /etc/meshd) has no such problem."
    fi
  done
}
# a service file goes only into a directory only root can change
check_unit_dir() {
  safe_path "$UNIT_DIR" || die "$UNSAFE_AT: $UNSAFE_WHY, so a service file there would not be safe" \
    "sudo chown root $UNSAFE_AT && sudo chmod go-w $UNSAFE_AT"
}

# --- TCP fallback ------------------------------------------------------------------------
tcp_can_init() { "$MESHD" lighthouse init --help 2>/dev/null | grep -q -- '--tcp-port'; }
tcp_can_set() { "$MESHD" lighthouse tcp --help >/dev/null 2>&1; }
tcp_can_node() { "$MESHD" lighthouse-tcp --help >/dev/null 2>&1; }

# 0: something listens on the TCP port; 1: nothing does; 2: cannot tell
tcp_state() {
  if ts_out=$(ss -tln 2>/dev/null); then
    printf '%s\n' "$ts_out" | grep -Eq "[:.]$1[[:space:]]"; return
  fi
  ts_hex=$(printf ':%04X' "$1")
  ts_rc=2
  for ts_f in "$PROC_DIR/net/tcp" "$PROC_DIR/net/tcp6"; do
    [ -r "$ts_f" ] || continue
    ts_rc=1
    # (state 0A: listening)
    if awk -v p="$ts_hex" 'NR > 1 && $4 == "0A" && substr($2, length($2) - 4) == p { f = 1 } END { exit !f }' "$ts_f"; then return 0; fi
  done
  return "$ts_rc"
}
tcp_listening() { tcp_state "$1"; }
tcp_owner() {
  priv ss -tlnp 2>/dev/null | grep -E "[:.]$1[[:space:]]" |
    sed -n 's/.*users:(("\([^"]*\)",pid=\([0-9]*\).*/\1 (pid \2)/p' | head -n 1
}
# may meshd have this port? (it may already be the one holding it)
tcp_usable() {
  tu_st=0; tcp_state "$1" || tu_st=$?
  [ "$tu_st" = 0 ] || return 0
  tu_who=$(tcp_owner "$1")
  [ "${tu_who#meshd }" != "$tu_who" ]
}

tcp_read_file() { # sets the same as tcp_read, without running meshd
  tr_toml=$( (cat "$STATE_DIR/mesh.toml" 2>/dev/null || priv cat "$STATE_DIR/mesh.toml" 2>/dev/null || true) )
  TCP_LISTEN=$(printf '%s\n' "$tr_toml" | awk '/^listen_tcp *=/ { f = 1 } f { print } f && /\]/ { exit }' |
    grep -oE ':[0-9]+"' | tr -cd '0-9\n' | tr '\n' ' ')
  TCP_LISTEN=${TCP_LISTEN% }
  TCP_ADV=$(printf '%s\n' "$tr_toml" | sed -n 's/^tcp_port *= *\([0-9]*\).*/\1/p')
  [ -n "$TCP_LISTEN" ] || TCP_LISTEN="$TCP_ADV"
  [ -n "$TCP_ADV" ] || TCP_ADV=${TCP_LISTEN%% *}
}
# what mesh.toml offers: TCP_LISTEN (ports, space separated) and TCP_ADV (the
# port in join strings); both empty when TCP is off
tcp_read() {
  TCP_LISTEN=""; TCP_ADV=""
  if tr_out=$(priv "$MESHD" lighthouse tcp --dir "$STATE_DIR" 2>/dev/null); then
    TCP_LISTEN=$(printf '%s\n' "$tr_out" | sed -n 's/^listen: .*://p' | tr '\n' ' ')
    TCP_ADV=$(printf '%s\n' "$tr_out" | sed -n 's/^advertise: //p')
  else
    # an older meshd without that command: read the file
    tcp_read_file
  fi
  TCP_LISTEN=${TCP_LISTEN% }
}
# --listen-tcp / --no-tcp on the service's start line win over mesh.toml
tcp_override() { # UNIT -> "off", the ports, or nothing
  to_exec=$(joined "$1" 2>/dev/null | sed -n 's/^ExecStart=//p' | tail -n 1)
  case " $to_exec " in *" --no-tcp "*) printf 'off'; return 0 ;; esac
  printf '%s\n' "$to_exec" | grep -oE -- '--listen-tcp[= ]+[^ ]+' | sed 's/.*://' | tr '\n' ' ' | sed 's/ $//'
}
# the TCP ports the service will really listen on
tcp_ports() {
  tcp_read
  tp_over=$(tcp_override "$UNIT_DIR/$LH_UNIT.service")
  case "$tp_over" in
    '') ;;
    off) TCP_LISTEN=""; TCP_ADV="" ;;
    *) TCP_LISTEN="$tp_over" ;;
  esac
}

# The service has no capabilities at all, unless a port below 1024 needs one.
set_bind_cap() { # UNIT PORT...
  sb_unit="$1"; shift
  sb_need=0
  for sb_p in "$@"; do
    [ "$sb_p" -ge 1024 ] || sb_need=1
  done
  [ "$sb_need" = 1 ] || return 0
  sed 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE/' "$sb_unit" > "$sb_unit.cap" && mv "$sb_unit.cap" "$sb_unit"
  grep -q '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$sb_unit" || die "could not adapt the lighthouse service file (CapabilityBoundingSet)"
}

# --tcp-port (or the menu) on a lighthouse that exists
tcp_apply() { # PORT|off
  tcp_can_set || die "this meshd cannot change the TCP setting" \
    "run the installer again to upgrade, then run:  $SETUP_CMD"
  tcp_read
  ta_old="$TCP_ADV"; ta_old_listen="$TCP_LISTEN"
  # (a port mesh.toml already names is ours, if the running service holds it)
  ta_ours=0
  case " $ta_old_listen " in *" $1 "*) ! svc_active "$LH_UNIT" || ta_ours=1 ;; esac
  if [ "$1" != off ] && [ "$ta_ours" = 0 ] && ! tcp_usable "$1"; then
    ta_who=$(tcp_owner "$1")
    die "TCP port $1 is already in use${ta_who:+ by $ta_who}; nothing was changed" \
      "stop that program, or choose a free port:  $SETUP_CMD --role lighthouse --tcp-port NUMBER"
  fi
  ta_out=$(priv "$MESHD" lighthouse tcp "$1" --dir "$STATE_DIR" 2>&1) || die "could not change the TCP setting: $ta_out"
  tcp_read
  if [ "$TCP_LISTEN" = "$ta_old_listen" ] && [ "$TCP_ADV" = "$ta_old" ]; then
    ok "TCP fallback is already set that way"; return 0
  fi
  TCP_CHANGED=1
  if [ -n "$TCP_ADV" ]; then
    ok "TCP fallback: on, port $TCP_ADV (in $STATE_DIR/mesh.toml)"
    did "turned on the TCP fallback on port $TCP_ADV"
    undo_hint "turn TCP off: $SETUP_CMD --role lighthouse --tcp-port off"
  else
    ok "TCP fallback: off (in $STATE_DIR/mesh.toml)"
    did "turned off the TCP fallback"
  fi
  # a port meshd no longer uses is not closed for them: something else may need it
  for ta_p in $ta_old_listen; do
    case " $TCP_LISTEN " in *" $ta_p "*) ;; *) tcp_fw_leftover "$ta_p" ;; esac
  done
}
tcp_fw_leftover() { # PORT
  firewall_kind
  case "$FW" in
    ufw) if priv env LC_ALL=C ufw status 2>/dev/null | grep -Eq "^$1/tcp +ALLOW"; then
        say "  the firewall still allows TCP $1; to close it:  sudo ufw delete allow $1/tcp"; fi ;;
    firewalld) if priv firewall-cmd --query-port="$1/tcp" 2>/dev/null | grep -q '^yes'; then
        say "  the firewall still allows TCP $1; to close it:  sudo firewall-cmd --remove-port=$1/tcp && sudo firewall-cmd --permanent --remove-port=$1/tcp"; fi ;;
  esac
}

# what the setting means for the computers
tcp_node_note() {
  if [ -z "$TCP_ADV" ]; then
    [ "$TCP_CHANGED" = 0 ] || say "  Computers now reach this lighthouse over UDP only."
    return 0
  fi
  if [ "$TCP_ADV" = 443 ]; then
    say "  Computers already joined need no change: when UDP gets no answer, they try"
    say "  TCP port 443 by themselves (0.4 and later, unless set to UDP only)."
  else
    say "  Computers already joined only try TCP port 443. On each one, run"
    # (not "sudo meshd-setup": on some computers that name is not safe to trust)
    say "    $CURL_CMD"
    say "  and choose 'set the TCP port': $TCP_ADV"
    say "  New computers get the port from the join string."
  fi
  note "  (A 0.3 computer rejects the new join string; give it: sudo $MESHD lighthouse join-string --no-tcp)"
}

# the new lighthouse's question. Sets TCP_WANT (a port, or off).
tcp_question() {
  TCP_WANT="$TCP_OPT"
  if ! tcp_can_init; then
    case "$TCP_WANT" in ''|off) TCP_WANT=off; return 0 ;; esac
    die "this meshd has no TCP fallback (--tcp-port); use 0.4 or later"
  fi
  if [ -n "$TCP_WANT" ]; then
    if [ "$TCP_WANT" != off ] && ! tcp_usable "$TCP_WANT"; then
      tq_who=$(tcp_owner "$TCP_WANT")
      die "TCP port $TCP_WANT is already in use${tq_who:+ by $tq_who}; nothing was created" \
        "stop that program, or choose another:  $SETUP_CMD --role lighthouse --endpoint $EP_HOST --tcp-port NUMBER|off"
    fi
    return 0
  fi
  TCP_WANT=off
  [ "$INTERACTIVE" = 1 ] || return 0
  say ""
  if tcp_usable 443; then
    # port 443 is free and almost every network lets it out
    if ask_yn "Also accept connections on TCP port 443, for networks that block UDP?" y; then TCP_WANT=443; fi
    return 0
  fi
  tq_who=$(tcp_owner 443)
  say "  TCP port 443 is already in use${tq_who:+ by $tq_who} (a web server?)."
  ask_yn "Accept TCP on another port, for networks that block UDP?" n || return 0
  tcp_ask_port 8443
  TCP_WANT="$REPLY"
}
tcp_ask_port() { # default -> REPLY: a port meshd can have
  while :; do
    ask_line "TCP port:" "$1"
    if ! valid_port "$REPLY"; then say "  a port is a number from 1 to 65535"
    elif ! tcp_usable "$REPLY"; then say "  TCP port $REPLY is in use"
    else return 0; fi
  done
}

# the menu: turn it on, move it, turn it off
tcp_menu() {
  ensure_root
  head1 "TCP fallback"
  lh_exists || { say "This machine is not a lighthouse."; return 0; }
  note "  For computers on networks that block UDP. UDP stays on either way."
  tcp_read
  if [ -n "$TCP_ADV" ]; then say "  now: on, port $TCP_ADV"; else say "  now: off"; fi
  if [ -n "$(tcp_override "$UNIT_DIR/$LH_UNIT.service")" ]; then
    warn "$UNIT_DIR/$LH_UNIT.service has --listen-tcp or --no-tcp: that wins over this setting"
  fi
  if [ -n "$TCP_ADV" ]; then
    MENU="change:Change the port
off:Turn it off
quit:Leave it as it is
"
  else
    MENU="change:Turn it on
quit:Leave it off
"
  fi
  choose "What next?" ""
  case "$CHOICE" in
    off) TCP_OPT=off ;;
    change)
      tm_def=443
      tcp_usable 443 || { tm_def=8443; tm_who=$(tcp_owner 443); say "  TCP port 443 is in use${tm_who:+ by $tm_who}."; }
      tcp_ask_port "${TCP_ADV:-$tm_def}"
      TCP_OPT="$REPLY" ;;
    *) say "Nothing was changed."; return 0 ;;
  esac
  [ ! -f "$UNIT_DIR/$LH_UNIT.service" ] || SERVICE=yes
  do_lighthouse
}

# a computer: the port it tries when UDP is blocked
node_tcp_set() { # PORT
  tcp_can_node || die "this meshd cannot set a TCP port" "run the installer again to upgrade, then run:  $SETUP_CMD"
  nt_out=$(priv "$MESHD" lighthouse-tcp "$1" --dir "$NODE_DIR" 2>&1) || die "could not set the TCP port: $nt_out"
  ok "$nt_out"
  did "set the lighthouse TCP port to $1 in $NODE_DIR/config.toml"
}
node_tcp_restart() {
  if [ "$OS" = Darwin ]; then
    mac_loaded || return 0
    mark_start; FRESH=1
    priv launchctl kickstart -k "system/$MAC_LABEL" || warn "could not restart $MAC_LABEL"
  elif [ "$HAVE_SYSTEMD" = 1 ] && svc_active "$NODE_UNIT"; then
    mark_start
    priv systemctl restart "$NODE_UNIT" || warn "could not restart $NODE_UNIT"
  fi
}
node_tcp_menu() {
  ensure_root
  head1 "The TCP port"
  note "  Used only when the network blocks UDP. The lighthouse's owner knows the port."
  nm_cur=$(priv "$MESHD" lighthouse-tcp --dir "$NODE_DIR" 2>/dev/null | sed -n 's/^lighthouse tcp: .*://p')
  while :; do
    ask_line "TCP port of your lighthouse:" "${nm_cur:-443}"
    valid_port "$REPLY" && break
    say "  a port is a number from 1 to 65535"
  done
  node_tcp_set "$REPLY"
  node_tcp_restart
  ND_SERVICE=0
  node_finish
}

# a computer: stealth on or off; restarts a service that runs, if it changed
node_stealth_set() { # on|off
  "$MESHD" stealth --help >/dev/null 2>&1 || die "this meshd has no stealth setting" "run the installer again to upgrade, then run:  $SETUP_CMD --stealth $1"
  # (the second line, "restart meshd to apply this", is on stderr: a change)
  ns_out=$(priv "$MESHD" stealth "$1" --dir "$NODE_DIR" 2>&1) || die "could not set stealth: $ns_out"
  ok "stealth: $1"
  case "$ns_out" in
    *"restart meshd"*) did "turned stealth $1 in $NODE_DIR/config.toml" ;;
    # written before (meshd stealth, by hand), and the running meshd may not have it yet
    *) node_stealth_stale "$1" || return 0 ;;
  esac
  ND_STEALTH_CHANGED=1
}
# does a running meshd still work with the other setting? (its status has a
# "stealth:" line exactly when stealth is on in it)
node_stealth_stale() { # on|off
  nr_st=$(node_status_line) || return 1
  case "$nr_st" in "node: "*) ;; *) return 1 ;; esac
  if printf '%s\n' "$nr_st" | grep -q '^stealth: '; then [ "$1" = off ]; else [ "$1" = on ]; fi
}
ND_STEALTH_CHANGED=0

# a computer: repair on, off or auto; like stealth
node_repair_set() { # on|off|auto
  "$MESHD" repair --help >/dev/null 2>&1 || die "this meshd has no repair setting" "run the installer again to upgrade, then run:  $SETUP_CMD --repair $1"
  np_out=$(priv "$MESHD" repair "$1" --dir "$NODE_DIR" 2>&1) || die "could not set repair: $np_out"
  ok "repair: $1"
  case "$np_out" in
    *"restart meshd"*) did "set repair to $1 in $NODE_DIR/config.toml" ;;
    *) node_repair_stale "$1" || return 0 ;;
  esac
  ND_REPAIR_CHANGED=1
}
# does a running meshd still work with another setting? (its status has a
# "repair:" line, not indented, unless the setting in it is auto)
node_repair_stale() { # on|off|auto
  np_st=$(node_status_line) || return 1
  case "$np_st" in "node: "*) ;; *) return 1 ;; esac
  np_is=$(printf '%s\n' "$np_st" | sed -n 's/^repair: //p')
  [ "${np_is:-auto}" != "$1" ]
}
ND_REPAIR_CHANGED=0

# --- HTTPS fallback through the website ---------------------------------------------------
# meshd-setup --web DOMAIN|off: one reverse_proxy line in the site's block of
# the Caddyfile. That website is in use: everything is checked before and after,
# and on any failure, or if this is interrupted, everything is put back.
WEB_OPT="${MESHD_WEB:-}"
WEB_PATH_OPT=""
WEB_UNDO=0
WEB_MARK='# meshd: HTTPS fallback (added by meshd-setup; "meshd-setup --web off" removes it)'
WEB_STRANDED=""  # who was on plain TCP when the port was taken from meshd
WEB_OFFING=0     # undoing the website half of "off": meshd stays off

caddyfile_path() { printf '%s' "${MESHD_CADDYFILE:-/etc/caddy/Caddyfile}"; }
web_can() { "$MESHD" lighthouse web --help >/dev/null 2>&1; }
# DOMAIN or DOMAIN:PORT (it goes into commands and a config file)
web_domain_ok() {
  case "$1" in *[!A-Za-z0-9.:-]*) return 1 ;; esac
  wdo=$1
  case "$1" in *:*) valid_port "${1#*:}" || return 1; wdo=${1%%:*} ;; esac
  valid_hostname "$wdo" || return 1
  case "$wdo" in *.*) ;; *) return 1 ;; esac
  case "${wdo##*.}" in *[!0-9]*) return 0 ;; *) return 1 ;; esac
}
web_path_ok() {
  case "$1" in /*) ;; *) return 1 ;; esac
  case "${1#/}" in *[!A-Za-z0-9_-]*) return 1 ;; esac
  [ "${#1}" -ge 23 ] && [ "${#1}" -le 65 ]
}
web_random() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
# what mesh.toml says: WEB_ON (the domain; empty when off), WEB_PORT, WEB_PATH,
# WEB_LPORT (meshd's port on this server), WEB_ANN
web_read() {
  WEB_ON=""; WEB_PORT=443; WEB_PATH=""; WEB_PREV=""; WEB_LPORT=""; WEB_ANN=""
  wr_out=$(priv "$MESHD" lighthouse web --dir "$STATE_DIR" 2>/dev/null) || return 1
  WEB_ON=$(printf '%s\n' "$wr_out" | sed -n 's/^domain: //p')
  [ -n "$WEB_ON" ] || return 0
  web_domain_ok "$WEB_ON" || { WEB_ON=""; return 1; }
  wr_p=$(printf '%s\n' "$wr_out" | sed -n 's/^port: //p')
  ! valid_port "$wr_p" || WEB_PORT=$wr_p
  wr_p=$(printf '%s\n' "$wr_out" | sed -n 's/^path: //p')
  ! web_path_ok "$wr_p" || WEB_PATH=$wr_p
  wr_p=$(printf '%s\n' "$wr_out" | sed -n 's/^previous: //p')
  ! web_path_ok "$wr_p" || WEB_PREV=$wr_p
  wr_p=$(printf '%s\n' "$wr_out" | sed -n 's/^listen: 127\.0\.0\.1://p')
  ! valid_port "$wr_p" || WEB_LPORT=$wr_p
  WEB_ANN=$(printf '%s\n' "$wr_out" | sed -n 's/^announce: //p')
}

# The header line of the one site block for DOMAIN:PORT: "ok LINE", "none",
# "many" or "bad" (braces that do not match).
caddy_scan() { # FILE DOMAIN PORT
  awk -v d="$2" -v p="$3" '
    { l = $0; sub(/\r$/, "", l); sub(/(^|[ \t])#.*$/, "", l)
      n = split(l, t, /[ \t]+/); first = ""; last = ""
      for (i = 1; i <= n; i++) if (t[i] != "") { if (first == "") first = t[i]; last = t[i] }
      if (depth == 0 && first != "") {
        head = head " " l
        if (last == "{") {
          m = split(tolower(head), a, /[ \t,]+/)
          for (i = 1; i <= m; i++) {
            s = a[i]; sub(/^https:\/\//, "", s); sub(/\/$/, "", s)
            if (s == d ":" p || (p == 443 && s == d)) { found++; at = NR; break }
          }
          head = ""
        } else if (l !~ /,[ \t]*$/) head = ""
      }
      if (last == "{") depth++
      if (first == "}") { depth--; if (depth < 0) broken = 1 }
    }
    END { if (broken || depth != 0) print "bad"; else if (found > 1) print "many"
          else if (found) print "ok " at; else print "none" }' "$1"
}
# FILE without the lines meshd-setup added (and nothing else changed)
caddy_strip() { # FILE OUT
  MARK="$WEB_MARK" awk '
    { t = $0; sub(/^[ \t]+/, "", t); sub(/[ \t\r]+$/, "", t) }
    held { held = 0; if (t ~ /^reverse_proxy \/[A-Za-z0-9_-]+ 127\.0\.0\.1:[0-9]+$/) next; print keep }
    t == ENVIRON["MARK"] { keep = $0; held = 1; next }
    { print }
    END { if (held) print keep }' "$1" > "$2" || return 1
  # awk ends the last line; the file may not have
  if [ -n "$(tail -c 1 "$1")" ]; then head -c -1 "$2" > "$2.n" && mv "$2.n" "$2"; fi
}
# the two lines, right under the header
caddy_insert() { # FILE OUT LINE PATH LPORT
  MARK="$WEB_MARK" awk -v at="$3" -v line="reverse_proxy $4 127.0.0.1:$5" '
    { print }
    NR == at { print "\t" ENVIRON["MARK"]; print "\t" line }' "$1" > "$2" || return 1
  if [ -n "$(tail -c 1 "$1")" ]; then head -c -1 "$2" > "$2.n" && mv "$2.n" "$2"; fi
}
# "PATH LPORT" of a line "reverse_proxy PATH 127.0.0.1:LPORT" that is in FILE,
# for this PATH (and LPORT, if given). Only that: any other line is somebody
# else's, whatever it looks like.
caddy_line() { # FILE PATH [LPORT]
  cl=$(sed -n "s|^[[:space:]]*reverse_proxy $2 127\.0\.0\.1:\([0-9]\{1,5\}\)[[:space:]]*\$|\1|p" "$1" | sort -u)
  [ -n "$cl" ] && [ "$(printf '%s\n' "$cl" | wc -l)" = 1 ] || return 1
  [ -z "${3:-}" ] || [ "$cl" = "$3" ] || return 1
  valid_port "$cl" && printf '%s %s' "$2" "$cl"
}
# as the user Caddy runs as, where that is possible: validating as root can
# leave log files behind that Caddy then cannot write
caddy_validate() { # FILE
  cv_bin=$(command -v caddy)
  if have runuser && id caddy >/dev/null 2>&1 && priv runuser -u caddy -- test -r "$1" 2>/dev/null; then
    priv runuser -u caddy -- "$cv_bin" validate --config "$1" --adapter caddyfile >"$tmp/caddy.validate" 2>&1
  else
    priv "$cv_bin" validate --config "$1" --adapter caddyfile >"$tmp/caddy.validate" 2>&1
  fi
}
# Put CONTENT into FILE in one step, keeping FILE's owner and mode. With
# "validate", only if Caddy accepts it.
caddy_put() { # CONTENT FILE [validate]
  cp_new="$2.meshd-new"
  priv cp -p "$2" "$cp_new" || return 1
  priv cp "$1" "$cp_new" || { priv rm -f "$cp_new"; return 1; }
  if [ -n "${3:-}" ] && ! caddy_validate "$cp_new"; then priv rm -f "$cp_new"; return 1; fi
  priv mv -f "$cp_new" "$2" || { priv rm -f "$cp_new"; return 1; }
  cp "$1" "$tmp/web/put"  # what this run wrote last
}
# FILE is still what this run read, or wrote last: nobody edited it meanwhile.
# Asked just before each write: this run waits for minutes in places.
caddy_mine() { # FILE
  if [ -f "$tmp/web/put" ]; then web_same "$tmp/web/put" "$1"; else web_same "$tmp/web/now" "$1"; fi
}

# The status the website gives for PATH, asked on this server with the domain
# and its certificate; "000": no answer. With "upgrade": as meshd would.
# (The options go in on stdin: the secret path is not for the process list.)
web_code() { # DOMAIN PORT PATH [upgrade]
  wc_c=$({
    printf 'url = "https://%s:%s%s"\nresolve = "%s:%s:127.0.0.1"\n' "$1" "$2" "$3" "$1" "$2"
    printf 'output = "/dev/null"\nwrite-out = "%%{http_code}"\nsilent\nnoproxy = "*"\nconnect-timeout = 5\n'
    [ -z "${MESHD_WEB_CACERT:-}" ] || printf 'cacert = "%s"\n' "$MESHD_WEB_CACERT"
    if [ -n "${4:-}" ]; then
      printf 'http1.1\nmax-time = 4\nheader = "Connection: Upgrade"\nheader = "Upgrade: websocket"\n'
      printf 'header = "Sec-WebSocket-Version: 13"\nheader = "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="\n'
    else printf 'max-time = 10\n'; fi
  } | curl -q -K - 2>/dev/null) || true
  printf '%s' "${wc_c:-000}"
}
web_answers_like() { [ "$(web_code "$1" "$2" / )" = "$3" ]; } # DOMAIN PORT CODE
web_upgrades() { [ "$(web_code "$1" "$2" "$3" upgrade)" = 101 ]; } # DOMAIN PORT PATH
web_got() { if [ "$1" = 000 ]; then printf 'no answer'; else printf 'got %s' "$1"; fi; } # STATUS

web_restart_lighthouse() {
  priv systemctl restart "$LH_UNIT" >/dev/null 2>&1 || return 1
  stays_up "$LH_UNIT"
}

# Is FILE the same as the copy COPY? (both may be root's)
web_same() { priv cmp -s "$1" "$2"; }
# A file could not be put back: keep the copy somewhere that stays, and add the
# command that restores it.
web_keep() { # COPY FILE
  wk_from=$WEB_BACKUP
  case "$2" in
    */mesh.toml|*.service)
      [ -n "$WEB_KEEP" ] || WEB_KEEP=$(priv mktemp -d "${MESHD_WEB_KEEP:-/var/tmp}/meshd-restore.XXXXXX") || WEB_KEEP=""
      wk_from="$WEB_KEEP/$(basename "$2")"
      priv cp -p "$1" "$wk_from" || wk_from="(no copy could be kept)" ;;
  esac
  warn "could NOT put back $2; the old one is $wk_from"
  WEB_FIX="${WEB_FIX:+$WEB_FIX && }sudo cp -p $wk_from $2"
}

# (WEB_OLD: domain, port and path that answered before the change)
web_old_answers() {
  # shellcheck disable=SC2086
  poll 10 web_upgrades $WEB_OLD
}

# Everything as it was before this run changed it. The website first. Nothing
# is called restored that was not compared with its copy.
web_rollback() {
  [ "$WEB_UNDO" = 1 ] || return 0
  WEB_UNDO=0
  trap '' HUP INT TERM PIPE
  set +e
  say ""
  if [ "$WEB_OFFING" = 1 ]; then say "Putting $(caddyfile_path) back as it was..."
  else say "Putting everything back as it was..."; fi
  rb_cf=$(caddyfile_path)
  WEB_FIX=""; WEB_KEEP=""
  rb_theirs=0
  if ! web_same "$tmp/web/Caddyfile" "$rb_cf" && ! caddy_mine "$rb_cf"; then
    rb_theirs=1
    warn "$rb_cf was changed by somebody else meanwhile, so I left it alone. If it has lines under 'meshd: HTTPS fallback', delete them."
  elif ! web_same "$tmp/web/Caddyfile" "$rb_cf"; then
    caddy_put "$tmp/web/Caddyfile" "$rb_cf"
    web_same "$tmp/web/Caddyfile" "$rb_cf" || web_keep "$tmp/web/Caddyfile" "$rb_cf"
  fi
  if [ "$WEB_CADDY_WAS" = 0 ]; then
    priv systemctl stop caddy >/dev/null 2>&1
  elif [ "$rb_theirs" = 1 ] && ! caddy_validate "$rb_cf"; then
    # (what Caddy runs now it goes on running; a restart would end it)
    rb_theirs=2
    warn "Caddy does not accept that file as it is now. Your website runs on with what was there before; do not restart Caddy until the file is right."
  elif [ "$WEB_TOUCHED_CADDY" = 1 ]; then
    # (a reload that fails leaves what runs; restart only if that is not the old)
    if ! priv systemctl reload caddy >/dev/null 2>&1 && [ "$WEB_RELOADED" = 1 ]; then
      priv systemctl restart caddy >/dev/null 2>&1
    fi
  fi
  if ! web_same "$tmp/web/mesh.toml" "$STATE_DIR/mesh.toml"; then
    priv cp -p "$tmp/web/mesh.toml" "$STATE_DIR/mesh.toml.meshd-new" &&
      priv mv -f "$STATE_DIR/mesh.toml.meshd-new" "$STATE_DIR/mesh.toml"
    web_same "$tmp/web/mesh.toml" "$STATE_DIR/mesh.toml" || web_keep "$tmp/web/mesh.toml" "$STATE_DIR/mesh.toml"
  fi
  rb_unit="$UNIT_DIR/$LH_UNIT.service"
  if ! web_same "$tmp/web/unit" "$rb_unit"; then
    put_file "$tmp/web/unit" "$rb_unit"
    web_same "$tmp/web/unit" "$rb_unit" || web_keep "$tmp/web/unit" "$rb_unit"
    priv systemctl daemon-reload >/dev/null 2>&1
    WEB_TOUCHED_LH=1
  fi
  if [ "$WEB_TOUCHED_LH" = 1 ]; then
    web_restart_lighthouse || warn "the lighthouse did not restart; run:  sudo systemctl restart $LH_UNIT"
  fi
  rb_site=1
  if [ "$rb_theirs" != 2 ] && [ "$WEB_CADDY_WAS" = 1 ] && [ -n "$WEB_BEFORE" ]; then
    if ! poll 5 web_answers_like "$WEB_D" "$WEB_P" "$WEB_BEFORE"; then
      priv systemctl restart caddy >/dev/null 2>&1
    fi
    poll 10 web_answers_like "$WEB_D" "$WEB_P" "$WEB_BEFORE" || rb_site=0
  fi
  if [ "$rb_site" = 0 ]; then
    bad "YOUR WEBSITE DOES NOT ANSWER. Run this now:  ${WEB_FIX:+$WEB_FIX && }sudo systemctl restart caddy"
    END_NEXT="${WEB_FIX:+$WEB_FIX && }sudo systemctl restart caddy"
  elif [ -n "$WEB_FIX" ]; then
    bad "NOT everything is as it was. Restore it with this one command:"
    say "      $WEB_FIX && sudo systemctl restart $LH_UNIT caddy"
    END_NEXT="$WEB_FIX && sudo systemctl restart $LH_UNIT caddy"
  elif [ "$WEB_OFFING" = 1 ]; then
    warn "meshd's side of the fallback is off; the line is still in $rb_cf, which is as it was"
    say "  Run this again to take it out:  $SETUP_CMD --web off"
    END_NEXT="$SETUP_CMD --web off"
  elif [ -n "$WEB_OLD" ] && ! web_old_answers; then
    bad "the files are as they were and your website answers, but the HTTPS fallback, which worked before, does not answer now"
    END_NEXT="sudo systemctl restart $LH_UNIT caddy"
  elif [ "$rb_theirs" != 0 ]; then
    warn "everything else is as it was before"
  elif [ "$WEB_CADDY_WAS" = 1 ] && [ -n "$WEB_BEFORE" ]; then
    ok "everything is as it was before; your website answers"
  else
    ok "everything is as it was before"
  fi
  set -e
}

web_fail() { # MESSAGE
  die "$1" "try again:  $SETUP_CMD --web ${WEB_OPT:-off}   (if it fails the same way, send the lines above to whoever helps you)"
}

# start a change: copies of all three files, and from here on any exit undoes
web_begin() {
  WEB_TOUCHED_CADDY=0; WEB_RELOADED=0; WEB_TOUCHED_LH=0; WEB_BACKUP=""; WEB_OLD=""
  mkdir -p "$tmp/web"
  priv cat "$1" > "$tmp/web/Caddyfile" || die "cannot read $1; nothing was changed"
  # (cp -p: restoring keeps owner and mode)
  priv cp -p "$STATE_DIR/mesh.toml" "$tmp/web/mesh.toml" || die "cannot copy $STATE_DIR/mesh.toml; nothing was changed"
  cp "$UNIT_DIR/$LH_UNIT.service" "$tmp/web/unit" || die "cannot copy the service file; nothing was changed"
  WEB_UNDO=1
}
web_backup() { # CADDYFILE
  [ -z "$WEB_BACKUP" ] || return 0   # one of the file as it was is enough
  WEB_BACKUP="$1.meshd-backup-$(date +%Y%m%d-%H%M%S)"
  [ ! -e "$WEB_BACKUP" ] || WEB_BACKUP="$WEB_BACKUP.$$"
  priv cp -p "$1" "$WEB_BACKUP" || web_fail "could not back up $1"
}

# --- what the running lighthouse says ------------------------------------------------------
# The last line it logs on request that has PATTERN, from "PATTERN" on.
web_stats() { # PATTERN
  ws_n=0
  while :; do
    priv systemctl kill -s USR1 "$LH_UNIT" >/dev/null 2>&1 || true
    sleep "$POLL_SLEEP"
    ws_line=$(priv journalctl -u "$LH_UNIT" -n 60 --no-pager -o cat 2>/dev/null |
      sed -n "s/.*\($1.*\)/\1/p" | tail -n 1)
    ws_n=$((ws_n + 1))
    if [ -n "$ws_line" ] || [ "$ws_n" -ge 10 ]; then break; fi
  done
  printf '%s' "$ws_line"
}
web_field() { # LINE LABEL -> the names, spaces between
  wf=$(printf '%s' "$1" | sed -n "s/.*$2: \([^;]*\).*/\1/p" | tr ',' ' ')
  [ "$wf" = none ] || [ "$wf" = "none yet" ] || printf '%s' "$wf"
}
# Sets WEB_CONN, WEB_ON_PLAIN and WEB_ON_HTTPS to who is connected now; returns
# 1 when the lighthouse does not say. After a start it is given time for the
# computers to come back.
web_clients() { # [settle]
  WEB_CONN=""; WEB_ON_PLAIN=""; WEB_ON_HTTPS=""
  wcl=$(web_stats "nodes connected now:") || return 1
  [ -n "$wcl" ] || return 1
  if [ -n "${1:-}" ]; then
    wcl_up=$(printf '%s' "$wcl" | sed -n 's/.*; up \([0-9]*\) s.*/\1/p')
    wcl_want=${MESHD_WEB_SETTLE:-75}
    if [ -n "$wcl_up" ] && [ "$wcl_up" -lt "$wcl_want" ]; then
      say "  waiting for your computers to connect to the lighthouse again$WAITM"
      sleep $((wcl_want - wcl_up))
      wcl=$(web_stats "nodes connected now:") || return 1
      [ -n "$wcl" ] || return 1
    fi
  fi
  WEB_CONN=$(web_field "$wcl" "nodes connected now")
  WEB_ON_PLAIN=$(web_field "$wcl" "by plain TCP")
  WEB_ON_HTTPS=$(web_field "$wcl" "by HTTPS")
}
# Wait (not for ever) until each of NODES has said that it heard: LABEL is what
# the lighthouse counts them under. WEB_UNHEARD: those that have not.
web_wait_heard() { # LABEL NODES...
  wh_label=$1; shift
  wh_n=0
  while :; do
    wh_have=$(web_field "$(web_stats "$wh_label:")" "$wh_label")
    WEB_UNHEARD=""
    for wh_c in "$@"; do
      case " $wh_have " in *" $wh_c "*) ;; *) WEB_UNHEARD="$WEB_UNHEARD $wh_c" ;; esac
    done
    wh_n=$((wh_n + 1))
    [ -n "$WEB_UNHEARD" ] && [ "$wh_n" -lt "${MESHD_WEB_WAIT:-45}" ] || return 0
  done
}
# those that have taken the address in use now
web_have() {
  web_field "$(web_stats "nodes that have the address:")" "nodes that have the address"
}
# Of CONNECTED: WEB_HAD have the address, so can be told that it changes or
# goes; WEB_NEVER never took it (meshd older than 0.7.0) and are not waited for.
web_split() { # CONNECTED HAVE
  WEB_HAD=""; WEB_NEVER=""
  for ws_c in $1; do
    # shellcheck disable=SC2086
    case " $(printf '%s ' $2)" in *" $ws_c "*) WEB_HAD="$WEB_HAD $ws_c" ;; *) WEB_NEVER="$WEB_NEVER $ws_c" ;; esac
  done
}
# the computers of this mesh
web_nodes() {
  priv "$MESHD" list --dir "$STATE_DIR" 2>/dev/null | awk '$3 == "serial" && $1 != "meshd-selftest" { print $1 }'
}

web_load_caddy() { # reload, or start
  WEB_TOUCHED_CADDY=1
  if [ "$WEB_CADDY_WAS" = 1 ]; then
    priv systemctl reload caddy >"$tmp/caddy.reload" 2>&1 ||
      web_fail "Caddy did not accept the new file (see: sudo journalctl -u caddy -e)"
    WEB_RELOADED=1
  else
    priv systemctl start caddy >"$tmp/caddy.reload" 2>&1 ||
      web_fail "Caddy did not start (see: sudo journalctl -u caddy -e)"
  fi
}

# A web server's HTTP/3 is QUIC on UDP 443, where meshd listens by default.
# Only said: Caddy's global options are the owner's to change.
udp443_web_warning() { # WHO
  warn "UDP 443 is taken${1:+ by $1}; a web server's HTTP/3 uses it, and meshd needs it."
  say "      fix (Caddy): turn HTTP/3 off with this block at the very top of $(caddyfile_path)"
  say "      (if the file already starts with a block that is only '{', add the"
  say "      'servers' part inside that one):"
  say "          {"
  say "              servers {"
  say "                  protocols h1 h2"
  say "              }"
  say "          }"
  say "      then:  sudo systemctl reload caddy"
  say "      Your website keeps working over TCP 443."
}
# --web on a lighthouse that listens on UDP 443: is something else holding it?
web_udp443_check() {
  wu_port=$(unit_port "$UNIT_DIR/$LH_UNIT.service")
  [ -n "$wu_port" ] || { wu_port=$(mesh_toml_value endpoint); wu_port=${wu_port##*:}; }
  [ "$wu_port" = 443 ] || return 0
  port_state 443 || return 0
  wu_who=$(port_owner 443)
  case "$wu_who" in
    'meshd '*) return 0 ;;
    '') ! svc_active "$LH_UNIT" || return 0 ;;  # no name: the running meshd, then
  esac
  udp443_web_warning "$wu_who"
}

# Everything that must be true before anything is touched.
web_preflight() {
  [ "$OS:$HAVE_SYSTEMD" = Linux:1 ] ||
    die "this is for the lighthouse, a Linux server with systemd; nothing was changed"
  lh_exists || die "this machine is not the lighthouse; nothing was changed" \
    "run this on your server:  $CURL_CMD -s -- --web ${WEB_OPT:-DOMAIN}"
  web_can || die "the meshd on this server has no HTTPS fallback (it needs 0.7.0 or later); nothing was changed" \
    "upgrade it, then run this again:  $CURL_CMD -s -- --upgrade"
  WEB_CF=$(caddyfile_path)
  have caddy || die "Caddy, the web server this works with, is not installed here, and meshd does not install one; nothing was changed" \
    "put your website on this server with Caddy (https://caddyserver.com/docs/install), then run this again"
  have curl || die "curl is needed to check the website; nothing was changed" "sudo apt-get install curl, then run this again"
  test_p -e "$WEB_CF" || die "there is no $WEB_CF; nothing was changed" \
    "set up your website in that file, then run this again"
  ! test_p -L "$WEB_CF" || die "$WEB_CF is a link, which I do not edit; nothing was changed" \
    "make it a normal file, then run this again"
  priv systemctl cat caddy 2>/dev/null | grep -Fq -- "--config $WEB_CF" ||
    die "the caddy service here does not use $WEB_CF; nothing was changed" \
      "meshd-setup only works with Caddy installed as a normal service"
  caddy_validate "$WEB_CF" || {
    tail -n 3 "$tmp/caddy.validate" 2>/dev/null | cut -c1-200 | sed 's/^/    /'
    die "Caddy does not accept your $WEB_CF as it is now; nothing was changed" \
      "fix that first:  sudo caddy validate --config $WEB_CF --adapter caddyfile"
  }
}

web_on() { # DOMAIN[:PORT]
  head1 "HTTPS fallback through your website"
  web_preflight
  web_udp443_check  # (before the next check: it may be why meshd is down)
  svc_active "$LH_UNIT" || die "the lighthouse service is not running; nothing was changed" \
    "run  $SETUP_CMD  and choose 'check / repair', then try again"
  WEB_D=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
  WEB_P=443
  case "$WEB_D" in *:*) WEB_P=${WEB_D#*:}; WEB_D=${WEB_D%%:*} ;; esac
  web_read || die "cannot read the setting from $STATE_DIR/mesh.toml; nothing was changed"
  mkdir -p "$tmp/web"
  rm -f "$tmp/web/put"
  priv cat "$WEB_CF" > "$tmp/web/now" || die "cannot read $WEB_CF; nothing was changed"
  caddy_strip "$tmp/web/now" "$tmp/web/bare" || die "cannot read $WEB_CF; nothing was changed"
  wo_at_same=0
  [ "$WEB_ON" != "$WEB_D" ] || [ "$WEB_PORT" != "$WEB_P" ] || wo_at_same=1

  # the path and meshd's local port: kept, or taken from a line added by hand.
  # A line without meshd-setup's comment counts as ours only if it is exactly
  # what mesh.toml says, or has the path given with --path
  wo_path="$WEB_PATH"; wo_lport="$WEB_LPORT"; wo_hand=0
  # (in a file the Caddyfile imports, nothing can be read: there the test
  # request further down says whether the line is in place)
  wo_imports=0
  ! grep -Eq '^[[:space:]]*import[[:space:]]' "$tmp/web/bare" || wo_imports=1
  if [ -n "$WEB_PATH_OPT" ]; then
    if wo_line=$(caddy_line "$tmp/web/bare" "$WEB_PATH_OPT"); then
      wo_path=${wo_line% *}; wo_lport=${wo_line#* }
    elif [ "$wo_imports" = 1 ]; then
      wo_path=$WEB_PATH_OPT
    else
      die "there is no line 'reverse_proxy $WEB_PATH_OPT 127.0.0.1:PORT' in $WEB_CF; nothing was changed" \
        "add it inside the block of $WEB_D, reload Caddy, and run this again"
    fi
    wo_hand=1
  elif [ "$wo_at_same" = 1 ] && [ -n "$WEB_PATH" ] && caddy_line "$tmp/web/bare" "$WEB_PATH" "$WEB_LPORT" >/dev/null; then
    wo_hand=1
  elif [ "$wo_at_same" = 1 ] && [ "$wo_imports" = 1 ] && [ -n "$WEB_PATH" ] &&
    web_upgrades "$WEB_D" "$WEB_P" "$WEB_PATH"; then
    wo_hand=1
  fi
  if [ -z "$wo_lport" ]; then
    wo_lport=9446
    while ! tcp_usable "$wo_lport"; do
      wo_lport=$((wo_lport + 1))
      [ "$wo_lport" -le 9460 ] || die "the ports 9446 to 9460 are all in use; nothing was changed"
    done
  fi
  if [ "$wo_hand" = 0 ]; then
    wo_scan=$(caddy_scan "$tmp/web/bare" "$WEB_D" "$WEB_P") || wo_scan=bad
    case "$wo_scan" in
      "ok "*) ;;
      *)
        [ -n "$wo_path" ] || wo_path="/$(web_random 16)"
        case "$wo_scan" in
          many) say "  $WEB_CF has more than one block for $WEB_D." ;;
          *) say "  I found no block for $WEB_D in $WEB_CF that I can safely edit." ;;
        esac
        say "  Add this line yourself, inside the block of $WEB_D (a line of its own, between"
        say "  '$WEB_D {' and its '}'), in $WEB_CF:"
        say ""
        say "      reverse_proxy $wo_path 127.0.0.1:$wo_lport"
        say ""
        say "  Then run:  sudo systemctl reload caddy"
        die "nothing was changed" "add that line, reload Caddy, and run:  $SETUP_CMD --web $1 --path $wo_path" ;;
    esac
  fi

  # meshd's own TCP listener cannot share the website's port
  tcp_ports
  wo_tcp_off=0
  case " $TCP_LISTEN " in *" $WEB_P "*) wo_tcp_off=1 ;; esac
  [ "$wo_tcp_off" = 0 ] || [ -z "$(tcp_override "$UNIT_DIR/$LH_UNIT.service")" ] ||
    die "the service file starts meshd with --listen-tcp on port $WEB_P; nothing was changed" \
      "remove that option (sudo systemctl edit --full $LH_UNIT), then run this again"
  WEB_CADDY_WAS=0
  ! svc_active caddy || WEB_CADDY_WAS=1
  [ "$WEB_CADDY_WAS" = 1 ] || [ "$wo_tcp_off" = 1 ] ||
    die "Caddy is not running, so your website is not being served; nothing was changed" \
      "start it and check the website:  sudo systemctl start caddy   then run this again"
  WEB_BEFORE=""; wo_rnd="/$(web_random 12)"; wo_rnd_before=404
  if [ "$WEB_CADDY_WAS" = 1 ]; then
    WEB_BEFORE=$(web_code "$WEB_D" "$WEB_P" /)
    case "$WEB_BEFORE" in
      000|5*) die "https://$WEB_D does not answer properly on this server (status $WEB_BEFORE), before any change; nothing was changed" \
        "make sure the website works (sudo journalctl -u caddy -e), then run this again" ;;
    esac
    wo_rnd_before=$(web_code "$WEB_D" "$WEB_P" "$wo_rnd")
  fi

  # nodes have an address already and it changes (another domain, or a new
  # path): the old way stays until they have the new one
  wo_move=0
  if [ -n "$WEB_ON" ] && [ "$WEB_ANN" = yes ]; then
    [ "$wo_at_same" = 1 ] && [ -z "$WEB_PREV" ] || wo_move=1
  fi

  # what the Caddyfile will be
  if [ "$wo_hand" = 1 ]; then cp "$tmp/web/now" "$tmp/web/want"; fi
  if [ "$wo_at_same" = 1 ] && [ "$WEB_ANN" = yes ] && [ -z "$WEB_PREV" ] && [ "$wo_tcp_off" = 0 ] && [ "$wo_path" = "$WEB_PATH" ]; then
    if [ "$wo_hand" = 0 ]; then
      caddy_insert "$tmp/web/bare" "$tmp/web/want" "${wo_scan#ok }" "$WEB_PATH" "$WEB_LPORT" || die "could not prepare the new file"
    fi
    if cmp -s "$tmp/web/want" "$tmp/web/now"; then
      if web_upgrades "$WEB_D" "$WEB_P" "$WEB_PATH"; then
        ok "the HTTPS fallback is on already, through https://$WEB_D, and it answers"
        web_report
        web_stealth_note
        end_state running "The HTTPS fallback is on, through https://$WEB_D." ""
        return 0
      fi
      say "  it is set up, but does not answer; setting it up again"
    fi
  fi

  # who would lose the only way in they are using now
  wo_stranded=""
  if [ "$wo_tcp_off" = 1 ]; then
    if web_clients settle; then
      wo_stranded=$WEB_ON_PLAIN
      # shellcheck disable=SC2086
      wo_who="These computers are connected over meshd's plain TCP right now:$(printf ' %s' $wo_stranded)"
    else
      wo_stranded="?"
      wo_who="I cannot tell which computers are connected over meshd's plain TCP right now."
    fi
    if [ -n "$wo_stranded" ]; then
      say ""
      warn "$wo_who"
      say "  Port $WEB_P goes to your website, so plain TCP on it stops. A computer that cannot"
      say "  use UDP where it is loses the mesh: it needs to connect once over UDP (on another"
      say "  network) to learn the new address, or a new join string afterwards"
      say "  (here:  sudo meshd lighthouse join-string   there:  sudo meshd rekey -   and paste it)."
      [ "$INTERACTIVE" = 1 ] ||
        die "not turning off plain TCP without your word; nothing was changed" \
          "run it at a terminal without --yes and answer the question:  $SETUP_CMD --web $1"
    fi
  fi

  if [ "$INTERACTIVE" = 1 ]; then
    say ""
    say "${C_B}This is what I will do:${C_0}"
    [ "$wo_hand" = 1 ] || say "  add one line to $WEB_CF (a copy of the old file is kept) and reload Caddy"
    say "  check that https://$WEB_D still works; if any check fails, put everything back"
    [ "$wo_tcp_off" = 0 ] || say "  turn off meshd's plain TCP on port $WEB_P: computers older than 0.7.0 then use UDP only"
    wo_def=y; [ -z "$wo_stranded" ] || wo_def=n
    ask_yn "Continue?" "$wo_def" || { say "Nothing was changed."; return 0; }
  fi
  WEB_STRANDED=$wo_stranded

  wo_conn=""; wo_had=""
  if [ "$wo_move" = 1 ] && web_clients settle; then
    wo_conn=$WEB_CONN
    wo_had=$(web_have)
  fi
  web_begin "$WEB_CF"
  # what worked before must work after a failure too
  if [ -n "$WEB_ON" ] && [ "$WEB_CADDY_WAS" = 1 ]; then
    wo_old="$WEB_ON $WEB_PORT ${WEB_PREV:-$WEB_PATH}"
    # shellcheck disable=SC2086
    ! web_upgrades $wo_old || WEB_OLD=$wo_old
  fi
  # Nodes are told the address only once it is known to work.
  wo_hold=""
  [ "$wo_at_same" = 1 ] && [ "$WEB_ANN" = yes ] && [ -z "$WEB_PREV" ] && [ "$wo_path" = "$WEB_PATH" ] ||
    wo_hold=--hold
  wo_given=""
  [ "$wo_hand" = 0 ] || wo_given="$wo_path"
  # the lighthouse follows mesh.toml while it runs; a restart is for a listener
  # that changes
  wo_restart=0
  [ -n "$WEB_ON" ] && [ "$wo_lport" = "$WEB_LPORT" ] && [ "$wo_tcp_off" = 0 ] &&
    tcp_listening "$wo_lport" || wo_restart=1
  [ "$wo_restart" = 0 ] || WEB_TOUCHED_LH=1
  # shellcheck disable=SC2086
  priv "$MESHD" lighthouse web "$WEB_D:$WEB_P" --listen "127.0.0.1:$wo_lport" \
    ${wo_given:+--path "$wo_given"} $wo_hold --dir "$STATE_DIR" >/dev/null 2>"$tmp/web/err" ||
    web_fail "meshd did not take the setting: $(tail -n 1 "$tmp/web/err" | cut -c1-200)"
  if [ "$wo_tcp_off" = 1 ]; then
    priv "$MESHD" lighthouse tcp off --dir "$STATE_DIR" >/dev/null 2>&1 || web_fail "could not turn off meshd's plain TCP"
    tcp_ports
    wo_low=0
    for wo_t in $TCP_LISTEN; do [ "$wo_t" -ge 1024 ] || wo_low=1; done
    wo_udp=$(unit_port "$UNIT_DIR/$LH_UNIT.service")
    [ -z "$wo_udp" ] || [ "$wo_udp" -ge 1024 ] || wo_low=1
    if [ "$wo_low" = 0 ] && grep -q '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$UNIT_DIR/$LH_UNIT.service"; then
      sed 's/^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$/CapabilityBoundingSet=/' "$UNIT_DIR/$LH_UNIT.service" > "$tmp/web/unit.new"
      put_file "$tmp/web/unit.new" "$UNIT_DIR/$LH_UNIT.service" || web_fail "could not write the service file"
      priv systemctl daemon-reload || web_fail "systemctl daemon-reload failed"
    fi
  fi
  [ "$wo_restart" = 0 ] || web_restart_lighthouse || web_fail "the lighthouse does not stay running with the new setting"
  poll 10 tcp_listening "$wo_lport" || web_fail "meshd does not listen on 127.0.0.1:$wo_lport"
  web_read || web_fail "cannot read the new setting back"
  [ -n "$WEB_PATH" ] || web_fail "cannot read the new setting back"
  if [ "$wo_hand" = 0 ]; then
    caddy_insert "$tmp/web/bare" "$tmp/web/want" "${wo_scan#ok }" "$WEB_PATH" "$wo_lport" || web_fail "could not prepare the new file"
  fi
  # while the address changes, the file keeps the old line beside the new one
  cp "$tmp/web/want" "$tmp/web/first"
  if [ "$wo_move" = 1 ] && [ "$wo_hand" = 0 ]; then
    if [ "$wo_at_same" = 1 ] && caddy_line "$tmp/web/now" "$WEB_PATH" "$wo_lport" >/dev/null; then
      cp "$tmp/web/now" "$tmp/web/first"
    else
      wo_in=$(caddy_scan "$tmp/web/now" "$WEB_D" "$WEB_P") || wo_in=bad
      case "$wo_in" in "ok "*) ;; *) web_fail "cannot find the block of $WEB_D in $WEB_CF" ;; esac
      caddy_insert "$tmp/web/now" "$tmp/web/first" "${wo_in#ok }" "$WEB_PATH" "$wo_lport" || web_fail "could not prepare the new file"
    fi
  fi
  if ! cmp -s "$tmp/web/first" "$tmp/web/now"; then
    caddy_mine "$WEB_CF" || web_fail "$WEB_CF was changed while this ran; your change is kept, run this again"
    web_backup "$WEB_CF"
    caddy_put "$tmp/web/first" "$WEB_CF" validate || web_fail "Caddy does not accept the file with the new line"
    ok "added the line to $WEB_CF (your old file: $WEB_BACKUP)"
  fi
  web_load_caddy

  # from outside in: the site as before, the secret path reaches meshd, any
  # other path gets what it got before
  if [ -n "$WEB_BEFORE" ]; then
    poll 10 web_answers_like "$WEB_D" "$WEB_P" "$WEB_BEFORE" ||
      web_fail "your website answers differently than before (status $(web_code "$WEB_D" "$WEB_P" /), was $WEB_BEFORE)"
  else
    # (Caddy was not running before: the certificate may take a moment)
    wo_n=0
    while :; do
      case "$(web_code "$WEB_D" "$WEB_P" /)" in [1234]??) break ;; esac
      wo_n=$((wo_n + 1))
      [ "$wo_n" -lt 30 ] || web_fail "your website does not answer"
      sleep 1
    done
  fi
  ok "your website https://$WEB_D answers"
  poll 10 web_upgrades "$WEB_D" "$WEB_P" "$WEB_PATH" ||
    web_fail "a test connection to the secret path did not reach meshd: $(web_got "$(web_code "$WEB_D" "$WEB_P" "$WEB_PATH" upgrade)") (another rule in the Caddyfile probably takes it first)"
  ok "a test connection to the secret path reaches meshd"
  [ "$(web_code "$WEB_D" "$WEB_P" "$wo_rnd")" = "$wo_rnd_before" ] ||
    web_fail "another path is answered differently than before"
  ok "other paths are answered as before"
  priv "$MESHD" lighthouse web --announce --dir "$STATE_DIR" >/dev/null 2>&1 || web_fail "could not announce the address"
  # from here on computers may have the new address: nothing goes back to a
  # state without it
  WEB_UNDO=0
  did "turned on the HTTPS fallback through https://$WEB_D"
  undo_hint "turn it off again: $SETUP_CMD --web off"
  [ "$wo_tcp_off" = 0 ] || say "  meshd's plain TCP on port $WEB_P is now off: computers older than 0.7.0 use UDP only."
  web_report
  [ "$wo_move" = 0 ] || web_drop_old "$wo_conn" "$wo_had"
  web_stealth_note
  end_state running "The HTTPS fallback is on, through https://$WEB_D." ""
}

# The address changed: wait for those who were connected to say they have the
# new one, name the others, then take the old line out.
web_drop_old() { # who was connected, who of all had the old address
  web_split "$1" "$2"
  [ -z "$WEB_NEVER" ] ||
    say "  never had an address (meshd older than 0.7.0, or only just connected):$WEB_NEVER. To upgrade one, run on it:  $CURL_CMD -s -- --upgrade"
  if [ -n "$WEB_HAD" ]; then
    say "  telling your computers the new address$WAITM"
    # shellcheck disable=SC2086
    web_wait_heard "nodes that have the address" $WEB_HAD
    [ -z "$WEB_UNHEARD" ] || warn "these have not taken the new address:$WEB_UNHEARD. Each needs to connect once over UDP, or a new join string"
  fi
  if cmp -s "$tmp/web/want" "$tmp/web/first"; then return 0; fi
  if ! caddy_mine "$WEB_CF"; then
    warn "$WEB_CF was changed meanwhile; the old line is still in it. Run this again later"
    return 0
  fi
  if caddy_put "$tmp/web/want" "$WEB_CF" validate && priv systemctl reload caddy >/dev/null 2>&1 &&
    { [ -z "$WEB_BEFORE" ] || poll 10 web_answers_like "$WEB_D" "$WEB_P" "$WEB_BEFORE"; } &&
    poll 10 web_upgrades "$WEB_D" "$WEB_P" "$WEB_PATH"; then
    ok "took the old line out of $WEB_CF"
  else
    ! caddy_mine "$WEB_CF" ||
      { caddy_put "$tmp/web/first" "$WEB_CF" validate && priv systemctl reload caddy >/dev/null 2>&1; }
    warn "could not take the old line out of $WEB_CF; both lines are there. Run this again later"
  fi
}

# Which computers have the address, which do not yet.
web_report() {
  wp_all=$(web_nodes)
  if [ -z "$wp_all" ]; then
    say "  Computers you add from now on get the address when they join (meshd 0.7.0 or later)."
    return 0
  fi
  [ "${MESHD_WEB_WAIT:-}" = 1 ] || [ -n "${1:-}" ] || say "  telling your computers$WAITM"
  wp_n=0
  while :; do
    priv systemctl kill -s USR1 "$LH_UNIT" >/dev/null 2>&1 || true
    sleep "$POLL_SLEEP"
    wp_have=$(priv journalctl -u "$LH_UNIT" -n 40 --no-pager -o cat 2>/dev/null |
      sed -n 's/.*nodes that have the address: //p' | tail -n 1 | tr ',' ' ')
    wp_yes=""; wp_no=""
    for wp_c in $wp_all; do
      case " $wp_have " in *" $wp_c "*) wp_yes="$wp_yes $wp_c" ;; *) wp_no="$wp_no $wp_c" ;; esac
    done
    wp_n=$((wp_n + 1))
    # ("now", for the status screen: ask once)
    if [ -z "$wp_no" ] || [ -n "${1:-}" ] || [ "$wp_n" -ge "${MESHD_WEB_WAIT:-45}" ]; then break; fi
  done
  [ -z "$wp_yes" ] || ok "these computers have the address:$wp_yes (whether HTTPS works from where each is, 'sudo meshd status' there says)"
  # who was on the plain stream that is gone now does not come by it
  wp_rest=""; wp_was=""
  for wp_c in $wp_no; do
    case " $WEB_STRANDED " in *" $wp_c "*) wp_was="$wp_was $wp_c" ;; *) wp_rest="$wp_rest $wp_c" ;; esac
  done
  if [ -n "$wp_rest" ]; then
    say "  Not yet:$wp_rest. Each of them needs meshd 0.7.0 or later, and to be switched on"
    say "  and connected once. To upgrade one, run this on it:"
    say "      $CURL_CMD -s -- --upgrade"
    [ "$WEB_STRANDED" = "?" ] ||
      say "  (it gets the address by itself afterwards; nothing else to do there)"
  fi
  if [ -n "$wp_was" ]; then
    say "  Not yet, and on plain TCP until now:$wp_was. Each needs meshd 0.7.0 or later and"
    say "  one connection over UDP (on another network), or a new join string"
    say "  (here:  sudo meshd lighthouse join-string   there:  sudo meshd rekey -   and paste it)."
  fi
}

# Turning it off. meshd's side always can be; the Caddyfile only if Caddy is
# there and the file is one that can be edited and checked.
web_off() {
  head1 "Turning the HTTPS fallback off"
  [ "$OS:$HAVE_SYSTEMD" = Linux:1 ] ||
    die "this is for the lighthouse, a Linux server with systemd; nothing was changed"
  lh_exists || die "this machine is not the lighthouse; nothing was changed" \
    "run this on your server:  $CURL_CMD -s -- --web off"
  web_can || die "the meshd on this server has no HTTPS fallback (it needs 0.7.0 or later); nothing was changed"
  WEB_CF=$(caddyfile_path)
  web_read || die "cannot read the setting from $STATE_DIR/mesh.toml; nothing was changed"
  mkdir -p "$tmp/web"
  rm -f "$tmp/web/put"
  : > "$tmp/web/now"
  ! test_p -e "$WEB_CF" || priv cat "$WEB_CF" > "$tmp/web/now" || die "cannot read $WEB_CF; nothing was changed"
  caddy_strip "$tmp/web/now" "$tmp/web/bare" || die "cannot read $WEB_CF; nothing was changed"
  if [ -z "$WEB_ON" ] && cmp -s "$tmp/web/now" "$tmp/web/bare"; then
    ok "the HTTPS fallback is already off"; return 0
  fi
  wf_conn=""; wf_https=""; wf_had=""
  if [ -n "$WEB_ON" ] && svc_active "$LH_UNIT" && web_clients settle; then
    wf_conn=$WEB_CONN; wf_https=$WEB_ON_HTTPS
    wf_had=$(web_have)
  fi
  if [ "$INTERACTIVE" = 1 ]; then
    # shellcheck disable=SC2086
    [ -z "$wf_https" ] || say "  connected through your website right now:$(printf ' %s' $wf_https)"
    ask_yn "Turn it off? Computers on networks that block UDP then cannot connect." y || { say "Nothing was changed."; return 0; }
  fi
  if [ -n "$WEB_ON" ]; then
    priv "$MESHD" lighthouse web off --dir "$STATE_DIR" >/dev/null 2>&1 || die "meshd did not take the setting; nothing was changed"
    web_split "$wf_conn" "$wf_had"
    [ -z "$WEB_NEVER" ] ||
      say "  never had an address (meshd older than 0.7.0, or only just connected):$WEB_NEVER. Nothing to do there."
    if [ -n "$WEB_HAD" ]; then
      say "  telling your computers$WAITM"
      # shellcheck disable=SC2086
      web_wait_heard "nodes told that it is off" $WEB_HAD
      [ -z "$WEB_UNHEARD" ] ||
        warn "these have not heard that it is off:$WEB_UNHEARD. Each needs to connect once over UDP, or a new join string"
    fi
    ! svc_active "$LH_UNIT" || web_restart_lighthouse || warn "the lighthouse did not restart; run:  sudo systemctl restart $LH_UNIT"
  fi
  web_off_caddy
  [ -z "$WEB_ON" ] || did "turned off the HTTPS fallback"
  ok "the HTTPS fallback is off"
  say "  For plain TCP instead:  $SETUP_CMD --role lighthouse --tcp-port 443"
}

# The website's side of "off". Never a reason to fail: what cannot be done is said.
web_off_caddy() {
  if ! cmp -s "$tmp/web/bare" "$tmp/web/now"; then
    wc_why=""
    if ! have caddy; then wc_why="Caddy is not installed here"
    elif ! caddy_mine "$WEB_CF"; then wc_why="it was changed while this ran"
    elif test_p -L "$WEB_CF"; then wc_why="it is a link"
    elif ! caddy_validate "$WEB_CF"; then wc_why="Caddy does not accept the file as it is now"
    fi
    if [ -z "$wc_why" ]; then
      WEB_D=$WEB_ON; WEB_P=$WEB_PORT; WEB_BEFORE=""; WEB_CADDY_WAS=0
      ! svc_active caddy || WEB_CADDY_WAS=1
      if [ -n "$WEB_D" ] && [ "$WEB_CADDY_WAS" = 1 ]; then
        WEB_BEFORE=$(web_code "$WEB_D" "$WEB_P" /)
        [ "$WEB_BEFORE" != 000 ] || WEB_BEFORE=""
      fi
      # (only the Caddyfile is put back from here: meshd stays off)
      web_begin "$WEB_CF"
      WEB_OFFING=1
      web_backup "$WEB_CF"
      caddy_put "$tmp/web/bare" "$WEB_CF" validate || web_fail "Caddy does not accept the file without the line"
      [ "$WEB_CADDY_WAS" = 0 ] || web_load_caddy
      [ -z "$WEB_BEFORE" ] || poll 10 web_answers_like "$WEB_D" "$WEB_P" "$WEB_BEFORE" ||
        web_fail "your website answers differently than before"
      WEB_UNDO=0
      ok "took the line out of $WEB_CF (your old file: $WEB_BACKUP)"
    else
      warn "left $WEB_CF alone: $wc_why. Delete these lines from it yourself:"
      diff "$tmp/web/bare" "$tmp/web/now" | sed -n 's/^> /      /p'
    fi
  fi
  if cmp -s "$tmp/web/bare" "$tmp/web/now" && grep -Eq '^[[:space:]]*import[[:space:]]' "$tmp/web/bare"; then
    say "  If you added a reverse_proxy line in a file that $WEB_CF imports, delete it there."
  fi
  if grep -q '^[[:space:]]*reverse_proxy /[A-Za-z0-9_-]* 127\.0\.0\.1:94[4-6][0-9][[:space:]]*$' "$tmp/web/bare"; then
    say "  A reverse_proxy line that looks like one added by hand is still in $WEB_CF; delete it there."
  fi
}

web_stealth_note() {
  say "  Computers with stealth on need  servers { keepalive_interval -1s }  in Caddy's global options (docs/INSTALL.md, Stealth)."
}
web_apply() {
  # A failure here puts its own changes back. It must not suggest uninstalling
  # because the program was upgraded a moment ago.
  wa_done=$DONE; DONE=""
  if [ "$1" = off ]; then web_off; else web_on "$1"; fi
  DONE="$wa_done$DONE"
}

# uninstall: the line would otherwise point at nothing, and show it
web_uninstall() {
  wu_cf=$(caddyfile_path)
  test_p -e "$wu_cf" || return 0
  mkdir -p "$tmp/web"
  rm -f "$tmp/web/put"
  priv cat "$wu_cf" > "$tmp/web/now" 2>/dev/null || return 0
  grep -Fq -- "$WEB_MARK" "$tmp/web/now" || return 0
  caddy_strip "$tmp/web/now" "$tmp/web/bare" || return 0
  if have caddy && caddy_put "$tmp/web/bare" "$wu_cf" validate; then
    ! svc_active caddy || priv systemctl reload caddy >/dev/null 2>&1 ||
      warn "Caddy did not reload; run:  sudo systemctl reload caddy"
    ok "took meshd's line out of $wu_cf"
  else
    warn "could not edit $wu_cf; delete the lines under 'meshd: HTTPS fallback' yourself"
  fi
}

# the menu entry
web_menu() {
  ensure_root
  head1 "HTTPS fallback through your website"
  lh_exists || { say "This machine is not a lighthouse."; return 0; }
  note "  For computers on networks that block UDP: they connect to your website (Caddy)."
  note "  It looks like HTTPS to your website; long connections and traffic patterns can"
  note "  still give it away."
  web_read || true
  if [ -n "$WEB_ON" ]; then
    say "  now: on, through https://$WEB_ON"
    MENU="check:Check it, and set it up again if needed
off:Turn it off
quit:Leave it as it is
"
    choose "What next?" "check"
    case "$CHOICE" in
      off) WEB_OPT=off ;;
      check) WEB_OPT="$WEB_ON"; [ "$WEB_PORT" = 443 ] || WEB_OPT="$WEB_ON:$WEB_PORT" ;;
      *) say "Nothing was changed."; return 0 ;;
    esac
  else
    say "  now: off"
    # the one site of the Caddyfile is the likely answer
    wm_def=$(sed -n 's/^\(https:\/\/\)\{0,1\}\([A-Za-z0-9.-]*\.[A-Za-z][A-Za-z0-9-]*\(:[0-9]*\)\{0,1\}\)[[:space:]]*{[[:space:]]*$/\2/p' "$(caddyfile_path)" 2>/dev/null)
    web_domain_ok "$wm_def" || wm_def=""
    while :; do
      ask_line "Your website's domain (empty: leave it off):" "$wm_def"
      [ -n "$REPLY" ] || { say "Nothing was changed."; return 0; }
      web_domain_ok "$REPLY" && break
      say "  a domain looks like example.org"
      wm_def=""
    done
    WEB_OPT="$REPLY"
  fi
  web_apply "$WEB_OPT"
}

# --- service files ---------------------------------------------------------------------
# put_file SRC DEST: atomic, mode 0644, root-owned (we write as root). Sets CHANGED.
put_file() {
  if [ -f "$2" ] && cmp -s "$1" "$2"; then CHANGED=0; return 0; fi
  priv mkdir -p "$(dirname "$2")" || return 1
  priv install -m 0644 "$1" "$2.new.$$" || return 1
  priv mv -f "$2.new.$$" "$2" || { priv rm -f "$2.new.$$"; return 1; }
  CHANGED=1
}

# Keep what the user added to the ExecStart line of an installed unit: their
# flags (--pad-data, --relay-only, ...) and their --listen address. --dir is ours.
# A service file as systemd reads it: comment lines are left out, also between
# the parts of a line that goes on, and a line ending in a backslash is joined
# with the next.
joined() {
  sed '/^[[:space:]]*[#;]/d' "$1" | sed -e :a -e '/\\$/{' -e '$!N' -e 's/\\\n/ /' -e ta -e '}'
}
merge_exec() { # NEW OLD SUBCOMMAND
  [ -f "$2" ] || return 0
  OLD_EXEC=$(joined "$2" | sed -n 's/^ExecStart=//p' | tail -n 1) SUB="$3" awk '
    BEGIN {
      n = split(ENVIRON["OLD_EXEC"], t, /[ \t]+/); start = 0; extra = ""; listen = ""
      for (i = 2; i <= n; i++) if (t[i] == ENVIRON["SUB"]) { start = i + 1; break }
      if (start) for (i = start; i <= n; i++) {
        if (t[i] == "--dir") { i++; continue }
        if (t[i] ~ /^--dir=/ || t[i] == "") continue
        if (t[i] == "--listen") { listen = t[++i]; continue }
        if (t[i] ~ /^--listen=/) { listen = substr(t[i], 10); continue }
        extra = extra " " t[i]
      }
    }
    /^ExecStart=/ {
      if (listen != "" && (i = index($0, "--listen "))) {
        rest = substr($0, i + 9); sp = index(rest, " ")
        $0 = substr($0, 1, i + 8) listen (sp ? substr(rest, sp) : "")
      }
      $0 = $0 extra
    }
    { print }' "$1" > "$1.merged" && mv "$1.merged" "$1"
}
# the arguments of a launchd file, one per line
plist_args() {
  awk '/<key>ProgramArguments<\/key>/ { f = 1 }
       f && /<string>/ { l = $0; sub(/^[^<]*<string>/, "", l); sub(/<\/string>.*$/, "", l); print l }
       f && /<\/array>/ { exit }' "$1"
}
merge_plist() { # NEW OLD
  [ -f "$2" ] || return 0
  mp_extra=$(plist_args "$2" | awk 'f && skip { skip = 0; next } f && $0 == "--dir" { skip = 1; next } f { print } $0 == "up" { f = 1 }')
  [ -n "$mp_extra" ] || return 0
  EXTRA="$mp_extra" awk '/<key>ProgramArguments<\/key>/ { f = 1 }
    f && /<\/array>/ { n = split(ENVIRON["EXTRA"], a, "\n"); for (i = 1; i <= n; i++) print "        <string>" a[i] "</string>"; f = 0 }
    { print }' "$1" > "$1.merged" && mv "$1.merged" "$1"
}
unit_port() { [ ! -f "$1" ] || joined "$1" | sed -n 's/^ExecStart=.*--listen[= ] *[^ ]*:\([0-9][0-9]*\).*/\1/p' | tail -n 1; }
# FILE with the port of --listen changed from WAS to NEW, also where the start
# line goes on over several lines
listen_port() { # FILE WAS NEW
  awk -v was="$2" -v new="$3" '
    /^[ \t]*[#;]/ { print; next }
    /^ExecStart=/ { inside = 1; listen = 0 }
    inside {
      out = ""; rest = $0
      while (match(rest, /[^ \t]+/)) {
        out = out substr(rest, 1, RSTART - 1); word = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        bare = word; tail = ""
        if (sub(/\\$/, "", bare)) tail = "\\"
        if (bare == "--listen") listen = 1
        else if (bare != "" && (listen || bare ~ /^--listen=/)) {
          if (bare ~ (":" was "$")) { sub(/[0-9]+$/, "", bare); word = bare new tail }
          listen = 0
        }
        out = out word
      }
      if ($0 !~ /\\$/) inside = 0
      $0 = out rest
    }
    { print }' "$1"
}
# Do two service files differ in nothing but comment and blank lines?
only_comments_differ() { # NEW OLD
  grep -vE '^[[:space:]]*(#|$)' "$1" > "$tmp/unit.new.bare" || return 1
  grep -vE '^[[:space:]]*(#|$)' "$2" > "$tmp/unit.old.bare" || return 1
  cmp -s "$tmp/unit.new.bare" "$tmp/unit.old.bare"
}
# Is this a lighthouse service file as an older release shipped it, with nothing
# changed but what this installer changes itself (the program's and the state
# directory's paths, the port, the capability) and what is carried over (the options on
# the start line)? Then there is nothing of the owner's to ask about. Told by
# the checksum of its lines without comments; anything else counts as edited.
# (One sum: with those undone, the files of releases 0.3.0 to 0.9.0 are alike.)
OLDER_LH_UNITS="
fead624a8844108013a30365ca89fa900fead00085adb2c1f2da34de6b239dfd
"
older_shipped_unit() { # FILE
  joined "$1" |
    sed -e "s|$MESHD|/usr/local/bin/meshd|g" -e "s|$STATE_DIR|/var/lib/meshd|g" \
      -e 's|^\(ExecStart=/usr/local/bin/meshd lighthouse run --dir /var/lib/meshd\) .*$|\1 --listen 0.0.0.0:443|' \
      -e 's|^CapabilityBoundingSet=$|CapabilityBoundingSet=CAP_NET_BIND_SERVICE|' |
    grep -vE '^[[:space:]]*(#|$)' > "$tmp/unit.asshipped" || return 1
  osu_sum=$(sha256 "$tmp/unit.asshipped")
  case "$OLDER_LH_UNITS" in *"
$osu_sum
"*) return 0 ;; esac
  return 1
}
# Install a service file. One that differs is kept as a backup; if it differs in
# more than comments, that is shown and the user may keep theirs. Sets CHANGED.
put_unit() { # NEW DEST
  CHANGED=0
  check_unit_dir
  if [ -f "$2" ] && ! cmp -s "$1" "$2"; then
    if only_comments_differ "$1" "$2"; then :
    elif [ "$2" = "$UNIT_DIR/$LH_UNIT.service" ] && older_shipped_unit "$2"; then
      say "  $2 is as an older release wrote it: replaced by this release's"
    else
      say "  $2 is different from the one this release ships"
      say "  (your extra options on its start line are carried over):"
      if grep -q '^ProtectProc=' "$1" && ! grep -q '^ProtectProc=' "$2"; then
        say "  (new in this release: the lighthouse can no longer reach the system bus, systemd or other processes)"
      fi
      diff -u "$2" "$1" 2>/dev/null | sed -n '3,$p' | grep '^[-+]' | sed 's/^/      /' || true
      if ! ask_yn "Replace it? (your file is kept as a backup)" y; then say "  kept your file"; return 0; fi
    fi
    pu_bak="$2.bak-$(date +%Y%m%d-%H%M%S)"
    [ ! -e "$pu_bak" ] || pu_bak="$pu_bak.$$"
    priv cp -p "$2" "$pu_bak" || die "could not back up $2"
    say "  your old file is saved as $pu_bak"
  fi
  put_file "$1" "$2"
}

check_unit_paths() {
  valid_unit_path "$MESHD" || die "the program path '$MESHD' has characters that do not belong in a service file; use --dir with a plain path (letters, digits, . _ / + -)"
  valid_unit_path "$1" || die "the directory '$1' has characters that do not belong in a service file; use a plain path (letters, digits, . _ / + -)"
}

make_lh_unit() { # OUT
  check_unit_paths "$STATE_DIR"
  # (the template is the release's, which may be older or newer than this
  # script: any port in it is replaced, and the capability starts from none,
  # for set_bind_cap below to add when a port needs it)
  sed -e "s|/usr/local/bin/meshd|$MESHD|g" \
      -e "s|/var/lib/meshd|$STATE_DIR|g" \
      -e "s|--listen 0.0.0.0:[0-9][0-9]*|--listen 0.0.0.0:$PORT|g" \
      -e "s|^CapabilityBoundingSet=.*|CapabilityBoundingSet=|" \
      "$PKG_DIR/meshd-lighthouse.service" > "$1"
  # The hardening of the shipped unit must survive the edits.
  grep -q "^ExecStart=$MESHD lighthouse run --dir $STATE_DIR --listen 0.0.0.0:$PORT\$" "$1" || die "could not adapt the lighthouse service file (ExecStart)"
  grep -q "^ReadWritePaths=$STATE_DIR/pending $STATE_DIR/ca.lock $STATE_DIR/secrets\$" "$1" || die "could not adapt the lighthouse service file (ReadWritePaths)"
  grep -q "^InaccessiblePaths=-$STATE_DIR/ca.key\$" "$1" || die "could not adapt the lighthouse service file (InaccessiblePaths)"
  grep -q '^ProtectSystem=strict$' "$1" || die "the lighthouse service file lost ProtectSystem=strict"
  # (the installed file's --listen survives the merge: its port counts)
  mk_udp=$(unit_port "$UNIT_DIR/$LH_UNIT.service")
  tcp_ports
  # shellcheck disable=SC2086
  set_bind_cap "$1" "${mk_udp:-$PORT}" $TCP_LISTEN
  # a drop-in may listen on a low port, which is not looked at here: where it
  # has a start line of its own, the capability that is there stays
  if grep -qs '^ExecStart=.' "$UNIT_DIR/$LH_UNIT.service.d/"*.conf &&
    grep -qs '^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$' "$UNIT_DIR/$LH_UNIT.service"; then
    set_bind_cap "$1" 1
  fi
}

make_node_unit() { # OUT
  check_unit_paths "$NODE_DIR"
  mn_extra=""
  [ "$NODE_DIR" = /etc/meshd ] || mn_extra=" --dir $NODE_DIR"
  sed -e "s|^ExecStart=/usr/local/bin/meshd up\$|ExecStart=$MESHD up$mn_extra|" \
      "$PKG_DIR/meshd.service" > "$1"
  grep -q "^ExecStart=$MESHD up$mn_extra\$" "$1" || die "could not adapt the node service file"
}

make_plist() { # OUT
  check_unit_paths "$NODE_DIR"
  if [ "$NODE_DIR" = /etc/meshd ]; then
    sed -e "s|<string>/usr/local/bin/meshd</string>|<string>$MESHD</string>|" \
        "$PKG_DIR/com.meshd.plist" > "$1"
  else
    sed -e "s|<string>/usr/local/bin/meshd</string>|<string>$MESHD</string>|" \
        -e "s|<string>up</string>|<string>up</string>\\
        <string>--dir</string>\\
        <string>$NODE_DIR</string>|" \
        "$PKG_DIR/com.meshd.plist" > "$1"
  fi
  grep -q "<string>$MESHD</string>" "$1" || die "could not adapt the launchd file"
}

# --- certificate renewal (the lighthouse) --------------------------------------
# Once a day, as root: `meshd lighthouse renew`, which signs again what is due.
install_renew_timer() {
  [ "$OS" = Linux ] && [ "$HAVE_SYSTEMD" = 1 ] || return 0
  # (an older release cannot, and has no such files)
  "$MESHD" lighthouse renew --help >/dev/null 2>&1 || return 0
  ensure_packaging
  [ -f "$PKG_DIR/$RENEW_UNIT.service" ] && [ -f "$PKG_DIR/$RENEW_UNIT.timer" ] || return 0
  check_unit_paths "$STATE_DIR"
  sed -e "s|/usr/local/bin/meshd|$MESHD|g" -e "s|/var/lib/meshd|$STATE_DIR|g" \
    "$PKG_DIR/$RENEW_UNIT.service" > "$tmp/renew.service"
  grep -q "^ExecStart=$MESHD lighthouse renew --dir $STATE_DIR\$" "$tmp/renew.service" ||
    die "could not adapt the renewal service file"
  cp "$PKG_DIR/$RENEW_UNIT.timer" "$tmp/renew.timer"
  it_changed=0
  put_unit "$tmp/renew.service" "$UNIT_DIR/$RENEW_UNIT.service" || die "could not write the renewal service file"
  it_changed=$CHANGED
  put_unit "$tmp/renew.timer" "$UNIT_DIR/$RENEW_UNIT.timer" || die "could not write the renewal timer"
  [ "$it_changed$CHANGED" = 00 ] || priv systemctl daemon-reload || die "systemctl daemon-reload failed"
  if priv systemctl enable --now "$RENEW_UNIT.timer" >/dev/null 2>&1; then
    [ "$it_changed$CHANGED" = 00 ] || did "enabled $RENEW_UNIT.timer (certificates are renewed once a day)"
  else
    warn "could not start $RENEW_UNIT.timer; certificates are not renewed until it runs: sudo systemctl enable --now $RENEW_UNIT.timer"
  fi
}
# A lighthouse that is set up gets the timer with an upgrade, and whenever it is
# missing, with no question: without it its certificates run out.
renew_timer_step() {
  [ "$OS" = Linux ] && [ "$HAVE_SYSTEMD" = 1 ] && [ -f "$UNIT_DIR/$LH_UNIT.service" ] || return 0
  # (--upgrade is what the warning about certificates says to run: it also
  # starts a timer that is there and stopped)
  [ -n "$BIN_CHANGED_FROM" ] || [ ! -f "$UNIT_DIR/$RENEW_UNIT.timer" ] ||
    { [ -n "$UPGRADE" ] && ! svc_active "$RENEW_UNIT.timer"; } || return 0
  "$MESHD" lighthouse renew --help >/dev/null 2>&1 || return 0
  [ -n "$PKG_DIR" ] || [ -z "$LOCAL_BIN" ] || return 0
  can_be_root || return 0
  ensure_root
  install_renew_timer
}

svc_active() { # linux unit name
  systemctl is-active --quiet "$1" 2>/dev/null
}
mac_loaded() { launchctl print "system/$MAC_LABEL" >/dev/null 2>&1; }
mac_unloaded() { ! mac_loaded; }
# (Re)load the daemon. `bootout` returns before the daemon is gone (it has up to
# 20 s to clean up), and a `bootstrap` in that window fails or does nothing.
mac_load() { # PLIST CHANGED
  if mac_loaded && [ "$2" = 1 ]; then
    priv launchctl bootout "system/$MAC_LABEL" >/dev/null 2>&1 || true
    poll 40 mac_unloaded || die "the running meshd did not stop" "sudo launchctl bootout system/$MAC_LABEL   then run:  $SETUP_CMD"
  fi
  # a disabled label cannot be bootstrapped, so enable first
  priv launchctl enable "system/$MAC_LABEL" || die "launchctl enable failed"
  if ! mac_loaded; then
    # (the first try may fail just after a bootout; only the second one's words count)
    if ! priv launchctl bootstrap system "$1" 2>/dev/null; then
      sleep "$POLL_SLEEP"
      priv launchctl bootstrap system "$1" || die "launchctl could not load $1" "sudo launchctl bootstrap system $1"
    fi
    did "loaded $MAC_LABEL into launchd"
  fi
}
mac_running() { launchctl print "system/$MAC_LABEL" 2>/dev/null | grep -Eq 'state = running|"PID" = [0-9]'; }

# --- does the service stay up, and if not, why ----------------------------------
# Set just before a service is (re)started, so that old errors are not blamed.
RUN_START=0
MAC_LOG_MARK=0
FRESH=0
mark_start() {
  RUN_START=$(date +%s)
  if [ "$OS" = Darwin ]; then
    MAC_LOG_MARK=$( (priv cat "$MAC_LOG" 2>/dev/null || true) | wc -c | tr -d ' ')
  fi
}

is_up() { if [ "$OS" = Darwin ]; then mac_running; else svc_active "$1"; fi; }
# changes when the service was restarted behind our back
up_mark() {
  if [ "$OS" = Darwin ]; then
    launchctl print "system/$MAC_LABEL" 2>/dev/null | sed -n 's/^[[:space:]]*pid = //p' | head -n 1
  else
    systemctl show -p NRestarts --value "$1" 2>/dev/null || true
  fi
}
# Type=simple units look active for a moment even when they exit at once, so a
# service counts only if it is still the same process after RestartSec.
stays_up() { # unit
  poll 12 is_up "$1" || return 1
  su_first=$(up_mark "$1")
  su_n=$SETTLE
  while [ "$su_n" -gt 0 ]; do
    sleep "$POLL_SLEEP"
    is_up "$1" || return 1
    [ "$(up_mark "$1")" = "$su_first" ] || return 1
    su_n=$((su_n - 1))
  done
}

# The log of the current run only. Fails when the log cannot be read.
unit_log() { # unit
  if [ "$OS" = Darwin ]; then
    ul_all=$(priv tail -c "+$((MAC_LOG_MARK + 1))" "$MAC_LOG" 2>/dev/null) || return 1
    # nothing new (it was already running): the last lines
    [ -n "$ul_all" ] || [ "$FRESH" = 1 ] || ul_all=$(priv tail -n 20 "$MAC_LOG" 2>/dev/null) || return 1
    printf '%s\n' "$ul_all" | tail -n 40
    return 0
  fi
  ul_id=$(systemctl show -p InvocationID --value "$1" 2>/dev/null) || ul_id=""
  if [ -n "$ul_id" ]; then
    priv journalctl "_SYSTEMD_INVOCATION_ID=$ul_id" + "INVOCATION_ID=$ul_id" -n 40 --no-pager -o cat 2>/dev/null
  else
    priv journalctl -u "$1" -n 20 --no-pager -o cat 2>/dev/null
  fi
}
error_lines() { grep -Ei 'meshd: error|panic|fatal|failed to|Failed with|Main process exited' || true; }
# The last three log entries that match a pattern (awk), each with the indented
# lines that continue it.
log_entries() { # PATTERN
  awk -v pat="$1" '
    more && /^  / { e[n] = e[n] "\n" $0; next }
    { more = 0 }
    $0 ~ pat { e[++n] = $0; more = 1 }
    END { for (i = (n > 3 ? n - 2 : 1); i <= n; i++) print e[i] }'
}
LOG_ERRORS='meshd: error|panic|no reply from the lighthouse|certificate'

# Print the last error lines and, when recognised, the cause. Sets CAUSE_NEXT.
CAUSE_NEXT=""
explain_failure() { # unit
  CAUSE_NEXT=""
  if ! ef_log=$(unit_log "$1"); then
    say "      could not read the log."
    return 0
  fi
  ef_err=$(printf '%s\n' "$ef_log" | log_entries "$LOG_ERRORS")
  # a unit that is restarting may have a new, still empty run: look further back
  if [ -z "$ef_err" ] && [ "$OS" != Darwin ] && [ "$RUN_START" != 0 ]; then
    ef_log=$(priv journalctl -u "$1" --since "@$RUN_START" -n 40 --no-pager -o cat 2>/dev/null) || ef_log=""
    ef_err=$(printf '%s\n' "$ef_log" | log_entries "$LOG_ERRORS")
  fi
  [ -n "$ef_err" ] || ef_err=$(printf '%s\n' "$ef_log" | grep . | tail -n 3)
  [ -n "$ef_err" ] || { say "      the log is empty."; return 0; }
  say "      the last lines of its log:"
  printf '%s\n' "$ef_err" | cut -c1-240 | sed 's/^/        /'
  # what meshd itself gave up over (its normal start also names /dev/net/tun)
  ef_dev=$(printf '%s\n' "$ef_log" | log_entries 'meshd: error')
  # the line that only says which device is used is no error
  ef_why=$(printf '%s\n' "$ef_err" | grep -v 'using a veth pair for' || true)
  case "$ef_dev" in
    *"was not made by this meshd"*)
      say "      cause: an interface that meshd did not make already has the name it needs"
      say "      (see above)."
      CAUSE_NEXT="remove that interface or set another 'interface' in $NODE_DIR/config.toml, then run:  $SETUP_CMD"
      return 0 ;;
    *"install iproute2"*)
      say "      cause: the 'ip' program is missing. Install the iproute2 package."
      CAUSE_NEXT="install iproute2, then run:  $SETUP_CMD"
      return 0 ;;
    */dev/net/tun*|*"cannot create a network interface"*|*"cannot create interface"*"not permitted"*|*"veth pair:"*|*"utun"*)
      say "      cause: meshd cannot create its network interface. In a container the host"
      say "      must allow it (Docker: --device /dev/net/tun --cap-add NET_ADMIN;"
      say "      Proxmox: pct set <CTID> --dev0 /dev/net/tun, then stop and start it)."
      CAUSE_NEXT="give this machine /dev/net/tun and NET_ADMIN, then run:  $SETUP_CMD"
      return 0 ;;
  esac
  case "$ef_why" in
    *"Address already in use"*|*"address already in use"*)
      say "      cause: another program already uses the port meshd needs."
      say "      see which:  sudo ss -ulnp"
      CAUSE_NEXT="stop the program that uses the port, then run:  $SETUP_CMD" ;;
    *"TOML parse error"*|*"unknown field"*|*config.toml*|*mesh.toml*)
      say "      cause: a configuration file is broken or missing. Fix the file named above."
      CAUSE_NEXT="fix that file, then run:  $SETUP_CMD" ;;
    *"certificate has expired"*)
      say "      cause: this machine's certificate has expired. On the lighthouse it must be"
      say "      approved again (docs/INSTALL.md, 'Renewing an expired certificate')."
      CAUSE_NEXT="approve this computer again (docs/INSTALL.md, Renewing an expired certificate)" ;;
    *"certificate has been revoked"*)
      say "      cause: the lighthouse has revoked this machine's certificate."
      CAUSE_NEXT="ask whoever runs the lighthouse why it was revoked" ;;
    *"no reply from the lighthouse"*)
      say "      cause: the lighthouse does not answer: check that it is running, its firewall,"
      say "      and (after the mesh secret was rotated) use a new join string in the menu."
      CAUSE_NEXT="on the lighthouse run 'sudo meshd-setup' and choose 'show status'" ;;
    *"Permission denied"*|*"Operation not permitted"*|*"running as root"*)
      say "      cause: meshd is not allowed to do this; it has to run as root (in a container:"
      say "      with the NET_ADMIN capability)."
      CAUSE_NEXT="run this as root:  $SETUP_CMD" ;;
  esac
}

# --- TUN: without it a node cannot run at all (Linux) ----------------------------
tun_opens() {
  [ -e "$TUN_DEV" ] || return 1
  # shellcheck disable=SC2016
  priv sh -c 'exec 3<>"$1"' sh "$TUN_DEV" 2>/dev/null
}
# what kind of container this is, or nothing
container_kind() {
  ck=""
  if have systemd-detect-virt; then ck=$(systemd-detect-virt -c 2>/dev/null) || ck=""; fi
  [ "$ck" != none ] || ck=""
  if [ -z "$ck" ]; then
    ck=$( (priv cat "$PROC_DIR/1/environ" 2>/dev/null || true) | tr '\000' '\n' | sed -n 's/^container=//p' | head -n 1)
  fi
  if [ -z "$ck" ] && [ -e "$DOCKERENV" ]; then ck=docker; fi
  if [ -z "$ck" ] && [ -e "$PROC_DIR/user_beancounters" ]; then ck=openvz; fi
  case "$(cat "$PROC_DIR/sys/kernel/osrelease" 2>/dev/null || true)" in
    *WSL2*|*microsoft-standard*) ck=wsl2 ;;
    *Microsoft*) ck=wsl1 ;;
  esac
  printf '%s' "$ck"
}
explain_no_tun() {
  say ""
  case "$(container_kind)" in
    lxc*)
      say "  This machine is an LXC container without a TUN device. Only the HOST can grant"
      say "  it. On the host (Proxmox 8.1 or newer):"
      say ""
      say "    pct set <CTID> --dev0 /dev/net/tun"
      say "    pct stop <CTID> && pct start <CTID>"
      say ""
      say "  On older hosts add these two lines to the container's config (Proxmox:"
      say "  /etc/pve/lxc/<CTID>.conf) and restart it:"
      say ""
      say "    lxc.cgroup2.devices.allow = c 10:200 rwm"
      say "    lxc.mount.entry = /dev/net/tun dev/net/tun none bind,create=file" ;;
    docker|podman|container-other|oci)
      say "  This machine is a Docker (or Podman) container without a TUN device. The host"
      say "  must grant it: create the container again with these options:"
      say ""
      say "    --device /dev/net/tun --cap-add NET_ADMIN" ;;
    openvz)
      say "  This machine is an OpenVZ container without a TUN device. The host must grant"
      say "  it: switch on 'TUN/TAP' in your hosting control panel, or ask your provider." ;;
    wsl1)
      say "  This is Windows Subsystem for Linux version 1, which has no TUN device and is"
      say "  not supported. Use WSL2 (in Windows:  wsl --set-version <distribution> 2)." ;;
    wsl2)
      say "  This is WSL2, but it has no usable TUN device. Update it from Windows with"
      say "  'wsl --update', then restart WSL with 'wsl --shutdown'." ;;
    ?*)
      say "  This machine is a container without a TUN device. The host must grant it"
      say "  /dev/net/tun and the NET_ADMIN capability; ask whoever runs the host." ;;
    *)
      say "  This kernel offers no TUN device and the 'tun' module cannot be loaded. On a"
      say "  rented server, ask the provider to enable TUN/TAP. If you just updated the"
      say "  kernel, restart the machine and try again." ;;
  esac
  say ""
  say "  meshd cannot run without it, so I have not installed a service that would only"
  say "  crash and restart."
}
# Without /dev/net/tun newer releases make the interface from a veth pair. Ask
# the program: it makes one, removes it, and prints what kind it was.
# 0: meshd can run here. 1: no device can be had (exit status 78, PROBE_SAID
# says why), or the release has no probe (PROBE_OLD). Any other failure is not
# about the device and ends the setup with the program's own words.
PROBE_SAID=""
PROBE_OLD=0
probe_device() {
  PROBE_SAID=""; PROBE_OLD=0
  pd_rc=0
  pd_kind=$(priv "$MESHD" probe-device --dir "$NODE_DIR" 2>"$tmp/probe.err") || pd_rc=$?
  case "$pd_rc:$pd_kind" in
    0:veth)
      ok "no TUN device here; meshd will use a veth pair instead"
      return 0 ;;
    0:tun) return 0 ;;
    78:*)
      PROBE_SAID=$(sed -n 's/^meshd: error: //p;/^  veth pair:/p' "$tmp/probe.err" | head -n 3)
      return 1 ;;
  esac
  # an unknown command: a release from before the probe
  if [ "$pd_rc" = 2 ] && grep -q 'unrecognized subcommand' "$tmp/probe.err"; then
    PROBE_OLD=1
    return 1
  fi
  say ""
  say "  meshd could not check for a network device (exit status $pd_rc):"
  head -n 15 "$tmp/probe.err" | sed 's/^/    /'
  die "meshd probe-device failed: see its message above" "fix what it says, then run:  $SETUP_CMD"
}
check_tun() {
  [ "$OS" = Linux ] || return 0
  tun_opens && return 0
  priv modprobe tun >/dev/null 2>&1 || true
  if tun_opens; then
    ok "loaded the 'tun' kernel module (meshd needs it)"
    printf 'tun\n' > "$tmp/modules.conf"
    if put_file "$tmp/modules.conf" "$MODULES_DIR/meshd.conf"; then
      say "  it will be loaded at every boot ($MODULES_DIR/meshd.conf)"
      did "wrote $MODULES_DIR/meshd.conf (loads 'tun' at boot)"
    else
      warn "could not write $MODULES_DIR/meshd.conf; after a reboot run: sudo modprobe tun"
    fi
    return 0
  fi
  probe_device && return 0
  explain_no_tun
  if [ "$PROBE_OLD" = 1 ]; then
    say "  A newer meshd release can also run without it (with a veth pair)."
  elif [ -n "$PROBE_SAID" ]; then
    case "$PROBE_SAID" in
      *'device = "tun"'*) say "  meshd says:" ;;
      *) say "  It cannot use a veth pair either:" ;;
    esac
    printf '%s\n' "$PROBE_SAID" | sed 's/^/    /'
  fi
  die "this machine has no usable TUN device ($TUN_DEV)" "give this machine a TUN device (see above), then run:  $SETUP_CMD"
}

# --- step: lighthouse ----------------------------------------------------------------------
# (the state directory may be closed to everyone but root: ask as root then)
state_file() { [ -f "$1" ] || { [ "$MY_UID" != 0 ] && [ "$ROOT_OK" = 1 ] && priv test -f "$1"; }; }
lh_exists() { state_file "$STATE_DIR/ca.pub" || state_file "$STATE_DIR/ca.key"; }
node_exists() { state_file "$NODE_DIR/node.cert"; }

mesh_toml_value() { # KEY
  (cat "$STATE_DIR/mesh.toml" 2>/dev/null || priv cat "$STATE_DIR/mesh.toml" 2>/dev/null || true) |
    sed -n "s/^$1 *= *\"\\(.*\\)\"\$/\\1/p" | head -n 1
}

default_route_addr() {
  dr=""
  if have ip; then
    dr=$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1)
  fi
  if [ -z "$dr" ] && have hostname; then
    dr=$(hostname -I 2>/dev/null | awk '{print $1}')
  fi
  valid_ipv4 "$dr" && printf '%s' "$dr"
  return 0
}

ask_endpoint_host() { # sets EP_HOST
  ep_def=""
  ep_src=$(default_route_addr)
  if [ -n "$ep_src" ] && is_public_v4 "$ep_src"; then
    ep_def="$ep_src"
    say "This server's address looks public: $ep_src"
  elif [ -n "$ep_src" ]; then
    say "This server's own address is $ep_src, which is private (cloud servers often"
    say "sit behind a NAT, so the public address is a different one)."
    note "  Your provider's console shows the public address."
    if ask_yn "Look it up with a web service (api.ipify.org)? That contacts a third party." n; then
      ep_ip=$(curl -q -fsS --max-time 8 https://api.ipify.org 2>/dev/null | tr -d '[:space:]') || ep_ip=""
      if valid_ipv4 "$ep_ip"; then ep_def="$ep_ip"; say "  found: $ep_ip"; else say "  could not look it up; please type it"; fi
    fi
  fi
  while :; do
    ask_line "Public address of this server (an IP, or a name like vps.example.com):" "$ep_def"
    if valid_host "$REPLY"; then EP_HOST="$REPLY"; return 0; fi
    case "$REPLY" in
      *:*:*) say "  write an IPv6 address in brackets, like [2001:db8::1]" ;;
      *) say "  that is not an IP address or a host name" ;;
    esac
  done
}

lh_questions() {
  EP_HOST=""
  # --endpoint HOST[:PORT]
  if [ -n "$ENDPOINT" ]; then
    split_hostport "$ENDPOINT" ||
      die "--endpoint: not HOST[:PORT]: $ENDPOINT (an IPv6 address goes in brackets: [2001:db8::1]:443)"
    EP_HOST=$HP_HOST
    if [ -n "$HP_PORT" ]; then
      [ -z "$PORT" ] || [ "$PORT" = "$HP_PORT" ] || die "--endpoint and --port disagree ($HP_PORT vs $PORT)"
      PORT=$HP_PORT
    fi
    valid_host "$EP_HOST" || die "--endpoint: '$EP_HOST' is not an IP address or host name"
  fi
  if [ -z "$EP_HOST" ]; then
    if [ "$INTERACTIVE" = 1 ]; then ask_endpoint_host; else need_flag "--endpoint HOST[:PORT]" "the public address of this server"; fi
  fi
  if [ -z "$PORT" ]; then
    if [ "$INTERACTIVE" = 1 ]; then
      while :; do
        ask_line "UDP port:" 443
        valid_port "$REPLY" && break
        say "  a port is a number from 1 to 65535"
      done
      PORT="$REPLY"
    else PORT=443; fi
  fi
  valid_port "$PORT" || die "not a valid port: $PORT (1 to 65535)"
  need_free_port
  if [ -z "$NETWORK" ]; then
    if [ "$INTERACTIVE" = 1 ]; then
      while :; do
        ask_line "Mesh network (the private addresses your computers will get):" 10.77.0.0/24
        valid_cidr "$REPLY" && break
        say "  write it like 10.77.0.0/24 (prefix 8 to 30)"
      done
      NETWORK="$REPLY"
    else NETWORK=10.77.0.0/24; fi
  fi
  valid_cidr "$NETWORK" || die "not a valid network: $NETWORK (like 10.77.0.0/24, prefix 8 to 30)"
}

firewall_kind() {
  FW=""
  if have ufw && priv ufw status 2>/dev/null | grep -q '^Status: active'; then FW=ufw
  # (by exit status: the output "not running" also contains "running")
  elif have firewall-cmd && priv firewall-cmd --state >/dev/null 2>&1; then FW=firewalld
  fi
}

# No ufw or firewalld, but rules that drop incoming packets: say so (we do not
# edit hand-made rule sets).
plain_firewall_note() { # port proto
  if priv nft list ruleset 2>/dev/null | grep -Eq 'hook input .*policy drop' ||
    priv iptables -S INPUT 2>/dev/null | grep -Eq '^-P INPUT DROP|-j (DROP|REJECT)'; then
    say "  note: this server filters incoming traffic with its own nftables/iptables rules."
    pf_up=UDP; [ "$2" = udp ] || pf_up=TCP
    say "  Make sure they allow $pf_up $1, for example:  sudo iptables -I INPUT -p $2 --dport $1 -j ACCEPT"
  fi
}
firewall_step() { # port udp|tcp
  fs_port="$1"; fs_proto="$2"
  fs_up=UDP; [ "$fs_proto" = udp ] || fs_up=TCP
  firewall_kind
  case "$FW" in
    ufw)
      # only an inbound ALLOW from anywhere counts (not ALLOW OUT, one source,
      # or a comment that mentions ALLOW)
      if priv env LC_ALL=C ufw status 2>/dev/null |
        grep -Eq "^$fs_port(/$fs_proto)? +ALLOW( IN)? +Anywhere( *$| +#)"; then
        ok "the firewall (ufw) already allows $fs_up $fs_port"; return 0
      fi
      fs_cmd="sudo ufw allow $fs_port/$fs_proto" ;;
    firewalld)
      if priv firewall-cmd --query-port="$fs_port/$fs_proto" 2>/dev/null | grep -q '^yes'; then
        ok "the firewall (firewalld) already allows $fs_up $fs_port"; return 0
      fi
      fs_cmd="sudo firewall-cmd --add-port=$fs_port/$fs_proto && sudo firewall-cmd --permanent --add-port=$fs_port/$fs_proto" ;;
    *) plain_firewall_note "$fs_port" "$fs_proto"; return 0 ;;
  esac
  case "$OPEN_FW" in
    yes) fs_go=1 ;;
    no) fs_go=0 ;;
    *) if [ "$INTERACTIVE" = 1 ] && ask_yn "The firewall on this server ($FW) is on. Open $fs_up $fs_port with: $fs_cmd ?" y; then fs_go=1; else fs_go=0; fi ;;
  esac
  if [ "$fs_go" = 1 ]; then
    if [ "$FW" = ufw ]; then
      priv ufw allow "$fs_port/$fs_proto" >/dev/null || die "the firewall command failed: ufw allow $fs_port/$fs_proto"
    else
      # now and at boot, without --reload, which drops other runtime-only rules
      priv firewall-cmd --add-port="$fs_port/$fs_proto" >/dev/null || die "the firewall command failed: $fs_cmd"
      priv firewall-cmd --permanent --add-port="$fs_port/$fs_proto" >/dev/null || die "the firewall command failed: $fs_cmd"
    fi
    ok "opened $fs_up $fs_port in the firewall ($FW)"
    did "opened $fs_up $fs_port in $FW"
    case "$FW" in
      ufw) undo_hint "close the port: sudo ufw delete allow $fs_port/$fs_proto" ;;
      *) undo_hint "close the port: sudo firewall-cmd --remove-port=$fs_port/$fs_proto && sudo firewall-cmd --permanent --remove-port=$fs_port/$fs_proto" ;;
    esac
  else
    say "  not opened. When you are ready:  $fs_cmd"
  fi
}

# Does a probe through the advertised address reach the lighthouse? Prints a
# verdict line. Sets PROBE=yes|no|skipped.
PROBE=skipped
self_test_probe() { # JOIN_STRING in $1, transport in $2 (empty: as usual)
  PROBE=skipped
  st_dir="$tmp/probe"
  mkdir -p "$st_dir"
  chmod 0700 "$st_dir"
  st_log="$tmp/probe.log"
  : > "$st_log"
  # The join string goes in through a named pipe (never an argument), so that $!
  # is the join itself and can be killed, also by cleanup on Ctrl-C.
  st_fifo="$tmp/probe.fifo"
  rm -f "$st_fifo"
  mkfifo "$st_fifo"
  # shellcheck disable=SC2086
  "$MESHD" join - --name meshd-selftest ${2:+--transport $2} --dir "$st_dir" <"$st_fifo" >"$st_log" 2>&1 &
  PROBE_PID=$!
  printf '%s\n' "$1" >"$st_fifo"
  st_n=0
  while [ "$st_n" -lt "${MESHD_PROBE_TRIES:-40}" ]; do
    if grep -q 'has your request' "$st_log" 2>/dev/null; then PROBE=yes; break; fi
    st_n=$((st_n + 1)); sleep 0.25
  done
  kill "$PROBE_PID" 2>/dev/null || true
  wait "$PROBE_PID" 2>/dev/null || true
  PROBE_PID=""
  [ "$PROBE" = yes ] || PROBE=no
  # the test request must not stay in the list
  if priv "$MESHD" pending --dir "$STATE_DIR" 2>/dev/null | grep -q '^meshd-selftest '; then
    priv "$MESHD" deny meshd-selftest --dir "$STATE_DIR" >/dev/null 2>&1 || true
  fi
  rm -rf "$st_dir"
}

lh_verify() { # port
  lv_port="$1"; lv_fail=0
  tcp_ports
  lv_tcp="$TCP_LISTEN"
  LH_NEXT="sudo journalctl -u $LH_UNIT -e"
  head1 "Checking that it works"
  say "  watching the service for a few seconds$WAITM"
  lv_up=1
  if stays_up "$LH_UNIT"; then ok "the service is running and stays up ($LH_UNIT)"
  else
    lv_up=0
    bad "the service is not running, or does not stay running"
    explain_failure "$LH_UNIT"
    LH_NEXT="${CAUSE_NEXT:-$LH_NEXT}"
    check_hint "see why: sudo journalctl -u $LH_UNIT -e"; lv_fail=1
  fi
  lv_who=$(port_owner "$lv_port")
  lv_ps=0; poll 8 port_bound "$lv_port" || { lv_ps=0; port_state "$lv_port" || lv_ps=$?; }
  if [ "$lv_ps" = 2 ]; then say "  ? could not check what listens on UDP $lv_port (no ss, no $PROC_DIR/net/udp)"
  elif [ "$lv_ps" = 1 ]; then
    bad "nothing is listening on UDP $lv_port"; say "      fix: see what holds the port:  sudo ss -ulnp | grep $lv_port"; lv_fail=1
  elif [ "$lv_up" = 0 ] || { [ -n "$lv_who" ] && [ "${lv_who#meshd }" = "$lv_who" ]; }; then
    bad "UDP port $lv_port is in use by another program${lv_who:+: $lv_who}"
    say "      meshd cannot listen there. Stop that program, then run:  $SETUP_CMD"
    LH_NEXT="stop the program on UDP $lv_port, then run:  $SETUP_CMD"; lv_fail=1
  else ok "UDP port $lv_port is open on this server"; fi
  # the service runs on without TCP when it cannot have the port: look at the port
  for lv_t in $lv_tcp; do
    lv_ts=0; poll 8 tcp_listening "$lv_t" || { lv_ts=0; tcp_state "$lv_t" || lv_ts=$?; }
    lv_who=$(tcp_owner "$lv_t")
    if [ "$lv_ts" = 2 ]; then say "  ? could not check what listens on TCP $lv_t (no ss, no $PROC_DIR/net/tcp)"
    elif [ "$lv_ts" = 1 ]; then
      bad "nothing is listening on TCP $lv_t (computers on networks that block UDP cannot connect)"
      say "      fix: read why:  sudo journalctl -u $LH_UNIT | grep -i tcp"
      LH_NEXT="sudo journalctl -u $LH_UNIT | grep -i tcp"; lv_fail=1
    elif [ "$lv_up" = 0 ] || { [ -n "$lv_who" ] && [ "${lv_who#meshd }" = "$lv_who" ]; }; then
      bad "TCP port $lv_t is in use by another program${lv_who:+: $lv_who}"
      say "      meshd cannot listen there. Stop that program, or choose another port:  $SETUP_CMD"
      LH_NEXT="stop the program on TCP $lv_t, or choose another port:  $SETUP_CMD"; lv_fail=1
    else ok "TCP port $lv_t is open on this server"; fi
  done
  if lv_log=$(unit_log "$LH_UNIT"); then
    lv_err=$(printf '%s\n' "$lv_log" | error_lines)
    if [ -z "$lv_err" ]; then ok "no errors in the log"
    else bad "the log shows errors:"; printf '%s\n' "$lv_err" | sed 's/^/        /'; say "      fix: read the whole log:  sudo journalctl -u $LH_UNIT -e"; lv_fail=1; fi
  else
    say "  ? could not read the log, so I did not check it for errors"
  fi
  if [ "$lv_fail" = 0 ]; then
    lv_js=$(priv "$MESHD" lighthouse join-string --dir "$STATE_DIR" 2>/dev/null | grep -o 'meshd://[^[:space:]]*' | head -n 1) || lv_js=""
    if [ -n "$lv_js" ]; then
      self_test_probe "$lv_js"
      case "$PROBE" in
        yes) ok "a test request sent to $EP_SHOW was answered by the lighthouse" ;;
        no) say "  ? a test request sent to $EP_SHOW got no answer. Servers often cannot reach"
            say "    their own public address, so this does not prove a fault. Test from a"
            say "    computer: run this installer there and choose 'node'." ;;
      esac
      [ -z "$lv_tcp" ] || lv_probe_tcp "$lv_js" "$lv_port" "${lv_tcp%% *}"
      lv_js=""
    fi
  fi
  [ "$lv_fail" = 0 ]
}

# A test request over TCP only: first to this server itself (it must answer),
# then to the advertised address (which a server often cannot reach itself).
lv_probe_tcp() { # JOIN_STRING UDP_PORT TCP_PORT
  tcp_can_set || { say "  ? did not test a request over TCP (this meshd is too old for it)"; return 0; }
  # (the string goes from builtin to builtin and pipe: never an argument)
  pt_js=$(printf '%s' "$1" | sed "s|^meshd://[^/]*/|meshd://127.0.0.1:$2/|; s|[?].*\$||")
  self_test_probe "$pt_js?tcp=$3" tcp
  pt_js=""
  if [ "$PROBE" != yes ]; then
    bad "a test request over TCP to this server itself (port $3) got no answer"
    say "      fix: read why:  sudo journalctl -u $LH_UNIT | grep -i tcp"
    LH_NEXT="sudo journalctl -u $LH_UNIT | grep -i tcp"; lv_fail=1
    return 0
  fi
  ok "a test request over TCP was answered on this server"
  pt_port=$(printf '%s' "$1" | sed -n 's/.*[?]tcp=\([0-9]*\).*/\1/p')
  [ -n "$pt_port" ] || return 0
  # (without web=: with it, "tcp" would mean HTTPS)
  pt_js=$(printf '%s' "$1" | sed 's/&web=.*$//')
  self_test_probe "$pt_js" tcp
  pt_js=""
  if [ "$PROBE" = yes ]; then ok "a test request over TCP to ${EP_SHOW%:*}:$pt_port was answered too"
  else
    say "  ? could not check from here that TCP $pt_port is reachable from outside (servers"
    say "    often cannot reach their own public address; see the provider's firewall)."
  fi
}

# 0: something listens on the UDP port; 1: nothing does; 2: cannot tell
port_state() {
  if pb_out=$(ss -uln 2>/dev/null); then
    printf '%s\n' "$pb_out" | grep -Eq "[:.]$1[[:space:]]"; return
  fi
  pb_hex=$(printf ':%04X' "$1")
  pb_rc=2
  for pb_f in "$PROC_DIR/net/udp" "$PROC_DIR/net/udp6"; do
    [ -r "$pb_f" ] || continue
    pb_rc=1
    if awk -v p="$pb_hex" 'NR > 1 && substr($2, length($2) - 4) == p { f = 1 } END { exit !f }' "$pb_f"; then return 0; fi
  done
  return "$pb_rc"
}
port_bound() { port_state "$1"; }
# "name (pid N)" of the program on the port, if it can be found
port_owner() {
  priv ss -ulnp 2>/dev/null | grep -E "[:.]$1[[:space:]]" |
    sed -n 's/.*users:(("\([^"]*\)",pid=\([0-9]*\).*/\1 (pid \2)/p' | head -n 1
}
# The port is fixed by `lighthouse init`, so it has to be free before that.
need_free_port() {
  while port_state "$PORT"; do
    nf_who=$(port_owner "$PORT")
    nf_note=""
    [ "$PORT" != 51820 ] || nf_note=" (WireGuard uses 51820 too.)"
    say "  UDP port $PORT is already in use${nf_who:+ by $nf_who}.$nf_note"
    if [ "$PORT" = 443 ]; then
      nf_web=0
      [ -z "$WEB_OPT" ] || [ "$WEB_OPT" = off ] || nf_web=1
      case "$nf_who" in 'caddy '*) nf_web=1 ;; esac
      [ "$nf_web" = 0 ] || udp443_web_warning "$nf_who"
    fi
    [ "$INTERACTIVE" = 1 ] || die "UDP port $PORT is already in use${nf_who:+ by $nf_who}; nothing was created" \
      "stop that program, or choose a free port:  $SETUP_CMD --role lighthouse --endpoint $EP_HOST --port NUMBER"
    while :; do
      ask_line "Another UDP port:" "$((PORT + 1))"
      valid_port "$REPLY" && break
      say "  a port is a number from 1 to 65535"
    done
    PORT="$REPLY"
  done
}

cloud_firewall_box() { # udp-port [tcp-port]
  box "${C_B}One thing only you can check:${C_0}" \
      "your hosting provider's firewall (security group / cloud firewall)" \
      "must allow inbound UDP $1${2:+ and TCP $2} from anywhere. The server" \
      "cannot see that setting. If computers cannot reach it, this is the" \
      "usual reason."
}

show_join_string() {
  sj_js=$(priv "$MESHD" lighthouse join-string --dir "$STATE_DIR" 2>/dev/null | grep -o 'meshd://[^[:space:]]*' | head -n 1) || sj_js=""
  [ -n "$sj_js" ] || die "could not read the join string; is $STATE_DIR a lighthouse? (sudo $MESHD lighthouse join-string)"
  say ""
  say "  $sj_js"
  say ""
  note "  Keep this private: it lets a computer ask to join (you still approve each one)."
  sj_js=""
}

do_lighthouse() {
  head1 "2. The lighthouse"
  [ "$OS" = Linux ] || { say "A lighthouse needs an always-on Linux server with a public address."; say "On this Mac, run the installer again and choose 'node' instead."; [ "$INTERACTIVE" = 1 ] && return 0; exit 1; }
  ensure_root
  if lh_exists; then
    ok "this machine is already a lighthouse (state in $STATE_DIR); keeping its keys"
    PORT_ST=$(mesh_toml_value endpoint); PORT_ST="${PORT_ST##*:}"
    EP_SHOW=$(mesh_toml_value endpoint)
    # never guess: a wrong port would be written into the service file
    valid_port "$PORT_ST" || die "cannot read the lighthouse's address from $STATE_DIR/mesh.toml" \
      "check that file (sudo cat $STATE_DIR/mesh.toml), then run:  $SETUP_CMD"
    PORT="$PORT_ST"
    [ -z "$TCP_OPT" ] || tcp_apply "$TCP_OPT"
  else
    if [ "$INTERACTIVE" = 1 ]; then
      say "Answer a few questions. Enter accepts the answer in [brackets]."
      say ""
    fi
    check_unit_paths "$STATE_DIR"  # before the CA is created there
    lh_questions
    EP_SHOW="$EP_HOST:$PORT"
    tcp_question
    if [ "$INTERACTIVE" = 1 ]; then
      say ""
      say "${C_B}This is what I will do:${C_0}"
      say "  create the mesh $NETWORK, with this server at $EP_SHOW"
      [ "$TCP_WANT" = off ] || say "  and accept TCP on port $TCP_WANT too"
      say "  (new keys go in $STATE_DIR; they are kept if you ever uninstall)"
      ask_yn "Continue?" y || { say "Nothing was changed."; exit 0; }
    fi
    "$MESHD" lighthouse --help >/dev/null 2>&1 || die "$MESHD does not run"
    dl_tcp="$TCP_WANT"; [ "$dl_tcp" != off ] || dl_tcp=""
    # shellcheck disable=SC2086
    priv "$MESHD" lighthouse init --network "$NETWORK" --endpoint "$EP_SHOW" ${dl_tcp:+--tcp-port $dl_tcp} --dir "$STATE_DIR" >/dev/null || die "creating the lighthouse failed (see the message above); nothing else was changed"
    ok "created the mesh $NETWORK (keys in $STATE_DIR)"
    did "created the certificate authority and keys in $STATE_DIR"
    note "  Keep a backup of it, off this server:  $SETUP_CMD --backup FILE"
  fi
  lh_service_step "$PORT"
  lh_listen=$(unit_port "$UNIT_DIR/$LH_UNIT.service")
  [ -z "$lh_listen" ] || PORT="$lh_listen"
  # a service that is already running counts, whatever was asked for now
  if [ "$HAVE_SYSTEMD" = 1 ] && { [ "$LH_SERVICE" = yes ] || svc_active "$LH_UNIT"; }; then
    firewall_step "$PORT" udp
    tcp_ports
    for dl_t in $TCP_LISTEN; do firewall_step "$dl_t" tcp; done
    if lh_verify "$PORT"; then
      end_state running "The lighthouse is ready at $EP_SHOW." ""
      [ -z "$RESTORE_FILE" ] || END_NEXT="sudo meshd-setup --lighthouse $EP_SHOW"
    else
      end_state failed "The lighthouse is set up but does not work: see $BADM above." "$LH_NEXT"
    fi
  else
    end_state stopped "The lighthouse keys exist, but nothing is running." \
      "sudo $MESHD lighthouse run --dir $STATE_DIR --listen 0.0.0.0:$PORT"
  fi
  tcp_ports
  cloud_firewall_box "$PORT" "$TCP_ADV"
  if [ -n "$TCP_ADV" ] || [ "$TCP_CHANGED" = 1 ]; then tcp_node_note; fi
  lh_finish
}

LH_SERVICE=no
LH_NEXT=""
lh_service_step() { # port
  LH_SERVICE=no
  if [ "$HAVE_SYSTEMD" != 1 ]; then
    say "  systemd is not running here, so I cannot install a service. Start it by hand:"
    say "    sudo $MESHD lighthouse run --dir $STATE_DIR --listen 0.0.0.0:$1"
    say "  and, once a day (cron), to renew certificates:  sudo $MESHD lighthouse renew --dir $STATE_DIR"
    return 0
  fi
  case "$SERVICE" in
    yes) LH_SERVICE=yes ;;
    no) LH_SERVICE=no ;;
    *) if ask_yn "Run the lighthouse as a service (starts now and at every boot)?" y; then LH_SERVICE=yes; else LH_SERVICE=no; fi ;;
  esac
  if [ "$LH_SERVICE" != yes ]; then
    say "  not installed. Start it by hand:  sudo $MESHD lighthouse run --dir $STATE_DIR --listen 0.0.0.0:$1"
    if [ "$TCP_CHANGED" = 1 ] && svc_active "$LH_UNIT"; then
      say "  to apply the TCP change to the running service:  sudo systemctl restart $LH_UNIT"
    fi
    return 0
  fi
  ensure_packaging
  secure_files
  make_lh_unit "$tmp/lh.service"
  mark_start
  lu_dest="$UNIT_DIR/$LH_UNIT.service"
  was_active=0
  if svc_active "$LH_UNIT"; then was_active=1; fi
  merge_exec "$tmp/lh.service" "$lu_dest" run
  put_unit "$tmp/lh.service" "$lu_dest" || die "could not write $lu_dest"
  if [ "$CHANGED" = 1 ]; then
    ok "wrote $lu_dest"
    did "wrote $lu_dest"
    undo_hint "stop and remove the service: $UNINSTALL_CMD"
  else
    ok "the service file is already up to date"
  fi
  priv systemctl daemon-reload || die "systemctl daemon-reload failed"
  priv systemctl enable --now "$LH_UNIT" || say "  systemd reports that it did not start; checking why"
  # mesh.toml is read when the service starts: a TCP change needs a restart too
  if { [ "$CHANGED" = 1 ] || [ "$TCP_CHANGED" = 1 ]; } && [ "$was_active" = 1 ]; then priv systemctl restart "$LH_UNIT" || say "  systemd reports that it did not restart; checking why"; fi
  [ "$CHANGED" = 0 ] || did "enabled and started $LH_UNIT"
  install_renew_timer
}

lh_finish() {
  check_hint "$SETUP_CMD      (choose 'show status': it explains what it sees)"
  check_hint "systemctl status $LH_UNIT"
  # a restored mesh has its computers: nothing to join or to approve
  [ -z "$RESTORE_FILE" ] || return 0
  if [ "$INTERACTIVE" = 1 ]; then
    say ""
    note "The join string lets your computers find this lighthouse. It is a secret."
    if ask_yn "Show the join string now?" y; then show_join_string
    else say "  Show it later with:  sudo $MESHD lighthouse join-string --dir $STATE_DIR"; fi
  else
    say "Show the join string with:  sudo $MESHD lighthouse join-string --dir $STATE_DIR"
  fi
  say ""
  say "${C_B}Next:${C_0} on each computer run this and choose 'node':"
  say "  $CURL_CMD"
  say "then come back here, run  $SETUP_CMD  and choose 'approve a computer'."
}

# --- lighthouse: status, approve ------------------------------------------------------------
pending_lines() { priv "$MESHD" pending --dir "$STATE_DIR" 2>"$tmp/pending.err" | grep -E '^[a-z0-9-]+ +code ' || true; }
# requests the program could not show, and why
pending_left_out() { grep '^meshd: left out: ' "$tmp/pending.err" 2>/dev/null | sed 's/^/  /' || true; }

lh_status() {
  ensure_root
  head1 "Lighthouse status"
  lh_exists || { say "This machine is not a lighthouse (no keys in $STATE_DIR)."; return 0; }
  ls_ep=$(mesh_toml_value endpoint); ls_net=$(mesh_toml_value network)
  ls_port=$(unit_port "$UNIT_DIR/$LH_UNIT.service")
  [ -n "$ls_port" ] || ls_port="${ls_ep##*:}"
  valid_port "$ls_port" || ls_port=443
  say "  mesh $ls_net, address others use: $ls_ep"
  ls_bad=0
  layout_status || ls_bad=1
  tcp_ports
  if [ -z "$TCP_LISTEN" ]; then say "  TCP fallback: off"
  else say "  TCP fallback: on, port ${TCP_ADV:-$TCP_LISTEN} (for networks that block UDP)"; fi
  WEB_ON=""
  ! web_can || web_read || true
  [ -z "$WEB_ON" ] || say "  HTTPS fallback: on, through https://$WEB_ON"
  if [ "$HAVE_SYSTEMD" = 1 ]; then
    if svc_active "$LH_UNIT"; then ok "the service is running"
    else bad "the service is not running"; say "      fix: choose 'check / repair the service' in this menu, or: sudo systemctl start $LH_UNIT"; ls_bad=1; fi
    ls_ps=0; port_state "$ls_port" || ls_ps=$?
    if [ "$ls_ps" = 2 ]; then say "  ? could not check what listens on UDP $ls_port"
    elif [ "$ls_ps" = 1 ]; then bad "nothing listens on UDP $ls_port"; ls_bad=1
    elif svc_active "$LH_UNIT"; then ok "UDP port $ls_port is open on this server"
    else ls_who=$(port_owner "$ls_port"); bad "UDP port $ls_port is in use by another program${ls_who:+: $ls_who}"; ls_bad=1; fi
    for ls_t in $TCP_LISTEN; do
      ls_ts=0; tcp_state "$ls_t" || ls_ts=$?
      ls_who=$(tcp_owner "$ls_t")
      if [ "$ls_ts" = 2 ]; then say "  ? could not check what listens on TCP $ls_t"
      elif [ "$ls_ts" = 1 ]; then bad "nothing listens on TCP $ls_t"; say "      fix: choose 'check / repair the lighthouse service' in this menu"; ls_bad=1
      elif svc_active "$LH_UNIT" && { [ -z "$ls_who" ] || [ "${ls_who#meshd }" != "$ls_who" ]; }; then ok "TCP port $ls_t is open on this server"
      else bad "TCP port $ls_t is in use by another program${ls_who:+: $ls_who}"; ls_bad=1; fi
    done
    if svc_active "$RENEW_UNIT.timer"; then ok "certificates are renewed once a day ($RENEW_UNIT.timer)"
    elif [ -f "$UNIT_DIR/$LH_UNIT.service" ] && "$MESHD" lighthouse renew --help >/dev/null 2>&1; then
      bad "$RENEW_UNIT.timer is not running: certificates run out unrenewed"
      say "      fix: choose 'check / repair the lighthouse service' in this menu"; ls_bad=1
    fi
    if svc_active "$LH_UNIT"; then
      priv systemctl kill -s USR1 "$LH_UNIT" >/dev/null 2>&1 || true
      sleep "$POLL_SLEEP"
    fi
    ls_log=$(priv journalctl -u "$LH_UNIT" -n 40 --no-pager -o cat 2>/dev/null || true)
    say "  last log lines:"
    printf '%s\n' "$ls_log" | grep -v '^ ' | tail -n 4 | sed 's/^/      /'
    ls_online=$(printf '%s\n' "$ls_log" | sed -n 's/.*nodes online \([0-9]*\).*/\1/p' | tail -n 1)
    ls_drops=$(printf '%s\n' "$ls_log" | sed -n 's/.*obfuscation drops: \([0-9]*\) without a valid tag, \([0-9]*\) from another meshd wire version, \([0-9]*\) stale.*/\1 \2 \3/p' | tail -n 1)
    if [ -n "$ls_online" ]; then say "  computers online now: $ls_online"; fi
    # (from the latest report only: an older one may name nodes long awake)
    ls_rest=$(printf '%s\n' "$ls_log" | awk '/lighthouse statistics/ { r = "" } sub(/^ *resting nodes: /, "") { r = $0 } END { print r }')
    [ -z "$ls_rest" ] || say "  resting (stealth), and reachable: $ls_rest"
    if [ -n "$ls_drops" ]; then
      # shellcheck disable=SC2086
      set -- $ls_drops
      # Cumulative since the service started, and any internet scan adds to
      # the first: information, never part of the verdict.
      if [ "$1$2$3" != 000 ]; then
        say "  ignored since the service started (information, not by itself a fault):"
        [ "$1" = 0 ] || say "      $1 datagrams without a valid tag (usually internet scans; also an old join string)"
        [ "$2" = 0 ] || say "      $2 datagrams from another meshd version"
        [ "$3" = 0 ] || say "      $3 stale datagrams (a clock that is off, or an old recording)"
        say "      If one of your computers cannot connect, run the installer there: $CURL_CMD"
      fi
    fi
  fi
  if [ -n "$WEB_ON" ] && have curl; then
    if web_upgrades "$WEB_ON" "$WEB_PORT" "$WEB_PATH"; then
      ok "a test connection through https://$WEB_ON reaches meshd"
      web_report now
    else
      bad "a test connection through https://$WEB_ON does not reach meshd"
      say "      fix: run  $SETUP_CMD --web $WEB_ON"; ls_bad=1
    fi
  fi
  ls_pend=$(pending_lines)
  if [ -n "$ls_pend" ]; then
    bad "computers waiting for approval:"; printf '%s\n' "$ls_pend" | sed 's/^/        /'
    say "      fix: run  $SETUP_CMD  and choose 'approve a computer'"
  else ok "nobody is waiting for approval"; fi
  say "  issued certificates:"
  priv "$MESHD" list --dir "$STATE_DIR" 2>/dev/null | sed 's/^/      /' || true
  if [ "$ls_bad" = 0 ]; then say ""; say "${C_G}Verdict: healthy.${C_0} Reminder: the provider's firewall must allow UDP $ls_port${TCP_ADV:+ and TCP $TCP_ADV}."
  else say ""; say "${C_R}Verdict: needs attention (see ✘ above).${C_0}"; fi
}

lh_approve_run() { # [--again]; what the program says is shown and kept
  lar_rc=0
  priv "$MESHD" approve --code "$ap_code" --dir "$STATE_DIR" ${1:+"$1"} -- "$ap_name" >"$tmp/approve.out" 2>&1 || lar_rc=$?
  cat "$tmp/approve.out"
  return "$lar_rc"
}
lh_approve() {
  ensure_root
  head1 "Approve a computer"
  lh_exists || { say "This machine is not a lighthouse."; return 0; }
  ap_list=$(pending_lines)
  pending_left_out
  if [ -z "$ap_list" ]; then
    say "Nobody is waiting. On the new computer run the line below, choose 'node' and"
    say "paste the join string; it appears here within a few seconds."
    say "  $CURL_CMD"
    return 0
  fi
  MENU=""
  while IFS= read -r ap_l; do
    ap_n=${ap_l%% *}
    MENU="${MENU}${ap_n}:${ap_l}
"
  done <<EOF
$ap_list
EOF
  say "Waiting to join:"
  CHOICE=""
  ap_cnt=$(printf '%s\n' "$ap_list" | grep -c .)
  if [ "$ap_cnt" -gt 1 ]; then choose "Which one?" "${MENU%%:*}"; ap_name="$CHOICE"
  else ap_name=${ap_list%% *}; fi
  ap_line=$(printf '%s\n' "$ap_list" | grep "^$ap_name ") || die "no such request"
  ap_code=$(printf '%s\n' "$ap_line" | sed -n 's/.* code \([0-9A-Fa-f-]*\).*/\1/p')
  say ""
  say "  name:    $ap_name"
  say "  code:    ${C_B}$ap_code${C_0}"
  say "  from:    $(printf '%s\n' "$ap_line" | sed -n 's/.* from \([^ ]*\).*/\1/p')"
  say ""
  say "  The same code must stand on the new computer's screen. If it does not,"
  say "  somebody else is asking: answer no."
  if [ "$INTERACTIVE" = 1 ]; then
    ask_yn "Approve $ap_name?" n || { say "Not approved. (Discard the request with: sudo $MESHD deny -- $ap_name)"; return 0; }
  fi
  ap_rc=0
  lh_approve_run || ap_rc=$?
  # (1.0 and later: a key that was revoked is let back in only if told so)
  if [ "$ap_rc" != 0 ] && grep -q -- '--again' "$tmp/approve.out"; then
    if [ "$INTERACTIVE" != 1 ] || [ "$YES" = 1 ]; then
      die "not approved: this computer was revoked" \
        "to let it back in:  sudo $MESHD approve --code $ap_code --again --dir $STATE_DIR -- $ap_name"
    fi
    ask_yn "This computer was revoked. Let it back in?" n || { say "Not approved. (Discard the request with: sudo $MESHD deny -- $ap_name)"; return 0; }
    ap_rc=0
    lh_approve_run --again || ap_rc=$?
  fi
  [ "$ap_rc" = 0 ] || die "approving failed (see the message above)"
  ok "approved $ap_name; it finishes joining by itself within a few seconds"
}

# --- step: node -------------------------------------------------------------------------------
default_name() {
  dn=$( (hostname -s 2>/dev/null || hostname 2>/dev/null) | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9-' | sed 's/^-*//' | cut -c1-32)
  dn=${dn%-}
  [ -n "$dn" ] || dn=node
  printf '%s' "$dn"
}

# the name in a node.cert, if we can tell (it is stored as text between binary)
cert_name() {
  cn=""
  if [ -x "$MESHD" ]; then
    cn=$(priv "$MESHD" status --dir "$NODE_DIR" 2>/dev/null | sed -n 's/^node: \([a-z0-9-]*\) .*/\1/p' | head -n 1) || cn=""
  fi
  if [ -z "$cn" ]; then
    cn=$(priv cat "$NODE_DIR/node.cert" 2>/dev/null | LC_ALL=C tr -c 'a-z0-9-' '\n' | grep -E '^[a-z0-9-]{3,32}$' | head -n 1) || cn=""
  fi
  printf '%s' "$cn"
}

read_join_string() {
  JOIN_STRING=""
  if [ "$JOIN_STDIN" = 1 ]; then
    IFS= read -r JOIN_STRING || true
  elif [ -n "$JOIN_FILE" ]; then
    [ -f "$JOIN_FILE" ] || die "--join-string-file: no such file: $JOIN_FILE"
    # meshd itself refuses such a file; piping it must not get round that
    # shellcheck disable=SC2012
    case "$(ls -ldL "$JOIN_FILE" | cut -c5-10)" in
      ------) ;;
      *) die "$JOIN_FILE holds a secret, but other users can read or change it" \
           "run:  chmod 600 $JOIN_FILE   then try again" ;;
    esac
    IFS= read -r JOIN_STRING < "$JOIN_FILE" || true
  elif [ "$INTERACTIVE" = 1 ]; then
    say "Paste the join string from your lighthouse. It stays hidden while you type."
    note "  (On the lighthouse: run 'sudo meshd-setup' and choose 'show the join string'.)"
    while :; do
      ask_secret "Join string:"
      if valid_join "$REPLY"; then JOIN_STRING="$REPLY"; REPLY=""; break; fi
      say "  that does not look like a join string (it starts with meshd://)"
    done
    return 0
  else
    need_flag "--join-string-file PATH (or --join-string -)" "the join string from the lighthouse"
  fi
  JOIN_STRING=$(printf '%s' "$JOIN_STRING" | tr -d '\r[:space:]')
  valid_join "$JOIN_STRING" || { JOIN_STRING=""; die "the join string is not valid (it should start with meshd://host:port/...)"; }
}

dns_ok() { # host
  case "$1" in "["*) return 0 ;; esac  # an address: nothing to look up
  case "$1" in *[!0-9.]*) ;; *) return 0 ;; esac
  if have getent; then getent hosts "$1" >/dev/null 2>&1
  elif have dscacheutil; then dscacheutil -q host -a name "$1" 2>/dev/null | grep -q ip_address
  elif have host; then host "$1" >/dev/null 2>&1
  else return 0; fi
}

# seconds this clock is ahead (+) or behind (-) a web server's Date header
web_clock_skew() {
  wc_hdr=$(curl -q -fsSI --max-time 8 https://www.google.com 2>/dev/null | tr -d '\r' | sed -n 's/^[Dd]ate: *//p' | head -n 1) || wc_hdr=""
  [ -n "$wc_hdr" ] || return 1
  wc_then=$(date -u -d "$wc_hdr" +%s 2>/dev/null || date -j -u -f '%a, %d %b %Y %H:%M:%S GMT' "$wc_hdr" +%s 2>/dev/null) || return 1
  printf '%s' $(( $(date +%s) - wc_then ))
}

# Prints the one most likely cause of "no reply from the lighthouse".
diagnose_no_reply() { # host port
  dg_host="$1"; dg_port="$2"
  say ""
  say "${C_B}No reply yet from the lighthouse. Looking for the cause...${C_0}"
  if ! dns_ok "$dg_host"; then
    bad "this computer cannot look up '$dg_host'"
    say "      fix: check the name is right (and has an address record), or that this"
    say "      computer has internet access. Then run:  $SETUP_CMD"
    return 0
  fi
  # "not synchronised" does not mean the clock is wrong: mention it, offer to
  # turn synchronisation on, and go on looking.
  if [ "$OS" = Linux ] && have timedatectl && [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = no ]; then
    say "  note: this computer's clock is not synchronised (the lighthouse ignores a clock"
    say "  that is off by more than 2 minutes; this may or may not be the problem)."
    if [ "$INTERACTIVE" = 1 ] && ask_yn "Turn time synchronisation on (timedatectl set-ntp true)?" y; then
      if priv timedatectl set-ntp true; then ok "time synchronisation is on"; else say "  that did not work"; fi
    else
      say "      to turn it on:  sudo timedatectl set-ntp true"
    fi
  fi
  if [ "$INTERACTIVE" = 1 ] && have curl && ask_yn "Compare this computer's clock with a web server (www.google.com)? That contacts a third party." n; then
    if dg_skew=$(web_clock_skew); then
      dg_abs=${dg_skew#-}
      if [ "$dg_abs" -gt 90 ]; then
        if [ "$dg_skew" -lt 0 ]; then dg_dir="behind"; else dg_dir="ahead"; fi
        bad "this computer's clock is off by about $dg_abs seconds ($dg_dir the web server)"
        say "      The lighthouse ignores machines whose clock is off by more than 2 minutes."
        if [ "$OS" = Darwin ]; then say "      fix: sudo sntp -sS time.apple.com     then run:  $SETUP_CMD"
        else say "      fix: sudo timedatectl set-ntp true     then run:  $SETUP_CMD"; fi
        return 0
      fi
      ok "the clock is fine (off by $dg_skew s)"
    else
      say "  could not read the time from the web server; skipping the clock check"
    fi
  fi
  bad "the lighthouse is not answering on $dg_host:$dg_port"
  say "      On the lighthouse run:  sudo meshd-setup   and choose 'show status'."
  say "      (no meshd-setup there? run:  $CURL_CMD )"
  say "      Make sure the hosting provider's firewall allows inbound UDP $dg_port."
  say "      This computer runs meshd $("$MESHD" --version 2>/dev/null | awk 'NR==1{print $2}'); the lighthouse must run the same"
  say "      (check with:  meshd --version   there). I keep trying; this continues by itself."
}

join_given() { [ -n "$JOIN_FILE" ] || [ "$JOIN_STDIN" = 1 ]; }

# The mesh secret was rotated while this node was away: take the new one from a
# new join string. Key, certificate and settings stay.
do_rekey() {
  read_join_string
  rk_log="$tmp/rekey.log"
  rk_rc=0
  printf '%s\n' "$JOIN_STRING" | priv "$MESHD" rekey - --dir "$NODE_DIR" >"$rk_log" 2>&1 || rk_rc=$?
  JOIN_STRING=""
  sed 's/^/  /' "$rk_log"
  [ "$rk_rc" = 0 ] || die "the new join string was NOT taken (see above); nothing was changed" \
    "get the current join string on the lighthouse (sudo meshd lighthouse join-string), then run:  $SETUP_CMD"
  ok "the join string was accepted by the lighthouse"
  grep -q 'already has' "$rk_log" || did "installed the new mesh secret in $NODE_DIR"
}

# Runs in the background while `meshd join` waits: shows the code, prints the
# approval line, notices "no reply", and prints a heartbeat.
join_watcher() { # log name host port
  jw_code=""; jw_shown=0; jw_diag=0; jw_t=0
  while :; do
    if [ -z "$jw_code" ]; then
      jw_code=$(sed -n 's/^Verification code: *//p' "$1" 2>/dev/null | head -n 1)
      [ -z "$jw_code" ] || say "Contacting the lighthouse$WAITM (this computer's code is $jw_code)"
    fi
    # the approve line only once the lighthouse has the request: before that,
    # pasting it there cannot work
    if [ "$jw_shown" = 0 ] && grep -q 'has your request' "$1" 2>/dev/null; then
      box "${C_B}Verification code:  $jw_code${C_0}" \
          "" \
          "The lighthouse has your request. On the LIGHTHOUSE, run this one" \
          "line (compare the code first):" \
          "" \
          "    ${C_B}sudo meshd approve $2 --code $jw_code${C_0}" \
          "" \
          "or run 'sudo meshd-setup' there and choose 'approve a computer'."
      say "waiting for approval$WAITM (Ctrl-C to stop; running  $SETUP_CMD  again resumes)"
      jw_shown=1
    elif [ "$jw_shown" = 0 ] && [ "$jw_diag" = 0 ] && grep -q 'no reply from the lighthouse' "$1" 2>/dev/null; then
      jw_diag=1
      diagnose_no_reply "$3" "$4"
    fi
    sleep 1
    jw_t=$((jw_t + 1))
    if [ -n "$jw_code" ] && [ $((jw_t % 60)) -eq 0 ]; then
      say "  still waiting$WAITM ($((jw_t / 60)) min)"
    fi
  done
}

do_node() {
  head1 "2. This computer"
  case "$OS" in Linux|Darwin) ;; esac
  ensure_root
  # before asking anything: a machine without TUN cannot be a node
  check_tun
  if node_exists; then
    nd_name=$(cert_name)
    ok "this machine already joined the mesh${nd_name:+ as $nd_name}; keeping its keys"
    if [ -n "$TCP_OPT" ]; then node_tcp_set "$TCP_OPT"; ND_TCP_CHANGED=1; fi
    # a join string given here is never ignored
    if [ "$ACTION" = rekey ] || join_given; then do_rekey; fi
  else
    nd_js_host=""
    check_unit_paths "$NODE_DIR"  # before keys are created there
    if [ "$INTERACTIVE" = 1 ]; then say "Answer a few questions. Enter accepts the answer in [brackets]."; say ""; fi
    read_join_string
    nd_js_host=${JOIN_STRING#meshd://}; nd_js_host=${nd_js_host%%/*}
    if [ -z "$NAME" ]; then
      if [ "$INTERACTIVE" = 1 ]; then
        while :; do
          ask_line "Name for this computer (a-z, 0-9, -):" "$(default_name)"
          valid_name "$REPLY" && break
          say "  use 1 to 32 characters: a-z, 0-9 and -, not starting with -"
        done
        NAME="$REPLY"
      else NAME=$(default_name); fi
    fi
    valid_name "$NAME" || die "not a valid name: $NAME (1 to 32 of a-z, 0-9, -; not starting with -)"
    if [ "$INTERACTIVE" = 1 ]; then
      say ""
      say "${C_B}This is what I will do:${C_0}"
      say "  ask the lighthouse at $nd_js_host to let this computer in, as '$NAME'"
      say "  (keys go in $NODE_DIR)"
      ask_yn "Continue?" y || { JOIN_STRING=""; say "Nothing was changed."; exit 0; }
    fi
    nd_host=${nd_js_host%:*}; nd_port=${nd_js_host##*:}
    nd_log="$tmp/join.log"
    : > "$nd_log"
    join_watcher "$nd_log" "$NAME" "$nd_host" "$nd_port" &
    POLLER_PID=$!
    nd_rc=0
    printf '%s\n' "$JOIN_STRING" | priv "$MESHD" join - --name "$NAME" --dir "$NODE_DIR" >"$nd_log" 2>&1 || nd_rc=$?
    JOIN_STRING=""
    kill "$POLLER_PID" 2>/dev/null || true
    wait "$POLLER_PID" 2>/dev/null || true
    POLLER_PID=""
    if [ "$nd_rc" != 0 ]; then
      say ""
      grep -v '^Verification code:' "$nd_log" | sed 's/^/  /' >&2
      die "joining did not finish (the request may need approval, or the lighthouse did not answer). Nothing was installed except the program." "run this again to resume:  $SETUP_CMD"
    fi
    ok "$(grep '^Approved' "$nd_log" | head -n 1)"
    did "joined the mesh as $NAME (keys and certificate in $NODE_DIR)"
    [ -z "$TCP_OPT" ] || node_tcp_set "$TCP_OPT"
  fi
  [ -z "$STEALTH_OPT" ] || node_stealth_set "$STEALTH_OPT"
  [ -z "$REPAIR_OPT" ] || node_repair_set "$REPAIR_OPT"
  node_service_step
  [ "$ND_TCP_CHANGED$ND_STEALTH_CHANGED$ND_REPAIR_CHANGED" = 000 ] || [ "$ND_RESTARTED" = 1 ] || node_tcp_restart
  node_finish
}

node_service_step() {
  case "$SERVICE" in
    yes) ns_go=1 ;;
    no) ns_go=0 ;;
    *) if node_active; then ns_go=1  # it is running: nothing to ask
       elif ask_yn "Start meshd now and at every boot?" y; then ns_go=1; else ns_go=0; fi ;;
  esac
  ND_SERVICE=$ns_go
  if [ "$ns_go" = 0 ]; then
    say "  not installed. Start it by hand when you like:  sudo $MESHD up --dir $NODE_DIR"
    return 0
  fi
  if [ "$OS" = Linux ] && [ "$HAVE_SYSTEMD" != 1 ]; then
    say "  systemd is not running here, so I cannot install a service. Start it by hand:"
    say "    sudo $MESHD up --dir $NODE_DIR"
    ND_SERVICE=0
    return 0
  fi
  ensure_packaging
  secure_files
  if [ "$OS" = Darwin ]; then
    make_plist "$tmp/meshd.plist"
    mark_start
    mac_loaded || FRESH=1
    ns_dest="$UNIT_DIR/$MAC_LABEL.plist"
    merge_plist "$tmp/meshd.plist" "$ns_dest"
    put_unit "$tmp/meshd.plist" "$ns_dest" || die "could not write $ns_dest"
    if [ "$CHANGED" = 1 ]; then ok "wrote $ns_dest"; did "wrote $ns_dest"; else ok "the launchd file is already up to date"; fi
    [ "$CHANGED" = 0 ] || FRESH=1
    mac_load "$ns_dest" "$CHANGED"
    [ "$CHANGED" = 0 ] || ND_RESTARTED=1
    undo_hint "stop and remove it: $UNINSTALL_CMD"
  else
    make_node_unit "$tmp/meshd.service"
    ns_dest="$UNIT_DIR/$NODE_UNIT.service"
    ns_was=0; svc_active "$NODE_UNIT" && ns_was=1
    mark_start
    merge_exec "$tmp/meshd.service" "$ns_dest" up
    put_unit "$tmp/meshd.service" "$ns_dest" || die "could not write $ns_dest"
    if [ "$CHANGED" = 1 ]; then ok "wrote $ns_dest"; did "wrote $ns_dest"; else ok "the service file is already up to date"; fi
    priv systemctl daemon-reload || die "systemctl daemon-reload failed"
    priv systemctl enable --now "$NODE_UNIT" || say "  systemd reports that it did not start; checking why"
    if [ "$CHANGED" = 1 ] && [ "$ns_was" = 1 ]; then ND_RESTARTED=1; priv systemctl restart "$NODE_UNIT" || say "  systemd reports that it did not restart; checking why"; fi
    [ "$CHANGED" = 0 ] || did "enabled and started $NODE_UNIT"
    undo_hint "stop and remove it: $UNINSTALL_CMD"
  fi
}
ND_SERVICE=0

node_status_line() { priv "$MESHD" status --dir "$NODE_DIR" 2>/dev/null; }
lh_up() { node_status_line | grep -Eq '^lighthouse: .* up'; }
ND_IP=""
node_ip() {
  ND_IP=$(node_status_line | sed -n 's/^node: [^ ]* \([0-9.]*\)\/.*/\1/p' | head -n 1)
  [ -n "$ND_IP" ]
}
iface_has_ip() {
  if [ "$OS" = Darwin ]; then ifconfig 2>/dev/null | grep -q "inet $1 "
  else ip -o -4 addr show 2>/dev/null | grep -q "inet $1/"; fi
}

node_verify() {
  head1 "Checking that it works"
  nv_fail=0
  if [ "$OS" = Darwin ]; then ND_NEXT="sudo tail -n 40 /var/log/meshd.log"
  else ND_NEXT="sudo journalctl -u $NODE_UNIT -e"; fi
  say "  watching the service for a few seconds$WAITM"
  nv_unit="$NODE_UNIT"
  [ "$OS" != Darwin ] || nv_unit="$MAC_LABEL"
  if [ "$OS" = Darwin ]; then nv_what="launchd service"; else nv_what="service"; fi
  if stays_up "$nv_unit"; then ok "the $nv_what is running and stays up ($nv_unit)"
  else
    bad "the service is not running, or does not stay running"
    explain_failure "$nv_unit"
    ND_NEXT="${CAUSE_NEXT:-$ND_NEXT}"
    return 1
  fi
  if poll 20 lh_up; then ok "connected to the lighthouse"
  else
    bad "not connected to the lighthouse yet"
    say "      fix: run  sudo $MESHD status  and read the line 'lighthouse:'; see docs/INSTALL.md, Troubleshooting"
    explain_failure "$nv_unit"
    ND_NEXT="${CAUSE_NEXT:-$ND_NEXT}"
    nv_fail=1
  fi
  if node_ip; then
    if iface_has_ip "$ND_IP"; then ok "mesh address $ND_IP is on the network interface"
    else bad "mesh address $ND_IP is not on any interface"; nv_fail=1; fi
  else
    bad "the mesh address is not known yet"; nv_fail=1
  fi
  node_status_line | sed -n '/^peers:/,$p' | sed 's/^/      /' || true
  [ "$nv_fail" = 0 ]
}

node_finish() {
  say ""
  nf_dir=""
  [ "$NODE_DIR" = /etc/meshd ] || nf_dir=" --dir $NODE_DIR"
  check_hint "sudo $MESHD status$nf_dir"
  # a service that is already running counts, whatever was asked for now
  if [ "$ND_SERVICE" = 1 ] || node_active; then
    if node_verify; then
      nf_over=$(node_status_line | sed -n 's/^lighthouse: .* up (\([a-z]*\)).*/\1/p' | tr '[:lower:]' '[:upper:]')
      end_state running "This computer is on the mesh${ND_IP:+ at $ND_IP}${nf_over:+, over $nf_over}." ""
    else
      end_state failed "This computer joined the mesh, but meshd does not work yet: see $BADM above." "$ND_NEXT"
    fi
  else
    end_state stopped "This computer joined the mesh, but meshd is not running." "sudo $MESHD up$nf_dir"
  fi
}
ND_NEXT=""
node_active() {
  if [ "$OS" = Darwin ]; then mac_running
  else [ "$HAVE_SYSTEMD" = 1 ] && svc_active "$NODE_UNIT"; fi
}

# --- uninstall ------------------------------------------------------------------------------------
# May uninstall offer to `rm -rf` this? Only a directory that holds meshd's own
# keys, and never a system or home directory, however its path is written.
# Sets DEL_DIR to the canonical path.
canonical_dir() {
  # shellcheck disable=SC2016
  priv sh -c 'cd "$1" 2>/dev/null && pwd -P' sh "$1" 2>/dev/null
}
DEL_DIR=""
deletable_state() {
  DEL_DIR=$(canonical_dir "$1") || return 1
  case "$DEL_DIR" in /*/?*) ;; *) return 1 ;; esac
  case "$DEL_DIR" in
    /|//*|/etc|/usr|/var|/var/lib|/home|/root|/opt|/private/etc|/private/var|/private/var/lib|/usr/local) return 1 ;;
  esac
  # (root's, and the one the caller had: as root HOME is a scratch directory)
  for ds_h in "${CALLER_HOME:-}" /root /var/root; do
    ds_home=$( (cd "${ds_h:-/}" 2>/dev/null && pwd -P) || true)
    [ "$DEL_DIR" != "$ds_home" ] || return 1
  done
  state_file "$DEL_DIR/ca.pub" || state_file "$DEL_DIR/node.key" || state_file "$DEL_DIR/node.cert"
}

do_uninstall() {
  head1 "Uninstall meshd"
  ensure_root
  if [ "$INTERACTIVE" = 1 ]; then
    ask_yn "Stop meshd and remove it from this machine? (keys are kept)" n || { say "Nothing was changed."; return 0; }
  fi
  un_any=0
  un_port=$(unit_port "$UNIT_DIR/$LH_UNIT.service")
  if [ -z "$un_port" ] && lh_exists; then un_port=$(mesh_toml_value endpoint); un_port=${un_port##*:}; fi
  valid_port "$un_port" || un_port=443
  TCP_LISTEN=""
  # (read from the file: nothing is run here)
  ! lh_exists || tcp_read_file
  un_tcp="$TCP_LISTEN"
  [ "$OS" != Linux ] || web_uninstall
  if [ "$OS" = Darwin ]; then
    un_p="$UNIT_DIR/$MAC_LABEL.plist"
    if [ -f "$un_p" ] || mac_loaded; then
      priv launchctl bootout "system/$MAC_LABEL" >/dev/null 2>&1 || true
      # bootout returns before the daemon has cleaned up and gone
      poll 40 mac_unloaded || warn "meshd is still stopping; check with: sudo launchctl print system/$MAC_LABEL"
      priv rm -f "$un_p"
      ok "stopped and removed the launchd service"; un_any=1
    fi
  else
    if [ -f "$UNIT_DIR/$RENEW_UNIT.timer" ] || [ -f "$UNIT_DIR/$RENEW_UNIT.service" ]; then
      if [ "$HAVE_SYSTEMD" = 1 ]; then priv systemctl disable --now "$RENEW_UNIT.timer" >/dev/null 2>&1 || true; fi
      priv rm -f "$UNIT_DIR/$RENEW_UNIT.timer" "$UNIT_DIR/$RENEW_UNIT.service"
      ok "removed the certificate renewal timer"; un_any=1
    fi
    for un_u in "$LH_UNIT" "$NODE_UNIT"; do
      un_f="$UNIT_DIR/$un_u.service"
      if [ -f "$un_f" ]; then
        if [ "$HAVE_SYSTEMD" = 1 ]; then priv systemctl disable --now "$un_u" >/dev/null 2>&1 || true; fi
        priv rm -f "$un_f"
        ok "stopped, disabled and removed $un_u"; un_any=1
      fi
    done
    [ "$HAVE_SYSTEMD" != 1 ] || { [ "$un_any" = 0 ] || priv systemctl daemon-reload || true; }
  fi
  if [ -f "$MODULES_DIR/meshd.conf" ]; then priv rm -f "$MODULES_DIR/meshd.conf"; ok "removed $MODULES_DIR/meshd.conf"; un_any=1; fi
  case "$INSTALL_DIR" in /*) ;; *) INSTALL_DIR="$(pwd)/$INSTALL_DIR" ;; esac
  # the real files may be in a safe directory, with links in --dir
  un_dirs="$INSTALL_DIR"
  for un_s in $(safe_dirs); do
    { test_p -e "$un_s/meshd" || test_p -e "$un_s/.linkdir"; } || continue
    un_dirs="$un_dirs $un_s"
    un_l=$(cat "$un_s/.linkdir" 2>/dev/null) || un_l=""
    [ -z "$un_l" ] || ! valid_unit_path "$un_l" || [ "$un_l" = "$INSTALL_DIR" ] || un_dirs="$un_dirs $un_l"
  done
  # what a killed meshd left, which only the program can tell: a veth pair (no
  # TUN) and the .mesh names in /etc/hosts
  for un_d in $un_dirs; do
    # never run as root a file that others can replace
    if [ ! -x "$un_d/meshd" ] || ! safe_path "$un_d/meshd"; then continue; fi
    un_rc=0
    un_said=$(priv "$un_d/meshd" remove-device --dir "$NODE_DIR" 2>&1) || un_rc=$?
    case "$un_rc:$un_said" in
      0:*"removed the veth pair"*) ok "removed the veth pair that meshd had left"; un_any=1 ;;
      0:*|2:*"unrecognized subcommand"*) ;;
      *) warn "could not clean up after an earlier meshd; see:  ip link  and /etc/hosts" ;;
    esac
    break
  done
  for un_d in $un_dirs; do
    ! test_p -e "$un_d/.upgrading" || priv rm -f "$un_d/.upgrading"
    for un_bin in "$un_d/meshd" "$un_d/meshd-setup"; do
      if test_p -e "$un_bin" || test_p -L "$un_bin"; then priv rm -f "$un_bin"; ok "removed $un_bin"; un_any=1; fi
    done
  done
  for un_s in $(safe_dirs); do
    test_p -e "$un_s/.linkdir" || continue
    priv rm -f "$un_s/.linkdir"
    priv rmdir "$un_s" 2>/dev/null || true
    case "$un_s" in */meshd/bin) priv rmdir "${un_s%/bin}" 2>/dev/null || true ;; esac
  done
  for un_d in "$STATE_DIR" "$NODE_DIR"; do
    [ -d "$un_d" ] || { priv test -d "$un_d" 2>/dev/null || continue; }
    un_any=1
    say "  kept $un_d (keys and certificates)"
    if [ "$INTERACTIVE" = 1 ]; then
      if deletable_state "$un_d"; then
        note "  To delete it for good, type its path. Without the keys this machine cannot"
        note "  rejoin or approve anyone. Press Enter to keep it."
        ask_line "Type $un_d to delete it:" ""
        if [ "$REPLY" = "$un_d" ]; then priv rm -rf "$DEL_DIR"; ok "deleted $un_d"; else say "  kept $un_d"; fi
      else
        say "  (not offering to delete it: it does not look like a directory that only meshd uses)"
      fi
    fi
  done
  [ "$un_any" = 1 ] || say "Nothing to uninstall: meshd is not installed here."
  say ""
  say "If you opened a firewall port for the lighthouse, close it yourself, for example:"
  say "  sudo ufw delete allow $un_port/udp"
  for un_t in $un_tcp; do say "  sudo ufw delete allow $un_t/tcp"; done
  say "Delete the state later with:  sudo rm -rf $STATE_DIR $NODE_DIR"
}

# --- summary -------------------------------------------------------------------------------------------
print_summary() {
  [ -n "$DONE$CHECK_HINTS$UNDO_HINTS" ] || return 0
  head1 "Summary"
  if [ -n "$DONE" ]; then say "What was done:"; printf '%s' "$DONE"; else say "What was done: nothing new (everything was already in place)."; fi
  if [ -n "$CHECK_HINTS" ]; then say "How to check:"; printf '%s' "$CHECK_HINTS"; fi
  if [ -n "$UNDO_HINTS" ]; then say "How to undo:"; printf '%s' "$UNDO_HINTS"; fi
  say "  (keys and certificates are kept unless you delete $STATE_DIR / $NODE_DIR yourself)"
}

# --- the menu -----------------------------------------------------------------------------------------
main_menu() {
  mm_lh=0; mm_nd=0
  lh_exists && mm_lh=1
  node_exists && mm_nd=1
  head1 "What would you like to do?"
  layout_status || true
  [ "$mm_lh" = 1 ] && ok "this machine is already a lighthouse"
  if [ "$mm_nd" = 1 ]; then
    mm_n=$(cert_name); ok "this machine already joined as ${mm_n:-a node}"
  fi
  MENU=""; mm_def=""
  if [ "$mm_lh" = 0 ] && [ "$mm_nd" = 0 ]; then
    say ""
    if [ "$OS" = Linux ]; then
      MENU="lighthouse:The lighthouse: the always-on server with a public address that your computers meet through (do this one first)
node:A node: one of your computers joining an existing mesh
binary:Just install the program
"
      # no risky default: offer one only when the machine says which it is
      mm_addr=$(default_route_addr)
      if join_given; then mm_def=node
      elif [ -z "$mm_addr" ]; then mm_def=""
      elif is_public_v4 "$mm_addr"; then mm_def=lighthouse
      else mm_def=node; fi
    else
      MENU="node:A node: one of your computers joining an existing mesh
binary:Just install the program
"
      mm_def=node
      note "(A lighthouse needs an always-on Linux server, so it is not offered on a Mac.)"
    fi
    choose "What is this machine?" "$mm_def"
    ACTION="$CHOICE"
    return 0
  fi
  if [ "$mm_lh" = 1 ]; then
    MENU="${MENU}approve:Approve a computer that is waiting to join
status:Show the lighthouse status
joinstring:Show the join string (a secret)
repair:Check / repair the lighthouse service
"
    ! tcp_can_set || MENU="${MENU}tcp:TCP fallback, for networks that block UDP (on, port, off)
"
    ! web_can || [ "$HAVE_SYSTEMD" != 1 ] || MENU="${MENU}web:HTTPS fallback through your website, for networks that block UDP
"
    [ "$mm_nd" = 1 ] || MENU="${MENU}addnode:Also join this machine to the mesh as a node
"
    if svc_active "$LH_UNIT"; then
      if [ -n "$(pending_lines)" ]; then mm_def=approve; else mm_def=status; fi
    else mm_def=repair; fi
  fi
  if [ "$mm_nd" = 1 ]; then
    MENU="${MENU}nodestatus:Show this computer's status
noderepair:Check / repair the meshd service
rekey:Use a new join string (after the mesh secret was rotated)
"
    if [ "$mm_lh" = 0 ] && tcp_can_node; then MENU="${MENU}tcpport:Set the TCP port (tried when a network blocks UDP)
"
    fi
    if [ "$mm_lh" = 0 ] && [ "$OS" = Linux ]; then
      MENU="${MENU}addlighthouse:Also make this machine the lighthouse (only an always-on server with a public address)
"
    fi
    [ -n "$mm_def" ] || mm_def=nodestatus
  fi
  MENU="${MENU}uninstall:Uninstall meshd from this machine
quit:Quit
"
  say ""
  choose "What next?" "$mm_def"
  ACTION="$CHOICE"
}

ACTION=""
run_action() {
  case "$ACTION" in
    lighthouse) do_lighthouse ;;
    addlighthouse)
      if ask_yn "Make this computer the lighthouse of a NEW mesh? Only for an always-on public server." n; then do_lighthouse
      else say "Nothing was changed."; fi ;;
    addnode) do_node ;;
    node) do_node ;;
    binary) finish_binary_only ;;
    approve) lh_approve ;;
    status) lh_status ;;
    joinstring)
      ensure_root; head1 "The join string"; show_join_string ;;
    repair) ensure_root; do_lighthouse ;;
    tcp) tcp_menu ;;
    web) web_menu ;;
    tcpport) node_tcp_menu ;;
    nodestatus)
      ensure_root; head1 "This computer's status"
      layout_status || true
      node_status_line || say "meshd is not running (no status). Try: choose 'check / repair'."
      ND_SERVICE=0 ;;
    noderepair|rekey) ensure_root; do_node ;;
    uninstall) do_uninstall ;;
    quit|"") ;;
    *) die "internal error: unknown action $ACTION" ;;
  esac
}

finish_binary_only() {
  say ""
  say "meshd is installed. To finish setting up, run this in a terminal:"
  say "  $SETUP_CMD"
}

# After an upgrade: bring each running service's file up to the new release,
# restart it, and check that it stays up.
restart_after_upgrade() {
  [ -n "$BIN_CHANGED_FROM" ] || return 0
  if [ "$OS" = Darwin ]; then
    mac_loaded || return 0
    say "  restarting the running service to use the new version"
    ensure_root; ensure_packaging
    make_plist "$tmp/meshd.plist"
    merge_plist "$tmp/meshd.plist" "$UNIT_DIR/$MAC_LABEL.plist"
    put_unit "$tmp/meshd.plist" "$UNIT_DIR/$MAC_LABEL.plist" || die "could not write the launchd file"
    mark_start; FRESH=1
    if [ "$CHANGED" = 1 ]; then mac_load "$UNIT_DIR/$MAC_LABEL.plist" 1
    else priv launchctl kickstart -k "system/$MAC_LABEL" || warn "could not restart $MAC_LABEL"; fi
    check_restarted "$MAC_LABEL"
  elif [ "$HAVE_SYSTEMD" = 1 ]; then
    for ra_u in "$LH_UNIT" "$NODE_UNIT"; do
      svc_active "$ra_u" || continue
      say "  restarting $ra_u to use the new version"
      ensure_root; ensure_packaging
      ra_dest="$UNIT_DIR/$ra_u.service"
      if [ "$ra_u" = "$LH_UNIT" ]; then
        PORT=$(unit_port "$ra_dest"); [ -n "$PORT" ] || { PORT=$(mesh_toml_value endpoint); PORT=${PORT##*:}; }
        valid_port "$PORT" || die "cannot tell the lighthouse's port from $ra_dest"
        make_lh_unit "$tmp/ra.service"; merge_exec "$tmp/ra.service" "$ra_dest" run
      else
        make_node_unit "$tmp/ra.service"; merge_exec "$tmp/ra.service" "$ra_dest" up
      fi
      put_unit "$tmp/ra.service" "$ra_dest" || die "could not write $ra_dest"
      priv systemctl daemon-reload || die "systemctl daemon-reload failed"
      mark_start
      priv systemctl restart "$ra_u" || warn "could not restart $ra_u"
      check_restarted "$ra_u"
    done
    PORT=""
  fi
}
check_restarted() { # unit [how]
  if stays_up "$1"; then ok "$1 is running ${2:-the new version}"
  else
    bad "$1 does not stay running after the upgrade"
    explain_failure "$1"
    end_state failed "The upgrade is installed, but $1 does not stay running." \
      "${CAUSE_NEXT:-run:  $SETUP_CMD   and choose 'check / repair'}"
  fi
}

# --- backup, restore, and a lighthouse that moved -------------------------------
# Sets PROG to the installed meshd, which must have the command (0.9 has).
need_program() { # COMMAND...
  choose_bin_dir
  PROG=$(installed_program) || die "meshd is not installed here" "install it first:  $CURL_CMD"
  # it is run as root: never a file that others can replace
  safe_path "$PROG" ||
    die "$PROG can be replaced by others ($UNSAFE_AT: $UNSAFE_WHY), so it is not run as root" "install it again:  $CURL_CMD"
  "$PROG" "$@" --help >/dev/null 2>&1 ||
    die "the installed meshd cannot do this (it is older than 0.9)" "upgrade first:  $CURL_CMD -s -- --upgrade"
}
do_backup() {
  need_program lighthouse backup
  ensure_root
  lh_exists || die "this machine is not a lighthouse; there is nothing to back up"
  priv "$PROG" lighthouse backup "$BACKUP_FILE" ${PW_FILE:+--password-file "$PW_FILE"} --dir "$STATE_DIR" ||
    die "no backup was made (see the message above)"
  give_to_caller "$BACKUP_FILE"
}
# A file written as root for someone who used sudo is theirs, so that they can
# copy it off the server. It stays mode 0600, and it is encrypted.
give_to_caller() { # FILE
  gc_uid="$MY_UID"; gc_gid=$(id -g)
  [ "$MY_UID" != 0 ] || { gc_uid=${SUDO_UID:-0}; gc_gid=${SUDO_GID:-0}; }
  case "$gc_uid:$gc_gid" in 0:*|:*|*:|*[!0-9:]*) return 0 ;; esac
  priv chown -h "$gc_uid:$gc_gid" "$1" || warn "$1 stays root's; to copy it: sudo chown $gc_uid:$gc_gid $1"
}
# before anything is installed
restore_check() {
  [ "$OS" = Linux ] || die "a lighthouse needs an always-on Linux server with a public address"
  [ -r "$RESTORE_FILE" ] || [ -e "$RESTORE_FILE" ] || die "no such file: $RESTORE_FILE"
  ensure_root
  # (under root's home, which the service cannot see: it holds a CA key)
  rs_aside=/root/meshd.old; [ "$OS" != Darwin ] || rs_aside=/var/root/meshd.old
  ! lh_exists || die "this machine is a lighthouse already (keys in $STATE_DIR); a backup is restored on a server that has none. To put this one aside:  sudo sh -c 'systemctl stop $LH_UNIT; mv $STATE_DIR $rs_aside'  That copy holds the CA key: delete it when the mesh works (sudo rm -r $rs_aside)"
}
do_restore() {
  need_program lighthouse restore
  check_unit_paths "$STATE_DIR"
  # (not the menu: its first entry would make a new mesh here)
  END_NEXT="fix that, then run:  $SETUP_CMD --restore $RESTORE_FILE"
  priv "$PROG" lighthouse restore "$RESTORE_FILE" ${PW_FILE:+--password-file "$PW_FILE"} --dir "$STATE_DIR" ||
    die "nothing was restored (see the message above)"
  did "restored $STATE_DIR from $RESTORE_FILE"
  END_NEXT=""
  restore_address
  # (a service file left by a lighthouse set up here before has its port, which
  # would be carried over)
  rs_unit="$UNIT_DIR/$LH_UNIT.service"
  if [ -f "$rs_unit" ]; then
    rs_bak="$rs_unit.bak-$(date +%Y%m%d-%H%M%S)"
    priv mv "$rs_unit" "$rs_bak" || die "could not move $rs_unit aside"
    say "  A service file was there already. It is now $rs_bak; options added to it are not carried over."
  fi
  do_lighthouse
  head1 "The old lighthouse"
  say "It must stay off: two lighthouses of one mesh would give out the same addresses,"
  say "and what is revoked on one is still let in by the other."
  say "Computers that know it by name find this server once the name points here;"
  say "on each of the others run:  sudo meshd-setup --lighthouse $(mesh_toml_value endpoint)"
  if (cat "$STATE_DIR/mesh.toml" 2>/dev/null || priv cat "$STATE_DIR/mesh.toml") | grep -q '^\[web\]'; then
    say "The HTTPS fallback was set up: point your web server here too (meshd-setup --web)."
  fi
}
# is this IPv4 address one of this machine's own?
own_address() { # ADDRESS
  case "$1" in 127.*|"[::1]") return 0 ;; esac
  oa=${1#"["}; oa=${oa%"]"}
  { ip -o addr show 2>/dev/null || hostname -I 2>/dev/null; } | grep -qwiF -- "$oa"
}
# A restored mesh.toml names the old server. A name can be pointed here; an IP
# of another machine cannot, so it is replaced before anything starts.
restore_address() {
  rs_old=$(mesh_toml_value endpoint)
  rs_host="${rs_old%:*}"; rs_port="${rs_old##*:}"
  if [ -n "$ENDPOINT" ]; then
    split_hostport "$ENDPOINT" ||
      die "--endpoint: not HOST[:PORT]: $ENDPOINT (an IPv6 address goes in brackets)"
    rs_host=$HP_HOST; rs_port="${HP_PORT:-${PORT:-$rs_port}}"
    if ! valid_host "$rs_host" || ! valid_port "$rs_port"; then die "--endpoint: not HOST[:PORT]: $ENDPOINT"; fi
  else
    valid_ipv4 "$rs_host" || valid_ipv6_bracketed "$rs_host" || return 0
    ! own_address "$rs_host" || return 0
    say "The backup says this lighthouse is at $rs_host, which is not an address of this server."
    if [ "$INTERACTIVE" = 1 ]; then
      ask_endpoint_host
      rs_host="$EP_HOST"
    else
      rs_def=$(default_route_addr)
      if [ -z "$rs_def" ] || ! is_public_v4 "$rs_def"; then
        warn "no public address of this server found, so $rs_host stays. If it has changed, afterwards:  sudo meshd-setup --lighthouse ADDRESS:$rs_port"
        return 0
      fi
      rs_host="$rs_def"
      say "  taking $rs_host, this server's address (if that is wrong: sudo meshd-setup --lighthouse ADDRESS:$rs_port)"
    fi
  fi
  [ "$rs_host:$rs_port" != "$rs_old" ] || return 0
  priv "$PROG" lighthouse endpoint "$rs_host:$rs_port" --dir "$STATE_DIR" >/dev/null ||
    die "could not change the address in $STATE_DIR/mesh.toml"
  ok "new join strings give $rs_host:$rs_port (it was $rs_old)"
}
# --lighthouse HOST:PORT: on the lighthouse the address in new join strings (and
# the port it listens on), on a computer where it looks for the lighthouse.
do_move() {
  need_program lighthouse-address
  ensure_root
  dm_lh=0
  if lh_exists; then move_here; dm_lh=1; fi
  if node_exists; then move_node "$dm_lh"
  elif [ "$dm_lh" = 0 ]; then die "meshd is not set up on this machine"
  fi
}
move_here() {
  MESHD="$PROG"
  mh_old=$(mesh_toml_value endpoint)
  mh_was="${mh_old##*:}"; mh_port="${MOVE_ADDR##*:}"
  mh_unit="$UNIT_DIR/$LH_UNIT.service"
  # it listens where the old address said: then it moves too
  mh_moves=0
  if [ "$mh_port" != "$mh_was" ] && [ -f "$mh_unit" ] && [ "$(unit_port "$mh_unit")" = "$mh_was" ]; then
    mh_moves=1
    # before anything is changed. (TCP ports are a setting of their own and
    # stay as they are.)
    if port_state "$mh_port"; then
      mh_who=$(port_owner "$mh_port")
      die "UDP port $mh_port is already in use${mh_who:+ by $mh_who}; nothing was changed. Stop that program, or choose another port."
    fi
  fi
  # the new service file is made and looked at, and everything that can fail or
  # asks is done, before the first change
  if [ "$mh_moves" = 1 ]; then
    listen_port "$mh_unit" "$mh_was" "$mh_port" > "$tmp/move.service"
    [ "$(unit_port "$tmp/move.service")" = "$mh_port" ] ||
      die "cannot change the port in $mh_unit; nothing was changed" "write --listen ADDRESS:PORT on the line that starts with ExecStart=, then run this again"
    # (a port below 1024 needs the capability, which the wizard leaves out otherwise)
    tcp_ports
    # shellcheck disable=SC2086
    set_bind_cap "$tmp/move.service" "$mh_port" $TCP_LISTEN
    check_unit_dir
    if [ "$HAVE_SYSTEMD" = 1 ] && svc_active "$LH_UNIT"; then firewall_step "$mh_port" udp; fi
    mh_bak="$mh_unit.bak-$(date +%Y%m%d-%H%M%S)"
    priv cp -p "$mh_unit" "$mh_bak" || die "could not back up $mh_unit; nothing was changed"
  fi
  priv "$PROG" lighthouse endpoint "$MOVE_ADDR" --dir "$STATE_DIR" >/dev/null 2>&1 ||
    die "could not change the address in $STATE_DIR/mesh.toml"
  ok "new join strings give $MOVE_ADDR (it was $mh_old)"
  if [ "$mh_moves" = 1 ]; then
    priv cp "$tmp/move.service" "$mh_unit" || die "could not write $mh_unit"
    if [ "$HAVE_SYSTEMD" = 1 ]; then
      priv systemctl daemon-reload || die "systemctl daemon-reload failed"
      if svc_active "$LH_UNIT"; then
        mark_start
        priv systemctl restart "$LH_UNIT" || warn "could not restart $LH_UNIT"
        stays_up "$LH_UNIT" || move_back
        ok "$LH_UNIT is running on UDP port $mh_port"
      fi
    fi
    say "  Your provider's firewall must let UDP $mh_port in."
  elif [ "$HAVE_SYSTEMD" = 1 ] && [ "$(unit_port "$mh_unit")" = "$mh_port" ] && svc_active "$LH_UNIT" && ! port_state "$mh_port"; then
    # an earlier move was stopped before the restart
    priv systemctl daemon-reload || die "systemctl daemon-reload failed"
    mark_start
    priv systemctl restart "$LH_UNIT" || warn "could not restart $LH_UNIT"
    stays_up "$LH_UNIT" || die "$LH_UNIT does not stay running on UDP port $mh_port"
    ok "$LH_UNIT is running on UDP port $mh_port"
  fi
  say "  Computers that have joined keep the old address. On each, unless it is a"
  say "  name that now points here with the same port:  sudo meshd-setup --lighthouse $MOVE_ADDR"
}
# The lighthouse does not run where it was moved to: as it was before.
move_back() {
  bad "$LH_UNIT does not stay running on UDP port $mh_port"
  explain_failure "$LH_UNIT"
  priv cp "$mh_bak" "$mh_unit" || die "could not put $mh_unit back; the old one is $mh_bak"
  priv "$PROG" lighthouse endpoint "$mh_old" --dir "$STATE_DIR" >/dev/null 2>&1 ||
    warn "could not put the old address, $mh_old, back in $STATE_DIR/mesh.toml"
  priv systemctl daemon-reload || die "systemctl daemon-reload failed"
  priv systemctl reset-failed "$LH_UNIT" 2>/dev/null || true
  mark_start
  priv systemctl restart "$LH_UNIT" || warn "could not restart $LH_UNIT"
  stays_up "$LH_UNIT" ||
    die "the old service file and address are back, but $LH_UNIT does not run with them either. Run:  $SETUP_CMD   and choose 'check / repair'"
  die "the move was undone: the old service file and address are back, and the lighthouse runs as before at $mh_old"
}
move_node() { # also the lighthouse (0|1)
  mn_ok=0
  try_address || mn_ok=1
  # no answer over UDP: perhaps this network blocks it. (Not where config.toml
  # says which of the two to use.)
  if [ "$mn_ok" = 1 ] && grep -q 'no answer from the lighthouse' "$tmp/move.out" &&
    ! priv grep -Eq '^transport *= *"(udp|tcp)"' "$NODE_DIR/config.toml"; then
    say "  no answer over UDP; trying TCP"
    if try_address --transport tcp; then
      mn_ok=0
      warn "it answered over TCP only: UDP port ${MOVE_ADDR##*:} is closed on the way or is not the right one"
    fi
  fi
  if [ "$mn_ok" = 1 ]; then
    cat "$tmp/move.out" >&2
    # (a server often cannot reach its own public address)
    [ "$1" = 0 ] || { warn "this server's own membership keeps the old address"; return 0; }
    die "the address was not changed"
  fi
  if grep -q 'that is its address now' "$tmp/move.out"; then
    ok "this computer now looks for its lighthouse at $MOVE_ADDR"
    node_tcp_restart
  else
    ok "$MOVE_ADDR is its address already"
  fi
}
try_address() { # [OPTION...]
  priv "$PROG" lighthouse-address "$MOVE_ADDR" "$@" --dir "$NODE_DIR" >"$tmp/move.out" 2>&1
}

# --- main --------------------------------------------------------------------------------------------------
# May a program be run from there? (The downloaded one is, once, for its version.)
runs_from() { printf '#!/bin/sh\n' > "$1/run" && chmod 700 "$1/run" && "$1/run" 2>/dev/null; }
# root's scratch directory, into tmp: /tmp, or /var/tmp where /tmp is noexec
root_tmp() {
  tmp=$(mktemp -d /tmp/meshd-install.XXXXXX) || die "cannot make a directory in /tmp"
  ! runs_from "$tmp" || return 0
  rm -rf "$tmp"
  tmp=$(mktemp -d /var/tmp/meshd-install.XXXXXX) || die "cannot make a directory in /var/tmp"
}
main() {
  # directories and files made here are never writable by others
  umask 022
  # before anything from PATH runs
  unset CDPATH
  safe_search_path
  MY_UID=$(id -u)
  if [ "${0##*/}" = meshd-setup ] && [ -z "${MESHD_INSTALL_DIR:-}" ]; then
    INSTALL_DIR=$(cd "$(dirname "$0")" && pwd)
    # run from the safe directory: --dir is where its links are
    mn_link=$(cat "$INSTALL_DIR/.linkdir" 2>/dev/null) || mn_link=""
    [ -z "$mn_link" ] || ! valid_unit_path "$mn_link" || INSTALL_DIR="$mn_link"
  fi
  parse_args "$@"
  setup_ui
  detect_platform

  case "$ROLE" in ''|lighthouse|node|binary) ;; *) die "--role must be lighthouse, node or binary" ;; esac
  [ -z "$SERVICE" ] || valid_yesno "$SERVICE" || die "--service must be yes or no"
  [ -z "$OPEN_FW" ] || valid_yesno "$OPEN_FW" || die "--open-firewall must be yes or no"
  [ -z "$NAME" ] || valid_name "$NAME" || die "not a valid name: $NAME (1 to 32 of a-z, 0-9, -; not starting with -)"
  [ -z "$PORT" ] || valid_port "$PORT" || die "not a valid port: $PORT"
  case "$TCP_OPT" in
    ''|off) ;;
    *) valid_port "$TCP_OPT" || die "--tcp-port must be a port (1 to 65535) or off" ;;
  esac
  if [ -n "$WEB_OPT" ]; then
    [ "$WEB_OPT" = off ] || web_domain_ok "$WEB_OPT" || die "--web needs your website's domain (like example.org), or off"
    case "$ROLE" in ''|lighthouse) ;; *) die "--web is for the lighthouse; on a computer there is nothing to set" ;; esac
  fi
  case "$STEALTH_OPT" in
    '') ;;
    on|off) case "$ROLE" in ''|node) ;; *) die "--stealth is for a computer (a node)" ;; esac
      [ -z "$WEB_OPT" ] || die "--stealth is for a computer, --web for the lighthouse: give one at a time" ;;
    *) die "--stealth must be on or off" ;;
  esac
  case "$REPAIR_OPT" in
    '') ;;
    on|off|auto) case "$ROLE" in ''|node) ;; *) die "--repair is for a computer (a node)" ;; esac
      [ -z "$WEB_OPT" ] || die "--repair is for a computer, --web for the lighthouse: give one at a time" ;;
    *) die "--repair must be on, off or auto" ;;
  esac
  [ "$TCP_OPT" != off ] || [ "$ROLE" != node ] || die "--tcp-port off is for the lighthouse" "on a computer, leave it out (or set --transport udp by hand)"
  [ -z "$NETWORK" ] || valid_cidr "$NETWORK" || die "not a valid network: $NETWORK (like 10.77.0.0/24)"
  case "${BACKUP_FILE:+b}${RESTORE_FILE:+r}${MOVE_ADDR:+m}" in
    '') [ -z "$PW_FILE" ] || die "--password-file is for --backup and --restore" ;;
    b|r|m)
      if [ -n "$ROLE$UNINSTALL$UPGRADE$WEB_OPT$STEALTH_OPT$REPAIR_OPT$JOIN_FILE" ] || [ "$JOIN_STDIN" != 0 ]; then
        die "--backup, --restore and --lighthouse are used on their own"
      fi ;;
    *) die "give one of --backup, --restore and --lighthouse" ;;
  esac
  if [ -n "$MOVE_ADDR" ]; then
    if ! split_hostport "$MOVE_ADDR" || [ -z "$HP_PORT" ]; then
      die "--lighthouse takes HOST:PORT, like vps.example.com:443 or [2001:db8::1]:443"
    fi
    if ! valid_host "$HP_HOST" || ! valid_port "$HP_PORT"; then die "--lighthouse: not an address: $MOVE_ADDR"; fi
  fi
  if [ "$YES" = 1 ] && [ -z "$UNINSTALL$UPGRADE$WEB_OPT$STEALTH_OPT$REPAIR_OPT$BACKUP_FILE$RESTORE_FILE$MOVE_ADDR" ] && [ -z "$ROLE" ] && [ -z "$JOIN_FILE" ] && [ "$JOIN_STDIN" = 0 ]; then
    die "--yes needs --role lighthouse|node|binary (there is nobody to ask)"
  fi

  # as root never under $TMPDIR: its owner could swap the directory out
  if [ "$MY_UID" = 0 ]; then root_tmp
  else tmp=$(mktemp -d 2>/dev/null || mktemp -d -t meshd-install); fi
  trap on_exit EXIT
  trap 'exit 130' INT TERM
  trap 'exit 129' HUP
  # (a fresh directory of root's own serves as HOME)
  CALLER_HOME="${HOME:-}"
  [ "$MY_UID" != 0 ] || scrub_env "$tmp"

  if [ "$YES" != 1 ] && tty_usable; then
    INTERACTIVE=1
    exec 3<"$TTY_DEV"
  fi
  # stdin is the script when piped, or the join string with --join-string -.
  [ "$JOIN_STDIN" = 1 ] || exec </dev/null

  setup_fetch
  if [ -n "$UNINSTALL" ]; then
    do_uninstall
    exit 0
  fi

  if [ -n "$BACKUP_FILE" ]; then
    do_backup
    exit 0
  fi
  if [ -n "$MOVE_ADDR" ]; then
    do_move
    mn_rc=0
    [ "$END_STATE" != failed ] || mn_rc=1
    exit "$mn_rc"
  fi
  if [ -n "$RESTORE_FILE" ]; then restore_check; fi

  say "${C_B}meshd installer${C_0}"
  SETUP_STARTED=1
  step_binary "$@"
  upgrade_left
  install_helper
  link_programs
  secure_services
  if services_exist && can_be_root; then ensure_root; secure_files; fi
  restart_after_upgrade
  ! test_p -e "$BIN_DIR/.upgrading" || priv rm -f "$BIN_DIR/.upgrading"
  renew_timer_step

  if [ -n "$UPGRADE" ] && [ -z "$ROLE$WEB_OPT$STEALTH_OPT$REPAIR_OPT" ]; then
    mn_v=$("$MESHD" --version | awk 'NR==1{print $2}')
    if [ -n "$END_STATE" ]; then :
    elif [ -n "$BIN_CHANGED_FROM" ]; then say "meshd $mn_v is installed, and services that were running run it."
    else say "meshd $mn_v is installed. Nothing was replaced, so nothing was restarted."; fi
    print_summary
    mn_rc=0
    [ "$END_STATE" != failed ] || mn_rc=1
    final_box
    exit "$mn_rc"
  fi
  if [ -n "$RESTORE_FILE" ]; then
    do_restore
    print_summary
    mn_rc=0
    [ "$END_STATE" != failed ] || mn_rc=1
    final_box
    exit "$mn_rc"
  fi
  if [ -n "$WEB_OPT" ]; then
    ensure_root
    if [ "$ROLE" = lighthouse ] && ! lh_exists; then do_lighthouse; fi
    web_apply "$WEB_OPT"
    print_summary
    mn_rc=0
    [ "$END_STATE" != failed ] || mn_rc=1
    final_box
    exit "$mn_rc"
  fi

  # on a computer that is in the mesh already, the setting alone
  if [ -n "$STEALTH_OPT$REPAIR_OPT" ] && [ -z "$ROLE" ] && ! join_given; then
    ensure_root
    if [ -n "$STEALTH_OPT" ]; then so_opt="--stealth $STEALTH_OPT"; else so_opt="--repair $REPAIR_OPT"; fi
    node_exists || die "${so_opt% *} is for a computer that is in the mesh; this one is not" "add it with:  $SETUP_CMD --role node $so_opt"
    [ -z "$TCP_OPT" ] || node_tcp_set "$TCP_OPT"
    [ -z "$STEALTH_OPT" ] || node_stealth_set "$STEALTH_OPT"
    [ -z "$REPAIR_OPT" ] || node_repair_set "$REPAIR_OPT"
    if [ "$ND_STEALTH_CHANGED$ND_REPAIR_CHANGED" != 00 ] || [ -n "$TCP_OPT" ]; then node_tcp_restart; fi
    node_finish
    print_summary
    mn_rc=0
    [ "$END_STATE" != failed ] || mn_rc=1
    final_box
    exit "$mn_rc"
  fi

  if join_given; then
    case "$ROLE" in
      ''|node) ;;
      *) die "a join string is only for a node, not --role $ROLE" "leave out --join-string-file, or use --role node" ;;
    esac
    if [ -z "$ROLE" ]; then
      ensure_root
      if node_exists; then ROLE=node
      elif [ "$INTERACTIVE" != 1 ]; then
        die "a join string was given but not what to do with it" "add  --role node  to join this computer"
      fi
    fi
  fi

  if [ -z "$ROLE" ]; then
    if [ "$INTERACTIVE" != 1 ]; then
      finish_binary_only
      exit 0
    fi
    ensure_root
    main_menu
    if join_given; then
      case "$ACTION" in
        node|quit) ;;
        *) die "a join string was given, but it is only used to join as a node" "run it again and choose 'node', or leave out --join-string-file" ;;
      esac
    fi
  else
    ACTION="$ROLE"
    if [ "$ROLE" != binary ]; then ensure_root; fi
  fi
  run_action
  print_summary
  # 0 for running, set up but not running, and everything that is not a setup
  mn_rc=0
  [ "$END_STATE" != failed ] || mn_rc=1
  final_box
  exit "$mn_rc"
}

main "$@"
