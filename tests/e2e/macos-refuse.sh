# Sourced by the macOS end-to-end scripts before they touch anything. They
# change routes, pf and addresses and use the installer's default mesh network:
# on a computer that has meshd they would cut its mesh, so they do not run there.
for f in /etc/meshd /Library/LaunchDaemons/com.meshd.plist /usr/local/bin/meshd \
  /Library/meshd/bin/meshd /opt/meshd/bin/meshd; do
  if [ -e "$f" ]; then
    echo "not run: meshd is installed on this computer ($f), and this test would cut its mesh" >&2
    exit 2
  fi
done
if pgrep -x meshd >/dev/null 2>&1; then
  echo "not run: a meshd is running on this computer, and this test would cut its mesh" >&2
  exit 2
fi
