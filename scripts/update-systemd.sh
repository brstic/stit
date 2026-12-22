#!/usr/bin/env bash
# The update channel on a real systemd: signed by two people, installed by
# the shipped unit, a service restarted, a broken release taken back and an
# old one refused. Changes the machine; run it on a throwaway one, as root.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
cd "$(dirname "$0")/.."
stit=${STIT:?path of the stit program}
case $(uname -m) in aarch64) arch=arm64 ;; *) arch=amd64 ;; esac
work=$(mktemp -d)
install -D -m 0755 "$stit" /usr/local/bin/stit
mkdir -p /etc/stit /srv/stit-updates "$work/a" "$work/b"
"$stit" release key --dir "$work/a" > "$work/a.json"
"$stit" release key --dir "$work/b" > "$work/b.json"
jq -s '{source: "/srv/stit-updates", keys: (.[0] + .[1]), threshold: 2, floor: "0.1.0", installDir: "/usr/local/bin",
  stateDir: "/var/lib/stit/update", files: ["stit-demo-daemon"], units: ["stit-demo-daemon.service"], healthSeconds: 3}' \
  "$work/a.json" "$work/b.json" > /etc/stit/update.json
chmod 0644 /etc/stit/update.json
cat > /etc/systemd/system/stit-demo-daemon.service <<'UNIT'
[Service]
ExecStart=/usr/local/bin/stit-demo-daemon
UNIT
cp deploy/systemd/stit-update.service /etc/systemd/system/
systemctl daemon-reload

release() { # version floor sequence body
  local dir="$work/$3"
  mkdir -p "$dir"
  printf '#!/bin/sh\n# %s\n%s\n' "$1" "$4" > "$dir/stit-demo-daemon"
  "$stit" release manifest --platform "linux-$arch" --version "$1" --floor "$2" --sequence "$3" -o "$dir/manifest.json" "$dir/stit-demo-daemon"
  "$stit" release sign --dir "$work/a" "$dir/manifest.json" > /dev/null
  "$stit" release sign --dir "$work/b" "$dir/manifest.json" > /dev/null
  cp "$dir"/* /srv/stit-updates/
}
expect() { # version, and whether the update succeeds
  local ok=yes
  systemctl start stit-update.service || ok=no
  [ "$ok" = "$2" ] || { journalctl -u stit-update --no-pager | tail -20; echo "update: $ok, expected $2"; exit 1; }
  grep -q "^# $1$" /usr/local/bin/stit-demo-daemon || { echo "not $1"; exit 1; }
  systemctl is-active --quiet stit-demo-daemon || { echo "the service is down"; exit 1; }
}
release 0.2.0 0.1.0 1 'exec sleep 1000'; expect 0.2.0 yes
release 0.3.0 0.1.0 2 'exit 1';          expect 0.2.0 no
release 0.4.0 0.4.0 3 'exec sleep 1000'; expect 0.4.0 yes
cp "$work/1"/* /srv/stit-updates/;       expect 0.4.0 no
echo "installed, taken back, replaced, and an old release refused"
