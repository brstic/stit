#!/usr/bin/env bash
# The unit `stit policy unit` writes, on a real systemd: a program runs in it
# as shop-web of the example policy and tries what the policy does and does
# not allow. Also has systemd check the shipped units.
# Changes the machine; run it on a throwaway one, as root.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
cd "$(dirname "$0")/.."
stit=${STIT:?path of the stit program}
work=$(mktemp -d)
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2> /dev/null || true; done' EXIT

mkdir -p /srv/shop/{code,uploads,tmp} /srv/billing /etc/stit /run/stit
echo secret > /srv/billing/secrets.env
echo secret > /etc/stit/check.key
chmod 0644 /srv/billing/secrets.env /etc/stit/check.key
groupadd -g 2001 shop-web && useradd -u 2001 -g 2001 -M -s /usr/sbin/nologin shop-web
chown 2001:2001 /srv/shop/uploads /srv/shop/tmp
# The stand-in program is Python: the policy names it instead of PHP.
cp -r examples/workshop/target "$work/policy"
sed -i 's#execute: \[/usr/sbin/php-fpm, /usr/bin/php\]#execute: [/usr/bin/python3]#' "$work"/policy/*.yaml
# The destinations of the policy, and one address it does not name.
for a in 10.0.5.10 10.0.5.11 10.0.4.12; do ip addr add $a/32 dev lo; done
python3 -m http.server 8443 --directory "$work" > /dev/null 2>&1 & pids+=($!)
cat > /srv/shop/code/probe.py <<'PY'
import os, socket, subprocess, sys
def read(p): return lambda: open(p).read()
def write(p): return lambda: open(p, "w").write("x")
def connect(a): return lambda: socket.create_connection((a, 8443), 3).close()
def bind(p):
    def f():
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", p)); s.close()
    return f
def run_upload():
    p = "/srv/shop/uploads/tool"
    open(p, "w").write("#!/bin/sh\nexit 0\n"); os.chmod(p, 0o700); subprocess.run([p], check=True)
def forks():
    kids = []
    try:
        for _ in range(100):
            pid = os.fork()
            if pid == 0: os.read(hold[0], 1); os._exit(0)
            kids.append(pid)
    finally:
        os.write(hold[1], b"x" * len(kids))
        for k in kids: os.waitpid(k, 0)
hold = os.pipe()
status = dict(l.split(":\t", 1) for l in open("/proc/self/status").read().splitlines() if ":\t" in l)
checks = [
    ("account", lambda: None if os.getuid() == 2001 and os.getgid() == 2001 else 1 / 0, True),
    ("no new privileges", lambda: None if status["NoNewPrivs"] == "1" else 1 / 0, True),
    ("no capabilities", lambda: None if int(status["CapBnd"], 16) == 0 else 1 / 0, True),
    ("read own code", read("/srv/shop/code/probe.py"), True),
    ("write own code", write("/srv/shop/code/x"), False),
    ("write uploads", write("/srv/shop/uploads/x"), True),
    ("run an upload", run_upload, False),
    ("read another application", read("/srv/billing/secrets.env"), False),
    ("read STIT's files", read("/etc/stit/check.key"), False),
    ("connect to a named destination", connect("10.0.5.10"), True),
    ("connect to an unnamed one", connect("10.0.4.12"), False),
    ("bind the declared port", bind(9000), True),
    ("bind another port", bind(9001), sys.argv[1] == "ports-not-restricted"),
    ("a hundred processes", forks, False),
]
bad = 0
for name, f, want in checks:
    try: f(); got, why = True, ""
    except Exception as e: got, why = False, repr(e)
    ok = got == want; bad += not ok
    print("ok  " if ok else "BAD ", name, "allowed" if got else "refused", why, flush=True)
sys.exit(bad > 0)
PY
ports=ports-restricted
systemctl --version | grep -q +BPF_FRAMEWORK || ports=ports-not-restricted
unit() {
  "$stit" policy unit --tenant workshop --env production --exec "/usr/bin/python3 /srv/shop/code/probe.py $ports" shop-web "$work/policy" \
    > /etc/systemd/system/shop-web.service
  printf '[Service]\nType=oneshot\n' >> /etc/systemd/system/shop-web.service
  systemctl daemon-reload
}
unit
if [ $ports = ports-not-restricted ]; then
  # The isolated profile must not start here; the compatible one may.
  if systemctl start shop-web.service 2> /dev/null; then echo "isolated, but ports are open"; exit 1; fi
  journalctl -u shop-web --no-pager -o cat | grep "cannot restrict ports"
  systemctl reset-failed shop-web.service
  sed -i '/name: shop-web}/,/^---/s/profile: isolated/profile: compatible/' "$work"/policy/*.yaml
  unit
fi
systemd-analyze verify /etc/systemd/system/shop-web.service
ok=yes; systemctl start shop-web.service || ok=no
journalctl -u shop-web --no-pager -o cat
[ $ok = yes ] || exit 1
for want in MemoryMax=536870912 MemorySwapMax=0 TasksMax=64 CPUQuotaPerSecUSec=2s; do
  systemctl show shop-web -p "${want%%=*}" | grep -qx "$want" || { echo "not in force: $want"; systemctl show shop-web -p "${want%%=*}"; exit 1; }
done

echo "== the shipped units"
for b in $(grep -ho '/usr/local/bin/stit[a-z-]*' deploy/systemd/*.service | sort -u); do [ -e "$b" ] || install -m 0755 /bin/true "$b"; done
install -m 0644 deploy/systemd/stit.sysusers.conf /usr/lib/sysusers.d/stit.conf
systemd-sysusers
cp deploy/systemd/stit-*.service deploy/systemd/stit-*.timer /etc/systemd/system/
systemctl daemon-reload
for u in deploy/systemd/stit-*.service deploy/systemd/stit-*.timer; do
  n=$(basename "$u"); systemd-analyze verify "/etc/systemd/system/${n/@./@check.}" 2>&1 | tee "$work/verify"
  if grep -q "stit-" "$work/verify"; then echo "systemd has a complaint about $n"; exit 1; fi
done
echo "the generated unit contains the program, and the shipped units verify"
