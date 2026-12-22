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
  journalctl --namespace=stit-shop-web -u shop-web --no-pager -o cat | grep "cannot restrict ports"
  systemctl reset-failed shop-web.service
  sed -i '/name: shop-web}/,/^---/s/profile: isolated/profile: compatible/' "$work"/policy/*.yaml
  unit
fi
# Without the settings of its journal the log limit would be a wish.
if systemctl start shop-web.service 2> /dev/null; then echo "started without a log limit"; exit 1; fi
sleep 1; journalctl --namespace=stit-shop-web -u shop-web --no-pager -o cat | grep "has no limit"
systemctl reset-failed shop-web.service
journal() {
  "$stit" policy unit --tenant workshop --env production --journal shop-web "$work/policy" > /etc/systemd/journald@stit-shop-web.conf
  systemctl restart systemd-journald@stit-shop-web.service
}
journal
systemd-analyze verify /etc/systemd/system/shop-web.service
ok=yes; systemctl start shop-web.service || ok=no
journalctl --namespace=stit-shop-web -u shop-web --no-pager -o cat
[ $ok = yes ] || exit 1
for want in MemoryMax=536870912 MemorySwapMax=0 TasksMax=64 CPUQuotaPerSecUSec=2s; do
  systemctl show shop-web -p "${want%%=*}" | grep -qx "$want" || { echo "not in force: $want"; systemctl show shop-web -p "${want%%=*}"; exit 1; }
done

echo "== the AppArmor profile"
"$stit" policy unit --tenant workshop --env production --apparmor shop-web "$work/policy" > /etc/apparmor.d/stit-shop-web
apparmor_parser -r /etc/apparmor.d/stit-shop-web
# With everything else in force as well.
sed -i 's/^NoNewPrivileges=yes$/&\nAppArmorProfile=stit-shop-web/' /etc/systemd/system/shop-web.service
diff <("$stit" policy unit --tenant workshop --env production --with-apparmor shop-web "$work/policy" | grep AppArmor) <(grep AppArmor /etc/systemd/system/shop-web.service)
systemctl daemon-reload
since=$(date '+%F %T'); sleep 1
ok=yes; systemctl start shop-web.service || ok=no
journalctl --namespace=stit-shop-web -u shop-web --since "$since" --no-pager -o cat
[ $ok = yes ] || { journalctl -k --since "$since" --no-pager | grep -i apparmor | tail -20; exit 1; }
# And alone: the same program with nothing but the account, without the
# profile and with it. Everything it tries is allowed by file permissions.
chown -R 2001:2001 /srv/shop/code
cat > /srv/shop/code/alone.py <<'PY'
import os, socket, subprocess, sys
def upload():
    p = "/srv/shop/uploads/tool"
    open(p, "w").write("#!/bin/sh\nexit 0\n"); os.chmod(p, 0o700); subprocess.run([p], check=True)
tries = {
    "write uploads": lambda: open("/srv/shop/uploads/y", "w").write("x"),
    "read own code": lambda: open("/srv/shop/code/alone.py").read(),
    "connect": lambda: socket.create_connection(("10.0.5.10", 8443), 3).close(),
    "write own code": lambda: open("/srv/shop/code/x", "w").write("x"),
    "read another application": lambda: open("/srv/billing/secrets.env").read(),
    "run an upload": upload,
    "run a shell": lambda: subprocess.run(["/bin/sh", "-c", "true"], check=True),
    "netlink": lambda: socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0).close(),
}
out = []
for name, f in tries.items():
    try: f(); out.append(name + ": yes")
    except OSError: out.append(name + ": no")
print("profile", open("/proc/self/attr/current").read().split(" ")[0].strip() if sys.argv[1] == "without" else "in force")
print("\n".join(out))
PY
alone() { systemd-run --quiet --wait --pipe --uid=2001 --gid=2001 "$@"; }
alone /usr/bin/python3 -I -S /srv/shop/code/alone.py without | tee "$work/without"
alone -p AppArmorProfile=stit-shop-web /usr/bin/python3 -I -S /srv/shop/code/alone.py with | tee "$work/with"
[ "$(grep -c ': yes' "$work/without")" = 8 ] || { echo "the comparison proves nothing"; exit 1; }
[ "$(grep ': yes' "$work/with")" = "$(printf 'write uploads: yes\nread own code: yes\nconnect: yes')" ] || exit 1
[ "$(grep -c ': no' "$work/with")" = 5 ] || exit 1

echo "== a private network"
# Without ports to restrict, the isolated profile runs on every systemd.
mkdir "$work/alone"
cat > "$work/alone/worker.yaml" <<'YAML'
apiVersion: stit/v1
kind: Workload
metadata: {tenant: workshop, environment: production, name: shop-web}
spec:
  owner: shop-team
  site: belgrade-dc
  runtime: native
  profile: isolated
  imageDigest: sha256:aa11bb22cc33dd44ee55ff660718293a4b5c6d7e8f90a1b2c3d4e5f60718293a
  sandbox:
    require: [no_new_privs, rlimits, landlock, seccomp, private_network]
    user: {uid: 2001, gid: 2001}
    readOnly: [/usr, /lib, /lib64, /bin, /etc/ld.so.cache, /srv/shop/code]
    readWrite: [/srv/shop/uploads]
    execute: [/usr/bin/python3]
    limits: {memoryMiB: 256, maxProcesses: 16}
YAML
cat > /srv/shop/code/alone_net.py <<'PY'
import os, socket
names = [l.split(":")[0].strip() for l in open("/proc/self/net/dev") if ":" in l]
assert names == ["lo"], names
for a in ("127.0.0.1", "10.0.5.10"):
    try: socket.create_connection((a, 8443), 2); raise SystemExit("reached " + a)
    except OSError as e: print(a, "refused", e)
try: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("10.0.5.10", 53)); raise SystemExit("UDP leaves")
except OSError as e: print("UDP refused", e)
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.bind("/srv/shop/uploads/in.sock"); os.chmod("/srv/shop/uploads/in.sock", 0o666); s.listen()
c, _ = s.accept(); c.sendall(b"served over " + c.recv(64))
PY
curl -s -o /dev/null --max-time 3 http://10.0.5.10:8443/ || { echo "the comparison proves nothing"; exit 1; }
"$stit" policy unit --tenant workshop --env production --exec "/usr/bin/python3 /srv/shop/code/alone_net.py" shop-web "$work/alone" > /etc/systemd/system/shop-alone.service
systemctl daemon-reload
systemctl start shop-alone.service
for _ in $(seq 50); do [ -S /srv/shop/uploads/in.sock ] && break; sleep 0.1; done
answer=$(python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("/srv/shop/uploads/in.sock"); s.sendall(b"a Unix socket"); print(s.recv(64).decode())') || true
journalctl -u shop-alone --no-pager -o cat | tail -8
[ "$answer" = "served over a Unix socket" ] || { echo "no answer over the socket: $answer"; exit 1; }
rm -f /srv/shop/uploads/in.sock

echo "== the log limit"
cp "$work"/policy/10-workloads.yaml "$work/workloads"
sed -i '/name: shop-web}/,/^---/s/logMiB: 100}/logMiB: 16}/' "$work"/policy/*.yaml
journal
cat > /srv/shop/code/chatter.py <<'PY'
import os
for _ in range(3000): os.write(2, os.urandom(15000).hex().encode() + b"\n")
os.write(2, b"the last line\n")
PY
"$stit" policy unit --tenant workshop --env production --exec "/usr/bin/python3 /srv/shop/code/chatter.py" shop-web "$work/policy" > /etc/systemd/system/shop-log.service
printf '[Service]\nType=oneshot\n' >> /etc/systemd/system/shop-log.service
# The rate limit stands down for this one: the size has to hold by itself.
sed -i 's/^LogRateLimitBurst=.*/LogRateLimitBurst=0/' /etc/systemd/system/shop-log.service
systemctl daemon-reload
host() { du -sm "/var/log/journal/$(cat /etc/machine-id)" | cut -f1; }
before=$(host)
systemctl start shop-log.service
journalctl --namespace=stit-shop-web --sync
own=$(du -sm "/var/log/journal/$(cat /etc/machine-id).stit-shop-web" | cut -f1)
echo "90 MB written; its journal has $own MiB, that of the host grew by $(($(host) - before)) MiB"
[ "$own" -ge 4 ] && [ "$own" -le 17 ] && [ $(($(host) - before)) -le 8 ] || exit 1
journalctl --namespace=stit-shop-web -u shop-log --no-pager -o cat | grep -qx "the last line"
cp "$work/workloads" "$work"/policy/10-workloads.yaml
journal

echo "== the disk limit"
sed -i '/name: shop-web}/,/^---/s/logMiB: 100}/logMiB: 100, diskMiB: 20}/' "$work"/policy/*.yaml
cat > /srv/shop/code/fill.py <<'PY'
import errno
def fill(d):
    n = 0
    try:
        with open(d + "/fill", "wb", buffering=0) as f:
            for _ in range(40): f.write(b"x" * (1 << 20)); n += 1
    except OSError as e: return n, errno.errorcode[e.errno]
    return n, None
a, why = fill("/srv/shop/uploads")
print("uploads:", a, "MiB,", why)
b, _ = fill("/srv/shop/tmp")
print("tmp, on the same file system:", b, "MiB more")
assert 18 <= a <= 20 and why == "EDQUOT" and b <= 1
PY
"$stit" policy unit --tenant workshop --env production --exec "/usr/bin/python3 /srv/shop/code/fill.py" shop-web "$work/policy" > /etc/systemd/system/shop-disk.service
printf '[Service]\nType=oneshot\n' >> /etc/systemd/system/shop-disk.service
systemctl daemon-reload
command -v setquota > /dev/null || apt-get install -y -q quota > /dev/null
modprobe quota_v2 2> /dev/null || apt-get install -y -q "linux-modules-extra-$(uname -r)" > /dev/null
# The root file system has no quotas: the limit would be a wish.
if systemctl start shop-disk.service 2> /dev/null; then echo "started without a quota"; exit 1; fi
journalctl --namespace=stit-shop-web -u shop-disk --no-pager -o cat | grep "would not be in force"
truncate -s 200M "$work/disk.img"
mkfs.ext4 -q -O quota "$work/disk.img"
mkdir "$work/disk"
mount -o loop,usrquota "$work/disk.img" "$work/disk"
mkdir "$work/disk/uploads" "$work/disk/tmp"
chown 2001:2001 "$work/disk/uploads" "$work/disk/tmp"
cp -a /srv/shop/code "$work/disk/code"
umount "$work/disk"
mount -o loop,usrquota "$work/disk.img" /srv/shop
systemctl reset-failed shop-disk.service
ok=yes; systemctl start shop-disk.service || ok=no
journalctl --namespace=stit-shop-web -u shop-disk --no-pager -o cat | tail -12
[ $ok = yes ] || exit 1
umount /srv/shop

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
