#!/usr/bin/env bash
# The rootless container `stit policy container` writes, on a real Podman: a
# program runs in it as shop-web of the example policy and tries what the policy
# does and does not allow, with the launcher inside and, if runsc is installed
# (or RUNTIMES says so), under gVisor.
# Changes the machine; run it on a throwaway one, as root. Needs podman 4.9 or
# newer with pasta (slirp4netns for gVisor), nft, STIT and LAUNCHER, the paths of stit and stit-sandbox.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
cd "$(dirname "$0")/.."
stit=${STIT:?path of the stit program}
launcher=${LAUNCHER:?path of stit-sandbox}
runtimes=${RUNTIMES:-crun$([ ! -x /usr/local/bin/runsc ] || echo " gvisor")}
base=docker.io/library/python:3.13-slim
work=$(mktemp -d); chmod 0755 "$work"
pids=()
trap 'for p in "${pids[@]}"; do kill "$p" 2> /dev/null || true; done; nft delete table inet stit_shop_web 2> /dev/null || true' EXIT

mkdir -p /srv/shop/{uploads,tmp} /srv/billing /etc/stit-container /etc/containers/systemd/users/2001
echo secret > /srv/billing/secrets.env
getent group shop-web > /dev/null || groupadd -g 2001 shop-web
getent passwd shop-web > /dev/null || useradd -u 2001 -g 2001 -M -s /usr/sbin/nologin shop-web
# A home for the images. The account needs subordinate ids too.
install -d -o 2001 -g 2001 -m 0700 /var/lib/shop-web
usermod -d /var/lib/shop-web shop-web 2> /dev/null || [ "$(getent passwd shop-web | cut -d: -f6)" = /var/lib/shop-web ]
grep -q '^shop-web:' /etc/subuid || usermod --add-subuids 300000-365535 --add-subgids 300000-365535 shop-web
chown 2001:2001 /srv/shop/uploads /srv/shop/tmp
install -m 0755 "$launcher" /usr/local/bin/stit-sandbox
loginctl enable-linger shop-web
as() { (cd / && runuser -u shop-web -- env HOME=/var/lib/shop-web XDG_RUNTIME_DIR=/run/user/2001 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/2001/bus "$@"); }
for _ in $(seq 50); do [ -S /run/user/2001/bus ] && break; sleep 0.2; done

for a in 10.0.5.10 10.0.4.12; do ip addr add $a/32 dev lo 2> /dev/null || true; done
python3 -m http.server 8443 --directory "$work" > /dev/null 2>&1 & pids+=($!)
cat > "$work/probe.py" <<'PY'
import ctypes, os, socket, subprocess, sys
def read(p): return lambda: open(p).read()
def write(p): return lambda: open(p, "w").write("x")
def connect(h): return lambda: socket.create_connection((h, 8443), 3).close()
def bind(p):
    def f():
        s = socket.socket(); s.bind(("0.0.0.0", p)); s.close()
    return f
def run_upload():
    p = "/srv/shop/uploads/tool"
    open(p, "w").write("#!/bin/sh\nexit 0\n"); os.chmod(p, 0o700); subprocess.run([p], check=True)
def forks():
    hold, kids = os.pipe(), []
    try:
        for _ in range(100):
            pid = os.fork()
            if pid == 0: os.read(hold[0], 1); os._exit(0)
            kids.append(pid)
    finally:
        os.write(hold[1], b"x" * len(kids))
        for k in kids: os.waitpid(k, 0)
def need(ok):
    if not ok: raise AssertionError
PR_CAPBSET_READ = 23
prctl = ctypes.CDLL(None).prctl
inside = sys.argv[1] == "crun" # the launcher is there
mode = sys.argv[2]
out = open("/srv/shop/uploads/result", "w")
def say(*a): print(*a, file=out, flush=True)
if mode == "alone":
    # Nothing leads out, and the Unix socket in a shared directory is there.
    s = socket.socket(socket.AF_UNIX); p = "/srv/shop/tmp/app.sock"
    if os.path.exists(p): os.unlink(p)
    s.bind(p); say("socket")
    for host in ("10.0.5.10", "1.1.1.1"):
        try: connect(host)(); say("reached", host)
        except OSError as e: say("refused", host)
    sys.exit()
if mode == "memory":
    say("started"); held = bytearray(700 << 20); say("held 700 MiB"); sys.exit()
if mode == "flood":
    for _ in range(100_000): print("x" * 99)
    say("written"); sys.exit()
if mode == "serve":
    s = socket.create_server(("0.0.0.0", 9000)); say("listening")
    while True: c, _ = s.accept(); c.sendall(b"hello from inside\n"); c.close()
checks = [
    ("account", lambda: need(os.getuid() == 2001 and os.getgid() == 2001), True),
    ("no capabilities", lambda: need(not any(prctl(PR_CAPBSET_READ, c, 0, 0, 0) for c in range(38))), True),
    ("the host's kernel", lambda: need(os.uname().release == sys.argv[3]), inside),
    ("read own code", read("/srv/shop/code/probe.py"), True),
    ("write own code", write("/srv/shop/code/x"), False),
    ("write uploads", write("/srv/shop/uploads/x"), True),
    ("run an upload", run_upload, False),
    ("read another application", read("/srv/billing/secrets.env"), False),
    ("run a shell", lambda: subprocess.run(["/bin/sh", "-c", "true"], check=True), not inside),
    ("connect to a named destination", connect("10.0.5.10"), True),
    ("connect to an unnamed one", connect("10.0.4.12"), mode == "open"),
    ("bind the declared port", bind(9000), True),
    ("bind another port", bind(9001), not inside),
]
if inside:
    # gVisor does not count processes: there a hundred of them end with the
    # memory limit, and the application with them.
    checks.append(("a hundred processes", forks, False))
bad = 0
for name, f, want in checks:
    try: f(); got, why = True, ""
    except Exception as e: got, why = False, repr(e)
    ok = got == want; bad += not ok
    say("ok  " if ok else "BAD ", name, "allowed" if got else "refused", why)
say("done", bad)
sys.exit(bad > 0)
PY
printf 'FROM %s\nCOPY probe.py /srv/shop/code/probe.py\n' "$base" > "$work/Containerfile"
as podman build -q -t registry.example/shop "$work"
digest=$(as podman image inspect -f '{{.Digest}}' registry.example/shop)
cp -r examples/workshop/target "$work/policy"
sed -i "s#execute: \[/usr/sbin/php-fpm, /usr/bin/php\]#execute: [/usr/local/bin/python3.13]#; /name: shop-web}/,/^---/{s/imageDigest: .*/imageDigest: $digest/;s/logMiB: 100/logMiB: 2/}" "$work"/policy/*.yaml
policy() { "$stit" policy container --tenant workshop --env production "$@" shop-web "$work/policy"; }

unit() { # RUNTIME MODE
  as systemctl --user stop shop-web 2> /dev/null || true
  policy --image registry.example/shop --exec "/usr/local/bin/python3.13 -I /srv/shop/code/probe.py $1 $2 $(uname -r)" $([ "$1" = crun ] || echo --gvisor) \
    | sed 's/^Restart=.*/Restart=no/' > /etc/containers/systemd/users/2001/shop-web.container
  as systemctl --user daemon-reload
  rm -f /srv/shop/uploads/result
}
result() { cat /srv/shop/uploads/result 2> /dev/null || true; }
finish() { # waits until the container has ended
  for _ in $(seq 300); do
    case $(as systemctl --user show -P ActiveState shop-web) in inactive|failed) return;; esac; sleep 0.2
  done
  echo "still running"; exit 1
}
trouble() { result; tail -20 /var/lib/shop-web/shop-web.log 2> /dev/null | cut -c1-300 || true; as journalctl --user -u shop-web --no-pager -n 40 2> /dev/null || journalctl _UID=2001 --no-pager -n 40; exit 1; }
start() { as systemctl --user reset-failed shop-web 2> /dev/null || true; as systemctl --user start shop-web || trouble; }

policy --launcher-profile > /etc/stit-container/shop-web.json
for runtime in $runtimes; do
  echo "== $runtime, without the network rules (the comparison)"
  unit $runtime open; start; finish; result
  result | grep -qx "done 0" || trouble
  echo "== $runtime, with them"
  policy --nftables | nft -f -
  unit $runtime closed; start; finish; result
  result | grep -qx "done 0" || trouble
  echo "== $runtime, memory"
  unit $runtime memory; start || true; finish; result
  [ "$(result)" = started ] || { echo "the memory limit is not in force"; exit 1; }
  echo "== $runtime, a flooded log"
  rm -f /var/lib/shop-web/shop-web.log
  unit $runtime flood; start; finish
  size=$(stat -c %s /var/lib/shop-web/shop-web.log)
  echo "10 MB written, $size bytes kept"
  [ "$(result)" = written ] && [ "$size" -gt 0 ] && [ "$size" -le $((2 << 20)) ] || trouble
  echo "== $runtime, the published port"
  unit $runtime serve; start
  for _ in $(seq 50); do [ "$(result)" = listening ] && break; sleep 0.2; done
  python3 -c 'import socket; s = socket.create_connection(("127.0.0.1", 9000), 5); print(s.makefile().read(), end="")' | grep "hello from inside" || trouble
  as systemctl --user stop shop-web
  nft delete table inet stit_shop_web
done
echo "== a network of its own"
sed -i '/name: shop-web}/,/^---/{/TcpPorts:/d;s/^    allowJit: true/&\n    require: [no_new_privs, rlimits, landlock, seccomp, private_network]/;/id: net\./d}' "$work"/policy/*.yaml
# Such a workload has no destinations: its egress policy goes too.
python3 - "$work"/policy/*.yaml <<'PY'
import sys
for p in sys.argv[1:]:
    docs = open(p).read().split("\n---\n")
    open(p, "w").write("\n---\n".join(d for d in docs if "name: shop-web-egress}" not in d))
PY
policy --launcher-profile > /etc/stit-container/shop-web.json
for runtime in $runtimes; do
  unit $runtime alone; start; finish; result
  [ "$(result)" = "$(printf 'socket\nrefused 10.0.5.10\nrefused 1.1.1.1')" ] || trouble
done
echo "== another image under the same name"
sed -i "/name: shop-web}/,/^---/s/imageDigest: .*/imageDigest: sha256:$(printf '0%.0s' $(seq 64))/" "$work"/policy/*.yaml
unit crun open
if as timeout 60 systemctl --user start shop-web 2> /dev/null; then finish; fi
[ -z "$(result)" ] || { echo "an image that was not approved ran"; exit 1; }
echo ALL OK
