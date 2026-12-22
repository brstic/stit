#!/usr/bin/env bash
# The job queue as it is installed: stit-jobs@.service on a real systemd with
# a Python worker, one process per job, as report-worker of the example policy.
# Changes the machine; run it on a throwaway one, as root.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "needs root"; exit 2; }
cd "$(dirname "$0")/.."
install -m 0755 "${SANDBOX:?path of the stit-sandbox program}" /usr/local/bin/stit-sandbox
getent passwd report-worker > /dev/null || { groupadd -g 2003 report-worker; useradd -u 2003 -g 2003 -M -s /usr/sbin/nologin report-worker; }
install -d -m 0755 /srv/reports /srv/reports/app /etc/stit/jobs
install -d -m 0700 /var/lib/stit/agent/profiles
cat > /srv/reports/app/worker.py <<'PY'
import csv, json, os, sys
job = "/srv/reports/job"
rows = list(csv.DictReader(open(f"{job}/input")))
refused = 0
for path in ("/etc/shadow", "/var/lib/stit-jobs/report-worker/in", "/srv/reports/app/worker.py"):
    try: open(path, "a") if path.endswith(".py") else os.listdir(path) if path.endswith("in") else open(path)
    except OSError: refused += 1
json.dump({"rows": len(rows), "sum": sum(int(r["amount"]) for r in rows), "uid": os.getuid(),
           "found": sorted(os.listdir(job)), "refused": refused}, sys.stdout)
open(f"{job}/left", "w").write("x")
PY
chmod 0644 /srv/reports/app/worker.py
cat > /var/lib/stit/agent/profiles/report-worker.json <<'JSON'
{"workload": "report-worker", "profile": "isolated",
 "require": ["no_new_privs", "landlock", "seccomp", "rlimits", "dedicated_user", "cpu_limit"],
 "user": {"uid": 2003, "gid": 2003},
 "fs": {"readOnly": ["/usr", "/lib", "/lib64", "/srv/reports/app"], "readWrite": ["/srv/reports/job"], "execute": ["/usr/bin/python3"]},
 "limits": {"cpuPercent": 50, "memoryBytes": 1073741824, "maxProcesses": 8, "maxOpenFiles": 256, "maxFileBytes": 536870912},
 "seccomp": {"deny": ["ptrace", "mount", "bpf", "setns", "unshare", "keyctl"]},
 "env": {"allow": [], "set": {}}}
JSON
echo 'COMMAND=/usr/bin/python3 /srv/reports/app/worker.py' > /etc/stit/jobs/report-worker.env
echo 'OPTIONS=--max-seconds=60' >> /etc/stit/jobs/report-worker.env
install -m 0644 deploy/systemd/stit-jobs@.service /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify /etc/systemd/system/stit-jobs@report-worker.service
q=/var/lib/stit-jobs/report-worker
finish() { systemctl stop stit-jobs@report-worker || true; }
trap finish EXIT
finish
# Results of an earlier run of this script.
rm -f $q/done/{march,april,may,june}.csv $q/failed/broken.csv
systemctl restart stit-jobs@report-worker
wait_for() { for _ in $(seq 100); do if [ -e "$1" ]; then return 0; fi; sleep 0.1; done; journalctl -u stit-jobs@report-worker -n 20 --no-pager; echo "BAD  no $1"; exit 1; }
wait_for $q/in
submit() { printf '%b' "$2" > "$q/in/.$1"; mv "$q/in/.$1" "$q/in/$1"; }
submit march.csv 'amount\n10\n20\n'
submit april.csv 'amount\n1\n2\n3\n'
submit broken.csv 'amount\nten\n'
wait_for $q/done/march.csv; wait_for $q/done/april.csv; wait_for $q/failed/broken.csv
expect() { [ "$(cat "$1")" = "$2" ] || { echo "BAD  $1: $(cat "$1")"; exit 1; }; echo "ok   $1"; }
expect $q/done/march.csv '{"rows": 2, "sum": 30, "uid": 2003, "found": ["input"], "refused": 3}'
expect $q/done/april.csv '{"rows": 3, "sum": 6, "uid": 2003, "found": ["input"], "refused": 3}'
group=/sys/fs/cgroup$(systemctl show -p ControlGroup --value stit-jobs@report-worker)/stit-w-report-worker
[ "$(cat "$group/cpu.max")" = "50000 100000" ] || { echo "BAD  no processor limit"; exit 1; }
awk '/^usage_usec/ && $2 > 0 {found=1} END {exit !found}' "$group/cpu.stat" || { echo "BAD  the jobs ran outside the group"; exit 1; }
echo "ok   the jobs share half a processor"
grep -q ValueError $q/log/broken.csv && echo "ok   the failed job kept its input and its error"
# An ordinary account that is given the two directories, and nothing else.
getent passwd submitter > /dev/null || useradd -M -s /usr/sbin/nologin submitter
chgrp submitter $q/in $q/done && chmod 0730 $q/in && chmod 0750 $q/done
printf 'amount\n7\n' | runuser -u submitter -- sh -c "umask 077; cat > $q/in/.june.csv && mv $q/in/.june.csv $q/in/june.csv"
wait_for $q/done/june.csv
[ "$(runuser -u submitter -- cat $q/done/june.csv)" = '{"rows": 1, "sum": 7, "uid": 2003, "found": ["input"], "refused": 3}' ] || { echo "BAD  the submitter cannot read the result"; exit 1; }
if runuser -u submitter -- cat $q/failed/broken.csv 2> /dev/null; then echo "BAD  the submitter reads other jobs"; exit 1; fi
echo "ok   a submitter puts jobs in and reads the results, nothing else"
# Another profile from the agent: the queue goes on under it.
sed -i 's/"uid": 2003, "gid": 2003/"uid": 2004, "gid": 2004/' /var/lib/stit/agent/profiles/report-worker.json
sleep 4
submit may.csv 'amount\n5\n'
wait_for $q/done/may.csv
expect $q/done/may.csv '{"rows": 1, "sum": 5, "uid": 2004, "found": ["input"], "refused": 3}'
echo "all checks passed"
