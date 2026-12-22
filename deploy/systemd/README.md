# systemd units

Units for every STIT process, hardened with systemd's sandboxing. They were
written for systemd 247 or newer (Debian 11+, Ubuntu 22.04+, RHEL 9+).

> In CI ([unit-systemd.sh](../../scripts/unit-systemd.sh)) `systemd-analyze
> verify` accepts every unit on Ubuntu 24.04 and 26.04, and the units of the
> updater and of the network helper run. The others were **not** started as
> they are here: try them on a test host before relying on them.

| Unit | Process | User | State |
|---|---|---|---|
| `stit-control.service` | `stit-control` | `stit-control` | `/var/lib/stit/control` |
| `stit-signer.service` | `stit-signer` | `stit-signer` | `/var/lib/stit/signer` |
| `stit-relay@<zone>.service` | `stit-relay` | `stit-relay` | none |
| `stit-gateway.service` | `stit-gateway` | `stit-gateway` | `/var/lib/stit/gateway` |
| `stit-broker@<domain>.service` | `stit-broker` (`orders`, `licensing`, `ledger`) | `stit-broker-<domain>` | `/var/lib/stit/broker-<domain>` |
| `stit-license-signer.service` | `stit-license-signer` | `stit-license-signer` | none (journal is in PostgreSQL) |
| `stit-connector.service` | `stit-connector` (Rust) | `stit-connector` | `/var/lib/stit/connector` |
| `stit-agent.service` | `stit-agent run` (Rust) | `root`, four capabilities | `/var/lib/stit/agent` |
| `stit-nethelper.service` | `stit-nethelper` (Rust) | `stit-nethelper`, `CAP_NET_ADMIN` and `CAP_CHOWN` | `/var/lib/stit/nethelper` |
| `stit-watcher.service` | `stit-watcher` (Rust) | `stit-watcher`, `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` and `CAP_CHOWN` | none |

Which of them share a host is a security decision, not a convenience:

- `stit-signer` and `stit-license-signer` each belong on a host of their own,
  administered separately from the control plane and the brokers. Their value
  is that a takeover of the other side does not reach their key.
- `stit-connector` and `stit-agent` run at the protected site.
- `stit-relay` and `stit-gateway` face the internet; keep them off the hosts
  that hold signing keys.

The agent's unit has no `CAP_NET_ADMIN`, so the network layer
(`"network": {"apply": true}`) needs `stit-nethelper` beside it. The helper
hears the account in `allowUid` and applies only a bundle whose signatures it
has verified, never an older one. While the agent runs as `root` with
`CAP_SYS_PTRACE` (for the inventory and the probes), this keeps mistakes and
unsigned input away from the packet filter, not somebody who has taken the
agent over. It does that too where the agent runs under an account of its own
without those capabilities, with `allowUid` set to it.

`stit-watcher` is optional. Without it the agent reports the TCP connections
that are open when it looks. With it (`"watcher": "/run/stit-watcher/socket"` in
`agent.json`) it reports every connection attempt since the last look, UDP too,
and the programs a workload started that are not in its `sandbox.execute`.
Whoever takes over this process can load kernel programs: put it on hosts where
that information is worth it.

## Units for your own applications

`stit policy unit` writes the unit that contains a workload as its Workload
document declares it (account, paths, ports, limits, allowed destinations):

```sh
stit policy unit --tenant workshop --env production \
  --exec "/usr/sbin/php-fpm --nodaemonize" shop-web policy/ \
  > /etc/systemd/system/shop-web.service
```

A workload that needs no network can say so with `private_network` in
`sandbox.require`: it then has only a loopback of its own and is reached over a
Unix socket in one of its writable directories (`--php-fpm --socket PATH` for
PHP-FPM). With no ports to restrict, the `isolated` profile then also starts under
a systemd that cannot restrict them, such as the one of Ubuntu 24.04.

`limits.logMiB` gives the application a journal of its own of that size. Its
settings are a second file; without it the unit refuses to start:

```sh
stit policy unit --tenant workshop --env production --journal shop-web policy/ \
  > /etc/systemd/journald@stit-shop-web.conf
systemctl restart systemd-journald@stit-shop-web.service   # after a change
journalctl --namespace=stit-shop-web                       # to read it
```

An application that floods its journal loses its own oldest entries, not those of
the host or of others. A collector that reads the host's journal has to be pointed
at this one as well.

`limits.diskMiB` is kept as the quota of the application's account, over all
files it owns on the file systems of its writable directories. Those need user
quotas (ext4: `mkfs.ext4 -O quota` or `tune2fs -O quota`, mounted with `usrquota`;
the `quota` package). Without them the unit refuses to start. `/tmp` is then in
memory and counts there.

Where AppArmor runs, a profile of the same workload adds a layer that another
part of the kernel keeps. It also refuses what the unit cannot: programs of the
system the policy does not name, a shell among them.

```sh
stit policy unit --tenant workshop --env production --apparmor shop-web policy/ \
  > /etc/apparmor.d/stit-shop-web
apparmor_parser -r /etc/apparmor.d/stit-shop-web
```

Then write the unit with `--with-apparmor`; it does not start while the profile
is not loaded. What an application needs beyond the policy's paths goes into
`/etc/apparmor.d/local/stit-shop-web`. Prefer the policy: the other layers do not
read that file.

For a workload with `runtime: php-fpm`, `--php-fpm` writes the PHP-FPM
configuration that goes with the unit: a master of its own with one pool, its own
socket or port, the policy's directories as `open_basedir`, no functions that
start programs, and memory and workers within the limits. Applications then share
neither a code cache nor a socket:

```sh
stit policy unit --tenant workshop --env production \
  --php-fpm --socket /srv/shop/tmp/php.sock shop-web policy/ > /etc/stit-php/shop-web.conf
```

Put the file where the workload may read it and add `--fpm-config` with its path
to `--exec`. The top of the file has the whole command; its `opcache.lockfile_path`
is needed under `stit-sandbox`, where PHP may not write to `/tmp`. PHP's own limits are a second line behind the unit; they alone do not
hold a taken-over application.

Without `--exec` the result is a drop-in for a unit you already have. The
account must exist. systemd filters destinations by address; their ports are
the business of the nftables chain that `stit-agent` applies. A systemd built
without `BPF_FRAMEWORK`, such as the one of Ubuntu 24.04, accepts port
restrictions and ignores them: there the unit of an `isolated` workload
refuses to start, and `stit-sandbox` is the way to run it.

### In a rootless container

`stit policy container` writes the same workload as a container of Podman (4.9 or
newer, with `pasta`), started by the systemd of the workload's own account. The
application then sees the files of its image and its writable directories, and
nothing else of the host. The image is the one of `imageDigest`.

```sh
loginctl enable-linger shop-web          # needs a home and entries in /etc/subuid, /etc/subgid
stit policy container --tenant workshop --env production --launcher-profile shop-web policy/ \
  > /etc/stit-container/shop-web.json
stit policy container --tenant workshop --env production \
  --image registry.example/shop --exec "/usr/sbin/php-fpm --nodaemonize" shop-web policy/ \
  > /etc/containers/systemd/users/2001/shop-web.container
systemctl --user -M shop-web@ daemon-reload
systemctl --user -M shop-web@ start shop-web
```

`stit-sandbox` runs inside and keeps the programs, ports and system calls of the
policy. Connections leave the host as those of the account, so the nftables chain
that `stit-agent` applies decides where they may go. **Without the chain the
container reaches everything**; on a host without the agent, load the output of
`--nftables`. `sandbox.readOnly` names paths of the image here.

With `--gvisor` the application talks to the kernel of
[gVisor](https://gvisor.dev) instead of the host's (`runsc` and its `gvisor-bin` in
`/usr/local/bin`, and `slirp4netns`). That protects against faults of the host's
kernel, and costs something: gVisor has no Landlock, so ports and programs are not
checked one by one, and it does not count processes, so too many of them end with
the memory limit. Without `--gvisor` those are kept.

The log is `~/shop-web.log` of the account, of at most `limits.logMiB`.
`limits.diskMiB` is refused: the account cannot check its own quota. The probes of
`stit-agent` run the launcher on the host, not in the container; they say nothing
about the container.

## Install

All paths below match the examples in `../config/`.

```sh
# 1. Binaries
install -m 0755 stit stit-control stit-signer stit-relay stit-gateway \
        stit-broker stit-license-signer /usr/local/bin/        # Go
install -m 0755 stit-connector stit-agent stit-nethelper stit-watcher stit-sandbox /usr/local/bin/   # Rust

# 2. Users (keep only the lines for this host in the file first)
install -m 0644 stit.sysusers.conf /usr/lib/sysusers.d/stit.conf
systemd-sysusers

# 3. Units
install -m 0644 stit-*.service /etc/systemd/system/
systemctl daemon-reload
```

### Files and modes

`/etc/stit` itself is `root:root 0755`; what protects a secret is the mode of
the file. The rule: **every private key is 0600 and owned by the user of the
one service that reads it; everything else is root-owned.**

```sh
install -d -m 0755 /etc/stit /etc/stit/tls /etc/stit/keys

# Configuration: readable by the service, writable by root only.
install -o root -g stit-control -m 0640 control.yaml /etc/stit/control.yaml

# Signing keys (from `stit keys generate`, directory control/). stit-control
# refuses to start if any group or other permission bit is set on them.
install -o stit-control -g stit-control -m 0600 control/*.key /etc/stit/keys/

# TLS identity (from `stit ca issue`).
install -o root         -g root         -m 0644 ca.crt control.crt /etc/stit/tls/
install -o stit-control -g stit-control -m 0600 control.key        /etc/stit/tls/

# Public trust material.
install -o root -g root -m 0644 trust.json /etc/stit/trust.json

# Secrets that are not key files: one KEY=value per line, read by systemd as
# root before it drops privileges. The service user cannot read the file.
install -o root -g root -m 0600 /dev/null /etc/stit/control.env
echo 'STIT_DATABASE_URL=postgres://stit_control:...@db.example.internal:5432/stit?sslmode=verify-full' >> /etc/stit/control.env
```

The same pattern for the others (file names as in each unit's header):

| Service | Config | Environment file (0600 root) | Private keys (0600, owned by the service user) |
|---|---|---|---|
| control | `control.yaml` | `control.env`: `STIT_DATABASE_URL`, `STIT_OUTBOX_WEBHOOK_SECRET` | `keys/{grant,lease,revocation,bundle,audit}.key`, `tls/control.key`, `tls/api.key` |
| signer | `signer.yaml` | - | `keys/cosign.key`, `tls/signer.key` |
| relay | `relay-<zone>.yaml` | - | `tls/relay.key` |
| gateway | `gateway.yaml` | `gateway.env`: `STIT_QUEUE_KEY`, webhook secrets | `tls/gateway.key`, `tls/public.key` |
| broker | `broker-<domain>.yaml` | `broker-<domain>.env`: `STIT_BROKER_DATABASE_URL`, `STIT_QUEUE_KEY`, `STIT_PROVIDER_SECRET` (ledger) | `tls/broker.key` or `tls/ledger.key`; ledger: `keys/payment.key` |
| license-signer | `license-signer.yaml` | `license-signer.env`: `STIT_LICENSE_DATABASE_URL` | `keys/entitle.key`, `tls/license-signer.key` |
| connector | `connector.json` | - | `tls/connector.key` |
| agent | `agent.json` | - | `tls/agent.key` (root) |

Two services on one host that both use a file name (for example two brokers
and `tls/broker.key`) need different names in their configuration files.

State directories (`/var/lib/stit/<service>`, mode 0700) are created and
owned by systemd through `StateDirectory=`; do not create them by hand.

### Work that comes in single jobs

`stit-jobs@<workload>` runs a program once per file instead of all the time: a
report, a conversion, an import. Every job is a new process in the workload's
profile and leaves nothing for the next one (contracts §7.1.1). The host agent
writes the profile from the signed policy; the command is the host's:

```sh
install -d /etc/stit/jobs
echo 'COMMAND=/usr/bin/python3 /srv/reports/app/worker.py' > /etc/stit/jobs/report-worker.env
systemctl enable --now stit-jobs@report-worker
q=/var/lib/stit-jobs/report-worker
cp march.csv $q/in/.march.csv && mv $q/in/.march.csv $q/in/march.csv
cat $q/done/march.csv
```

The queue's directories are closed to everyone but root. A group that submits jobs
and reads the results gets `in` and `done`; results take over the group of `done`:

```sh
chgrp reports $q/in $q/done && chmod 0730 $q/in && chmod 0750 $q/done
```
 [jobs-systemd.sh](../../scripts/jobs-systemd.sh) tries the
unit with a Python worker.

### Jobs in their own virtual machine

Only for workloads with the `ephemeral` profile. The host needs KVM,
`mkfs.ext4`, Firecracker, an uncompressed guest kernel with Landlock, seccomp,
ext4 and vsock built in, and the static launcher from the release:

```sh
install -D -m 0755 firecracker           /usr/local/bin/firecracker
install -D -m 0644 vmlinux               /usr/lib/stit/vmlinux
install -D -m 0755 stit-sandbox-static   /usr/lib/stit/stit-sandbox
install -D -m 0644 ../config/microvm.json /etc/stit/microvm.json
install -D -m 0644 stit-agent.service.d/microvm.conf /etc/systemd/system/stit-agent.service.d/microvm.conf
stit-sandbox check --profile job.json    # boots a machine and asks it
```

### Database

The `migrate` subcommand (`stit-control`, `stit-broker`,
`stit-license-signer`) must connect as the owner of the schema; it creates
the tables and the `stit_app` role. The running service should not: give it a
login role that is a member of `stit_app` and nothing more.

```sh
# once, and after every upgrade, as the schema owner:
sudo -u stit-control env STIT_DATABASE_URL='postgres://stit_owner:...@db/stit' \
    /usr/local/bin/stit-control --config /etc/stit/control.yaml migrate
# then, in psql as an administrator:
#   CREATE ROLE stit_control LOGIN PASSWORD '...';
#   GRANT stit_app TO stit_control;
```

Keep `store.migrate: false` in the configuration when the service role does
not own the schema. The brokers and the licence signer are migrated the same
way, each with its own variable:

```sh
sudo -u stit-broker env STIT_BROKER_DATABASE_URL='postgres://stit_owner:...@db/stit_orders' \
    /usr/local/bin/stit-broker --config /etc/stit/broker-orders.yaml migrate
sudo -u stit-license-signer env STIT_LICENSE_DATABASE_URL='postgres://stit_owner:...@db/stit_license_journal' \
    /usr/local/bin/stit-license-signer --config /etc/stit/license-signer.yaml migrate
```

Run the migrations of different databases of one PostgreSQL cluster one
after the other, not at the same moment: each creates the cluster-wide role
`stit_app` if it is missing, and the migration lock is per database.

### Start

```sh
systemctl enable --now stit-control
systemctl enable --now stit-signer                # on the signer host
systemctl enable --now stit-relay@zone-a          # /etc/stit/relay-zone-a.yaml
systemctl enable --now stit-gateway
systemctl enable --now stit-broker@orders         # /etc/stit/broker-orders.yaml
systemctl enable --now stit-connector             # at the protected site
systemctl enable --now stit-agent

journalctl -u stit-control -o cat | jq .          # logs are JSON lines
stit-control --probe http://127.0.0.1:8081/readyz # if health.listen is set (exit 0 = ready)
```

Every Go unit runs `<binary> --check` before starting, so a configuration
error shows up as a failed `ExecStartPre` with the reason in the journal.

### Priority of the control channel

Revocations travel over the control channel. When the line of a host is full of
flows, uploads or a backup, they wait in the same queue. On the hosts of the
control plane and of the connectors:

```sh
install -D -m 755 deploy/host/control-priority.sh /usr/local/libexec/stit/control-priority.sh
install -m 644 deploy/systemd/stit-control-priority@.service /etc/systemd/system/
printf 'MBIT=900\nPORT=9443\n' > /etc/stit/control-priority-eth0.env
systemctl enable --now stit-control-priority@eth0
```

A tenth of the line is then the control channel's whenever it needs it, and up to
a quarter when the line is free. `MBIT` must be a little below what the line
really carries, otherwise the queue forms in a router further on and nothing is
gained. The rule orders what leaves this host; the other direction is ordered on
the other end. It replaces the interface's root queueing discipline, so do not use
it where you shape traffic yourself.

[control-priority.sh](../../scripts/control-priority.sh) measures it on a line of
20 Mbit/s filled by eight transfers: a short exchange takes 890 ms (median)
without the rule and 0.1 ms with it, while the line stays at 17-18 Mbit/s.

### Certificate rotation

Certificates live at most 30 days. Write the new `.crt` and `.key` in place
(same owner and mode). The Go services notice within 30 seconds;
`stit-relay@`, `stit-connector` and `stit-agent` need
`systemctl restart <unit>`. A timer that issues and installs certificates is
installation specific and not part of this directory.

## What the hardening does

All units except `stit-agent` share one block:

- `User=` a dedicated system user, `CapabilityBoundingSet=` empty,
  `NoNewPrivileges=yes`, `PrivateUsers=yes` - nothing to escalate with.
  `stit-gateway` alone keeps `CAP_NET_BIND_SERVICE` (port 443) and therefore
  no private user namespace.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
  `PrivateDevices=yes` - the file system is read-only except the unit's
  `StateDirectory`.
- `ProtectKernelTunables/Modules/Logs`, `ProtectControlGroups`,
  `ProtectClock`, `ProtectHostname`, `ProtectProc=invisible`,
  `ProcSubset=pid` - no view of or handle on the rest of the host.
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` (+ `AF_NETLINK` for the
  Rust connector's resolver), `RestrictNamespaces`, `RestrictRealtime`,
  `RestrictSUIDSGID`, `LockPersonality`, `MemoryDenyWriteExecute`.
- `SystemCallFilter=@system-service` minus `@privileged`, native architecture
  only; a filtered call fails with `EPERM` instead of killing the process.
- `UMask=0077`, `LimitNOFILE=` sized for the role, `Restart=on-failure` with a
  start limit so a broken configuration does not spin.

`stit-agent.service` is deliberately looser; the reasons are in the unit
file. In short: it runs as root with four capabilities (switching to a
workload's uid for a probe, and seeing which process holds which socket),
and it uses none of the file system, device, network or system call
sandboxing, because its probes are evidence about the *workload's* sandbox:
any restriction systemd added to the agent would be inherited by the probe
and make it pass for the wrong reason. `systemd-analyze security` will rate
it "exposed"; that is expected.

Check the result on the target host:

```sh
systemd-analyze verify /etc/systemd/system/stit-*.service
systemd-analyze security stit-control.service     # expect a low exposure score
```

Tighten per installation where the addresses are known, for example for the
signer, which only ever talks to the control plane:

```ini
# /etc/systemd/system/stit-signer.service.d/network.conf
[Service]
IPAddressDeny=any
IPAddressAllow=10.0.1.10        # the control plane
IPAddressAllow=localhost
```
