# Deploying STIT

| Directory | What it is |
|---|---|
| `config/` | A commented example configuration for every binary, and the table of environment variables. Start here. |
| `systemd/` | Hardened units for hosts and virtual machines. |
| `docker/` | Two Dockerfiles: the Go binaries (`services.Dockerfile`) and the Rust binaries (`agent.Dockerfile`). |
| `docker-compose.yml`, `compose/` | A single-host **evaluation** stack - this page. |
| `k8s/` | Kubernetes manifests (kustomize) with network policies. |

What was and was not exercised when these files were written is stated at
the end of this page.

## Evaluation stack on one machine

It starts PostgreSQL, the control plane (development sign-in), the
independent signer, two relays, a connector, the public gateway, the orders
broker and two stand-ins: an HTTP backend behind the gateway and a TCP echo
server that plays the private service.

> **Evaluation only.** Sign-in is a pick from a list of built-in people
> without passwords, one container creates every key, and the database has
> one superuser. Nothing is published beyond `127.0.0.1`. See
> [From evaluation to production](#from-evaluation-to-production).

### 1. Bring it up

Docker with Compose v2 is needed. From this directory:

```sh
cp .env.example .env
# set POSTGRES_PASSWORD in .env, e.g. to the output of: openssl rand -hex 16
docker compose up -d --build
docker compose ps
```

The first build compiles the Go and the Rust binaries and takes a few
minutes. The one-shot `init` service then creates a CA, certificates, signing
keys, the trust file, device keys for the people used below and one
configuration file per service - each into the volume of the service that
owns it (`compose/init.sh`; it changes nothing that already exists).
`docker compose logs init` shows what it did.

The users' terminal is the `cli` service. It shares the control plane's
network namespace, because with development sign-in the user API listens on
loopback only. To keep the commands short:

```sh
as() { u="$1"; shift; docker compose exec -e STIT_HOME=/var/lib/stit/users/"$u" cli stit "$@"; }
```

### 2. Sign in

```sh
for u in olga vera oto mila; do
  as "$u" login --control https://127.0.0.1:8443 --trust /var/lib/stit/users/trust.json --user "$u"
done
```

| Person | Role in the walk-through |
|---|---|
| `olga` | service owner: proposes policy |
| `vera` | security reviewer: approves, with her device key |
| `oto` | operator: releases, lists sessions, revokes |
| `mila` | database administrator (group `dba`): the user who connects |

A sign-in is fresh for a limited time: registering a device needs one at
most 5 minutes old, proposing, approving and releasing at most 15 minutes.
When a command answers that the sign-in is too old, run the `login` line for
that person again.

### 3. Propose, approve and release the example policy

The Workshop example policy is in the image. One service in it, `orders-db`,
points at a database address that does not exist here; point it at the echo
stand-in instead:

```sh
docker compose exec cli sh -c '
  mkdir -p /var/lib/stit/users/policy &&
  for f in /usr/share/stit/examples/workshop/target/*.yaml; do
    sed "s|destination: 10\.0\.4\.12:5432|destination: private-echo:7007|" "$f" \
      > /var/lib/stit/users/policy/$(basename "$f")
  done'
```

Vera's approval is a signature made with her device key; the signer has that
key pinned (init wrote it to the signer's `approvers.yaml`), and the control
plane must know the device as well:

```sh
as vera device register --name vera-laptop

as olga policy validate /var/lib/stit/users/policy
as olga policy propose --summary "Workshop example" /var/lib/stit/users/policy
# prints the revision number (1 on a fresh stack) and its hash

as vera policy show 1                    # read what you approve
as vera approve policy 1 --yes           # or: --hash <the hash you reviewed>
as oto  instances list --wait 3          # connector, gateway and broker have reported
as oto  policy release 1 --wait 60s
```

A release is rolled out to the instances the control plane knows when it
starts, which is why `instances list` comes first. `release` returns when
the connector, the gateway and the broker have confirmed the new revision. Two things worth trying on a second revision:
`as olga approve policy N --yes` is refused (proposing and approving are
different roles), and after `docker compose stop signer` a release does not
complete - `release --wait` reports that it is still rolling out, because no
instance accepts a policy the signer has not co-signed.

### 4. Register mila's device and connect

`orders-db` is a critical service: access needs a registered device, a fresh
sign-in and a stated purpose.

```sh
as mila login --control https://127.0.0.1:8443 --trust /var/lib/stit/users/trust.json --user mila
as mila device register --name mila-laptop
as mila connect orders-db -L 0.0.0.0:15432 --purpose maintenance
```

`connect` keeps running and forwards port 15432. The address is `0.0.0.0`
only because the forwarder runs in a container and the port is published to
`127.0.0.1:15432` of your machine (the CLI prints a warning about it; on a
real workstation use `-L 15432`). In a second terminal:

```sh
printf 'hello through stit\n' | nc 127.0.0.1 15432      # the stand-in echoes it
docker compose logs private-echo connector relay-a relay-b
```

The bytes went CLI -> relay -> connector -> `private-echo`; the connector
checked the grant, the device proof and the signed policy before opening the
connection, and neither relay could have opened it alone.

Then end it from the operator's side and watch the forwarder stop:

```sh
as oto sessions list
as oto revoke session <id> --reason "walk-through" --wait 10s
as oto audit verify
```

### 5. The public gateway

The gateway serves the route of the example policy for the host
`shop.workshop.example` and forwards to the `shop-web` stand-in, which
answers with a description of the request it received:

```sh
docker compose cp cli:/var/lib/stit/users/ca.crt ./stit-eval-ca.crt
curl --cacert ./stit-eval-ca.crt --resolve shop.workshop.example:8443:127.0.0.1 \
     https://shop.workshop.example:8443/
```

Before a policy is released the gateway answers 503: it serves nothing
without a signed policy. Routes that need a signed-in customer are refused
in this stack, because the gateway has no identity provider configured, and
so is the payment webhook route, whose secret is not configured.

The orders broker is running with the example orders (`broker-seed` wrote
them) and has activated the same policy; it accepts requests only from
workloads that present a certificate of the deployment, on the `instances`
network.

### Day two

| Task | Command |
|---|---|
| Logs of one service (JSON lines) | `docker compose logs -f control` |
| Stop, keep everything | `docker compose down` |
| Stop and delete every key, policy and database | `docker compose down -v` |
| Renew the certificates (they live 30 days) | `RENEW=1 docker compose up -d --force-recreate` |
| Rewrite the configuration files after editing `init.sh` | `RECONFIGURE=1 docker compose up -d --force-recreate` |

If `control` is recreated, recreate `cli` too (`docker compose up -d
--force-recreate cli`): it lives in the control plane's network namespace.

### How the stack is laid out

- One volume per service holds that service's configuration, certificate and
  keys, mounted read-only at `/etc/stit`. No service sees another's keys; the
  CA key is in a volume only `init` mounts.
- Networks follow the conversations: `signing` joins only control and signer;
  `db` joins PostgreSQL, control and the broker; `site` joins only the
  connector and the private service; `apps` joins only the gateway and its
  backend. `instances` carries the instance API and the relay tunnels.
- Published on `127.0.0.1` only: `8443` (gateway) and `15432` (the port
  `stit connect` forwards). The user API, the relays and PostgreSQL are not
  published.
- Every container runs as uid 10001 with a read-only root file system, no
  capabilities and `no-new-privileges` (the stand-ins as `nobody`); `init` is
  the exception, it runs as root to hand the files to uid 10001.

## From evaluation to production

What the stack does, and what a real installation does instead:

| Evaluation stack | Production |
|---|---|
| `stit-control --dev`: built-in people, no passwords, user API on loopback | No `--dev`. `auth.oidc` points at the organisation's identity provider (HTTPS issuer), `api.tls` is set, people sign in with `stit login --issuer ... --client-id ...` and MFA is the identity provider's. |
| `init` creates the CA key next to everything else | The CA key is created on an offline or dedicated issuing host (`stit ca init`) and never reaches a service host. Each host receives its own certificate and key only. |
| One container generates the control keys and the signer key | `stit keys generate` runs once on the issuing host; `control/` goes to the control plane, `signer/cosign.key` to the signer - different hosts, different administrators. |
| The signer runs on the same machine as the control plane | A separate host. Its whole value is that a takeover of the control plane does not reach it. |
| Device keys of four people are created by `init` | Every person runs `stit device init` on their own computer; the security reviewers hand over the output of `stit device pubkey` through a channel you trust, and that goes into the signer's `approvers`. |
| Certificates are renewed by `RENEW=1` | A scheduled job issues certificates (30 days at most) and installs them; relays and connectors are restarted in turn. |
| PostgreSQL: one superuser, no TLS, password in `.env` | Managed or hardened PostgreSQL, `sslmode=verify-full`, migrations run by the schema owner (`stit-control migrate`, `stit-broker migrate`, `stit-license-signer migrate`), the service connects as a role that is only a member of `stit_app`; the URL comes from a secret store. Backups. |
| Relays `relay-a`, `relay-b` on one host | At least two zones on different hosts or providers, public DNS names in `relays`. |
| The gateway serves its internal certificate | A public certificate in `tls`, `auth.oidc` for customer sign-in, real backends over mutual TLS, secrets for webhook routes. |
| Stand-ins `shop-web`, `private-echo` | Your applications and private services; the connector runs at their site, the host agent on their hosts. |
| `outbox.sink: log`, audit anchors on a local volume | Security events delivered to your SIEM (`outbox.sink: webhook`), audit anchors on storage the control plane's administrators cannot rewrite. |
| Everything on one Docker host | `systemd/` or `k8s/`, with the network rules that those directories describe. |

## What was checked

In CI ([deploy.yml](../.github/workflows/deploy.yml)):

- [`scripts/compose-walkthrough.sh`](../scripts/compose-walkthrough.sh) builds
  the images and follows this page: sign-in, a release, a connection through both
  relays to the echo service, its revocation, a page through the gateway,
  `audit verify`;
- [`scripts/k8s-kind.sh`](../scripts/k8s-kind.sh) does the same with `k8s/` on a
  kind cluster, with Keycloak;
- `systemd/stit-update.service` runs on a real systemd
  ([`scripts/update-systemd.sh`](../scripts/update-systemd.sh)).

Every example in `config/` passes `<binary> --config <file> --check`
(`signer.yaml` parses and then stops at the key file that is not there).

- the unit that `stit policy unit` writes contains a program on a real systemd
  ([`scripts/unit-systemd.sh`](../scripts/unit-systemd.sh));
- the container that `stit policy container` writes does the same on a real
  Podman, with and without gVisor
  ([`scripts/container-podman.sh`](../scripts/container-podman.sh)).

Not executed: the other systemd units as they are shipped; systemd verifies
them, no more.

## Measuring availability

The design target is that access works 99.95 % of the time in a region. Run an
observer in each region, outside the hosts it watches:

```sh
stit availability watch --out checks.ndjson --every 1m --purpose maintenance orders-db
stit availability report --days 30 --target 99.95 checks.ndjson
```

A check asks the control plane and opens a flow to the service through a relay.
The observer signs in like anybody else and needs a policy that lets it in, a
registered device, and something that renews its token file before it expires;
give it an account of its own. A check that is refused to the observer itself
says nothing about the system: it counts neither for nor against it. The report
fails (exit code 1) when the target was missed, and also when less than 95 % of
the period was measured. A relay that hangs instead of closing fails the check,
because a user would be left waiting too.
