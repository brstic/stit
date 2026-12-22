# Configuration reference

One file per process, YAML, decoded **strictly**: an unknown or misspelled key
stops the process at start instead of being ignored. Durations are strings
(`30s`, `15m`, `1h`). Every binary takes the same flags:

| Flag | Meaning |
|---|---|
| `--config FILE` | the configuration file (or `STIT_CONFIG`) |
| `--check` | validate the configuration and exit 0 / 1 |
| `--log-level L` | `debug`, `info` (default), `warn`, `error` (or `STIT_LOG_LEVEL`) |
| `--version` | print the version |
| `--probe URL` | GET a health URL of a process on this machine (`http://127.0.0.1:8081/healthz`) and exit 0 if it answers 200 - the container health check, so images need no HTTP client. Loopback only. |
| `--dev` | `stit-control`, `stit-signer` only - insecure evaluation mode, see below |

Flags come before a subcommand. `migrate` (`stit-control`, `stit-broker`,
`stit-license-signer`) applies the database migrations and exits - run it
with the schema owner's URL, one database of a cluster at a time; `seed`
(`stit-broker`) writes the example records and leaves existing ones alone:
`stit-control --config f migrate`, `stit-broker --config f seed`. Logs are one JSON object per line on stderr.

| File here | Binary | Notes |
|---|---|---|
| `control.yaml` | `stit-control` | user API + instance API, background loops |
| `signer.yaml` | `stit-signer` | independent cosigner; run it apart from the control plane |
| `relay.yaml` | `stit-relay` | one file per zone |
| `gateway.yaml` | `stit-gateway`, or `stit-gateway-http3` with the section `http3` | one file (and certificate) per instance |
| `broker-orders.yaml` | `stit-broker` | domain `orders` |
| `broker-licensing.yaml` | `stit-broker` | domain `licensing` |
| `broker-ledger.yaml` | `stit-broker` | domain `ledger` (payment ledger) |
| `license-signer.yaml` | `stit-license-signer` | holder of the licence key |
| `egress.yaml` | `stit-egress` | egress proxy for workloads: shared (mutual TLS) or a sidecar of one workload |
| `podsigner.yaml` | `stit-podsigner` | certificates for the workloads of a Kubernetes cluster |
| `hsm.yaml` | `stit-hsm` | keys in a PKCS#11 device, served to the other services over a Unix socket |
| `sqlproxy.yaml` | `stit-sqlproxy` | the SQL rule of a service (`spec.sql`) in front of PostgreSQL |
| `connector.json` | `stit-connector` (Rust) | generate it, see below |
| `agent.json` | `stit-agent` (Rust) | generate it, see below |
| `nethelper.json` | `stit-nethelper` (Rust) | by hand; `bundleSigners` and `revocationSigners` as in `agent.json` |
| `watcher.json` | `stit-watcher` (Rust) | as it is; `allowUid` is the account of `stit-agent` |

Validate a file before installing it:

```sh
stit-control --config control.yaml --check
```

## Secrets come from the environment

Nothing in these files is secret. Passwords and keys that are not key files
are read from the environment (systemd `EnvironmentFile=` with mode 0600, a
Kubernetes Secret, a compose `.env`):

| Variable | Read by | Purpose |
|---|---|---|
| `STIT_DATABASE_URL` | `stit-control` | PostgreSQL URL; overrides `store.url` |
| `STIT_OUTBOX_WEBHOOK_SECRET` | `stit-control` | signs outbox deliveries when `outbox.sink: webhook` (at least 16 characters) |
| `STIT_QUEUE_KEY` | `stit-gateway`, `stit-broker` | 32 random bytes in base64; encrypts the local audit queue when `queue.persist: true` (`openssl rand -base64 32`) |
| `STIT_BROKER_DATABASE_URL` | `stit-broker` | PostgreSQL URL of the broker's own database; overrides `store.url` |
| `STIT_PROVIDER_SECRET` | `stit-broker` (domain `ledger`) | the payment provider's webhook secret (at least 16 characters) |
| `STIT_LICENSE_DATABASE_URL` | `stit-license-signer` | PostgreSQL URL of the journal; overrides `journal.url` |
| *(named in the file)* | `stit-gateway` | each entry under `secrets:` names its own variable (`env:`) or file (`file:`) |
| `STIT_CONFIG`, `STIT_LOG_LEVEL` | all | defaults of `--config` and `--log-level` |

## Key files and their modes

| Material | Written by | Read by | Required mode |
|---|---|---|---|
| `grant.key`, `lease.key`, `revocation.key`, `bundle.key`, `audit.key` | `stit keys generate` (`control/`) | `stit-control` (`keys.dir`) | 0600 or 0400, owned by the service user - any group or other bit is refused |
| `cosign.key` | `stit keys generate` (`signer/`) | `stit-signer` (`keyDir`) | same |
| `entitle.key` | `stit keys generate --licensing` (`license-signer/`) | `stit-license-signer` (`keyDir`) | same |
| `payment.key` | `stit keys generate --licensing` (`ledger/`) | `stit-broker` domain `ledger` (`ledger.keyDir`) | same |
| TLS private keys (`*.key` next to a `*.crt`) | `stit ca issue` | every binary | must not be accessible by "other" (0600 or 0640) |
| `ca.key` | `stit ca init` | `stit ca issue` only | keep it off every server |
| `trust.json`, `control-keys.json`, `ledger-keys.json`, `ca.crt`, `*.crt` | | | public |

Certificates are short lived (at most 30 days). The Go services re-read a
rotated certificate from its files within 30 seconds; `stit-relay` and the
Rust binaries pick it up on restart.

## The Rust binaries

`stit-connector --config connector.json` and `stit-agent run --config agent.json`
read strict JSON (no comments, unknown members are errors). The `trust` member
pins the same public keys as `trust.json`, in the form the Rust side reads.
Do not write it by hand - generate the file:

```sh
stit config connector --trust trust.json \
  --instance connector-1 --tenant workshop --env production --site belgrade-dc \
  --relay relay-a.example.com:7444 --relay relay-b.example.com:7444 \
  --control-url https://control.example.internal:9443 \
  --cert /etc/stit/tls/connector.crt --key /etc/stit/tls/connector.key --ca /etc/stit/tls/ca.crt \
  --state-dir /var/lib/stit/connector --out connector.json

stit config connector --kind agent --trust trust.json \
  --instance agent-web-1 --tenant workshop --env production --site belgrade-dc \
  --control-url https://control.example.internal:9443 \
  --cert /etc/stit/tls/agent.crt --key /etc/stit/tls/agent.key --ca /etc/stit/tls/ca.crt \
  --state-dir /var/lib/stit/agent --out agent.json
```

`connector.json` and `agent.json` in this directory show the shape with
placeholders in place of the keys. Members:

- `instance`, `tenant`, `environment`, `site`, `trustDomain` - must equal the
  SPIFFE id in the certificate
  (`spiffe://<trustDomain>/tenant/<tenant>/env/<environment>/site/<site>/connector|agent/<instance>`).
- `relays[].address` - the relay's **tunnel** listener (`tunnel.listen`), not
  the client listener. `serverName` is a DNS name in the relay's certificate;
  the generator uses `relay.stit.internal` unless told otherwise
  (`--relay host:port=name`), so issue relay certificates with that name in
  `--host`. The identity that is checked is the SPIFFE id, not the name.
- `control.url` - the instance API. `serverName` defaults to
  `control.stit.internal`; issue the control certificate with it.
- `trust` - pinned keys; `bundleSigners.threshold` is 2 (control plane and
  independent signer).
- `stateDir` - mode 0700, owned by the service user: active bundle, newest
  revocation notice, event sequence. Keep it across restarts.
- `targets` - which bundles the instance accepts: `site:<site>`.
- `syncWaitSeconds` - long poll, at most 20 (a third of the 60 s lease).
- `proofMaxAgeSeconds` (connector) - how old a proof of possession may be.
- `inventoryIntervalSeconds`, `probeIntervalSeconds`, `probeTimeoutSeconds`,
  `sandboxBin` (agent) - see `agent/README.md`.
- optional `tuning` - see `agent/README.md`.

## `--dev`

`stit-control --dev` replaces the organisation's identity provider with a
built-in one that signs in whoever picks a name - no passwords. It refuses to
start unless `api.listen` is a loopback address; `api.tls` may then be omitted
and `auth.oidc` is ignored. `stit-signer --dev` additionally accepts
`minApprovals: 0` and an empty `statePath`. Neither belongs anywhere near
production; the evaluation stack in `deploy/docker-compose.yml` uses the
first and not the second.
