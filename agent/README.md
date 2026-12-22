# STIT agent side (Rust)

The enforcement points that run next to the protected services. The wire
contract is `../docs/contracts.md`; this workspace implements it and is tested
against the golden vectors in `../testdata/vectors/`.

| Crate | Kind | What it does |
|---|---|---|
| `stit-core` | library | Strict JSON, canonical JSON, compact JWS (EdDSA), grants + proof of possession, replay store, revocation list and notices, DSSE with threshold trust roots, bundle verification and atomic activation, leases, gap-free event numbering. No I/O besides the state files, no async, clock injected. |
| `stit-runtime` | library | What the long-running binaries share: mutual TLS with SPIFFE identity checks, the control sync loop (`/agent/v1/sync`), instance state (`Node`), JSON logging, signals, backoff. `testkit` feature: throwaway CA, signers and a fake control plane for tests. |
| `stit-connector` | binary | Dials the relays (TLS 1.3, ALPN `stit-tunnel/1`), then serves HTTP/2 on the connection it opened: `GET /stit/v1/hello`, `POST /stit/v1/revocations`, `CONNECT`. Verifies every grant itself, takes the destination only from the active signed bundle, closes live flows on grant expiry, revocation, lease loss (critical services) and bundle expiry. Listens on nothing. |
| `stit-sandbox` | binary | `run`, `check`, `probe`, `jobs`: applies a sandbox profile (uid/gid switch, environment filter, rlimits, `no_new_privs`, Landlock, seccomp deny list) and then executes the workload or attempts the probes from inside. Exit 78 and `{"active":false,"missing":[…]}` instead of running weaker than required. Linux only in effect; elsewhere it compiles and reports every mechanism missing. |
| `stit-agent` | binary | `inventory` (read-only host inventory from `/proc` and `/sys`), `probe` (one `stit-sandbox probe` run wrapped as evidence), `run` (sync loop with `kind: "agent"`, periodic inventory, per-workload profile files, probes and evidence). Opens no connection except the one to the control plane. |

## Build and test

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check --workspace --all-targets --target x86_64-unknown-linux-gnu
```

Everything runs in-process (fake relay, fake control plane, echo servers,
certificates generated per test); no network, Docker or root is needed.

The tests that exercise real kernel enforcement (`stit-sandbox`
`tests/linux_enforcement.rs`, the live inventory test of `stit-agent`) only do
something on Linux. They are written for an unprivileged user on
Ubuntu 24.04 / kernel 6.8 and print `SKIP` when a mechanism is absent.

`rustls` uses the `ring` provider, whose build script compiles some C. For the
Linux target on a non-Linux host `.cargo/config.toml` points
`CC_x86_64_unknown_linux_gnu` at `scripts/cc-x86_64-linux.sh`, which uses a GNU
cross compiler when there is one and otherwise `clang` in freestanding mode —
enough for `cargo check`/`clippy`. Linking Linux binaries from another OS
still needs a real cross toolchain (or build on Linux).

## Connector configuration

`stit-connector --config /etc/stit/connector.json`

```json
{"instance": "connector-1", "tenant": "workshop", "environment": "production", "site": "belgrade-dc",
 "trustDomain": "stit.example",
 "relays": [{"address": "127.0.0.1:7443", "serverName": "relay.stit.internal"}],
 "control": {"url": "https://127.0.0.1:8443", "serverName": "control.stit.internal"},
 "tls": {"cert": "/path/cert.pem", "key": "/path/key.pem", "ca": "/path/ca.pem"},
 "trust": {"grantIssuers": {"<kid>": {"issuer": "stit://authz/eu-1", "publicKey": "<b64url>"}},
           "bundleSigners": {"threshold": 2, "keys": {"<kid>": "<b64url>"}},
           "revocationSigners": {"threshold": 1, "keys": {"<kid>": "<b64url>"}},
           "leaseKeys": {"<kid>": "<b64url>"}},
 "stateDir": "/var/lib/stit/connector", "targets": ["all", "site:belgrade-dc"],
 "syncWaitSeconds": 25, "proofMaxAgeSeconds": 30}
```

* The file is decoded strictly: unknown or duplicate members are errors.
* `serverName` is the DNS name in the peer's certificate. The identity is the
  URI SAN: `spiffe://<trustDomain>/relay/<zone>` for relays, exactly
  `spiffe://<trustDomain>/control` for the control plane.
* `trust` pins every key locally; nothing is fetched. A threshold above the
  number of distinct keys is refused at start.
* `stateDir` (mode 0700) holds `active.json` (the active bundle envelope),
  `revocations.json` (the newest signed notice) and `events.seq`.
* Grants must carry `aud: "connector:<site>"`.
* Optional `"tuning": {…}`: `enforceIntervalMillis` (250), `syncMinIntervalMillis`
  (1000), `redialMinMillis` (500), `redialMaxMillis` (30000), `dialTimeoutSeconds`
  (10), `keepaliveSeconds` (20), `maxStreamsPerRelay` (1024),
  `shutdownGraceSeconds` (5), `defaultMaxFlowsPerSession` (8),
  `defaultIdleTimeoutSeconds` (300), `defaultConnectTimeoutSeconds` (5),
  `maxQueuedEvents` (10000). The defaults apply where a service's `limits`
  omit a value.

Logs are one JSON object per line on stderr (`STIT_LOG_LEVEL=debug|info|warn|error`).
Tokens and keys are never logged; grants appear by `jti` only. `SIGTERM` /
`SIGINT`: no new flows, live flows get `shutdownGraceSeconds`, then queued
events are delivered.

## Agent configuration

`stit-agent run --config /etc/stit/agent.json` — the same members as the
connector without `relays` and `proofMaxAgeSeconds` (`trust.grantIssuers` may
be omitted), plus:

```json
{"inventoryIntervalSeconds": 300, "probeIntervalSeconds": 300, "probeTimeoutSeconds": 30,
 "sandboxBin": "/usr/local/bin/stit-sandbox"}
```

`sandboxBin` defaults to `stit-sandbox` next to the agent binary, else `PATH`.
For every workload the active bundle places at this site the agent writes
`<stateDir>/profiles/<workload>.json` and `<workload>.probes.json` (exactly as
signed), runs `stit-sandbox probe` and reports the evidence; a profile that is
not fully in force also produces one `sandbox.inactive` event. A new bundle is
probed at once.

```sh
stit-agent inventory [--root <dir>]
stit-agent probe --profile <file> --probes <file> [--sandbox-bin <path>]
stit-sandbox check --profile <file>
stit-sandbox probe --profile <file> --probes <file>
stit-sandbox run   --profile <file> -- <command> [args…]
stit-sandbox jobs  --profile <file> --queue <dir> [--once] -- <command> [args…]
```
