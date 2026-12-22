<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-wordmark-dark.svg">
    <img src="docs/img/logo-wordmark.svg" alt="STIT" width="320">
  </picture>
</p>

<p align="center">
  <b>Zero-trust protection for applications, servers and network services — built on the assumption that an attacker has already taken over an application.</b>
</p>

<p align="center">
  <a href="https://github.com/brstic/stit/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/brstic/stit/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-control%20plane-2B50D8">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-connector%20%C2%B7%20sandbox-2B50D8">
  <img alt="Vue" src="https://img.shields.io/badge/Vue-console-2B50D8">
  <img alt="T01–T16" src="https://img.shields.io/badge/acceptance%20tests-T01%E2%80%93T16-1F7A4D">
</p>

---

*Štit* is Serbian for *shield*.

STIT stands between the people, programs and services of an organisation. No
connection exists until a signed policy allows it, no permission lasts longer
than it has to, and every business action that changes something has exactly
one outcome and one record. A process that is taken over gets only what that
process was allowed at that moment — not another application's files, not the
master key, not new outbound connections, not another tenant's data through a
shared cache.

<p align="center">
  <img src="docs/img/screens/home.png" alt="Console: organisation overview" width="900">
</p>

## Contents

- [What it does](#what-it-does)
- [How it is built](#how-it-is-built)
- [Acceptance criteria T01–T16](#acceptance-criteria-t01t16)
- [Measured](#measured)
- [Console](#console)
- [Quick start](#quick-start)
- [Repository layout](#repository-layout)
- [What is not done](#what-is-not-done)
- [Documentation](#documentation)

## What it does

| | |
|---|---|
| **Private services without open ports** | A connector inside the private network dials out to the relays. Databases and SSH have no public entry; the direct path is measured (IPv4, IPv6, segment) and shown as *closed* or *unverified* — never assumed. |
| **Short-lived, key-bound grants** | A grant is a signed JWS bound to the device key (`cnf.jkt`) and is only valid with a proof of possession. Critical services run on a lease of at most 60 s: when the control plane disappears, the session ends. |
| **Policy as a signed bundle** | Draft → validation → simulation against recorded decisions → approval by a second person → bundle with two signatures (control plane + independent cosigner) → staged rollout that halts on its own when an instance rejects the bundle, goes silent, or starts refusing markedly more than instances on the stable policy. An older or unsigned bundle is never taken. |
| **Revocation in a fraction of a second** | Revoking a person, a session or an AI task also closes the flows that are already open. Revoking a parent task ends all its descendants. |
| **Public HTTP with one reading** | The gateway refuses ambiguous requests (duplicate `Content-Length`, `TE`+`CL`, encoded slashes, …), checks schemas, limits, WebSocket traffic and webhook signatures, and quarantines uploads. |
| **Business actions with intent** | A refund or a licence goes through a broker: an approval is valid only for the exact parameters, one intent gives one outcome even across lost connections, and an effect without an audit record does not happen. |
| **Containing a taken-over process** | `stit-sandbox` applies Landlock, seccomp, a dedicated user and resource limits, checks them from inside the process and reports the evidence. Short jobs can get a Firecracker machine of their own, without a network. |
| **AI agents acting for people** | A task has an owner, a deadline, a budget and a list of tools; a sub-task gets the intersection of rights and spends the same budget. |
| **Defence against automation** | Atomic budget reservations per person, organisation and service; one shared ceiling for thousands of clients; a deterministic anomaly detector whose only automatic reaction is a bounded, time-limited budget reduction for one identity. |
| **What a database session may ask** | `stit-sqlproxy` reads every statement with PostgreSQL's own parser: a read-only service refuses a `DELETE` hidden in a `WITH`, a result over its limit is cancelled, and the database itself repeats read-only and the timeout. |
| **Outbound traffic by rule only** | `stit-egress` resolves names itself, checks every address in the answer, refuses blind tunnels where methods or paths are restricted, and does not follow redirects. |
| **Offboarding** | SCIM 2.0 from the identity provider (Entra ID, Okta): deactivating a person revokes every session and grant in every environment and blocks new sign-ins. |
| **Passkey step-up** | A privileged change can require a passkey proved in the same sign-in (WebAuthn in STIT itself), so it does not rest only on the identity provider's claim about how the person signed in. |
| **An audit trail that cannot be skipped** | A hash chain with independent checkpoints. If the trail cannot take an entry, the privileged change does not happen. |

## How it is built

<p align="center">
  <img src="docs/diagrams/architecture.svg" alt="STIT architecture" width="100%">
</p>

| Part | Language | Where | Role |
|---|---|---|---|
| Control plane | Go | [`cmd/stit-control`](cmd/stit-control), [`internal/control`](internal/control) | API v1, decisions, grants, policy, rollout, revocation, audit, anomalies, SCIM, recovery after a restore from backup |
| Independent signer | Go | [`cmd/stit-signer`](cmd/stit-signer), [`internal/signer`](internal/signer) | second signature on a policy bundle after its own checks |
| Relay | Go | [`cmd/stit-relay`](cmd/stit-relay), [`internal/relay`](internal/relay) | joins client and connector; never sees content; several zones |
| Connector | Rust | [`agent/crates/stit-connector`](agent/crates/stit-connector) | outbound link to the relays, verifies grants and bundles, closes flows |
| Host agent and sandbox | Rust | [`agent/crates/stit-agent`](agent/crates/stit-agent), [`agent/crates/stit-sandbox`](agent/crates/stit-sandbox) | inventory, isolation profile, probes and evidence |
| Gateway | Go | [`cmd/stit-gateway`](cmd/stit-gateway), [`internal/gateway`](internal/gateway) | public HTTP, WebSocket, webhooks, uploads; or Envoy's ext_authz service (HTTP, or gRPC and xDS through [`extauthz`](extauthz)) |
| Operation broker | Go | [`cmd/stit-broker`](cmd/stit-broker), [`internal/broker`](internal/broker) | business actions with intent, approvals, licences |
| Licence signer | Go | [`cmd/stit-license-signer`](cmd/stit-license-signer) | isolated key for licences |
| HSM process | Go | [`hsm`](hsm) | signing keys stay in a PKCS#11 device; each service reaches only its own |
| SQL proxy | Go | [`sqlproxy`](sqlproxy) | statement groups, rows, bytes and time in front of PostgreSQL, with PostgreSQL's own parser |
| Egress proxy | Go | [`cmd/stit-egress`](cmd/stit-egress), [`internal/egress`](internal/egress) | outbound connections by rule only, every resolved address checked |
| Pod signer | Go | [`cmd/stit-podsigner`](cmd/stit-podsigner), [`internal/podcert`](internal/podcert) | certificates for the pods of a Kubernetes cluster, by policy and revocation |
| Console | Vue 3 + TS | [`ui`](ui) | overview, exposure, policy, incidents, sessions |
| CLI | Go | [`cmd/stit`](cmd/stit), [`internal/cli`](internal/cli) | PKI, sign-in, device key, policy, `stit connect`, revocation, audit |
| Terraform / OpenTofu provider | Go | [`terraform`](terraform) | propose policy revisions and release approved ones from a pipeline |

Every service exposes `/healthz`, `/readyz` and Prometheus `/metrics` on its health listener; the control plane, gateway, broker and egress proxy export OpenTelemetry traces (OTLP/HTTP) when configured.

Details: [architecture](docs/architecture.md) · [wire contracts](docs/contracts.md) · [OpenAPI](api/openapi.yaml) · [decision records](docs/adr).

## Acceptance criteria T01–T16

The specification (chapter 12) defines sixteen delivery criteria. Each one is an
automated test that runs in CI. T01–T16 (except T04) run the real Rust
connector, real relays and the control plane on PostgreSQL; T04 runs on a Linux
kernel, both as an unprivileged user and as root. T01, T03, T04 and T16 are
repeated with the application under the `compatible` and the `isolated` profile
([`profile_linux_test.go`](internal/lab/profile_linux_test.go)).

| | Criterion | Test | What is checked |
|---|---|---|---|
| T01 | No identity, no connection | [`TestT01NoIdentityNoConnection`](internal/lab/acceptance_test.go) | without a grant, with someone else's key, with an expired grant: the destination sees no connection at all |
| T02 | Direct path | [`TestT02DirectPathsAreClosedOrUnverified`](internal/lab/acceptance_test.go) | IPv4, IPv6 and the private segment are measured; an unverified segment gets no protection mark |
| T03 | Ambiguous HTTP | [`TestT03AmbiguousRequestsNeverReachTheApplication`](internal/gateway/gateway_test.go) | no ambiguous request reaches the application |
| T04 | Taken-over process | [`t04_takeover.rs`](agent/crates/stit-sandbox/tests/t04_takeover.rs) | cannot read another application's file, reach its socket or read the master key (Linux) |
| T05 | Foreign data via cache or pool | [`TestT05…`](internal/lab/business_test.go) | neither the cache nor a shared connection pool mixes organisations |
| T06 | One grant, one result | [`TestT06OneGrantOneBindingResult`](internal/lab/business_test.go) | the same grant in three zones yields one binding result |
| T07 | Change after approval | [`TestT07ApprovalIsBoundToWhatWasApproved`](internal/lab/business_test.go) | a changed amount, recipient or subject voids the approval |
| T08 | 1,000 clients | [`TestT08SharedCeilingsHoldForAThousandClients`](internal/lab/business_test.go) | the shared ceiling holds for a thousand clients; revocation acts at once |
| T09 | Revoking an AI task | [`TestT09RevokingAParentEndsEveryDescendant`](internal/lab/acceptance_test.go) | revoking the parent closes the flows of all descendants |
| T10 | Control link lost | [`TestT10…`](internal/lab/acceptance_test.go) | an old or unsigned policy grants nothing more; a critical session ends within the lease |
| T11 | Policy that cuts management | [`TestT11PolicyThatCutsManagementDoesNotSpread`](internal/lab/acceptance_test.go) | simulation or the first stage stops the rollout; independent access remains |
| T12 | Restore from backup | [`TestT12…`](internal/lab/acceptance_test.go) | after a restore nothing new is issued until an operator reconciles; what was revoked stays revoked |
| T13 | Audit trail unavailable | [`TestT13…`](internal/control/t13_test.go) | no record, no privileged change and no binding effect |
| T14 | One purchase, one licence | [`TestT14…`](internal/lab/business_test.go) | at most one licence, also across interruptions; only for a confirmed payment |
| T15 | Zone outage under load | [`TestT15…`](internal/lab/zone_test.go) | access stays available; confirmed obligations are not lost |
| T16 | Normal flows | [`TestT16NormalFlows`](internal/lab/flows_test.go) | web, WebSocket, SSH, database, billing, scheduled job — with measured durations and the limits in force |

```sh
make acceptance          # T01–T16, report in .lab/report
make test                # every Go and Rust test (-race)
```

## Measured

Numbers from a development machine (Apple M-series, everything on loopback).
They describe one run and are not a promise; CI produces the same report on
Linux as the `acceptance-report` artifact.

**Security bounds**

| Situation | Result |
|---|---|
| Critical session after the control plane is lost (lease 4 s in the test, at most 60 s) | ended after 3.2–3.3 s |
| Revoking a delegated task → flows of all descendants closed | ≈ 33 ms |
| One of three zones lost under load (6 clients, 410 probes) | 0 failed, 100 % available, p50 71 ms / p95 106 ms / p99 127 ms |
| Revocation issued during the zone outage | applied in 88 ms |
| 60 refunds, 21 interrupted by the zone loss | 60 confirmed, 60 recorded, none twice |

In the T15 access test a client repeats, once, a flow that was cut while open
by the loss of its zone (as a real client does); such repeats are counted and
reported, and a failure after the repeat fails the test.

**Normal flows (T16)**

| Flow | Step | p50 | p95 | Limits in force |
|---|---|---:|---:|---|
| web | `GET /products/{sku}` straight to the application | 0.05 ms | 0.08 ms | — |
| web | the same through the gateway (TLS 1.3, ≈ 8 KiB) | 0.11 ms | 0.25 ms | headers ≤ 16 KiB, response ≤ 8 MiB, 600/min per client |
| web | `POST /cart/items` (signed-in customer, JSON schema) | 0.09 ms | 0.20 ms | body ≤ 2 KiB |
| web | payment webhook (HMAC) | 0.08 ms | 0.18 ms | signature ≤ 300 s old |
| WebSocket | ≈ 220 B message round trip | 0.03 ms | 0.06 ms | message ≤ 4 KiB, connection ≤ 3600 s |
| SSH | session request to first command | 15.2 ms | 15.2 ms | session ≤ 3600 s, registered device required |
| SSH | command over an open connection | 0.22 ms | 0.33 ms | at most 2 flows per session |
| database | connect to PostgreSQL through the tunnel | 21.1 ms | — | session ≤ 1800 s, 6 sessions/h per person |
| database | `SELECT` by key | 0.11 ms | 0.17 ms | — |
| database | 2,000 rows (≈ 2 MB) through the tunnel | 3.0 ms | 3.1 ms | — |
| scheduled job | task session + tunnel + SSH + command | 15.3 ms | 15.4 ms | `connect:admin-ssh` only, budget 6 |
| billing | licence issuance | 0.31 ms | 1.71 ms | one licence per paid purchase |
| billing | refund below the approval threshold | 0.19 ms | 0.21 ms | ≤ 5,000,000; second approval above 500,000 |

**Reference load (specification §10.2)**

All four loads at the same time, on the real components (gateway, control plane on
PostgreSQL, two relays, the release-built Rust connector), for 60 s, with the flows
opened in a warm-up and held through it —
[`TestReferenceLoad`](internal/lab/load_test.go):

| Load | Target | Reached | p50 | p95 | p99 | Errors |
|---|---:|---:|---:|---:|---:|---:|
| HTTP through the gateway (TLS 1.3, route with a response schema) | 10,000/s | 10,004/s | 0.2 ms | 2.7 ms | 24 ms | 0 of ≈ 600,000 |
| concurrent private flows (relay + connector) | 20,000 | 20,063 opened, all alive at the end | 26 ms | 54 ms | 104 ms | 0 |
| new sessions (decision, grant, database record) | 200/s | 201/s | 19 ms | 238 ms | 654 ms | 0 |
| policy size | 5,000 rules | released in 0.44 s | | | | |

The last of three runs in a row, which reached the same numbers, in a Linux virtual
machine with 9 cores and 7 GiB on an Apple M5. Resources: the test process (control
plane, relays, gateway, application stand-in *and every load generator*) used 2.6 cores
and about 4 GiB; the connector about 370 MiB. Everything shares one machine, so
this is what these components carry together there, not a capacity figure for a
deployment.

A million decisions take 0.4 to 1.9 processor seconds, depending on the kind, and
17 to 19 when a service has 5,000 access rules and none fits (Apple M5, the decision
alone; `go test -run '^$' -bench DecisionCost ./internal/decision`).

**The same load with the loss of a zone** (`STIT_LOAD_ZONE_LOSS=1`, same machine, three
runs): half-way, one of two relays and one of two gateways are taken away. About 10,000
flows are cut, and their clients had all of them open again after 7, 13 and 22 s; the
HTTP clients went on at the other gateway. Over the whole minute 10,004 requests/s and
201 sessions/s were reached and no request or session failed. The control plane and its
database are not part of what is lost here, and both zones are on one machine. Opening
the flows again is processor work (a TLS handshake, a key and signatures per
flow): with the same machine busy with something else it took 30 s and more.

**Two hours under load** (CI workflow *soak*, 4-core Linux runner): 500 HTTP requests/s
(3.6 million in total), 5,063 private flows held open for the whole two hours, 20 new
sessions/s (144,000) and 5,000 rules — 0 errors, all 5,063 flows alive at the end, each
relay connection attached once, connector at 102 MiB.

The reference load found defects that the functional tests did not, all fixed:

- the gateway's default backend pool kept two idle connections and exhausted local ports under load;
- the connector wrote its event counter with an fsync while holding its main lock, serialising every new flow (64 concurrent flow setups: 550 ms → 115 ms mean);
- the relay dropped a connector — with all its flows — when a health check queued behind flows at the stream limit (`TestRelayKeepsABusyConnector`);
- the connector's HTTP/2 server used library defaults meant for one client with a few requests (1,024 locally reset streams per connection lifetime, 20 streams reset before acceptance, ≈ 25 KB of small-frame overhead) and closed the relay connection with `ENHANCE_YOUR_CALM` under thousands of flows, cutting all of them;
- the control plane read the whole policy, a megabyte with 5,000 rules, from the database for every decision: under the full load it reached 45 sessions/s instead of 200 and everything together took more than twice the processor time (`TestDecisionsDoNotReadThePolicyAgain`);
- when a relay lost a connector, the work grew with the square of its flows: 8,000 streams took 0.3 to 0.4 s to end on an idle machine and seconds on a busy one, now 0.02 s (`TestLosingAConnectorWithManyFlows`).

## Console

<table>
  <tr>
    <td width="50%"><img src="docs/img/screens/exposure.png" alt="Compromise exposure"><br><sub><b>Compromise exposure.</b> What an attacker reaches after taking over a process or stealing an account — according to policy and evidence.</sub></td>
    <td width="50%"><img src="docs/img/screens/policy-rollout.png" alt="Policy rollout"><br><sub><b>Release of a revision.</b> Stages, instance confirmations and the halt button.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/img/screens/incident.png" alt="Incident centre"><br><sub><b>Incident centre.</b> Revoke an account or a session, freeze a service, follow the revocation across instances, check the integrity of the trail.</sub></td>
    <td><img src="docs/img/screens/sessions.png" alt="Sessions and permissions"><br><sub><b>Sessions and permissions.</b> Who has access, under which rule and until when — break-glass access, AI tasks, operation approvals.</sub></td>
  </tr>
  <tr>
    <td><img src="docs/img/screens/wizard.png" alt="Onboarding wizard"><br><sub><b>Onboarding wizard.</b> Inventory → policy → validation → simulation against recorded decisions → proposal → approval → rollout.</sub></td>
    <td><img src="docs/img/screens/home-dark.png" alt="Dark theme"><br><sub><b>Dark theme.</b></sub></td>
  </tr>
</table>

To run the console with demo data:

```sh
pnpm -C ui install && pnpm -C ui build
go run ./cmd/stit-demo -ui ui/dist      # http://127.0.0.1:8088
```

## Quick start

Requirements: Go 1.27, Rust (stable), Node 22 + pnpm, optionally PostgreSQL 17.

```sh
git clone https://github.com/brstic/stit && cd stit
make build                      # bin/ and agent/target/debug/
scripts/dev-stack.sh --bootstrap
```

`dev-stack.sh` creates a CA and keys on the loopback interface, starts the
control plane, the independent signer, two relays and a connector, and releases
the example policy "Workshop". At the end it prints the exact commands for your
paths, for example:

```sh
stit connect orders-db -L 15432 --purpose maintenance --home "$U/mila"
psql -h 127.0.0.1 -p 15432 …
```

For a single machine with Docker there is [`deploy/docker-compose.yml`](deploy);
for servers [hardened systemd units](deploy/systemd), for clusters
[Kubernetes manifests](deploy/k8s). What of that was actually exercised is
stated in [`deploy/README.md`](deploy/README.md).

## Repository layout

```
cmd/            programs: stit-control, stit-signer, stit-relay, stit-gateway,
                stit-broker, stit-license-signer, stit-egress, stit-podsigner,
                stit (CLI), stit-demo
internal/       Go packages: control, decision, policy, compile, bundle, dsse,
                grant, lease, revocation, relay, tunnel, gateway, broker,
                egress, anomaly, audit, store, identity, … and lab (T01–T16,
                reference load)
agent/          Rust workspace: stit-core, stit-runtime, stit-connector,
                stit-agent, stit-sandbox
ui/             console (Vue 3, TypeScript, Vite)
examples/       the example organisation "Workshop", before and after
deploy/         Docker, Compose, systemd, Kubernetes
docs/           architecture, contracts, threat model, failure matrix, status, ADRs
extauthz/       Envoy: gRPC ext_authz and xDS (separate Go module)
http3/          the public gateway with HTTP/3 (separate Go module)
hsm/            signing keys in a PKCS#11 device (separate Go module)
sqlproxy/       SQL proxy for PostgreSQL (separate Go module)
terraform/      Terraform / OpenTofu provider (separate Go module)
clients/        thin clients for Python, TypeScript, PHP, Java and .NET (grants, proofs, broker calls)
testdata/       golden vectors checked by both Go and Rust
```

## What is not done

STIT is complete for criteria T01–T16, but the specification also describes
parts that do not exist here or exist only in part. The full chapter-by-chapter
account is in [docs/status.md](docs/status.md); the most important:

- keys in a PKCS#11 device were tested with SoftHSM, not with a hardware device;
- SPIRE-issued identities work through certificate files, without an in-process Workload API client;
- the SQL proxy speaks PostgreSQL only, and its rule applies per service, not per person;
- of the industrial protocols only Modbus TCP is understood, for reading, and it was not tried on a real device; UDP services run inside a TCP tunnel, and multicast is refused;
- no desktop or mobile client (there is the CLI and client libraries for Go, Python, TypeScript, PHP, Java and .NET);
- database failover is drilled on one machine, not between regions; no independent security review, and no 24-hour soak run (two hours are run every week).

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | parts, trust boundaries, flows, policy lifecycle |
| [docs/contracts.md](docs/contracts.md) | wire formats: grants, bundles, lease, revocation, tunnel, events |
| [api/openapi.yaml](api/openapi.yaml) | control plane API |
| [docs/threat-model.md](docs/threat-model.md) | threats, controls and the tests that prove them, residual risks |
| [docs/operations.md](docs/operations.md) | what to watch, and what to do when a key, a person or a release goes wrong |
| [docs/updates.md](docs/updates.md) | how hosts get new versions, and why not old ones |
| [docs/recovery.md](docs/recovery.md) | what to do when the database is lost, and what the drill measured |
| [docs/failure-matrix.md](docs/failure-matrix.md) | what every enforcement point does when something disappears |
| [docs/measurements.md](docs/measurements.md) | p50 and p95 of the ordinary flows, and what the numbers stand for |
| [docs/status.md](docs/status.md) | implementation status against the specification |
| [docs/adr](docs/adr) | architecture decisions and rejected alternatives |
| [deploy/README.md](deploy/README.md) | deployment |
| [SECURITY.md](SECURITY.md) | how to report a vulnerability |
