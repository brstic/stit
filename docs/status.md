# Implementation status against the specification

This document compares the code in the repository with the technical
specification (revision 1.0), chapter by chapter. The source of truth is the
code. Every claim names the package, crate or test that confirms it.

Statuses:

- `implemented` — exists in the code and is covered by a test or used in the
  acceptance scenarios.
- `partial` — part of it exists; the "evidence or reason" column says exactly
  what is missing.
- `not implemented` — the repository has no code for this item.

Related documents: [architecture](architecture.md),
[threat model](threat-model.md), [failure matrix](failure-matrix.md),
[contracts](contracts.md), [OpenAPI description](../api/openapi.yaml),
[decision records](adr/).

## Summary

Private access works end to end: login, a grant bound to the client's key, a
relay in several zones, and a connector that checks the grant itself and opens
a connection only to the destination from the signed policy bundle
(`TestPrivatePathEndToEnd` in [internal/lab/lab_test.go](../internal/lab/lab_test.go),
with the real `stit-connector` binary). For every scenario T01–T16 from §12
there is a test (table in section §12). The control plane runs the whole policy
lifecycle: validation, simulation, approval by a second person, a bundle with
two signatures, staged release, halt and rollback. The operation broker
executes named operations with idempotency per intent. The public gateway
refuses ambiguous HTTP requests before the application. The sandbox launcher
applies Landlock, seccomp and rlimits on Linux and refuses to start if a
required mechanism is missing.

Parts that exist only as a library with tests, without a binary that runs
them: the direct path probe ([internal/pathprobe](../internal/pathprobe/), used
only by test T02) and the generator for the Kubernetes NetworkPolicy ([internal/sandbox](../internal/sandbox/)). The nftables chains
are applied by the host agent (`network.apply`). Sending
revocation notices through the relay (`Relay.Broadcast`) has no caller, on
purpose (§7): revocation reaches the connector through sync. The anomaly detector
receives only the `refused` metric. The egress proxy runs as
[`stit-egress`](../cmd/stit-egress/).

### Not implemented

- OPA/Rego. Decisions are made by a native deterministic engine.
- An eBPF-based network layer. The independent layer is nftables, applied
  by the host agent; eBPF is only detected as a kernel capability.
- Hardware keys for recovery.
- gVisor and rootless containers.
- eBPF monitoring of processes and network connections.
- A protocol proxy for databases other than PostgreSQL.
- UDP, multicast and industrial protocols.
- Kubernetes CNI integration and per-workload STIT identity in the cluster.
- A recovery drill between real regions (the failover drill runs on one machine).
- A desktop or mobile client application. There are a CLI and a Go library.
- `security.txt` (the vulnerability reporting process is [SECURITY.md](../SECURITY.md)).

## §1 Product decision

| Specification item | Status | Evidence or reason |
|---|---|---|
| An answer to "what can the attacker still do" per service and scenario | implemented | [internal/exposure](../internal/exposure/exposure.go) (`Compute`, scenarios `process-takeover` and `stolen-account`); `TestTargetTakeover`, `TestStolenAccount` |
| Unknown paths stay visible | implemented | `unknowns` in [internal/exposure](../internal/exposure/exposure.go); `TestFindingsAndUnverifiedSites` |
| Linux x86-64 as the initial agent platform | implemented | [agent/](../agent/README.md); sandbox enforcement is under `cfg(target_os = "linux")`, elsewhere the launcher reports all mechanisms as missing |
| Access from macOS, Windows and Linux clients | partial | The CLI ([internal/cli](../internal/cli/)) is portable Go code. Secrets are closed to others by mode on Unix and by access list on Windows ([internal/private](../internal/private/)). A CI job for Windows exists and has not run yet, so on Windows the command is only known to compile. The release builds `stit` for macOS, Windows and Linux on both architectures; that build ran locally, the workflow not yet. The binaries carry Sigstore signatures, not those of Apple or Microsoft |
| Devices without an agent via a separate connector | implemented | The connector opens TCP to the destination from the bundle; the destination does not need an agent ([stit-connector](../agent/crates/stit-connector/)) |
| Level 0 · Inventoried | implemented | `CoverageOf` in [internal/exposure](../internal/exposure/exposure.go); `TestCoverageLevels` |
| Level 1 · Private access | implemented | Three separate pieces of evidence `path-closed:ipv4`, `path-closed:ipv6`, `path-closed:segment`, an access rule and a limited duration; `TestCoverageLevels`, `TestT02DirectPathsAreClosedOrUnverified` |
| Level 2 · Constrained execution | implemented | `sandbox-isolation` evidence bound to the image and the policy hash, plus the presence of an `EgressPolicy`; `TestCoverageLevels` |
| Level 3 · Brokered operations | implemented | Requires named operations and no direct holding (`holds` with `via: direct`); `TestCoverageLevels` |
| Level 4 · Confirmed resilience | partial | The level is computed from `recovery-test` and `independent-review` evidence. People enter this evidence via `POST /v1/evidence`; STIT does not produce it |
| A change of image, rules or network invalidates evidence | implemented | `fresh` and `NetworkFingerprint` in [internal/exposure](../internal/exposure/exposure.go); `TestCoverageLevels` |
| Running the agent does not by itself raise the level | implemented | Comment and logic of `CoverageOf`; `absorbInventory` in [internal/control/instances.go](../internal/control/instances.go) |

## §2 Threat model and trust boundaries

Controls per actor and the tests that prove them are described in
[threat-model.md](threat-model.md). Only the status of the promised controls is
given here.

| Specification item | Status | Evidence or reason |
|---|---|---|
| Budgets per organisation, resource and operation | implemented | [internal/budget](../internal/budget/), [internal/decision](../internal/decision/); `TestT08SharedCeilingsHoldForAThousandClients` |
| Reserved capacity for revocation and recovery | implemented | Of the control plane's database connections a quarter (two at least, from a pool of four) is closed to ordinary work. The exchange with the enforcement points may use them except the last, which only revocation, containment, halting a release and reconciliation after recovery can take; `TestConnectionsAreKeptForUrgentWork`, `TestRevocationIsUrgentWork`. Requests that calculate (compiling a policy, simulation, exposure, checking the trail) wait for a turn, organisation by organisation, and leave a quarter of the processors, one at least, free ([internal/control/calc.go](../internal/control/calc.go)): with a hundred of them on two processors a revocation takes 2 ms instead of 1.7 s, `TestCalculationsLeaveRoomForARevocation`. A control plane with a single processor has none to keep. [control-priority.sh](../deploy/host/control-priority.sh), with a systemd unit, keeps a tenth of the host's line for the control channel: on a full line an exchange takes 0.1 ms instead of 890 ms ([measured](../scripts/control-priority.sh) on a Linux kernel, locally; its CI step not yet). Whoever runs the host switches it on |
| Device confirmation, short session, independent confirmation of a risky action | implemented | Registered device key and proof of possession ([internal/control/sessions.go](../internal/control/sessions.go)), `maxSessionSeconds`, operation approval ([internal/approval](../internal/approval/)); `TestT07ApprovalIsBoundToWhatWasApproved` |
| OS isolation, network rules, external broker | partial | Process isolation, the broker and the nftables layer applied by the host agent exist. For Kubernetes the NetworkPolicy, service accounts and admission policy are generated; the admission policy is checked on a real API server and the NetworkPolicy of a workload on a kind cluster ([k8s-workload.sh](../scripts/k8s-workload.sh)). A pod always reaches the node it runs on, which no NetworkPolicy can change |
| Organisation separation and immutable prohibitions | implemented | RLS in [internal/store/migrations](../internal/store/migrations/0001_init.sql), `MandatoryDeny` in [internal/policy](../internal/policy/types.go); `TestRowLevelSecurity`, `TestOrganisationsAreIsolated`, `TestMandatoryDenyMatching` |
| Two-person control | implemented | `approvals_no_self_approval` trigger, the cosigner checks signed approvals; `TestPolicyLifecycle`, `TestCosignRefusals` |
| Check at the connector independent of the relay | implemented | [stit-connector/src/handler.rs](../agent/crates/stit-connector/src/handler.rs); `grant_and_proof_denials_carry_the_exact_reason` |
| Separate signers | implemented | [internal/signer](../internal/signer/), threshold 2 in the trust root; `TestCosignAcceptsWhatWasApproved` |
| Release provenance verification | implemented | Every file of a release carries a keyless Sigstore signature that names the `release` workflow and the tag; [RELEASE-VERIFY.md](RELEASE-VERIFY.md) says how to check it, and the workflow checks it itself |
| A separate identity per trusted component | implemented | Roles in [internal/identity/spiffe.go](../internal/identity/spiffe.go), separate keys per purpose in [internal/keys](../internal/keys/keys.go) |
| Key rotation plan | implemented | The key identifier carries a fingerprint, so rotated keys are not mixed up. The procedure is in [operations.md](operations.md) and [key-rotation.sh](../scripts/key-rotation.sh) drills it for all six keys with the shipped programs (run locally, its CI job not yet). It is started by a person, not by a schedule; certificates are renewed by an external job |

## §3 Reference architecture

### §3.1 Components

| Specification item | Status | Evidence or reason |
|---|---|---|
| Public gateway: Envoy, ext_authz, xDS | implemented | The gateway is its own Go process ([internal/gateway](../internal/gateway/), `cmd/stit-gateway`). An organisation that keeps Envoy at the edge uses `stit-extauthz` ([extauthz/](../extauthz/), a separate module): ext_authz over gRPC (over HTTP from stit-gateway itself, contracts §11a) and xDS (ADS) with listener, routes, clusters and certificate rendered from the signed policy. Tested against a real Envoy in CI (`TestEnvoyWithTheGatewayAsExtAuthz`, `TestEnvoyOverGRPC`, `TestEnvoyConfiguredByXDS`) and against the decision engine (`TestRenderedRoutesAgreeWithTheEngine`) |
| Private access: HTTP/2 CONNECT over TLS 1.3 with mTLS | implemented | Both legs are TLS 1.3 and HTTP/2 CONNECT. Connector → relay is mTLS with certificates of the CA ([internal/relay](../internal/relay/relay.go)). Client → relay has one stream for each flow ([internal/h2connect](../internal/h2connect), [internal/tunnel](../internal/tunnel/tunnel.go)); the client's certificate is self-signed and proves the key of its grant, which the relay compares with the grant (`TestTheConnectionIsBoundToTheKeyOfTheGrant`). Each direction of a flow ends by itself and a forced end is a reset, over HTTP/2 and over the HTTP/1.1 kept for older clients (`TestTheUsersSideSpeaksBothProtocols`). The HTTP/2 layer is our own; it is tested against the client and the server of `golang.org/x/net`, with malformed and abusive peers and by fuzzing (`FuzzServer`), but nobody outside has reviewed it |
| Agent and connector in Rust, unprivileged process | implemented | [agent/crates](../agent/crates/); the agent has `#![forbid(unsafe_code)]` and opens only the connection to the control plane |
| A separate minimal privileged helper | implemented | `stit-sandbox` is a separate binary that changes uid/gid when started as root. [stit-nethelper](../agent/crates/stit-agent/src/nethelper.rs) alone holds `CAP_NET_ADMIN`; see §11 below. The probes still need a root agent |
| Control API in Go | implemented | [internal/control](../internal/control/server.go) |
| OpenAPI | implemented | [api/openapi.yaml](../api/openapi.yaml); `TestOpenAPIMatchesTheRoutes` compares its paths and methods with the routes, not the bodies |
| OIDC via an existing IdP | implemented | [internal/authn](../internal/authn/authn.go) (`go-oidc`, discovery, pinned issuer and audience); `TestOIDCVerification`. Run against Keycloak in CI: `stit login` with the authorization code flow through its sign-in page ([k8s-kind.sh](../scripts/k8s-kind.sh)); `amr` is a fixed claim there. Other providers were not tried |
| Stateless API process | implemented | Persistent state is in PostgreSQL, with it anomaly counts, profiles, findings and the state of learning (`TestAnomalyCountsAreSharedBetweenReplicas`). What one replica does wakes the instances that wait at the others through `NOTIFY` ([wake.go](../internal/store/wake.go), `TestARevocationReachesInstancesOfOtherReplicas`, two servers in one process on one database); while signals do not arrive instances are held for 2 s instead of 20 s. In memory are only caches: compiled policies by their hash, restrictions for 2 s and anomaly rules for 5 s |
| Local OPA with signed bundles | partial | Signed bundles and local evaluation exist. OPA is not used; the engine is [internal/decision](../internal/decision/engine.go). See [ADR 0001](adr/0001-native-decision-engine.md) |
| SPIFFE/SPIRE or an organisation CA | implemented | Organisation CA with SPIFFE URI SAN ([internal/identity](../internal/identity/)), and X.509-SVIDs from SPIRE: CI runs a SPIRE server and agent, fetches SVIDs through the Workload API and checks STIT's parser and mutual TLS with them ([test/spire](../test/spire/), `TestSpireIssuedIdentities`). Components read their certificate from files, so SPIRE-issued certificates are delivered by spiffe-helper or the agent's file output; there is no in-process Workload API client |
| PostgreSQL for configuration | implemented | [internal/store/postgres.go](../internal/store/postgres.go); `TestRowLevelSecurity`, `TestAppendOnly` |
| Transactional outbox | implemented | `outbox` table, `Enqueue` in the same transaction; `TestOutbox`. Delivery in [internal/run](../internal/run/) |
| Separate audit store with locked retention | implemented (checkpoints) | The events stay in the database; what vouches for them does not. `audit.anchorS3` writes every signed checkpoint into a bucket with Object Lock in compliance mode ([s3.go](../internal/audit/s3.go)): `TestLockedCheckpointsOutliveTheirCredentials` holds the credentials they were written with and can neither delete, replace, unlock nor hide them, on SeaweedFS ([s3-lock.sh](../scripts/s3-lock.sh)), run locally; its CI job has not run yet. Not tried on AWS. A full copy of the events goes to the SIEM (`audit.export`), whose retention is its own |
| Console in TypeScript and Vue | implemented | [ui/src](../ui/src/) |
| CLI | implemented | [internal/cli](../internal/cli/cli.go), `cmd/stit` |
| Terraform provider | implemented | [terraform/](../terraform/): `stit_policy` (propose), `stit_release` (release an approved revision), data source `stit_policy_revision`; approval stays with a person. `TestAccPolicyLifecycle` runs real Terraform (CI) and OpenTofu against a control plane |
| OpenTelemetry, Prometheus | implemented | Prometheus `/metrics` on every service's health listener (`stit_up`, `stit_ready`, `stit_events_total{event=…}` per reason code, runtime, version; `TestHealth`, smoke test). OpenTelemetry traces over OTLP/HTTP JSON from the control plane, gateway, broker and egress proxy with W3C `traceparent` ([internal/trace](../internal/trace/trace.go), `tracing` in each configuration): the gateway starts its own trace for every internet request and gives the application its own context, never the caller's (`TestTheApplicationContinuesTheGatewaysTrace`, `TestPublicListenersStartTheirOwnTraces`). Spans carry no user data. The relay and the Rust connector do not emit spans |
| SIEM export | implemented | `audit.export`: the whole trail in order, at least once, as syslog over TLS, NDJSON or Splunk HEC ([export.go](../internal/audit/export.go)); retention does not delete what has not arrived; `TestExportSendsEverythingInOrder`, and against a real rsyslog in CI ([siem-rsyslog.sh](../scripts/siem-rsyslog.sh)). Splunk itself was not tested. Notices still go through the signed webhook of the outbox |

### §3.2 Topologies

| Specification item | Status | Evidence or reason |
|---|---|---|
| Single server | implemented | [deploy/docker-compose.yml](../deploy/docker-compose.yml) and [deploy/systemd](../deploy/systemd/). Compose is for evaluation; its walk-through runs in CI ([compose-walkthrough.sh](../scripts/compose-walkthrough.sh)). Of the systemd units only the updater runs in CI |
| Private network or branch office, a pair of connectors | implemented (Linux routers) | Several connectors per site work (`TestT15ZoneOutageAccess` starts two). `stit policy firewall` writes the rules of the site's router from the policy: private services only from the connectors and from hosts of workloads allowed to use them, connectors only out to the relays and the control plane ([firewall.go](../internal/sandbox/firewall.go)). [site-firewall.sh](../scripts/site-firewall.sh) loads them on a real kernel and tries who gets where, also through a forgotten port forward (run locally on arm64; its CI step not yet). For nftables only; other makes of firewall take the same list by hand |
| Kubernetes | partial | Manifests and NetworkPolicy for the STIT components in [deploy/k8s](../deploy/k8s/), run in CI on a kind cluster of three nodes with Keycloak ([k8s-kind.sh](../scripts/k8s-kind.sh)): migrations, release, a session and its revocation, and what the network policies keep apart. For workloads `stit policy kubernetes` ([internal/sandbox/kubernetes.go](../internal/sandbox/kubernetes.go)) writes a service account and NetworkPolicy each and a ValidatingAdmissionPolicy that takes only declared pods; [k8s-admission.sh](../scripts/k8s-admission.sh) has an API server 1.38 refuse 36 deviations, and [k8s-workload.sh](../scripts/k8s-workload.sh) runs a declared pod on a kind cluster of two nodes and tries who reaches whom; both ran locally, their CI jobs not yet. [`stit-podsigner`](../cmd/stit-podsigner/) gives each pod the certificate of its workload (Kubernetes 1.37, [ADR 0014](adr/0014-certificates-for-pods.md)); [k8s-podcert.sh](../scripts/k8s-podcert.sh) has STIT's egress proxy know a pod by it, before and after a revocation, on a kind cluster, with the signer in it from its shipped Deployment and network policies (run locally; its CI job not yet). CNI integration does not exist |
| Large customer: dedicated instance, separate keys | implemented | Every installation has its own keys and CA. A pair of gateways per region is described in [operations.md](operations.md); `instances` divides the budgets of the policy between them, so that together they do not exceed it. `TestGatewayPair` (two gateways on one machine: exactly the allowed number of requests passes, and every visitor is served after one is lost), `TestSharesStayWithinTheLimit`. Two real regions have not been tried, see §10.1 |
| Import of signed bundles without an internet connection | implemented | Offline packages (contracts §7.4, `TestT10OfflinePackagesStandInForTheControlLink`) |
| OT and industry | partial | The agent is read-only ([stit-agent inventory](../agent/crates/stit-agent/src/inventory/mod.rs)). One industrial adapter exists: the connector lets only reads of listed addresses through to a Modbus TCP device, at a set rate, and no policy can allow a write (contracts §6.2.2; `TestAControllerIsOnlyRead`, unit tests in [modbus.rs](../agent/crates/stit-connector/src/modbus.rs)). Tried against a stand-in, not a real device. OPC UA, S7, PROFINET and the like are not understood |

## §4 Security-defining flows

### §4.1 Private service

| Specification item | Status | Evidence or reason |
|---|---|---|
| 1. A service with a fixed identifier, site and destination; the client does not supply the address | implemented | `Service` in [internal/policy/types.go](../internal/policy/types.go); `unknown_services_are_refused_and_the_destination_comes_from_the_bundle` |
| 1. A second administrator confirms a critical target | implemented | Every revision requires approval by a person who is not the author; there is no separate rule only for critical services. `TestPolicyLifecycle` |
| 2. The connector opens outbound mTLS connections to several zones | implemented | [stit-connector/src/tunnel.rs](../agent/crates/stit-connector/src/tunnel.rs); `the_relay_identity_is_enforced`, `TestT15ZoneOutageAccess` |
| 2. The relay checks organisation, site and service | implemented | [internal/relay/relay.go](../internal/relay/relay.go); `TestT01NoIdentityNoConnection` |
| 3. OIDC Authorization Code with PKCE | implemented | CLI ([internal/cli/login.go](../internal/cli/login.go)) and console ([ui/src/auth](../ui/src/auth/)); `TestAuthorizationCodeWithPKCE` |
| 3. Administrators confirm access with a passkey | implemented | A passkey step-up in STIT itself (`/v1/passkeys/...`), which the console runs. By default an `amr` from the identity provider (`hwk`, `fido`, `webauthn`, `swk`, `pop`) with a fresh sign-in is accepted too; `webauthn.required` ends that for administrators' changes and emergency access, which the CLI can then no longer make: `TestTheProvidersClaimCanBeMadeNotEnough` |
| 3. An AI agent with a workload identity and a delegated right | implemented | [internal/control/operations.go](../internal/control/operations.go), [delegated.go](../internal/control/delegated.go); `TestDelegation` |
| 4. Check of user, device, service, purpose, time, risk, policy and budget | implemented | `AccessPolicy` fields and `AuthorizeAccess`; `TestAccess`, `TestAccessWindowAndSessionBudget` |
| 4. A short-lived signed grant bound to the client's key | implemented | [internal/grant](../internal/grant/); `TestIssueRequiresKeyBinding`, `TestVectors` |
| 5. The connector independently checks signature, audience, expiry, key proof and single-use identifier | implemented | [stit-core/src/grant.rs](../agent/crates/stit-core/src/grant.rs); shared vectors in [testdata/vectors](../testdata/vectors/) |
| 6. Revocation closes active flows | implemented | `a_revocation_notice_closes_the_live_flow`, `TestSessionsAndRevocation`, `TestT09RevokingAParentEndsEveryDescendant` |
| 6. After an interruption only the transport is re-established, without replaying bytes | implemented | The connector does not replay bytes; the client pool retries only refusals before the flow is established (`TestOnlyStatesOfAZoneAreRetried`) |
| TCP: half-close, backpressure, per-flow limits, timeouts | implemented | `tunnel_relays_bytes_and_preserves_half_close`, `a_slow_destination_slows_the_client_instead_of_filling_memory`, `concurrent_flows_per_session_are_limited`, `unreachable_destinations_and_idle_flows` |
| Fair scheduling of flows | implemented | Ceilings per session, connector and relay. With `maxFlows` set, the last quarter of a relay's places goes only to organisations and people below their share ([fair.go](../internal/relay/fair.go); `TestOneOrganisationCannotTakeEveryFlow`, `TestOnePersonCannotTakeEveryFlow`). Shares are equal unless `weights` gives an organisation more (`TestAnOrganisationCanHaveMoreShares`). With `maxMegabitsPerSecond` set, a full relay divides its bandwidth among organisations by the same weights and among the people of one equally, whatever number of flows each has ([line.go](../internal/relay/line.go); `TestBandwidthIsDivided`, `TestSmallMessagesPassAFullLine`, and with a real connector `TestAFullRelayIsSharedByPeopleNotByFlows`). The gateway does not divide bandwidth |
| UDP, multicast, industrial protocols | partial | UDP: a private service with `protocol: udp` goes through the same grant, tunnel, limits, revocation and record, one flow per client address (contracts §6.2.1, `stit connect --udp`); `datagrams_keep_their_borders_and_come_from_the_destination_only`, `a_datagram_flow_ends_with_its_right_and_not_with_a_lost_answer`, and `TestEndToEnd` with the installed programs. It runs inside TCP, so a lost packet delays the ones after it: fit for names, monitoring and queries, not for voice. Multicast is refused: a grant names one receiver. Of the industrial protocols Modbus TCP is understood (contracts §6.2.2); others over TCP or UDP pass as bytes |

### §4.2 Public HTTP and API

| Specification item | Status | Evidence or reason |
|---|---|---|
| Order from cheap to expensive checks | implemented | Package description in [internal/gateway/strict.go](../internal/gateway/strict.go); `TestConnectionLimit`, `TestIdentityRoutesAndBudget` |
| Limits on connections, headers, body and decompression | implemented | `Listener.MaxConns`, `RouteLimits`; `TestConnectionLimit`, `TestArchiveExpansionIsMeasured` |
| Removal of externally supplied identity headers | implemented | `internalHeader` in [gateway.go](../internal/gateway/gateway.go); `TestIdentityHeadersAreCreatedOnlyByTheGateway` |
| Trust in a forwarded address only from an approved proxy | implemented | `TrustedProxies`, `clientAddress` |
| Refusal of ambiguous lengths, paths and unknown methods | implemented | `CheckHead`, `CheckPath`; `TestT03AmbiguousRequestsNeverReachTheApplication`, `TestCheckPath` |
| Refusal of duplicate JSON keys | implemented | [internal/strictjson](../internal/strictjson/); `TestValidate` |
| The backend processes the same resource the decision was made for | implemented | The gateway writes a new request for the backend; `TestBackendSeesExactlyWhatWasDecided`, `TestPipelinedRequestsAreEachChecked` |
| Positive schema for new APIs | implemented | [internal/schema](../internal/schema/); `TestValidate`, `TestCompileRejectsUnbounded` |
| Legacy applications: simulation first and reporting of deviations | implemented | Simulation compares the candidate with recorded decisions ([internal/simulate](../internal/simulate/)). `contract: report` on a route records bodies outside the schema (`gateway.reported`) and lets them through; ambiguity, sign-in and size limits stay enforced, and a sensitive route cannot use it; `TestContractCanOnlyReport` |
| Webhook verified over the original bytes | implemented | `verifyWebhook`; `TestWebhookIsVerifiedOverReceivedBytes` |
| WebSocket: duration, number and size of messages | implemented | [websocket.go](../internal/gateway/websocket.go); `TestWebSocketIsBoundedAfterUpgrade` |
| Static content without running the application | implemented | `serveStatic`; `TestStaticContentAndExpiredPolicy` |
| Upload to quarantine, archive limits, approval for publication | implemented | [quarantine.go](../internal/gateway/quarantine.go); `TestUploadsGoToQuarantine`, `TestArchiveExpansionIsMeasured` |
| Without local authorisation: private routes are refused, only the static profile remains | implemented | The `policy_expired` branch in `ServeHTTP`; `TestStaticContentAndExpiredPolicy` |
| Limits on response size and structure | implemented | `maxResponseBytes` and the response schema; `TestResponsesAreBounded` |
| HTTP/2 and HTTP/3 on the public side | implemented | HTTP/2 over TLS: every request is written as the HTTP/1.1 head it stands for and judged by the same `CheckHead` ([http2.go](../internal/gateway/http2.go)), and requests open at the same time count against the connection limit; `TestHTTP2IsJudgedLikeHTTP1` (raw frames), `TestTheChosenProtocolIsTheOneSpoken`, `TestStreamsCountAgainstTheConnectionLimit`. WebSocket stays on HTTP/1.1. HTTP/3 is served by `stit-gateway-http3` ([http3/](../http3/), a separate module on `quic-go`; contracts §6.5): the same gateway and the same rules, one limit for all protocols, no early data; `TestHTTP3IsJudgedLikeHTTP1` (raw frames), `TestConnectionsAndRequestsShareOneLimit`, `TestEarlyDataIsNotTaken`, and `TestCurl` with the HTTP/3 of curl where there is one. Run locally on loopback; no load was measured and no browser tried |

## §5 What happens after an application is taken over

### §5.1 Execution isolation

| Specification item | Status | Evidence or reason |
|---|---|---|
| Declaration of executables, paths, UID/GID, egress and budgets per service | implemented | `Workload.spec.sandbox` in [internal/policy/types.go](../internal/policy/types.go); the launcher profile in [internal/sandbox](../internal/sandbox/sandbox.go); `TestSandboxArtefacts` |
| The "compatible" profile | implemented | By default requires `no_new_privs` and `rlimits`. `stit policy unit` writes a systemd unit with the same declaration and cgroups v2 limits, and with `--apparmor` a MAC profile ([apparmor.go](../internal/sandbox/apparmor.go)); [unit-systemd.sh](../scripts/unit-systemd.sh) tries both from inside on two versions of Ubuntu in CI, the AppArmor profile also alone. There is no SELinux policy |
| The "isolated" profile | implemented | Landlock (files and TCP ports), seccomp deny list, rlimits, dedicated user ([stit-sandbox](../agent/crates/stit-sandbox/)); `linux_enforcement.rs`, `t04_takeover.rs`. A network of its own with nothing but loopback (`private_network`), in the launcher and in the systemd unit, for workloads reached over Unix sockets: `a_private_network_leads_nowhere` (TCP, UDP, abstract sockets), [unit-systemd.sh](../scripts/unit-systemd.sh); it is chosen per workload, and one that lists ports stays in the host's network. `stit policy container` writes the workload as a rootless Podman container ([container.go](../internal/sandbox/container.go)): the approved image by digest, no capabilities, only its own files, the launcher inside, and connections that leave as the workload's account, so its nftables chain holds them; `--gvisor` puts gVisor's kernel between it and the host's, without the launcher's port and program rules. [container-podman.sh](../scripts/container-podman.sh) tries both, with and without the chain; run on arm64 Linux, not yet in CI. The agent's probes do not look inside the container |
| The "ephemeral" profile (`ephemeral`) | implemented | A Firecracker machine per job, without a network, with the rest of the profile applied inside ([vm.rs](../agent/crates/stit-sandbox/src/vm.rs), [ADR 0013](adr/0013-ephemeral-profile-in-a-microvm.md)); run with real KVM in CI ([microvm.rs](../agent/crates/stit-sandbox/tests/microvm.rs)). Tried on x86-64 in CI and on arm64 locally; Firecracker's jailer is not used |
| Limits on processes, memory, files | implemented | rlimits in the launcher; `no_new_privs_seccomp_and_rlimits_are_visible_to_the_workload` |
| Limits on CPU, logs and disk space | implemented | Two ways, chosen by how the application is started. The generated systemd unit: `CPUQuota`, the quota of the application's account and a journal of its own ([unit-systemd.sh](../scripts/unit-systemd.sh) writes 90 MB against a limit of 16 MiB). The launcher ([ceilings.rs](../agent/crates/stit-sandbox/src/ceilings.rs)): a control group, the same quota and a log file that never outgrows its limit; what it cannot keep it reports, and with `cpu_limit`, `disk_limit` or `log_limit` in `require` nothing starts. [ceilings.rs](../agent/crates/stit-sandbox/tests/ceilings.rs) burns two processors against a limit of 20 %, fills a disk of 4 MiB and floods a log of 64 KiB on Linux 6.8 (arm64); not yet in CI, and not yet around a machine of its own. A disk limit needs a file system with user quotas. The agent's probes do not test these limits |
| If a required capability is not available, the profile is not active | implemented | Exit status 78 and `{"active": false, "missing": [...]}`; `contract_profile_is_refused_with_every_mechanism_missing`, `an_unknown_requirement_is_never_satisfied` |
| eBPF monitoring of processes and connections | implemented | Optional [stit-watcher](../agent/crates/stit-agent/src/watch/mod.rs), a process of its own with four capabilities and no root: every `connect`, every `sendto` over an unconnected UDP socket and every started program is counted in the kernel per account, so short connections and UDP are no longer missed. Programs outside `sandbox.execute` become `unexpected-program` findings. Tried on Linux 6.8 (arm64) as root and under [its unit](../scripts/watcher-systemd.sh); not yet on x86-64. A program is known by its name only, and nothing is stopped here: that is the sandbox's work. `what_is_over_before_anyone_looks_is_still_counted`, `TestDatagramsAndUnexpectedProgramsAreFindings` |
| Isolation evidence from inside, with the application's identity | implemented | `stit-sandbox probe`, wrapped as evidence in [stit-agent/src/evidence.rs](../agent/crates/stit-agent/src/evidence.rs); `lying_launcher_does_not_pass` |
| PHP-FPM: independent pools and sockets | implemented | `stit policy unit --php-fpm` writes the configuration of a master for one application, with its own socket, directories, memory and workers from the Workload ([fpm.go](../internal/sandbox/fpm.go)); a real PHP-FPM serves a script within those limits in `TestPHPFPMServesWithinTheLimits`. Dedicated users close another application's Unix socket (`t04_dedicated_users_close_another_applications_unix_socket`) |
| Node.js and JVM: a separate profile because of JIT | implemented | Without `allowJit` neither the generated unit (`MemoryDenyWriteExecute`) nor the launcher (`PR_SET_MDWE`, Linux 6.3) lets a process make memory executable; `a_workload_cannot_make_memory_executable`. On an older kernel the launcher reports the profile as not active |
| Python worker with a single job | implemented | `stit-sandbox jobs` ([jobs.rs](../agent/crates/stit-sandbox/src/jobs.rs), unit [stit-jobs@.service](../deploy/systemd/stit-jobs@.service)) starts the worker anew for every input, kills what it left and makes its directory anew; `tests/jobs.rs`. [jobs-systemd.sh](../scripts/jobs-systemd.sh) runs a Python worker as `report-worker` under the unit. A queue of jobs in machines of their own: `a_queue_gives_every_job_a_machine`, `TestScenariosForEphemeralJobs`. All tried on arm64 Linux, their CI steps not yet |
| Thin libraries for PHP, TypeScript, Go, Python, Java, .NET | implemented | Go ([internal/grant](../internal/grant/), [internal/tunnel](../internal/tunnel/)) and Python, TypeScript, PHP, Java and .NET ([clients/](../clients/)); each one's proof for the golden vector is byte-identical to Go's, and each is tested in CI against a recording server |

### §5.2 Network egress and lateral movement

| Specification item | Status | Evidence or reason |
|---|---|---|
| The starting state is refusal | implemented | [internal/egress](../internal/egress/egress.go); `TestTheStartingStateIsRefusal`. Holds only if the workload has no path other than the proxy |
| The local agent enforces allowed flows | implemented (nftables) | The host agent applies each workload's output chain from the signed bundle (contracts §7.3, [netlayer_linux.rs](../agent/crates/stit-agent/tests/netlayer_linux.rs)); Landlock restricts TCP ports in the launcher |
| A separate network layer repeats critical prohibitions | implemented (nftables) | The control plane puts each workload's output chain in the site bundle; the host agent applies them in one `nft -f` transaction ([netlayer.rs](../agent/crates/stit-agent/src/netlayer.rs), contracts §7.3). Proved on a real kernel as root in CI: the account reaches its listed destination and not another application's local service, other accounts are untouched ([netlayer_linux.rs](../agent/crates/stit-agent/tests/netlayer_linux.rs)). The Kubernetes NetworkPolicy is still only generated |
| 1. Inventory: IPv4, IPv6, local sockets, interfaces | implemented | [stit-agent/src/inventory](../agent/crates/stit-agent/src/inventory/); `tests/inventory.rs` |
| 1. Inventory: cloud security groups, published ports, load balancers, VPN | implemented (AWS and Docker exports) | `stit inventory network` takes the openings from the exports of `aws` and `docker inspect` and nothing else; other providers go through a neutral form ([internal/netinv](../internal/netinv/), contracts §9.1). The control plane compares them with the released policy and reports what leads to a private service without the connector: `TestAWSExports`, `TestPublishedPorts`, `TestSecretsOfAnExportStayBehind`, `TestOpeningsAroundTheConnectorAreFindings`. The test exports are written after the documented format; it was not tried on a real AWS account. Somebody has to run the export: STIT does not poll the account |
| 2. Destinations from the registry, a controlled resolver | implemented | The proxy resolves names itself; `TestRegisteredServiceIsReachedByNameOnly` |
| 2. Check of the final IP address on every connection, including redirects | implemented | Every resolved address is checked, redirects are not followed; `TestTheFinalAddressDecides`; address classes in [internal/netguard](../internal/netguard/) |
| 3. Application-level broker for method and path | implemented | The proxy opens TLS itself when the rule has methods or paths; `TestAllowedRequestLeavesEncryptedAndChecked` |
| The egress proxy as a running component | implemented | [`cmd/stit-egress`](../cmd/stit-egress/) with policy synchronisation; `TestGatewayAndBroker` in [test/smoke](../test/smoke/) runs it as a sidecar and checks refusal and pass-through |
| 4. Sending email by template and to a confirmed recipient | implemented | `mail.send` ([mail.go](../internal/broker/mail.go), contracts §11.5); `TestMailGoesByTemplateToTheConfirmedAddress`, `TestMailTravelsOverVerifiedTLS`. Templates are plain text |
| 5. Limiting columns and objects before they enter the process | implemented | `result.fields`, `maxRows`, `maxBytes` in `OperationPolicy`, the `lim` claim in the grant; `TestReadOwnOrder`, `TestT05ForeignDataNeverLeaves` |

### §5.3 Operation and secrets broker

| Specification item | Status | Evidence or reason |
|---|---|---|
| The broker accepts only named operations | implemented | `Register` in [internal/broker/broker.go](../internal/broker/broker.go). Operations: `order.read`, `order.search`, `order.refund`, `report.generate`, `mail.send`, `export.create`, `export.read`, `license.issue`, `license.revoke` |
| The broker finds the actual resource itself | implemented | `Load` in the operation definition; `TestT05ForeignDataNeverLeaves` |
| Example A — reading an order | implemented | [internal/broker/orders.go](../internal/broker/orders.go); `TestReadOwnOrder`, `TestT05ForeignDataNeverLeaves` |
| The same rule for cache, pool and search | implemented | `TestT05ForeignDataNeverLeaves` (cache), `TestT05PoolKeepsOrganisationsApart` (pool, requires PostgreSQL) |
| The same rule for export and asynchronous jobs | implemented | Exports: `export.create` and `export.read` ([export.go](../internal/broker/export.go), contracts §11.6; `TestExportIsBoundedAndExpires`). Deferred operations go through revocation, policy, object and budget again when their turn comes (contracts §11.7; `TestADeferredOperationIsDecidedAgain`). Jobs of the application's own queue are not seen by STIT; each operation they ask for is |
| Example B — license: one entitlement per confirmed purchase | implemented | [internal/broker/licensing.go](../internal/broker/licensing.go); `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT14OnlyAConfirmedPurchaseEarnsALicense` |
| The signer itself checks the entitlement from an independent confirmation | implemented | [internal/broker/licsigner.go](../internal/broker/licsigner.go), `cmd/stit-license-signer`; payment confirmation of type `stit-payment+jwt` |
| An HSM keeps the key | implemented | The licence signer's, the control plane's and the cosigner's keys can stay in a PKCS#11 device behind `stit-hsm` ([hsm/](../hsm/), a separate module; contracts §15; `TestControlPlaneKeysInTheDevice`, `TestOnlyNamedUsersReachAKey`, against SoftHSM) or in HashiCorp Vault's transit engine ([internal/keys/vault.go](../internal/keys/vault.go), `TestControlPlaneKeysInVault`). No hardware device has been tried |
| Interruption between signing and writing: reconciliation by stable ID | implemented | `TestT14ReconciliationFinishesWithoutSigning` |
| A refund opens a revocation procedure | implemented | A refund opens a case, also when it arrives while the licence is being issued; a person decides once (`license.revoke`); the signer revokes only against the ledger's signed refund and returns a signed list for products without a connection (contracts §11.5; `TestARefundedLicenceIsRevokedByAPerson`, `TestARefundDuringIssuanceOpensTheCase`, `TestAnInterruptedRevocationIsFinishedByTheSameDecision`). Delivering the list to the products is the deployment's matter |
| Databases, level 1: TCP tunnel and the existing DB role | implemented | `TestT16NormalFlows` (PostgreSQL through the tunnel when the database is available) |
| Databases, level 2: protocol proxy | implemented (PostgreSQL) | `stit-sqlproxy` ([sqlproxy/](../sqlproxy/), a separate module; contracts §14): `spec.sql` of a service allows groups of statements, decided with PostgreSQL's own parser over the whole tree, and bounds rows, bytes and time; the database repeats read only and the timeout. Tested against PostgreSQL (`TestReadingSessionReadsAndNothingElse`, `TestVolumeIsBounded`, `TestSessionsLiveUnderTheirRule`). The rule applies per service, not per person: the tunnel does not tell the proxy who the session belongs to. MySQL and Redis have no proxy |
| Databases, level 3: business operation broker | implemented | [internal/broker](../internal/broker/) |
| Clearing the organisation context in the pool | implemented | `TestTenantContextDoesNotLeakThroughPool` |

## §6 Defence against distributed automation

| Specification item | Status | Evidence or reason |
|---|---|---|
| Provider and edge layer | not implemented | Outside the scope of the code; the gateway has only a connection ceiling and a header deadline |
| Session layer: active connections, duration, flows per identity | implemented | `maxFlowsPerSession`, `maxSessionSeconds`, `sessionsPerPrincipalPerHour`; `concurrent_flows_per_session_are_limited`, `TestAccessWindowAndSessionBudget` |
| Application layer: weighted requests, 429 with Retry-After | implemented | `Route.cost`, `RouteBudget`; `TestWeightedBudget`, `TestIdentityRoutesAndBudget` |
| A deferred job instead of a refusal | implemented | `deferSeconds` of a binding operation: with the budget empty it is accepted (202), waits in the broker's database and is decided again before it takes place ([deferred.go](../internal/broker/deferred.go), contracts §11.7; `TestAnOperationWaitsForItsBudget`, `TestADeferredOperationIsDecidedAgain`, `TestTheQueueIsBounded`). For broker operations; the public gateway answers 429 |
| Data layer: rows, bytes, fields | implemented | `ResultSpec`; `TestReadOwnOrder` |
| Business impact layer: amount, number of licenses, additional approval | implemented | `OperationLimits`; `TestAmountLimitsAndApproval`, `TestLicenseConditions`, `TestT07ApprovalIsBoundToWhatWasApproved` |
| An aggregate service ceiling regardless of the number of identities | implemented | `TestT08SharedCeilingsHoldForAThousandClients`, `TestConcurrentSharedCeiling`, `TestWeightedSharedPool` |
| One consistent ledger for several zones | implemented | `budget_windows` table; `TestBudgetLedger`, `TestT06OneGrantOneBindingResult` |
| With the ledger unavailable there are no new critical quotas | implemented | `TestUnavailableFailsClosed` |
| Separate capacity for revocation, telemetry and recovery | implemented | Revocation goes over the control channel (`/agent/v1/sync`), separate from the data path. In the database, telemetry can neither be kept out by ordinary work nor take the connection kept for revocation and recovery (§2). Calculations leave a part of the processors free, and a part of the host's line can be kept for the control channel (§2) |

### §6.1 AI acting on behalf of a user

| Specification item | Status | Evidence or reason |
|---|---|---|
| Process identity, owner, task ID, deadline, cost limit, tool set | implemented | `Delegation` in [internal/control/model.go](../internal/control/model.go); `TestDelegation` |
| A sub-agent inherits the intersection of rights and consumes the same budget | implemented | `delegateChild` in [operations.go](../internal/control/operations.go); `TestDelegation` |
| No infinite delegation | implemented | `MaxDelegationDepth` (3 by default) |
| Revoking the parent cuts all related sessions | implemented | `TestT09RevokingAParentEndsEveryDescendant` |
| The content of documents and tool responses grants no rights | implemented | Rights come only from the delegation record and the policy; there is no path by which content changes `Tools` |
| A risky order on a separate trusted surface | implemented | The approval is bound to the exact amount, recipient and subject ([internal/approval](../internal/approval/)). With `approvals.origin` it is given only on a page with an origin, a listener and a program of its own ([internal/control/surface.go](../internal/control/surface.go)): the approver's passkey signs the hash of what the page shows, a signature made on the console's origin or for another request is refused, characters that hide or turn text are written out. `TestOperationsAreApprovedOnThePageOnly`, `scripts/passkey-e2e.sh` in Chrome. The page is served by the control plane itself, so it protects from a console or an application that was taken over, not from a control plane that was; and it runs in the same browser |
| A data change invalidates the approval | implemented | `TestT07ApprovalIsBoundToWhatWasApproved` |

### §6.2 Anomaly detection

| Specification item | Status | Evidence or reason |
|---|---|---|
| Deterministic thresholds and deviation from a profile | implemented | [internal/anomaly](../internal/anomaly/); `TestAbsoluteThresholdRestrictsOneIdentityForAWhile`, `TestDeviationFromTheIdentitysOwnProfile`. Measured per identity: refusals everywhere, and at the brokers the cost of operations and the records they returned (`TestReadingFarMoreThanUsualIsNoticed`). Public routes and tunnel traffic are not measured |
| Learning stops during an incident | implemented | `TestLearningStopsDuringAnIncident` |
| A rule change requires confirmation | implemented | `TestRulesChangeOnlyWithASecondPerson` |
| The automatic reaction is only a time-limited quota reduction | implemented | `TestTheAutomaticReactionCannotBeWide`, `TestAnomalyReactionIsNarrowBoundedAndRecorded` |
| Profiles persistent and shared between replicas | implemented | [internal/control/anomalyshared.go](../internal/control/anomalyshared.go); `TestAnomalyCountsAreSharedBetweenReplicas`, `TestAnomalyProfileIsLearnedFromEveryReplica` |
| Models | not implemented | Deliberately; see [ADR 0010](adr/0010-deterministic-anomaly-detection.md) |

## §7 Policy and identity contract

| Specification item | Status | Evidence or reason |
|---|---|---|
| Decision order: identity, denies, environment, service, object, quota | implemented | Phases `identity`, `mandatory`, `environment`, `service`, `object`, `quota` in [internal/decision/types.go](../internal/decision/types.go); `TestOperationDenials` |
| An explicit deny takes precedence; without an allow the request is refused | implemented | `TestMandatoryDenyMatching`, `TestAccess` |
| An unknown field or incompatible version is refused at publication | implemented | Strict parsing in [internal/policy/parse.go](../internal/policy/parse.go); `TestRejections`, `TestUnmarshalUnknownField` |
| Document kinds | implemented | `Service`, `Workload`, `AccessPolicy`, `OperationPolicy`, `RoutePolicy`, `EgressPolicy`, `MandatoryDeny`, `PolicyTest` (`apiVersion: stit/v1`) |
| The `OperationPolicy` example from the specification | implemented | The same fields in `OperationPolicySpec`; example in [examples/workshop/target/40-operations.yaml](../examples/workshop/target/40-operations.yaml); `TestTargetExampleCompilesClean` |
| Grant content (issuer, audience, subject, service, operation, resource, parameter hash, intent, times, revision, key binding) | implemented | [internal/grant](../internal/grant/); [contracts.md](contracts.md) §3 |
| An explicit algorithm list, no key selection from the request | implemented | [internal/jose](../internal/jose/); `TestStrictInputs` |
| A single-use grant reserved atomically | implemented | `TestConcurrentSingleUse`, `TestReplayStore`, `TestT06OneGrantOneBindingResult` |
| Repeating the same intent returns the previous result | implemented | The `replayed` flag in the broker's response; `TestT14InterruptedIssuanceYieldsOneLicense` |

### §7.1 Administrative roles

| Specification item | Status | Evidence or reason |
|---|---|---|
| Roles: service owner, security review, operator, auditor, emergency access | implemented | Constants in [internal/authn/authn.go](../internal/authn/authn.go); read from the `stit_roles` claim |
| Security review does not approve its own proposal | implemented | `ErrSelfApproval`, a database trigger; `TestRevisionsAndApprovals` |
| The operator does not change the content of a signed bundle | implemented | The cosigner recompiles the source and compares the content; `TestCosignRefusals` |
| The auditor sees redacted events | implemented | `redact` in [internal/control/views.go](../internal/control/views.go); `TestAuditTrail` |
| Emergency access: limited time, independent channel, no deletion of traces | implemented | `POST /v1/break-glass`, the `breakglass` message in the outbox; `TestBreakGlassAndContainment` |
| SSO via OIDC | implemented | [internal/authn](../internal/authn/authn.go) |
| SCIM | implemented | SCIM 2.0 `/scim/v2/Users` and `/Groups` ([internal/control/scim.go](../internal/control/scim.go)); a token per organisation (only SHA-256 in the configuration). Deactivation or deletion revokes everything issued to the person in all environments and blocks new logins; reactivation allows a new login without restoring the old. Groups are only stored — rights are still granted by policy. `TestSCIMDeprovisioningCutsAPersonOff` |
| Passkeys for privileged changes | implemented | WebAuthn in STIT ([internal/control/passkeys.go](../internal/control/passkeys.go), `webauthn` in the control configuration): registration (the first needs a fresh sign-in, every further one a step-up), step-up bound to the sign-in that made it and as long-lived as a fresh sign-in, clone detection; a privileged change accepts it as a strong, fresh sign-in (`TestPasskeyStepUpForPrivilegedChanges`, virtual authenticator). The console offers "Confirm with a passkey" wherever a change is refused for want of a strong sign-in, registering a first passkey when needed ([ui/src/lib/passkey.ts](../ui/src/lib/passkey.ts)); the `amr` path stays for identity providers that do the ceremony themselves, unless `webauthn.required` closes it. `scripts/passkey-e2e.sh` runs the ceremony in Chrome with a virtual authenticator |
| Two hardware keys for recovery | implemented | People see, add and remove their keys in the console; a lost key is removed only with another one, and a security reviewer resets the keys of somebody who lost them all ([internal/control/passkey_keys.go](../internal/control/passkey_keys.go)). `webauthn.hardwareKeys: 2` refuses approving and releasing policy to people without a spare; emergency access is never held back, so its holders are checked by hand. `TestALostKeyIsReplacedWithTheSpare`, `TestPolicyNeedsPeopleWithASpareKey`; `scripts/passkey-e2e.sh` does it in Chrome. Procedure: [operations.md](operations.md). With `webauthn.attestation` only keys count whose maker vouches for them, of the models listed, and the change has to be confirmed with one ([attestation.go](../internal/control/attestation.go), `TestHardwareKeysAreThoseTheirMakerVouchesFor`). The check was also run once over the registrations of real YubiKeys that Yubico publishes: all eight in the `packed` format passed with its CA, the U2F ones, which name no model, did not. Nobody has yet used STIT with a physical key in hand |
| Two-person confirmation and fresh authentication for the most sensitive operations | implemented | `privileged` in `server.go`, revision and operation approvals; `TestPolicyLifecycle` |

### §7.2 Distribution and revocation

| Specification item | Status | Evidence or reason |
|---|---|---|
| The bundle carries revision, hash, target, schema version, minimum agent version, activation and expiry time | implemented | Manifest in [internal/bundle](../internal/bundle/) and [stit-core/src/bundle.rs](../agent/crates/stit-core/src/bundle.rs); `TestVectors` |
| Signing only after approval | implemented | [internal/signer](../internal/signer/signer.go); `TestCosignRefusals` |
| Signing only after the tests pass | implemented | `PolicyTest` documents say what the policy must decide. The control plane runs them before it stores a revision, and the independent signer once more before it signs ([tested.go](../internal/compile/tested.go)); `requireTests` makes it refuse a policy without any; `TestPolicyTestsDecide`, `TestCosignRunsThePolicysTests` |
| Monotonic revision, atomic replacement, confirmation with the hash or a refusal reason | implemented | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected`, `TestT10OldAndUnsignedPoliciesAreNotTaken` |
| Rollback as a new revision that preserves revocations | implemented | `TestRollbackKeepsRevocations`, `TestRollback`, `TestCosignIsMonotonicAcrossRestarts` |
| A priority channel for urgent revocations | implemented | A revocation wakes instances waiting in a long `/agent/v1/sync` poll (`TestRevocationWakesWaitingInstances`, `revocations_from_the_control_plane_close_flows_too`), on database connections kept for it. The connector could also take a notice through the tunnel (`POST /stit/v1/revocations`, `Relay.Broadcast`); nothing uses that, because a relay would have to read the revocations of every organisation, and the relay is the part that is trusted with nothing |
| The operator sees instances that have not confirmed | implemented | `GET /v1/revocations`, `GET /v1/releases/{id}` (statuses `confirmed`, `pending`, `rejected`, `silent`) |

## §8 Data, API and organisation isolation

### §8.1 Domain and persistent records

The tables are in [internal/store/migrations/0001_init.sql](../internal/store/migrations/0001_init.sql).
Most control plane entities are JSON documents in the `documents` table
(kinds in [internal/control/model.go](../internal/control/model.go)).

| Specification item | Status | Evidence or reason |
|---|---|---|
| Organization / Environment | implemented | `tenants` table; the environment is a column. Owner, region and the retention of the audit trail are fields of the organisation in the control configuration (`tenants[]`), shown by `/v1/me`: an organisation whose region is not the control plane's keeps it from starting, the retention is applied per organisation; `TestAnOrganisationHasRegionOwnerAndRetention`. They are not entered through the API |
| Site / Connector | implemented | The `instance` document (identity from the certificate, version, last confirmation); `TestInstanceIdentityComesFromTheCertificate` |
| Workload / Service | implemented | Part of the policy source in `policy_revisions` |
| Dependency | implemented | Declared: `holds` and `EgressPolicy`. Learned: the host agent reports outbound connections per account, the control plane keeps them per workload with the hosts that saw them and an expiry of seven days ([dependencies.go](../internal/control/dependencies.go), `GET /v1/dependencies`); one the policy does not name is a finding and allows nothing; `TestLearnedDependenciesNeedApproval`. Connections shorter than the reporting interval, and UDP, are seen only where `stit-watcher` runs |
| PolicyRevision / Approval | implemented | Tables `policy_revisions` and `approvals`, composite foreign key on the hash; `TestRevisionsAndApprovals` |
| Session / Grant | implemented | Documents `session` and `delegation`; `TestSessionsAndRevocation` |
| Reservation / Outcome | implemented | `budget_windows`, `replay_uses`, the `issuance` document; `TestBudgetLedger`, `TestT14InterruptedIssuanceYieldsOneLicense` |
| Finding / Evidence | implemented | Documents `finding` and `evidence`; `TestInventoryFindingsAndCoverage` |
| AuditEvent | implemented | `audit_events` table with the source sequence number and a hash chain; `TestAuditChain`, `TestEventGapsAreRecorded`, `TestTrackerSeesGapsAndDuplicates` |
| `tenant_id` in every table and composite foreign keys | implemented | Migration; `TestRowLevelSecurity` |
| Separate DB roles | implemented | Role `stit_app` (`NOBYPASSRLS`), `FORCE ROW LEVEL SECURITY`; `TestRowLevelSecurity`, `TestAppendOnly` |
| Separation of cache, queues and search per organisation | implemented | Caches: every key begins with the organisation, whose name cannot contain the separator; the broker cache and the connection pool are tested (`TestT05PoolKeepsOrganisationsApart`). Queues: whoever waits for a database connection or for a calculation is served one organisation after the other ([internal/turns](../internal/turns/)), so that the one with thirty requests waiting holds up another by two at most, not by all (`TestOneOrganisationCannotFillTheQueueForTheDatabase`, `TestTurns`); flows wait in the relay the same way (`TestOneOrganisationCannotTakeEveryFlow`); the event queue of an enforcement point belongs to one organisation. Objects: the checkpoints in S3 lie under the name of the organisation and are listed only there ([s3_test.go](../internal/audit/s3_test.go)). There is no search engine: the audit trail is searched in the database, under row security (`TestOrganisationsAreIsolated`). Urgent work, a revocation, waits for nobody |
| Separation of backups and exports | implemented | An export is a document of its own organisation with an owner, listed columns and an end (`TestExportIsBoundedAndExpires`), in the same database as the orders. [tenant-backup.sh](../scripts/tenant-backup.sh) backs up one organisation under row security, so that the database leaves out the others, and restores it into an empty installation ([recovery.md](recovery.md)): `TestBackupOfOneOrganisation`. The file is not encrypted by STIT |
| A separate database, KMS key and instance for stricter customers | implemented | As an installation of their own, with its own CA, database and keys, in its own Vault transit mount if wanted ([recovery.md](recovery.md)); an organisation moves there with its backup. `TestInstallationsTrustNothingOfEachOther`: with the same names in both, a grant, a connector's and an application's certificate of one are refused in the other. Within one installation organisations share the database and the platform keys |

### §8.2 API v1

The actual route table is in `Handler()` and `InstanceHandler()`
([internal/control/server.go](../internal/control/server.go)); the description is
in [api/openapi.yaml](../api/openapi.yaml).

| Specification item | Status | Evidence or reason |
|---|---|---|
| `GET /v1/services` | implemented | `listServices`; protection level and evidence age; `cursor` parameter |
| `POST /v1/policies/validate` | implemented | `validatePolicy`; `TestPolicyLifecycle` |
| `POST /v1/simulations` | implemented | `simulate`; report with `newAllows`, `newDenials`, `affected`, `blindSpots`; `TestChangesAreCounted` |
| `POST /v1/releases` with 202 | implemented | `createRelease`; the field is `expectedStable`, 412 `stale_revision` when it does not match |
| `GET /v1/releases/{id}` | implemented | `getRelease` |
| `POST /v1/sessions/{id}/revoke` | implemented | `revokeSession`, 202 and a path for confirmations (`/v1/revocations?epoch=`) |
| `POST /v1/operations/{name}/authorize` | implemented | On the instance API (mTLS); `TestAuthorizeOperation` |
| `GET /v1/exposure/{service}` | implemented | `exposureOf`, parameters `revision` and scenario |
| `GET /v1/audit` | implemented | `listAudit`, filters and `after`/`before`; redacted by role |
| `Idempotency-Key` bound to organisation, subject, method and body | implemented | `user` in `server.go`; `TestIdempotency`, `TestIdempotencyAndPreconditions` |
| The same key with different content returns 409 | implemented | Code `idempotency_key_reused` |
| `If-Match` and 412 | implemented | For drafts and the management document (`precondition` in [policies.go](../internal/control/policies.go)); without the header 428 |
| The existence of another organisation's resources is not revealed | implemented | `TestOrganisationsAreIsolated`, `TestNoExistenceOracle` |
| Errors with a stable code, status and ID | implemented | `writeError`: `{"error": {"code", "message", "status", "requestId"}}` |
| Credentials are not passed in the query string | implemented | Code `credential_in_query`; `TestBearer` |
| Export as a separate operation | implemented | On the broker, not on the control plane: `export.create`, `export.read` (contracts §11.6) |

## §9 Product management and user flow

The console is in [ui/src](../ui/src/); the routes are in [ui/src/router.ts](../ui/src/router.ts).
The console is not covered by end-to-end tests; there are unit tests for the
helper modules.

| Specification item | Status | Evidence or reason |
|---|---|---|
| Home screen | implemented | `HomeView.vue`, `GET /v1/overview` |
| Compromise overview (graph) | implemented | `ExposureView.vue`, `ExposureGraph.vue`; computed on the server in [internal/exposure](../internal/exposure/) |
| A possible, unconfirmed connection shown separately | implemented | `Unknown` in the report; `TestFindingsAndUnverifiedSites` |
| Onboarding wizard | implemented | `OnboardingView.vue`. Gradual enablement by percentage is done by releases. Every step says how to get back, with the command where something is in force ([rollback.ts](../ui/src/lib/rollback.ts), `rollback.test.ts`); the command line is tested with the same commands (`TestTheWayBackShownInTheConsole`) |
| Incident center | implemented | `IncidentsView.vue`, `IncidentDetailView.vue`; actions `freeze-service`, `end-sessions`, `unfreeze-service`; `TestBreakGlassAndContainment` |
| Isolation of a single workload | implemented | `stit revoke workload` takes its rights away everywhere they are checked (`TestAPersonRevokesAnApplication`) and, where the agent applies the network layer, closes the network of its account on the host, open connections included ([netlayer.rs](../agent/crates/stit-agent/src/netlayer.rs); `a_revoked_workload_is_cut_off_with_its_process_alive` on a real kernel). The processes keep running on purpose; UNIX sockets stay open. Freezing a service stops new sessions and ends existing ones |
| Separate time of the command and confirmation of execution | implemented | `RevocationProgress.vue`, `GET /v1/revocations` |
| Protection of the management channel from self-isolation | implemented | The management document and the `release_breaks_management` check; `TestReleaseThatBreaksManagementIsRefused`, `TestT11PolicyThatCutsManagementDoesNotSpread` |
| Policies, releases, audit trail, instances | implemented | `PoliciesView.vue`, `ReleaseView.vue`, `AuditView.vue`, `InstancesView.vue` |
| CLI | implemented | Commands `ca`, `keys`, `config`, `login`, `whoami`, `device`, `policy`, `approve`, `connect`, `sessions`, `revoke`, `instances`, `availability`, `audit`; flags: `stit <command> --help` |

## §10 Reliability and behaviour during failures

### §10.1 Design targets

| Specification item | Status | Evidence or reason |
|---|---|---|
| Regional access availability 99.95% | partial | `stit availability watch` asks the control plane and opens a flow through a relay at intervals, as a user would; `stit availability report` holds the record against the target and calls it not proven when less than 95 % of the period was measured ([availability.go](../internal/cli/availability.go), `TestAvailabilityIsNotClaimedWithoutMeasuring`). Tried on a local stack with a relay, the connector and the control plane stopped in turn. No region has been measured for a month, so the number itself is not shown. `TestT15ZoneOutageAccess` only shows that a synthetic session gets through when one of three zones disappears |
| Added HTTP decision latency p95 up to 5 ms, p99 up to 15 ms | implemented | `TestAddedLatencyOfTheGateway` sends the same request to the same application straight and through the gateway, and fails above the limits: 0.19 ms added at p95 and 0.18 ms at p99 on one Mac over loopback (4,000 requests each way, a route without sign-in). Not measured on a network |
| Local evaluation p99 up to 3 ms | implemented | `TestEvaluationLatency` fails above 3 ms (5,000 evaluations, one machine) |
| Critical revocation p99 up to 10 s | implemented | `TestRevocationReachesTheFlowInTime`: 200 revocations, from the operator's request to the end of the open flow at the client; p50 95 ms, p99 127 ms on one Mac with everything on loopback. The time a real network adds is not in it |
| A cut-off critical connector: at most 60 s | implemented | `lease.MaxTTL` is 60 s at the issuer and the verifier; `TestT10ControlLinkLost`, `TestLease`, `critical_services_need_a_lease` |
| Regional recovery: RTO 30 min, RPO 5 min | partial | [recovery.md](recovery.md) is the procedure; `TestDatabaseFailoverLosesNothingConfirmed` measures it with two PostgreSQL servers (no confirmed write lost with a synchronous standby), `TestDatabaseFailoverThatLostWritesIsNoticed` shows that lost writes are noticed. Not drilled across real regions |
| Binding operations without a double effect | implemented | `TestT06OneGrantOneBindingResult`, `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT15ZoneOutageKeepsConfirmedObligations` |
| Synchronous quorum confirmation for revocations | implemented by deployment | With `synchronous_standby_names` a revocation is confirmed only when the standby holds it; the last one before a crash survives the failover (`TestDatabaseFailoverLosesNothingConfirmed`) |
| Blocking until reconciliation when evidence of continuity is missing | implemented | `state_inconsistent` and `POST /v1/recovery/reconcile`; `TestT12RestoredControlPlaneIssuesNothingUntilReconciled`, `TestT12RestoredConnectorDoesNoWorkUntilConfirmed` |

### §10.2 Reference load test

| Specification item | Status | Evidence or reason |
|---|---|---|
| 10,000 HTTP requests/s, 20,000 flows, 200 sessions/s, 5,000 rules | implemented | `TestReferenceLoad` ([internal/lab/load_test.go](../internal/lab/load_test.go)) runs all four at once on the real components. In a Linux virtual machine with 9 cores, three runs in a row of 60 s: 10,004 HTTP requests/s, 20,063 flows held and all alive at the end, 201 sessions/s, 5,000 rules, no errors. The flows are opened in a warm-up (`STIT_LOAD_WARMUP`). Everything shares one machine and most of it one process, so this is no capacity figure for a deployment; the 4-core CI runner carries the flows with HTTP and sessions scaled down |
| Warm-up, two hours of operation, 24 hours of stability | partial | Two hours were run (workflow `soak`, weekly and on demand): 500 HTTP requests/s, 5,063 flows held for the whole run, 20 sessions/s, 5,000 rules, 0 errors, every flow alive at the end, connector at 102 MiB. A 24-hour run has not been made |
| Measurement of p50/p95 per scenario | implemented | `TestT16NormalFlows` measures 16 steps of six scenarios (web, WebSocket, SSH, database, scheduled job, billing) with the limits in force; `STIT_T16_RUNS` repeats them until there are enough samples. The results of three measurements of 40 runs each, with the release build of the connector on Linux, are in [measurements.md](measurements.md). One machine over loopback and state in memory: no figure for a deployment |
| Repetition with loss of a zone | implemented | `TestReferenceLoad` with `STIT_LOAD_ZONE_LOSS=1`: the full load, and half-way a relay and one of two gateways are taken away. Three runs on one Linux virtual machine: about 10,000 of 20,063 flows cut, all open again after 7, 13 and 22 s (30 s and more when the machine was busy with other work), no failed HTTP request or session, the rates of the full load kept. The control plane and its database are not lost in it (their failover is `TestDatabaseFailoverLosesNothingConfirmed`), and the zones are not separate hosts: that is the drill below. Small and in every test run: `TestT15ZoneOutageAccess` |
| CPU, RSS, descriptors, cost per million decisions | implemented | `TestReferenceLoad` reports CPU seconds, peak RSS and open descriptors of the test process and of the connector, and CPU milliseconds per 1,000 operations. `BenchmarkDecisionCost` ([cost_test.go](../internal/decision/cost_test.go)) gives the processor seconds of a million decisions of each kind, with 5,000 rules: 0.4 to 1.9 on an Apple M5, and 17 to 19 for a refusal at a service that has all 5,000 rules. That is the decision alone, without signing, transport or the trail; the price of a processor second is the deployment's |

### §10.3 Failure matrix

Behaviour per enforcement point, reason codes and tests are in
[failure-matrix.md](failure-matrix.md).

| Specification item | Status | Evidence or reason |
|---|---|---|
| Control API unavailable | implemented | `TestT10ControlLinkLost`, `TestStillValid` |
| IdP unavailable | implemented | Nobody new can sign in (`identity_provider_unavailable`); tokens signed with a key already known work until they expire. The control plane and the gateway also start without it, so revocations, leases and policy keep flowing; `TestIdentityProviderUnavailable`, and in CI with Keycloak switched off ([k8s-kind.sh](../scripts/k8s-kind.sh)) |
| Agent reports a weaker profile | implemented | The evidence fails and the protection level is removed. With `onWeakIsolation: revoke` in the Workload its certificates are void at the brokers, the egress proxy, the gateway (mutual TLS) and the control plane, its services are frozen and an incident is open; `TestAWeakSandboxCostsTheApplicationItsRights`, `TestTheGatewayLeavesARevokedApplication`, `TestARevokedApplicationHasNoWayOut`. It is a choice per workload, not the default |
| Broker or quota store unavailable | implemented | `TestUnavailableFailsClosed`, `TestT13NoBindingEffectWithoutARecord` |
| Audit destination unavailable, local queue full | implemented | `TestQueueFailsClosedWhenFull`, `TestT13NoPrivilegedChangeWithoutARecord`, `a_full_event_queue_refuses_new_flows`. The Go queue is encrypted on disk (`TestQueuePersistenceIsEncryptedAndGapFree`); the connector's queue is in memory, only the counter is persistent |
| Relay failure | implemented | `TestT15ZoneOutageAccess`, `restart_keeps_policy_and_redial_recovers_the_tunnel` |
| Suspected issuer key compromise | implemented | `POST /v1/keys/{kid}/revoke`, `stit revoke key`, `stit keys new` and trust files with two grant keys; `TestReplacingAGrantKey`, `TestRevokingAGrantKeyCutsItsFlows`. The procedures, also for a new trust domain, are in [operations.md](operations.md); the latter has no test |
| Impermissible clock skew | implemented | Grants, proofs and leases have strict limits (`grant_not_yet_valid`, `proof_stale`, lease `iat > now + 5`). Instances report their clock; more than 5 s off gives the health `clock-skew` and an `instance.clock` record (`TestClockSkewIsReported`) |

## §11 Secure development, privacy and team operations

| Specification item | Status | Evidence or reason |
|---|---|---|
| Locked dependencies | implemented | `go.sum`, `agent/Cargo.lock`, `ui/pnpm-lock.yaml` |
| CI | implemented | [.github/workflows/ci.yml](../.github/workflows/ci.yml): Rust, Go with PostgreSQL, T04 under root, console |
| Isolated build jobs with a short-lived identity | partial | A release is made by three jobs on separate machines: one builds without caches and can only read, one signs with an identity that lasts for that run and builds nothing, one publishes ([release.yml](../.github/workflows/release.yml)). Every action is fixed to a commit and no checkout leaves a token; [workflows_test.go](../test/workflows/workflows_test.go) keeps it so. The divided release has not been run yet |
| SBOM, provenance verification, release signing | implemented | [release.yml](../.github/workflows/release.yml): SPDX SBOM, SHA-256 sums and keyless Sigstore signatures of every file. SLSA v1 provenance is attested for every file |
| The agent accepts only signed declarative changes, no remote commands | implemented | The only input is a bundle with a signature threshold; `without_a_valid_bundle_nothing_is_authorised` |
| A privileged helper verifies the local caller | implemented | `stit-nethelper` takes the caller's account from the kernel, verifies the signed bundle itself and refuses an older one; `the_kernel_names_the_caller`, `an_older_policy_does_not_come_back`, and in CI with real nftables under its unit ([nethelper-systemd.sh](../scripts/nethelper-systemd.sh)). An agent that runs as root with `CAP_SYS_PTRACE` could still get around it |
| An update channel with protection against version rollback | implemented | `stit update` installs releases signed by a threshold of offline keys, remembers the highest manifest number and version floor, and takes back a version that does not stay up ([internal/update](../internal/update/update.go), [updates.md](updates.md)); `TestAnOldReleaseDoesNotComeBack`, `TestAReleaseThatDoesNotStayUp`, and on a real systemd in CI ([update-systemd.sh](../scripts/update-systemd.sh)) |
| `security.txt`, vulnerability triage | implemented | [SECURITY.md](../SECURITY.md) describes reporting and handling for this repository. For the sites behind it the gateway serves `/.well-known/security.txt` from its configuration (`securityTxt`, contracts §6.4) until the day it is vouched for; `TestSecurityTxt`. Whose address stands there is decided by whoever runs the site |
| Do not store request content, tokens and keys | implemented | Events carry only identifiers ([contracts.md](contracts.md) §8); redaction in `listAudit`; the connector records grants only by `jti` |
| Retention periods of 30 and 180 days | implemented | `audit.retentionDays` (0 or at least 30): with each checkpoint run the control plane deletes events older than that, up to the newest anchored checkpoint among them, records the boundary and the pruning itself; verification then starts at that checkpoint (`audit.VerifyFrom`). PostgreSQL refuses to delete events younger than 30 days or not behind a recorded boundary, whatever the application asks (`TestAuditRetentionKeepsTheTrailVerifiable`, `TestAuditDeletionRulesInTheDatabase`). Other data (sessions, events of instances) has no retention setting |
| Signed checksums in an independent store | implemented | [internal/audit/checkpoint.go](../internal/audit/checkpoint.go), `TestCheckpointsDetectRewriteAndTruncation`; in a locked bucket (`audit.anchorS3`, §2) or in a directory (`audit.anchorDir`), which is only as independent as the place it is in. Whose account the bucket belongs to is the deployment's matter |
| Detection of a skipped event | implemented | `TestTrackerSeesGapsAndDuplicates`, `TestEventGapsAreRecorded` |
| On-call and operational procedures | partial | [operations.md](operations.md): signals, first steps and procedures. Who is on call is the deployment's own matter |

## §12 Verification and delivery criteria

The tests in [internal/lab](../internal/lab/) run the real `stit-connector`.
They are skipped if the binary has not been built (`cargo build -p stit-connector`).

| ID | Status | Test and conditions |
|---|---|---|
| T01 | implemented | `TestT01NoIdentityNoConnection` ([acceptance_test.go](../internal/lab/acceptance_test.go)) |
| T02 | implemented | `TestT02DirectPathsAreClosedOrUnverified`; skipped on a machine that has only a loopback address |
| T03 | implemented | `TestT03AmbiguousRequestsNeverReachTheApplication` ([gateway_test.go](../internal/gateway/gateway_test.go)) |
| T04 | implemented | `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`, `t04_dedicated_users_close_another_applications_unix_socket` ([t04_takeover.rs](../agent/crates/stit-sandbox/tests/t04_takeover.rs)); Linux only; the second half requires root |
| T05 | implemented | `TestT05ForeignDataNeverLeaves`, `TestT05PoolKeepsOrganisationsApart` ([business_test.go](../internal/lab/business_test.go)); the second requires PostgreSQL (`STIT_TEST_DATABASE_URL`) |
| T06 | implemented | `TestT06OneGrantOneBindingResult` |
| T07 | implemented | `TestT07ApprovalIsBoundToWhatWasApproved` |
| T08 | implemented | `TestT08SharedCeilingsHoldForAThousandClients`; the clients are synthetic, in one process |
| T09 | implemented | `TestT09RevokingAParentEndsEveryDescendant` |
| T10 | implemented | `TestT10ControlLinkLost`, `TestT10OldAndUnsignedPoliciesAreNotTaken`, `TestT10OfflinePackagesStandInForTheControlLink` (signed offline packages for sites without a control link, contracts §7.4); the lease is 4 s except with `STIT_ACCEPTANCE_FULL`, when it is 60 s |
| T11 | implemented | `TestT11PolicyThatCutsManagementDoesNotSpread` |
| T12 | implemented | `TestT12RestoredConnectorDoesNoWorkUntilConfirmed`, `TestT12RestoredControlPlaneIssuesNothingUntilReconciled` |
| T13 | implemented | `TestT13NoPrivilegedChangeWithoutARecord` ([t13_test.go](../internal/control/t13_test.go)), `TestT13NoBindingEffectWithoutARecord` |
| T14 | implemented | `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT14OnlyAConfirmedPurchaseEarnsALicense`, `TestT14ReconciliationFinishesWithoutSigning` |
| T15 | implemented | `TestT15ZoneOutageAccess`, `TestT15ZoneOutageKeepsConfirmedObligations` ([zone_test.go](../internal/lab/zone_test.go)); the second uses PostgreSQL when it is available |
| T16 | implemented | `TestT16NormalFlows` ([flows_test.go](../internal/lab/flows_test.go)); the database step is skipped without PostgreSQL over TCP |

| Pre-production condition | Status | Evidence or reason |
|---|---|---|
| T01–T16 confirmed for every profile | implemented | A profile changes one process, the application, so the scenarios it takes part in are repeated per profile: `TestScenariosPerProfile` ([profile_linux_test.go](../internal/lab/profile_linux_test.go)) runs T01, T03, T04 and T16 with the application under the "compatible" and the "isolated" profile made from the released policy, and on a host without Landlock (the first runs with less, the second refuses to start). Run locally on arm64 Linux as a user and as root; its CI step has not run. For "ephemeral", which has no network and serves nobody, `TestScenariosForEphemeralJobs` ([ephemeral_linux_test.go](../internal/lab/ephemeral_linux_test.go)) runs T04 and T16 with a virtual machine for every job, the profile made from a policy and the confinement of `stit-jobs@.service`; run locally on arm64 with nested KVM, where a job took about 5 s in the median, with the start of the service. The other scenarios are decided outside the application and run once, on one machine over loopback |
| Independent security review | not implemented | There is no record of a review |
| Rollback to the previous version test | implemented | `TestRollback`, `TestRollbackKeepsRevocations` |
| Zone loss drill | partial | `TestT15…` in the lab; not on separate hosts |
| Key recovery drill | implemented | Keys are replaced, not recovered: procedure in [operations.md](operations.md). [key-recovery.sh](../scripts/key-recovery.sh) drills the worst case with the shipped programs: CA and all keys given up, a new trust domain on the same database and checkpoints; what was issued is void, people get back in, policy can change and the trail verifies across it. Run locally with development sign-in; its CI job has not run. A single grant key: `TestReplacingAGrantKey` |

## §13 Delivery plan

Deadlines are not assessed here. Only which phase results exist in the code is
listed.

| Phase | Status | What exists |
|---|---|---|
| 0 · Boundaries and contracts | implemented | [threat-model.md](threat-model.md), [contracts.md](contracts.md), [adr/](adr/), the lab in [internal/lab](../internal/lab/), the example in [examples/workshop](../examples/workshop/) |
| 1 · Visibility | implemented | Read-only agent, inventory, exposure graph, simulation, CLI |
| 2 · Private access | implemented | Connector, relay, OIDC, mTLS, authorisation, revocation, audit trail; T01, T02, T10, T11 |
| 3 · Isolation and public gateway | partial | The gateway and the "isolated" profile exist; T03 and T04. The egress proxy runs as `stit-egress`; the host agent applies the nftables chains; `stit policy unit` writes the systemd unit. T16 also runs with real PHP, Node and a native program under the "isolated" profile behind the gateway (`TestRealRuntimesUnderTheIsolatedProfile`, `TestScenariosPerProfile`), and PHP-FPM starts under the launcher with its generated configuration (`TestPHPFPMStartsUnderTheLauncher`): small shops written for the test, not a customer's application, run locally on arm64 Linux |
| 4 · Operations and budgets | implemented | Order and license broker, delegation, budgets, idempotency; T05–T09, T14 |
| 5 · Resilience | partial | Several zones, organisation isolation, recovery after a database restore; T12, T13, T15; signed updates that go back by themselves ([update-systemd.sh](../scripts/update-systemd.sh)) and `TestReferenceLoad` for capacity. Nothing of it across real regions |
| 6 · Independent validation | not implemented | No pilot environment and no review in the repository |
| §13.2 Staged rollout 5%, 25%, 100% | implemented | `Stages` (5, 25, 100 by default), `Soak`; `TestStagedRolloutHaltsOnRejection` |
| §13.2 Automatic halt: error rise of 0.5 p.p. or p99 growth over 20% | implemented | Latency: gateway and broker report decision times, and a p99 growth over 20 % halts (from 2,000 decisions and 5 ms; `TestRolloutHaltsWhenTheCandidateIsSlower`); the application's response time and failures (5xx or no answer), as the gateway sees them, are judged in the same way (`TestRolloutHaltsWhenTheApplicationSuffers`, `TestAnswersOfTheApplicationReachTheControlPlane`); behind Envoy the gateway sees no answers and only the other rules apply. Refusals: a rise of 0.5 p.p. halts when it is no chance and holds against both the same instances before and the stable ones (`TestASmallRiseOfRefusals`); a coarser rule needs only 200 events (`TestRolloutHaltsWhenTheCandidateRefusesMore`) |
| §13.2 A new impermissible right halts the release | implemented | Limits kept outside the policy say who may be given a service or an operation; a release beyond them is refused before the first instance (`release_exceeds_limits`, `TestReleaseThatExceedsTheLimitsIsRefused`), and the simulation reports it |

## §14 Key decisions

Of the seven decisions in §14, the code deviates only in the choice of
mechanisms, not in the decisions themselves. Per-service access, separate
public and private entry points, local evaluation of signed policies, the
business broker and deterministic authorisations are implemented. "Isolation
by service type" is implemented for two of the three profiles.

## Deviations from the specification

Places where the code deliberately works differently from what the
specification proposes:

- **Decisions.** Instead of a local OPA, a native deterministic engine is used
  ([internal/decision](../internal/decision/)). See
  [ADR 0001](adr/0001-native-decision-engine.md).
- **Public gateway.** Instead of Envoy with ext_authz and xDS, its own Go
  process with a strict HTTP/1.1 header reader is used
  ([internal/gateway](../internal/gateway/)). Configuration arrives as the same
  signed policy bundle, not via xDS. It can also act as Envoy's ext_authz
  service when an organisation keeps Envoy at the edge (contracts §11a).
- **Service identity.** Instead of SPIRE, an organisation CA with a SPIFFE URI
  SAN is used ([internal/identity](../internal/identity/)).
- **Client → relay.** The specification states HTTP/2 CONNECT with mTLS. The
  client's certificate is not issued by an authority: it is self-signed and only
  shows the key of the grant. See [ADR 0003](adr/0003-reverse-tunnel.md) and
  [ADR 0004](adr/0004-proof-of-possession-grants.md).
- **Public HTTP.** HTTP/1.1, and HTTP/2 where the gateway ends TLS itself. HTTP/2
  in clear text is refused with the code `unsupported_http_version`. HTTP/3 needs
  another program, `stit-gateway-http3`.
- **The "ephemeral" profile.** In the policy it is called `ephemeral`. The
  machine has no network at all, so such a workload cannot list TCP ports.
- **Field name at release.** The specification says "expected revision"; the
  field is `expectedStable`.
- **Entities.** Sessions, instances, evidence, findings, incidents and
  delegations are JSON documents in one table (`documents`), not separate
  tables.
- **Audit trail.** The hash chain is in the same PostgreSQL database as the
  configuration; only signed checkpoints go outside the database. See
  [ADR 0006](adr/0006-postgresql-rls-audit-chain-outbox.md).
- **Local event queue.** The queue in the Go enforcement points is encrypted on
  disk. The connector's and agent's queue is in memory; only the counter is on
  disk.
- **Passkeys.** WebAuthn runs in STIT (API) and is accepted for privileged changes; the `amr` claim of the identity provider remains a second way in unless `webauthn.required` is set.
- **Network layer.** The specification requires the local agent to enforce
  flows and a separate layer to repeat prohibitions. The agent applies
  nftables output chains per workload account; the egress proxy and Landlock
  ports are the other layers. There is no eBPF layer.
