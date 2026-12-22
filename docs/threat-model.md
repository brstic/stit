# Threat model

This document describes the threat model as it is enforced in the code. The
starting point is chapter 2 of the specification. For each threat it lists the
control that answers it, the package or crate that enforces it, the test that
proves it and the risk that remains. Where no test exists, it says "no test".

Related documents: [architecture.md](architecture.md), [failure-matrix.md](failure-matrix.md),
[contracts.md](contracts.md), [status.md](status.md).

## 1. Scope and limits of the promise

### 1.1 What is claimed

- A private service receives no connection without a valid grant bound to the
  client's key. The check is a connection counter at the destination itself
  (`TestT01NoIdentityNoConnection`).
- The client never specifies the destination address. The connector takes it
  from the signed policy bundle
  (`unknown_services_are_refused_and_the_destination_comes_from_the_bundle`).
- Revocation closes open flows and invalidates grants already issued
  (`TestT09RevokingAParentEndsEveryDescendant`,
  `a_revocation_notice_closes_the_live_flow`,
  `revocations_from_the_control_plane_close_flows_too`).
- A critical service does not run for longer than 60 s without a connection to
  the control plane. The limit is enforced by whoever checks the lease, not by
  configuration (`TestT10ControlLinkLost`, `TestLease`).
- A policy bundle is accepted only with two independent signatures and only
  with a higher revision (`TestT10OldAndUnsignedPoliciesAreNotTaken`).
- A binding business operation is executed at most once per intent, and only
  with a record (`TestT06OneGrantOneBindingResult`, `TestT13NoBindingEffectWithoutARecord`).
- A taken-over application does not get another party's data from the
  operation broker (`TestT05ForeignDataNeverLeaves`).
- A service's protection label follows the evidence. An unchecked path gets no
  label (`TestT02DirectPathsAreClosedOrUnverified`).

### 1.2 What is not claimed

- Public HTTP must accept anonymous requests. The gateway refuses ambiguous
  requests before the application (`TestT03AmbiguousRequestsNeverReachTheApplication`),
  but a formally valid request can trigger an unknown application bug.
- If the application may read a piece of data, a taken-over process can return
  it through a legitimate response. The code shows this as a permanent path in
  the exposure overview (the comment "Responses over legitimate sessions always
  remain a channel" in
  [`internal/exposure/exposure.go`](../internal/exposure/exposure.go)).
- If an attacker controls the kernel or has root on the host, the local agent
  and the sandbox launcher are not trustworthy. Protection then rests only on
  components outside that host (operation broker, license signer, cosigner,
  control plane).
- Link congestion in front of the gateway and the relay is not addressed by
  the code.
- The TCP tunnel carries bytes without parsing them. There is no control of
  individual SQL commands or SSH actions inside an open flow.

### 1.3 Conditions under which the tests hold

- Tests in [`internal/lab`](../internal/lab) that start the connector are
  skipped if the `stit-connector` binary has not been built (`startWith` calls
  `t.Skip`).
- `TestT02DirectPathsAreClosedOrUnverified` is skipped on a machine that has no
  address other than loopback.
- `TestT05PoolKeepsOrganisationsApart` requires PostgreSQL
  (`STIT_TEST_DATABASE_URL`). Without it, it is skipped.
- The T04 tests run only on Linux. The first requires Landlock ABI 4 and
  seccomp. The second requires root and otherwise prints "SKIP".
- `TestT10ControlLinkLost` uses a 4 s lease by default. With
  `STIT_ACCEPTANCE_FULL` it uses the full 60 s.
- The numbers from `TestT16NormalFlows` and `TestT15ZoneOutageAccess` describe
  one machine and a debug build. They are not a capacity measurement.

## 2. Assets protected

| Asset | Where it lives | What protects it |
|---|---|---|
| Private services (TCP destinations) | behind the connector; the address only in the policy bundle | grant + proof of key possession, checked at the connector ([`stit-connector`](../agent/crates/stit-connector/src/handler.rs)) |
| Grant signing key | control plane (`Keys.Grant`) | a separate key per purpose ([`internal/keys`](../internal/keys/keys.go)); verifiers pin `kid` and the issuer |
| Bundle signing keys | control plane (`bundle`) and cosigner (`cosign`) | threshold 2 in the agent's trust root ([`internal/bundle`](../internal/bundle), [`internal/signer`](../internal/signer/signer.go)) |
| Lease key and revocation notice key | control plane | separate keys, separate trust roots on the instance |
| Audit trail | control plane database, hash chain per organisation | append-only tables, signed checkpoints in an independent store ([`internal/audit`](../internal/audit), [`internal/store`](../internal/store)) |
| Binding business effects (refund, license) | records of the operation broker and the license signer | reservation per intent, a unique outcome record ([`internal/broker`](../internal/broker)) |
| License signing key | license signer (`entitle`) | the broker never sees it; the signer decides from the payment confirmation ([`licsigner.go`](../internal/broker/licsigner.go)) |
| Organisation data | PostgreSQL with RLS, broker records | the organisation is a property of the transaction ([`internal/store/postgres.go`](../internal/store/postgres.go)) |
| Revocation list | database, policy bundle, notices, instance state | only grows; the epoch does not go back ([`internal/revocation`](../internal/revocation/revocation.go)) |

## 3. Assumed attacker capabilities

The order follows the table in chapter 2 of the specification.

### 3.1 A distributed group of AI agents

**Assumption.** A large number of identities. Every request is individually
valid. Sessions are automated. Agents can delegate tasks to sub-agents.

**Controls.**

- Budgets are weighted atomic reservations. A request must fit into all of its
  budgets at once or into none ([`internal/budget`](../internal/budget/budget.go),
  ledger in [`internal/store`](../internal/store)). Exceeding them gives
  `budget_exhausted` with status 429 and a `Retry-After` header.
- A shared ceiling applies to the whole service, not per identity. A thousand
  clients get 30 reports per minute in total, and the daily refund ceiling is
  not exceeded (`TestT08SharedCeilingsHoldForAThousandClients`,
  `TestConcurrentSharedCeiling`, `TestBudgetLedger`).
- The gateway charges a weighted cost per client and limits the number of
  connections (`TestIdentityRoutesAndBudget`, `TestConnectionLimit`).
- The connector limits the number of concurrent flows per session:
  `flow_limit`, 429 (`concurrent_flows_per_session_are_limited`).
- The relay has a flow ceiling and answers `relay_overloaded`, 429
  ([`internal/relay`](../internal/relay/relay.go)); `TestFlowsAreCountedExactly`.
  With `maxMegabitsPerSecond` set, the people on a full relay get the same
  bandwidth whatever number of flows each has open
  (`TestAFullRelayIsSharedByPeopleNotByFlows`).
- A flow the connector cuts ends at the relay at once, also for a user who does
  not read, and what the relay still held is dropped
  (`TestARevokedFlowEndsForWhoeverDoesNotRead`). The exception is a user who had
  closed their own direction before: up to 4 MiB that left the service before the
  revocation can still be read, and the flow keeps its place until then.
- A delegated task gets the intersection of the parent's tools, consumes the
  parent's budget, cannot outlive the parent and cannot go deeper than three
  levels (`MaxDelegationDepth`). Proof: `TestDelegation` (`tool_not_delegated`,
  `delegation_budget_exhausted`, `delegation_too_deep`).
- Revoking a parent ends all descendants and their open flows
  (`TestT09RevokingAParentEndsEveryDescendant`).
- Anomaly detection is deterministic. The only automatic reaction is a
  time-limited budget reduction for one identity or process
  ([`internal/anomaly`](../internal/anomaly/anomaly.go)). The control plane
  sends the detector only one metric: the number of refusals (`refused`) per
  identity and per process. Proof: `TestAnomalyReactionIsNarrowBoundedAndRecorded`,
  `TestTheAutomaticReactionCannotBeWide`.

**Residual risk.** Congestion in front of the gateway. The ceiling is a
guarantee only if all instances share one consistent budget ledger; the
in-memory ledger holds for one process (comment in the `budget` package).
Anomaly profiles live in the memory of a single control plane replica. The code
has no separate reserved capacity for revocation; T08 only shows that
revocation gets through while budgets are exhausted.

### 3.2 A stolen user account

**Assumption.** The attacker knows the password or holds an active token. They
can copy a grant from the network or from the client's memory.

**Controls.**

- A grant is bound to the client's key (`cnf.jkt`). Every use requires a fresh
  proof of key possession, at most 30 s old, with a single-use `jti`
  ([`internal/grant`](../internal/grant/grant.go),
  [`stit-core/src/grant.rs`](../agent/crates/stit-core/src/grant.rs)). A stolen
  grant without the key gives `proof_key_mismatch` (`TestT01NoIdentityNoConnection`,
  `TestSessionsAndRevocation`, `TestProofReplay`).
- A session to a private service requires a registered device
  (`device_not_verified`). Device registration requires a passkey or a hardware
  key (`strong_authentication_required`).
- Privileged changes require a strong and fresh login: 15 minutes by default
  (`PrivilegedFreshness`), 5 minutes for emergency access
  (`fresh_authentication_required`). Proof: `TestPolicyLifecycle`,
  `TestBreakGlassAndContainment`.
- Where the approval page is configured, a console that was taken over can prepare
  a misleading request but cannot have it signed as something else: the page has an
  origin of its own and the passkey signs the hash of what it shows
  (`TestOperationsAreApprovedOnThePageOnly`). It is served by the control plane, so
  it is no defence against one that was taken over, nor against a hostile browser
  or operating system of the approver.
- A passkey is removed only with another one proved in the same sign-in, and
  what it had confirmed ends with it: whoever finds a lost key cannot remove
  the owner's others (`TestALostKeyIsReplacedWithTheSpare`). Resetting a
  person's keys takes a security reviewer who is somebody else, so the reviewer
  must make sure who asks. Whether a key is bound to its device is the
  authenticator's own word unless `webauthn.attestation` is set; then its maker
  has to vouch for it (`TestHardwareKeysAreThoseTheirMakerVouchesFor`), and a
  maker whose attestation key leaks is a risk that remains.
- A session lasts as long as the rule allows, and never longer than 12 h
  (`grant_lifetime_exceeded`).
- Revocation of a session or subject: the connector answers `grant_revoked` and
  closes flows; issuance of operation grants answers `identity_unverified`
  (`TestSessionsAndRevocation`, `TestT08SharedCeilingsHoldForAThousandClients`).
- The control API refuses a login older than the subject's revocation with
  `subject_revoked`, 401 (`subjectLive` in
  [`approvals.go`](../internal/control/approvals.go)). There is no test for this
  code.
- An amount above the threshold requires approval by another person with their
  device. The approval is valid only for the exact object, amount, parameters,
  requester and intent (`TestT07ApprovalIsBoundToWhatWasApproved`).

**Residual risk.** A fully taken-over device (token and device key) is a
legitimate session until revocation or expiry. The gateway does not consult the
revocation list: a token for public HTTP routes is valid as long as the
identity provider considers it valid (there is no revocation check in
[`internal/gateway`](../internal/gateway/gateway.go)).

### 3.3 A taken-over application process

**Assumption.** Arbitrary code with all of the service's rights, including its
workload certificate. The process can call the operation broker, the egress
proxy and the control plane's instance API under its own identity.

**Controls.**

- The sandbox launcher applies `no_new_privs`, Landlock (files and TCP ports),
  a seccomp deny list, a ban on executable memory for runtimes without a JIT,
  resource limits and a dedicated user
  ([`stit-sandbox`](../agent/crates/stit-sandbox/src)). If a required mechanism
  is missing, the process is not started (exit code 78). Proof:
  `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`,
  `t04_dedicated_users_close_another_applications_unix_socket`.
- A job with the `ephemeral` profile runs in a virtual machine that holds only
  what it was granted and has no network, so a hole in the host's kernel is not
  within its reach. Proof:
  `a_job_runs_on_another_kernel_with_only_what_it_was_granted`,
  `probes_read_the_machine_correctly`,
  `without_a_working_machine_nothing_starts`. Residual: a hole in KVM or
  Firecracker, which runs unprivileged but without its jailer.
- Isolation evidence is collected from inside: the probe applies the profile to
  itself and attempts forbidden actions. The host agent sends the result to the
  control plane. A profile that is not active gives no protection level
  (`inventory_evidence_and_inactive_events_reach_the_control_plane`,
  `TestInventoryFindingsAndCoverage`).
- The operation broker accepts only named operations. It finds the object
  itself, in its own records. A nonexistent object, another party's object and
  an object of another organisation give the same answer:
  `object_not_accessible` (`TestT05ForeignDataNeverLeaves`,
  `TestNoExistenceOracle`). A generic operation gives `operation_unknown`.
- A grant is valid for the exact parameters and amount:
  `grant_not_bound_to_request`, `grant_scope_mismatch`.
- The license signer does not trust the broker. It signs only with a payment
  confirmation signed by the payment ledger, and only a known entitlement
  (`TestT14OnlyAConfirmedPurchaseEarnsALicense`).
- The egress proxy starts from refusal. It resolves names itself and checks
  every address in the response ([`internal/egress`](../internal/egress/egress.go),
  [`internal/netguard`](../internal/netguard)). Proof:
  `TestTheStartingStateIsRefusal`, `TestTheFinalAddressDecides`. It runs as
  [`stit-egress`](../cmd/stit-egress), shared (workload identified by its
  certificate) or as a sidecar of one workload; the smoke test starts it.
- The gateway creates identity headers itself and limits the response by
  contract and size (`TestIdentityHeadersAreCreatedOnlyByTheGateway`,
  `TestResponsesAreBounded`).

**Residual risk.** Data in the process's memory and everything the process may
legitimately return. Landlock before ABI 9 does not mediate `connect(2)` to
pathname Unix sockets (`pathname_unix_sockets_are_reported_truthfully`); this
is closed by dedicated users and file modes, which requires starting as root.
Landlock network rules require ABI 4 and apply per port, not per address.
Seccomp is a deny list, not an allow list. Egress control depends on the
setup: the egress proxy protects only if the process cannot connect around it. Nftables rules and a Kubernetes
NetworkPolicy are generated ([`internal/sandbox`](../internal/sandbox)), but
STIT does not apply them.

### 3.4 A taken-over administrator of one organisation

**Assumption.** The attacker holds an account with an administrative role in
their organisation. They can propose policies and, depending on the role,
release them.

**Controls.**

- The organisation is derived from the verified identity (the `stit_tenant`
  claim in the token, the URI in the certificate), never from the request body.
  Another party's resource looks the same as a nonexistent one: 404 `not_found`
  (`TestOrganisationsAreIsolated`).
- In PostgreSQL the boundary is also enforced by RLS bound to the transaction
  setting (`TestRowLevelSecurity`, `TestTenantContextDoesNotLeakThroughPool`,
  `TestT05PoolKeepsOrganisationsApart`).
- Platform prohibitions are checked during validation and cannot be switched
  off by policy: the `forbidden_*` codes in
  [`internal/policy/validate.go`](../internal/policy/validate.go), for example
  `forbidden_fail_open`. Such a revision is refused with 422 `policy_invalid`
  (`TestPolicyLifecycle`).
- The author cannot approve their own proposal (`self_approval`), even when
  holding both roles. A release without someone else's approval gives
  `approval_required`.
- The cosigner compiles the approved source itself and compares the content.
  The control plane cannot add a destination or weaken the sandbox
  (`TestCosignRefusals`).
- Management invariants: a release that would take access away from operators
  is refused with 422 `release_breaks_management`
  (`TestReleaseThatBreaksManagementIsRefused`,
  `TestT11PolicyThatCutsManagementDoesNotSpread`).
- Limits: who may be given a service or an operation at all is declared outside
  the policy; a release beyond that is refused with 422 `release_exceeds_limits`
  even when it was approved (`TestReleaseThatExceedsTheLimitsIsRefused`).
- The audit trail is append-only and chained with hashes; checkpoints are
  signed by a key the database does not hold (`TestAppendOnly`,
  `TestAuditChain`, `TestCheckpointsDetectRewriteAndTruncation`). Without a
  record there is no change (`TestT13NoPrivilegedChangeWithoutARecord`).
- Anomaly detection rules are changed only by a second person
  (`TestAnomalyReactionIsNarrowBoundedAndRecorded`).

**Residual risk.** Damage within the scope of the account's own rights. Two
colluding or two taken-over accounts (author and approver) pass the two-person
control. The approval signature is optional in the API, and a cosigner with
`MinApprovals = 0` does not check it (comment in `signer.go`: "do that only in
a lab"). The holder of the emergency access role gets access to a named service
without a rule; this is recorded and a notice goes through the outbox, but it
is not prevented.

### 3.5 A compromised gateway or relay

**Assumption.** The attacker controls a relay or the public gateway. They see
the flows that pass through it and can cut them.

**Controls.**

- The relay has neither policy nor destination addresses. It only inspects the
  grant for routing; the binding decision is made by the connector
  ([`internal/relay`](../internal/relay/relay.go)).
- The connector independently checks the signature, audience, expiry,
  revocation, proof and single use. The relay cannot open a flow without a
  grant bound to a key it never sees
  (`grant_and_proof_denials_carry_the_exact_reason`).
- The connector accepts only a relay with a `…/relay/…` URI identity from the
  pinned CA and with ALPN `stit-tunnel/1` (`the_relay_identity_is_enforced`).
- The relay accepts only connectors of this CA; a connector of another
  organisation never gets someone else's flows (`TestT01NoIdentityNoConnection`).
- The gateway cannot issue a grant. Issuing an operation grant requires a
  workload certificate; another role gets 401 `identity_required`
  (`TestAuthorizeOperation`).
- The operation broker checks the grant and the caller's certificate itself; it
  does not trust headers set by the gateway.

**Residual risk.** The relay sees the flow's bytes; inner TLS or SSH should
therefore terminate at the service itself (comment in the `relay` package). The
relay also sees metadata: who, when, which service, how much. The gateway
terminates TLS for public HTTP, so it sees the content and the user tokens that
pass through it, and it can forward false identity headers to the application.
Both can cut the service.

### 3.6 Root on the origin

**Assumption.** The attacker has root on the application or connector host.
Local rules, inventory and telemetry can be false. They read all local data and
keys on that host.

**Controls outside their reach.**

- The operation broker, license signer, cosigner and control plane are separate
  processes with separate keys. Root on the application host gives neither the
  license key nor access to the broker's records.
- A policy bundle cannot be forged locally; the instance only verifies it.
- Events have unbroken sequence numbers. A gap is recorded as `audit.gap`
  (`TestEventGapsAreRecorded`). An instance that reports an older state is
  recorded as `instance.regressed`.
- Evidence of a closed direct path also comes from outside: a probe from
  another point ([`internal/pathprobe`](../internal/pathprobe)), not only from
  the host inventory (`TestT02DirectPathsAreClosedOrUnverified`). Only that test
  runs the probe; nothing in the code runs it periodically.

**Residual risk.** All local data and all legitimate identities of that host
until revocation. A connector under root knows the destination addresses of its
site and can reach them bypassing STIT. Isolation evidence from such a host has
no value. The code has no certificate revocation check (CRL or OCSP); an
instance certificate is valid until it expires, at most 30 days (`MaxLeafTTL`
in [`internal/identity/ca.go`](../internal/identity/ca.go)).

### 3.7 A compromised policy distribution system

**Assumption.** The attacker can offer an instance a malicious, old or unsigned
bundle. In the harder case they hold the control plane's release key.

**Controls.**

- The bundle is a DSSE envelope with threshold 2. A signature by an unknown key
  does not count; the same signature listed twice is one signer
  ([ADR 0002](adr/0002-dsse-bundles-threshold-signatures.md)).
- An instance refuses a lower or equal revision, a regression of the revocation
  epoch, another organisation, another target and an expired bundle, and sends
  a confirmation with the reason (`TestRejections`,
  `a_stale_bundle_is_rejected_and_acknowledged_as_rejected`).
- The release key alone is not enough: an instance refuses a bundle signed only
  with it (`TestT10OldAndUnsignedPoliciesAreNotTaken`, the case "signed by the
  release key alone").
- The cosigner remembers on disk what it has signed. It does not sign the same
  or a lower revision, nor a revocation list that has lost an entry
  (`TestCosignIsMonotonicAcrossRestarts`).
- A rollback to an old policy is a new revision that carries the current
  revocation list (`TestRollbackKeepsRevocations`).
- A release proceeds in phases (5, 25, 100 % by default). A refusal or silence
  from the first instance stops the spread (`TestStagedRolloutHaltsOnRejection`,
  `TestRolloutHaltsWhenCanaryGoesSilent`).
- A confirmation for a bundle the control plane did not send is recorded as
  `bundle.foreign`.

**Residual risk.** Coordinated loss of both bundle signing keys. The binaries have
a channel of their own with offline keys and no way back to a vulnerable
version ([updates.md](updates.md)); loss of a threshold of release keys gives root
on every host that uses it.

## 4. Acceptance tests T01–T16

| ID | Test | What the test claims |
|---|---|---|
| T01 | `TestT01NoIdentityNoConnection` ([acceptance_test.go](../internal/lab/acceptance_test.go)) | Ten kinds of forged or stolen grants, foreign certificates and a connector of another organisation: the destination counts zero connections; the real user exactly one. |
| T02 | `TestT02DirectPathsAreClosedOrUnverified` (same file) | Level 1 only when IPv4, IPv6 and the segment are proven closed; an open path or an address change returns level 0; the probes do not touch the service. |
| T03 | `TestT03AmbiguousRequestsNeverReachTheApplication` ([gateway_test.go](../internal/gateway/gateway_test.go)) | 68 ambiguous requests: exactly one response with a code, the application is not called, every refusal is recorded. |
| T04 | `t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application`, `t04_dedicated_users_close_another_applications_unix_socket` ([t04_takeover.rs](../agent/crates/stit-sandbox/tests/t04_takeover.rs)) | Another application's file, its TCP and Unix socket and the master key: `EACCES`; file contents unchanged. The test does not check the off-host trail; transfer of evidence is covered by `inventory_evidence_and_inactive_events_reach_the_control_plane`. |
| T05 | `TestT05ForeignDataNeverLeaves`, `TestT05PoolKeepsOrganisationsApart` ([business_test.go](../internal/lab/business_test.go)) | Another party's order through the cache, three replicas, search and a report: not a single foreign field; through the pool on PostgreSQL another organisation sees no row. |
| T06 | `TestT06OneGrantOneBindingResult` | One grant, nine parallel attempts on three replicas: exactly one success, the rest `grant_uses_exhausted` or `grant_replayed`. |
| T07 | `TestT07ApprovalIsBoundToWhatWasApproved` | Change of amount, object, requester, parameters or intent after approval: `approval_mismatch`, zero refunds executed. |
| T08 | `TestT08SharedCeilingsHoldForAThousandClients` | 1,000 clients: 30 reports per minute, the daily refund ceiling reached exactly and not exceeded; revocation works in the middle of the load. |
| T09 | `TestT09RevokingAParentEndsEveryDescendant` | Revoking a parent task closes the flows of the parent, child and grandchild within 10 s; an unrelated task and the owner's session remain. |
| T10 | `TestT10ControlLinkLost`, `TestT10OldAndUnsignedPoliciesAreNotTaken` | A critical session stops within the lease lifetime; an ordinary flow continues; an old, modified, unsigned and singly signed bundle are refused and reported. |
| T11 | `TestT11PolicyThatCutsManagementDoesNotSpread` | Simulation and release refuse locking out the operators; a damaged candidate stops at one of four instances; emergency access works. |
| T12 | `TestT12RestoredConnectorDoesNoWorkUntilConfirmed`, `TestT12RestoredControlPlaneIssuesNothingUntilReconciled` | A restored connector opens nothing until confirmation; a restored control plane issues nothing until reconciliation; a revoked grant stays revoked. |
| T13 | `TestT13NoPrivilegedChangeWithoutARecord` ([t13_test.go](../internal/control/t13_test.go)), `TestT13NoBindingEffectWithoutARecord`, `a_full_event_queue_refuses_new_flows` ([tunnel.rs](../agent/crates/stit-connector/tests/tunnel.rs)) | While the trail does not accept records, none of thirteen privileged changes goes through; a full local queue stops binding operations and new flows. |
| T14 | `TestT14InterruptedIssuanceYieldsOneLicense`, `TestT14OnlyAConfirmedPurchaseEarnsALicense`, `TestT14ReconciliationFinishesWithoutSigning` | Interruption at eight points of issuance: exactly one signed and one recorded license; an unpaid or another party's purchase gets no license. |
| T15 | `TestT15ZoneOutageAccess`, `TestT15ZoneOutageKeepsConfirmedObligations` ([zone_test.go](../internal/lab/zone_test.go)) | One of three zones shut down: no probe fails, revocation completes in less than 10 s; 60 refunds confirmed and recorded exactly once. |
| T16 | `TestT16NormalFlows` ([flows_test.go](../internal/lab/flows_test.go)) | Web, WebSocket, SSH, database, a scheduled job and billing pass through the protection; durations and the limits in force are printed. The database scenario is skipped without PostgreSQL over TCP. |

T01, T03, T04 and T16 involve the application itself. `TestScenariosPerProfile`
([profile_linux_test.go](../internal/lab/profile_linux_test.go)) repeats them with
it under the "compatible" and the "isolated" profile. Both use every mechanism the
kernel has. On a kernel without Landlock the compatible one still starts: another
application's files, Unix socket and the keys stay closed by the user alone, but
its TCP ports and other programs are open to a taken-over process. The isolated
one does not start there (status 78).

## 5. Trusted components

Compromise of the following components is not covered by any control in
chapter 3.

| Component | What compromise means |
|---|---|
| Grant signing key | Arbitrary grants for every service in the bundle. The connector checks that the rule from the grant (`pol`) is in the service list, but the reserved name `break-glass` always passes. The same key also signs operation approvals ([`approvals.go`](../internal/control/approvals.go)). |
| Bundle release key together with the cosigner key | Arbitrary policy, including destinations and sandbox profiles. Each key alone is not enough. |
| Lease key | Critical services can run without the control plane, in steps of at most 60 s per lease. |
| Revocation notice key | False revocations (denial of service). A revocation cannot be removed: the list only grows. |
| Audit checkpoint key and the independent store | A rewrite of the trail in the database stays undetected only if the attacker, besides the database, also holds this key or the checkpoint store. In a bucket with Object Lock (`audit.anchorS3`) holding the store is not enough: checkpoints already written stay until their lock ends. |
| Organisation CA | False identities for all roles: connector, relay, workload, control plane. |
| Operation broker | All named operations on its own records, without a grant. It cannot sign a license without a payment confirmation. |
| License signer and payment ledger | Arbitrary licenses. |
| Identity provider | Arbitrary users, roles and organisations in tokens, including the strong-login claim that is a condition for device registration. |
| Host kernel | The sandbox, inventory and evidence from that host have no value. |

Keys are stored as files with mode 0600 (a file readable by others is
refused, [`internal/keys/keys.go`](../internal/keys/keys.go)) or in HashiCorp
Vault's transit engine, where the private key never leaves Vault and the
process holds only a token allowed to sign
([`internal/keys/vault.go`](../internal/keys/vault.go)). A key rotated in Vault
behind the process's back is refused rather than used. Whoever holds that
token can still sign while it is valid. Keys can also stay in a PKCS#11
device behind `stit-hsm` ([`hsm/`](../hsm/)): the services hold neither the
PIN nor the vendor's library, and each user reaches only its own keys. A
taken-over service can still ask for signatures by its keys while it runs.

The connector takes the requests to a Modbus device apart
([`modbus.rs`](../agent/crates/stit-connector/src/modbus.rs)) and lets only reads
of listed addresses through. Residual: a taken-over connector can write to the
device, which itself asks nobody who they are, and on some devices reading an
address has an effect; the policy has to leave such addresses out.

HTTP/3 is a program of its own, `stit-gateway-http3` ([`http3/`](../http3/)).
Its QUIC implementation, `quic-go`, handles packets of anybody before any rule of
the gateway applies, and has had faults of its own. Where HTTP/3 is not needed,
`stit-gateway` does not contain it.

## 6. Residual risks

1. **Responses over a legitimate session are a leak channel.** Acknowledged in
   `internal/exposure/exposure.go` and in the `residuals` table of the same
   file.
2. **Landlock before ABI 9 does not mediate pathname Unix sockets.**
   Acknowledged in the header of `t04_takeover.rs` and in the test
   `pathname_unix_sockets_are_reported_truthfully`. Closed by dedicated users,
   which requires root at startup.
3. **Landlock network rules exist from ABI 4 and apply per port.**
   `LANDLOCK_ABI_NET` in [`plan.rs`](../agent/crates/stit-sandbox/src/plan.rs).
   On an older kernel a profile that requires them does not start.
4. **Anomaly counts are kept per minute for about two hours.** A minute
   that no replica learned within that time is lost to the profile
   ([`internal/control/anomalyshared.go`](../internal/control/anomalyshared.go)).
   The list of latest findings in `GET /v1/anomalies` is per replica; the
   audit trail has all of them.
5. **The in-memory grant use counter holds for one process.** `MemoryReplay`
   in `internal/grant/grant.go`: correct for one connector; components with
   several instances must share a consistent store. The connector keeps it in
   memory, so a grant with `uses > 1` is counted afresh after a connector
   restart or on another connector of the same site.
6. **The budget ceiling is a guarantee only with one consistent ledger.**
   Comment in the `budget` package.
7. **The relay sees the flow's bytes and metadata.** Comment in the `relay`
   package.
8. **The gateway terminates TLS and does not check the revocation list.** See
   3.2 and 3.5.
9. **The connector's local event queue is in memory.** `events: VecDeque` in
   [`node.rs`](../agent/crates/stit-runtime/src/node.rs). A process crash loses
   unsent events; the counter is on disk, so the loss is visible as
   `audit.gap`. An encrypted on-disk queue exists only in the Go enforcement
   points ([`internal/audit/queue.go`](../internal/audit/queue.go)).
10. **Routine events are dropped when the queue is full.** Drops are counted
    and reported in the `eventsLostBefore` field; the content of dropped events
    is lost.
11. **There is no revocation of an issuer key through the API.** The revocation
    list has a `keys` field and verifiers honour it, but no control plane route
    fills it.
12. **There is no certificate revocation.** See 3.6.
13. **Keys are files on disk.** See chapter 5.
14. **`internal/devidp` is not an identity provider for production.** Package
    comment: users are a static list, login is a choice of user.
15. **A restored database does not know what was revoked after the backup.**
    Reconciliation therefore invalidates everything issued earlier for the whole
    organisation (`tenant/*`); everyone logs in again. See
    [failure-matrix.md](failure-matrix.md#7-database-restored-from-an-older-backup).
16. **Inventory and evidence come from the host being protected.** The control
    plane cannot verify them if the host is taken over; only the path probe
    from outside is independent.
17. **The egress proxy decides only for traffic that goes through it.**
    `stit-egress` enforces the policy for workloads that use it as their
    proxy; a process that can open sockets directly bypasses it unless the
    sandbox profile (Landlock TCP ports) or the network denies that.
18. **The external path probe does not run on its own.** `internal/pathprobe`
    is used only by `TestT02DirectPathsAreClosedOrUnverified`. Evidence of a
    closed path in operation depends on who sends the probe result and when.
19. **Revocation reaches the connector only through synchronisation.**
    `Relay.Broadcast` has no caller. The control plane wakes instances waiting
    in a long poll (`TestRevocationWakesWaitingInstances`); revocation latency
    is bounded by synchronisation, not by a push through the relay. A connector
    without a connection to the control plane learns of a revocation only when
    the connection returns; for critical services this is bounded by the
    lease.
20. **A grant is consumed before connecting to the destination.** The connector
    records the use before it calls the destination, so
    `destination_unreachable` costs one use
    ([`handler.rs`](../agent/crates/stit-connector/src/handler.rs)).
21. **Anomaly detection sees only refusals.** The control plane sends the
    detector only the `refused` metric. Abuse that causes no refusals leaves no
    finding.
