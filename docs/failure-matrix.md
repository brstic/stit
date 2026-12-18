# Failure matrix

This document describes what each enforcement point does when something it
depends on fails, as enforced in the code. The starting point is chapter 10.3
of the specification. Where the code differs from the specification, this is
stated. Where no test exists, it says "no test".

Related documents: [architecture.md](architecture.md),
[threat-model.md](threat-model.md), [contracts.md](contracts.md),
[status.md](status.md).

## Rule

The default behaviour is refusal. An enforcement point that cannot check a
condition behaves as if the condition is not met. The only exceptions are
listed here: an ordinary (non-critical) flow continues on the last valid policy
bundle until it expires, and public static content is served even after the
bundle has expired.

The reason code is visible in three places:

| Component | Where the code is |
|---|---|
| relay, connector, egress proxy | `Stit-Reason` header with the HTTP status |
| operation broker | `Stit-Reason` header and the body `{"error":{"code","status"}}` |
| control plane (API and instance API), gateway | body `{"error":{"code",...}}` |
| bundle confirmation and events | `reason` field in synchronisation; enters the audit trail |

The time limits in the tables are default values from the code:
`lease.MaxTTL` 60 s, `BundleTTL` 15 min, `SilenceHalt` 45 s, proof age 30 s,
clock tolerance 5 s.

## 1. Control plane unreachable

Instances keep the last confirmed policy bundle and the last revocation list.
The lease is no longer renewed.

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| connector, critical service | open flows are cut, new ones are refused; a `lease.lost` event once | `lease_expired` (503) | lease expiry, at most 60 s | `TestT10ControlLinkLost`, `critical_services_need_a_lease` |
| connector, critical service, revocation list older than the lease | refusal | `revocations_behind` (503) | immediately | `critical_services_need_current_revocations` |
| connector, ordinary service | open flows keep working; an existing grant opens new flows | none | until the bundle's `notAfter` (15 min from issuance) | `TestT10ControlLinkLost` |
| connector, after `notAfter` | all flows are cut, new ones are refused | `bundle_expired` (503) | the moment of `notAfter` | `without_a_valid_bundle_nothing_is_authorised` |
| gateway, after `notAfter` | everything except public static content is refused | `policy_expired` (503) | the moment of `notAfter` | `TestStaticContentAndExpiredPolicy` |
| operation broker, critical | refusal | `lease_expired` (503) | 60 s | `TestT14OnlyAConfirmedPurchaseEarnsALicense` (61 s without the control plane) |
| operation broker, after `notAfter` | refusal | `policy_expired` (503) | the moment of `notAfter` | `TestExpiredPolicyDeniesEverything` (decision engine) |
| client | cannot get a new grant; an issued one is valid until it expires | — | grant lifetime, at most 12 h | `TestT10ControlLinkLost` |

Consequence: a revocation does not reach the instance while the connection is
down. Ordinary grants therefore work until the bundle expires, critical ones
until the lease expires. Instances retry synchronisation with increasing
intervals: connector and host agent 0.5–30 s, Go enforcement points 0.5 s and
then doubling up to about 15 s.

When the connection returns, operation resumes without manual action
(`TestT10ControlLinkLost`).

## 2. Relay or zone lost

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| flows through the lost relay | are cut; flows through other relays remain | — | immediately on loss of the connection | `TestT15ZoneOutageAccess` |
| client (`tunnel.Pool`) | tries the next zone on a transport error and on 502, 503, 504, 429 | — | 3 s per attempt | `TestOnlyStatesOfAZoneAreRetried`, `TestT15ZoneOutageAccess` |
| client | does not try another zone for `lease_expired` and `bundle_expired`, nor for decisions (403) | the original code | — | `TestOnlyStatesOfAZoneAreRetried` |
| relay without a connector for the service | refusal | `relay_no_connector` (503) | — | `TestT01NoIdentityNoConnection` |
| relay at its flow ceiling | refusal | `relay_overloaded` (429) | — | no test |
| connector | re-establishes the tunnel to the relay | — | interval 0.5–30 s | `restart_keeps_policy_and_redial_recovers_the_tunnel`, `TestT15ZoneOutageAccess` (return to the restored zone) |
| revocation during a zone outage | closes the flow through the remaining zones | — | in the test less than 10 s | `TestT15ZoneOutageAccess` |
| binding operation interrupted in a zone | response 500; a retry with the same intent in another zone returns the recorded outcome | `interrupted` (interruption points in the test) | — | `TestT15ZoneOutageKeepsConfirmedObligations` |

A flow is bound to one relay; it does not migrate. The client opens a new
flow. A single-use grant is consumed after the interruption: the connector
records the use before connecting to the destination.

T15 runs with three zones in one process on one machine. The failure of a real
region has not been checked.

## 3. Restart of a connector or enforcement point

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| connector after a restart | the bundle is loaded from disk, but no flow (ordinary or critical) is opened until the control plane confirms the state | `state_unconfirmed` (503) | until the first successful synchronisation | `restart_keeps_policy_and_redial_recovers_the_tunnel` |
| connector restored from an older copy of its state | the same; the control plane records `instance.regressed`; a revoked grant stays revoked | `state_unconfirmed` (503), then `grant_revoked` (403) | until the first successful synchronisation | `TestT12RestoredConnectorDoesNoWorkUntilConfirmed` |
| connector without any bundle | refusal | `no_policy` (503) | until the first bundle | `without_a_valid_bundle_nothing_is_authorised` |
| gateway, operation broker after a restart | `Runner.Current()` is empty until the first synchronisation | `policy_unavailable` (503) | until the first successful synchronisation | `TestStaticContentAndExpiredPolicy` (the case without a policy) |
| connector on graceful shutdown | closes flows, delivers events, refuses new ones | `shutting_down` (503) | — | `graceful_shutdown_closes_flows_and_delivers_events` |
| event sequence numbers | continue across restarts | — | — | `restart_keeps_policy_and_redial_recovers_the_tunnel` |

Difference between components: the connector says `state_unconfirmed`, the Go
enforcement points report the same state as `policy_unavailable`
([`internal/enforce`](../internal/enforce)). Without a policy the gateway does
not serve even static content.

The grant use counter is in the connector's memory and does not survive a
restart. Neither do unsent events from the local queue; the loss is visible as
`audit.gap`.

## 4. Stale, unsigned or old policy bundle

The instance keeps the bundle it has. A refused bundle is not written. The
refusal is sent in the confirmation and enters the audit trail (`bundle.ack`,
outcome `deny`).

| What is offered | Reason code in the confirmation | Test |
|---|---|---|
| revision lower than or equal to the active one | `bundle_stale_revision` | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected` |
| fewer than two valid signatures | `bundle_signer_threshold` | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected` |
| modified content under old signatures | `bundle_bad_signature` | `TestRejections`, `a_stale_bundle_is_rejected_and_acknowledged_as_rejected` |
| expired bundle | `bundle_expired` | `TestRejections`, `without_a_valid_bundle_nothing_is_authorised` |
| `notBefore` in the future | `bundle_not_yet_active` | `TestRejections` |
| revocation list with a lower epoch | `bundle_revocation_regression` | `TestRejections` |
| another organisation, another target | `bundle_wrong_tenant`, `bundle_wrong_target` | `TestRejections` |
| content hash does not match | `bundle_content_hash_mismatch` | `TestRejections` |
| unknown schema, agent too old | `bundle_schema_unsupported`, `bundle_agent_too_old` | `TestRejections` |
| not a bundle | `bundle_malformed` | `TestRejections` |

`TestT10OldAndUnsignedPoliciesAreNotTaken` checks the same end to end, on a
real connector: eight kinds of bad bundle (older, modified, unsigned, unknown
key, release key only, the same key twice, unknown second signer, something
that is not a bundle). For each it asserts that the refusal reached the trail,
that the revision did not change and that the destination saw no new
connection. That test does not check the exact reason code.

Limits and consequences:

- The same refused bundle is reported once every 60 s, not on every
  synchronisation (`REJECTION_REPEAT_SECONDS`).
- A grant issued under a rule that the new revision removed is refused with
  `policy_withdrawn` (403), and its flows are closed
  (`a_withdrawn_rule_takes_its_grants_with_it`).
- A confirmation for a bundle the control plane did not send is recorded as
  `bundle.foreign`.
- Refusal of the candidate during a staged release halts the release
  (section 10).

## 5. Audit trail unavailable and full local queue

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| control plane, trail does not accept records | no privileged change goes through; the state stays the same; the chain verifies correctly afterwards | the test asserts only status ≥ 400; per the code: issuance of a session and of an operation grant `audit_unavailable` (503), the rest 500 `internal` | until the trail works again | `TestT13NoPrivilegedChangeWithoutARecord` |
| control plane, receipt of instance events | events are not confirmed; the instance keeps them | `control_unavailable` (503) | until the trail works again | `TestT13NoPrivilegedChangeWithoutARecord` |
| connector, local queue full | a new flow is refused; accepted flows keep working | `audit_unavailable` (503) | queue capacity (`max_queued_events`) | `a_full_event_queue_refuses_new_flows` |
| operation broker, local queue full | a binding operation is refused; reads work, and their events are dropped and counted | `audit_unavailable` (503) | queue capacity | `TestT13NoBindingEffectWithoutARecord`, `TestQueueFailsClosedWhenFull` |
| gap in event sequence numbers | `audit.gap` is recorded with the reason `events_missing` | — | — | `TestEventGapsAreRecorded`, `TestTrackerSeesGapsAndDuplicates` |
| independent checkpoint store | the checkpoint is not issued | `anchor_unavailable` (503) | — | no test for the failure |

Deviations from the specification:

- While the trail does not accept records, the control plane refuses both
  session revocation and subject revocation. The test asserts this explicitly.
  Revocation is therefore not exempt from the rule "no change without a
  record".
- The connector's local queue is in memory and is not encrypted. An encrypted
  on-disk queue (AES-GCM) exists in the Go enforcement points when they are
  given a directory (`TestQueuePersistenceIsEncryptedAndGapFree`).

## 6. Budget ledger or use store unavailable

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| decision engine, budget ledger does not respond | refusal in the quota phase | `dependency_unavailable` | — | `TestBudgets`, `TestUnavailableFailsClosed` |
| control plane, gateway, operation broker | the same code with status 503 | `dependency_unavailable` (503) | — | no test at the component level |
| grant check, use store does not respond | refusal; the operation broker answers with 503 | `replay_store_unavailable` | — | `TestDenials` (the case without a store, package `grant`); no test on the broker |
| operation broker, record store does not respond | refusal | `store_unavailable` (503) | — | no test |
| budget exhausted (not a failure) | refusal with `Retry-After` | `budget_exhausted` (429) | until the end of the window | `TestT08SharedCeilingsHoldForAThousandClients` |

Deviation from the specification: the code does not distinguish between
binding operations and reads. A rule that has a budget is refused without the
ledger in both cases. "Frozen local quotas" for reads do not exist.

## 7. Database restored from an older backup

The control plane recognises this when an instance reports a revocation epoch
higher than the one the control plane itself holds.

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| control plane, new work | refuses new sessions, emergency access, operation approvals, delegations, releases, policy approvals and issuance of operation grants | `state_inconsistent` (503) | until reconciliation | `TestT12RestoredControlPlaneIssuesNothingUntilReconciled` |
| control plane, revocation | keeps working (202) | — | — | same test |
| control plane, trail | records `control.state_regressed` | — | — | same test |
| `GET /v1/recovery` | reports `consistent: false` | — | — | same test |
| connector | flows opened before the restore are not cut by the restore itself | — | — | same test |
| `POST /v1/recovery/reconcile` | requires the operator role, a strong fresh login and a reason; adds the revocation `tenant/*` with an epoch one higher than the reported one | `reason_required` without a reason; 403 without the right | — | same test |
| after reconciliation | all previously issued grants are refused, old flows are closed; new logins work | `grant_revoked` (403) | in the test up to 10 s | same test |

The cosigner has its own memory of the last signed revision and revocation
list. It does not sign a bundle with a lower revision or a shorter list:
`revision_not_increasing`, `revocations_regress`
(`TestCosignIsMonotonicAcrossRestarts`). See
[ADR 0008](adr/0008-revocation-epochs-and-recovery.md).

## 8. Signer unavailable

### 8.1 Bundle cosigner

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| control plane, cosigner refuses | the bundle is not distributed; the trail records `bundle.refuse` | the cosigner's code, e.g. `content_differs_from_approved_policy`, `approvals_insufficient`, `validity_out_of_bounds` | — | `TestCosignRefusals` |
| control plane, cosigner unreachable | the release is accepted (202), the bundle is not distributed; `bundle.refuse` with an empty reason | — | — | no test |
| cosigner cannot write its state | does not sign | `state_unavailable` | — | no test |
| instances | run on the bundle they have | then `bundle_expired` / `policy_expired` | until `notAfter` (15 min) | no test for this path |

The bundle is renewed at half its lifetime, and renewal also requires the
cosigner. If the cosigner stays unreachable for longer than the bundle's
remaining lifetime, all instances stop as in section 1. This follows from the
code ([`releases.go`](../internal/control/releases.go)); it is not covered by a
test.

### 8.2 License signer

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| operation broker, signer unreachable or response lost | the issuance stays reserved; nothing is retried blindly | `outcome_reconciling` (503) | until reconciliation | `TestT14InterruptedIssuanceYieldsOneLicense` |
| operation broker, crash between steps | response 500; a repeated request returns the same license | `interrupted` (interruption points in the test) | — | `TestT14InterruptedIssuanceYieldsOneLicense` |
| operation broker, the signer's record does not match the purchase | refusal | `outcome_conflict` (409) | — | no test |
| signer refuses (no payment confirmation, unknown entitlement) | refusal | `signer_refused` (403) | — | `TestT14OnlyAConfirmedPurchaseEarnsALicense` checks the refusal at the signer itself; no test for the code `signer_refused` |
| `broker.Reconcile` | completes reserved issuances by asking the signer under a stable identifier, without a new signature | — | — | `TestT14ReconciliationFinishesWithoutSigning` |

The outcome in all eight interruption scenarios: exactly one signed and one
recorded license.

## 9. Clock skew

The code does not measure clock skew and does not report it as a separate
event. The consequences show up through the existing checks.

| Check | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| grant issued "in the future" | refusal | `grant_not_yet_valid` | 5 s tolerance | `TestDenials`, `grant_and_proof_denials_carry_the_exact_reason` |
| grant expired | refusal; an open flow is closed at expiry | `grant_expired` | — | `TestDenials`, `a_flow_is_closed_when_its_grant_expires` |
| proof of key possession | refusal if older than 30 s or more than 5 s in the future | `proof_stale` | 30 s / 5 s | `TestDenials`, `grant_and_proof_denials_carry_the_exact_reason` |
| lease issued "in the future" or longer than 60 s | the lease is not accepted; a critical service stops | `lease_expired` (503) | 5 s tolerance | `TestLease`, `critical_services_need_a_lease` |
| bundle whose `notBefore` has not yet arrived | the bundle is refused | `bundle_not_yet_active` | `notBefore` is 30 s before issuance | `TestRejections` |
| bundle after `notAfter` | section 1 | `bundle_expired` / `policy_expired` | — | section 1 |
| cosigner, bundle lifetime too long | does not sign | `validity_out_of_bounds` | `MaxValidity` | `TestCosignRefusals` |

An instance whose clock is more than 30 s behind does not accept new bundles.
An instance whose clock is ahead loses the lease and the bundle earlier. In
both cases the outcome is refusal.

Deviation from the specification: there is no separate clock warning, and no
restriction to sensitive flows only. The checks apply equally to all flows.

## 10. First instance in a staged release refuses or goes silent

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| control plane, an instance refuses the candidate | the release moves to `halted`; the trail records `release.halt` | reason `bundle_rejected` | the first refusal confirmation | `TestStagedRolloutHaltsOnRejection`, `TestT11PolicyThatCutsManagementDoesNotSpread` |
| control plane, an instance from the current phase does not report | the release moves to `halted` | reason `instance_silent` | 45 s (`SilenceHalt`) | `TestRolloutHaltsWhenCanaryGoesSilent` |
| other instances | do not get the candidate; stay on the stable revision | — | phases 5, 25, 100 % | `TestStagedRolloutHaltsOnRejection` (1 of 20, then 5 of 20) |
| instances that already received the candidate | roll forward to a new revision with the stable content; never to a lower number | — | — | `TestStagedRolloutHaltsOnRejection` |
| a release that would cut management | refused before the first instance | `release_breaks_management` (422) | — | `TestReleaseThatBreaksManagementIsRefused` |

## 11. DNS answer changes

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| egress proxy | resolves the name itself on every connection and checks every address in the answer; connects to the checked address, not to the name again | — | per connection | `TestTheFinalAddressDecides` |
| egress proxy, the answer contains a private, loopback, link-local or metadata address | refusal; no outbound connection | `egress_destination_protected` (403) | — | `TestTheFinalAddressDecides` |
| egress proxy, the answer changes between two connections | the second connection is decided on the second answer | the same | — | `TestTheFinalAddressDecides` |
| egress proxy, the name does not resolve | refusal | `name_not_resolved` (502) | — | no test |
| egress proxy, the destination does not respond | refusal | `destination_unreachable` (502) | 10 s to connect | no test |
| connector | takes the destination address from the bundle; the client does not specify it | `service_unknown` (403) for an unknown service | — | `unknown_services_are_refused_and_the_destination_comes_from_the_bundle` |
| evidence of a closed path | a change of destination in a new revision invalidates the evidence | — | until a new probe | `TestT02DirectPathsAreClosedOrUnverified` |

The egress proxy runs as [`stit-egress`](../cmd/stit-egress); the behaviour
above is tested on the package ([`internal/egress`](../internal/egress/egress.go))
and the running binary is started by the smoke test.

## 12. Identity provider unavailable

The code has no separate branch and no separate reason code for this failure.
There is no test.

| Enforcement point | Behaviour | Reason code | Limit |
|---|---|---|---|
| control plane at startup | `authn.NewOIDC` returns an error if issuer discovery fails | — | — |
| control plane, a token that cannot be verified | refusal | `token_rejected` (401) | — |
| gateway, a token that cannot be verified | refusal | `invalid_token` (401) | — |
| connector, operation broker | do not call the provider; grants already issued are valid until they expire | — | grant lifetime, at most 12 h |
| revocation | the check itself does not depend on the provider, but the operator must have a valid token to call it | — | — |

Whether the provider's already loaded keys are used while it is unavailable
depends on the `go-oidc` library and has not been checked. The specification
requires active sessions to last "at most until a short defined expiry"; in
the code that limit is the grant lifetime set by the rule.

## 13. Agent reports a weaker sandbox profile

| Enforcement point | Behaviour | Reason code | Limit | Test |
|---|---|---|---|---|
| sandbox launcher | does not start the process if a required mechanism is missing; no silent downgrade | exit code 78 | — | `an_unknown_requirement_is_never_satisfied` |
| sandbox launcher, probe | reports the actual outcome; a mechanism that does not mediate an action gives `passed: false` | exit code 1 | — | `pathname_unix_sockets_are_reported_truthfully` |
| host agent | sends evidence with `active: false`, `passed: false` and one `sandbox.inactive` event per bundle and reason | reason e.g. `missing:landlock,landlock_net` | — | `inventory_evidence_and_inactive_events_reach_the_control_plane` |
| control plane | stores the evidence; the trail records `evidence.sandbox` with outcome `deny`; the service's protection level drops | — | until new evidence | `TestInventoryFindingsAndCoverage` (from level 3 to 1) |

Deviation from the specification: the control plane does not withdraw grants
or secrets and does not isolate the service when weaker evidence arrives. The
outcome is a lower displayed level and a record in the trail. Stopping is only
local: the launcher refuses to start the process.

## Mapping to specification §10.3

| Row in §10.3 | Section | State |
|---|---|---|
| Control API unavailable | [1](#1-control-plane-unreachable) | implemented; "standard sessions until the locally signed policy expires" = the bundle's `notAfter` |
| IdP unavailable | [12](#12-identity-provider-unavailable) | no specific behaviour; no test |
| Agent reports a weaker profile | [13](#13-agent-reports-a-weaker-sandbox-profile) | partial: the launcher does not start the process; the control plane does not withdraw grants |
| Broker or quota store unavailable | [6](#6-budget-ledger-or-use-store-unavailable) | refusal for everything; no frozen quotas for reads |
| Audit destination unavailable | [5](#5-audit-trail-unavailable-and-full-local-queue) | implemented; the connector's queue is not encrypted; revocation is refused as well |
| Relay failure | [2](#2-relay-or-zone-lost) | implemented in the lab with three zones |
| Suspected issuer key compromise | — | not implemented as an action (see below) |
| Impermissible clock skew | [9](#9-clock-skew) | refusal through the existing checks; no warning |

Sections 3, 4, 7, 8, 10 and 11 have no row of their own in §10.3. They cover
tests T10, T11, T12 and T14 from chapter 12 of the specification.

## What from §10.3 is not implemented or differs

- **Issuer key revocation.** The revocation list has a `keys` field, and the
  grant check honours it. No control plane route fills it. There is no key
  rotation through the API and no "less than 60 s" test.
- **Revocation independent of the audit trail.** The control plane refuses
  revocation while the trail does not accept records.
- **Encrypted local queue on the connector.** The queue is in memory.
- **Frozen local quotas for reads.** They do not exist.
- **Withdrawal of grants and secrets after weaker isolation evidence.** It does
  not exist.
- **Clock skew warning.** It does not exist.
- **Behaviour when the identity provider is unavailable.** Not specifically
  implemented or tested.
- **Pushing revocation through the relay.** `Relay.Broadcast` has no caller.
  Revocation arrives through synchronisation; instances waiting in a long poll
  are woken immediately (`TestRevocationWakesWaitingInstances`).
- **Cosigner failure.** The behaviour follows from the code (section 8.1);
  there is no test.
- **Failure of a real region.** T15 runs in one process.
