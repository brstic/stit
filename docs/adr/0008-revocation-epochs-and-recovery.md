# ADR 0008: Revocation as monotonic epochs, and recovery after a restore

Status: accepted. Implemented in [`internal/revocation`](../../internal/revocation),
[`agent/crates/stit-core/src/revocation.rs`](../../agent/crates/stit-core/src/revocation.rs),
[`agent/crates/stit-runtime/src/node.rs`](../../agent/crates/stit-runtime/src/node.rs),
[`internal/control/recovery.go`](../../internal/control/recovery.go).
Wire format: [contracts.md §4.3](../contracts.md#43-revocation-notice--applicationvndstitrevocationsv1json),
[§10.2](../contracts.md#102-recovery-after-a-restore).

## Context

Grants are verified offline, so a revocation has to reach every enforcement
point and must never be undone by a later message: not by a policy rollback,
not by a replayed bundle, not by a restart, not by restoring a backup.

Backups are the hard case. A control plane restored from yesterday's backup
has forgotten today's revocations, while tokens issued today still exist. An
instance restored from an old disk image has the same problem in the other
direction.

## Decision

**The revocation list only grows.** It holds revoked grant ids, session ids,
issuer key ids and subject cut-offs (`"<tenant>/<subject>" → time`: everything
issued at or before that time is refused). Merging is a union; a cut-off moves
only forward. The store rejects deletion.

**Every change gets the next epoch.** The epoch is a counter per tenant and
environment. Instances report the epoch they hold. A revocation is complete
when every instance has confirmed its epoch.

**Two paths, one rule.** The full list travels in every bundle and as a signed
notice in the sync answer. An instance merges both and refuses a bundle whose
epoch is below its own. The cosigner refuses to sign a bundle whose list is
not a superset of the last one it signed for that target.

**Revoking a parent revokes the descendants.** A grant names its session and
its parent; the verifier looks both up among revoked sessions.

**An instance does no new work until confirmed.** After a start it holds what
was on disk, but opens nothing until the control plane has answered once in
this process lifetime (`state_unconfirmed`, 503). Disk state may be a restored
image.

**A restored control plane notices and stops issuing.** If an instance reports
a higher epoch than the database holds, the environment becomes inconsistent.
New sessions, emergency sessions, operation approvals and grants, delegations,
releases and policy approvals are refused with `503 state_inconsistent`.
Reading, revoking, halting and sync keep working.

**Reconciliation invalidates everything issued before it.** An operator with
strong, fresh authentication reconciles. This writes the wildcard cut-off
`"<tenant>/*" → now`, which every verifier treats as a cut-off for every
subject of the tenant, and sets the epoch above the highest one reported. The
store honours the requested epoch as a floor.

## Consequences

- Rollback of policy never brings back access: the rollback bundle carries
  the current list (`TestRollbackKeepsRevocations`).
- Revoking a session or a task ends its flows and those of its descendants at
  the next enforcement tick (`TestT09RevokingAParentEndsEveryDescendant`).
- The list grows without bound in the tree. Entries for grants and sessions
  that have long expired are not pruned.
- Every restart of an instance costs availability until the first sync
  answer (`TestT12RestoredConnectorDoesNoWorkUntilConfirmed`). An instance
  that cannot reach the control plane after a restart serves nothing, also for
  non-critical services.
- After a restore, issuance stops until a person acts
  (`TestT12RestoredControlPlaneIssuesNothingUntilReconciled`). Reconciliation
  ends every session of the organisation in that environment; people sign in
  again.
- Detection depends on at least one instance that remembers a higher epoch. A
  restore of the control plane together with every instance to the same old
  point is not detected by this mechanism.
- The administrative API's own check of a revoked subject looks up the exact
  subject, not the wildcard. Bearer tokens of administrators issued before a
  reconciliation remain valid for the administrative API until they expire.
- Delivery to connectors is through the sync long poll, which a revocation
  wakes. The relay has a function to push a notice to connectors, but nothing
  calls it.

## Alternatives rejected

- **Short-lived grants only, no revocation.** The bound would be the grant
  lifetime, up to 12 hours for sessions.
- **Online introspection at the control plane for every use.** Puts the
  control plane on the data path.
- **CRL with removal of expired entries and version numbers that may be
  reissued.** Allows a list that verifies and is smaller than one seen before.
  A monotonic set with an epoch makes "older than what I hold" a single
  comparison.
- **Trusting restored state.** A restored database is internally consistent
  and wrong. Only a comparison with what the instances remember shows it.
- **Automatic reconciliation.** Ending every session of an organisation is a
  decision for a person, and an attacker able to fake a higher epoch report
  from one instance certificate would otherwise have a remote switch for it.
  With manual reconciliation the same report blocks issuance until an operator
  looks.
