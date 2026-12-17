# ADR 0006: PostgreSQL with row-level security, a hash-chained audit and an outbox

Status: accepted. Implemented in [`internal/store`](../../internal/store)
(schema: [`migrations/0001_init.sql`](../../internal/store/migrations/0001_init.sql)),
[`internal/audit`](../../internal/audit).

## Context

The control plane and the brokers keep state for several organisations in one
database. Three things must hold together:

- One organisation never reads or writes the rows of another, also when a
  query in application code is wrong.
- A change, the audit record of that change and the message that tells other
  systems about it either all exist or none does.
- Later modification of the audit trail is detectable.

## Decision

**One PostgreSQL database, tenant in every row.** Every table with customer
data has `tenant_id`. Each such table has a row-level security policy that
compares `tenant_id` with the transaction-local setting `stit.tenant`, and
`FORCE ROW LEVEL SECURITY`, so the policy also applies to the table owner. The
store opens every transaction by switching to the role `stit_app`, which has
no `BYPASSRLS`, and setting `stit.tenant`. The setting is transaction-local,
so a pooled connection cannot carry it to the next user.

**Invariants in the database.** Triggers reject `UPDATE` and `DELETE` on
policy revisions, approvals and audit events, reject `DELETE` on revocations,
and reject an approval whose approver is the author of the revision. A
composite foreign key ties an approval to the exact hash. A subject cut-off
only moves forward.

**Audit as a hash chain.** Each event has a gap-free sequence number per
tenant, the hash of its predecessor and its own hash over the canonical form
of all fields. The head row is locked while an event is appended. Events from
instances enter the same chain with their source sequence, so a gap is
visible. Signed checkpoints of the head (DSSE, dedicated key) are appended to
a store outside the database (`audit.Anchor`). Verification walks the chain
and compares it with the checkpoints.

**Outbox.** A message for another system is a row written in the same
transaction as the change. A dispatcher claims and delivers rows later. It
reads across tenants through two `SECURITY DEFINER` functions, not with a role
that bypasses row-level security.

**Idempotency, budgets, single use.** Idempotency keys, budget windows and
replay records are tables in the same database, so that several replicas
share one ledger.

There are two implementations of the store interface: PostgreSQL and an
in-memory one for tests and the lab. Both run the same test suite.

## Consequences

- A missing `WHERE tenant_id = …` returns nothing from other tenants instead
  of leaking (`TestRowLevelSecurity`,
  `TestTenantContextDoesNotLeakThroughPool`).
- The role that runs migrations owns the tables and must not be the role the
  application uses for requests. The deployment has to keep the two apart.
- A revision or an audit event cannot be corrected in place, also by a
  database administrator using the application role (`TestAppendOnly`). A
  superuser can still disable triggers; the external checkpoints are what
  detect that (`TestCheckpointsDetectRewriteAndTruncation`).
- The chain proves internal consistency only. Without an anchor outside the
  database, a full rewrite with recomputed hashes would verify. The only
  durable anchor in the tree is a file (`FileAnchor`).
- Appending to the audit chain serialises writers per tenant on the head row.
- Delivery through the outbox is at least once. Receivers need to be
  idempotent.
- Most entities of the control plane are versioned JSON documents in one
  table (`documents`) with optimistic concurrency, not one table per entity
  as the specification's data model (§8.1) lists them. Relational constraints
  exist only where an invariant needs them: revisions, approvals, revocations,
  audit.
- PostgreSQL is a hard dependency of the control plane and of binding
  operations in the brokers.

Tests: [`internal/store/postgres_test.go`](../../internal/store/postgres_test.go),
[`internal/store/store_test.go`](../../internal/store/store_test.go).

## Alternatives rejected

- **A database or schema per tenant.** Stronger separation, but migrations,
  connection pools and cross-tenant operations (outbox delivery) multiply by
  the number of tenants.
- **Tenant filtering in application code only.** One forgotten predicate is a
  cross-tenant leak, and the specification (§5.2) asks for a second,
  independent barrier.
- **A separate audit system (append-only log service or ledger database).**
  The change and its audit record could no longer be committed atomically. The
  external part was reduced to signed checkpoints.
- **A message broker written to from the request path.** A dual write: the
  database commit and the publish can disagree after a crash. The outbox makes
  the publish a consequence of the commit.
- **Redis for budgets and replay records.** A second consistency domain. A
  budget or a single-use record that can be lost on failover is not a
  guarantee.
