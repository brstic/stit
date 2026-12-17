# ADR 0007: Operation broker with intent-keyed idempotency

Status: accepted. Implemented in [`internal/broker`](../../internal/broker),
[`internal/approval`](../../internal/approval),
[`internal/control/operations.go`](../../internal/control/operations.go).
Wire format: [contracts.md §11](../contracts.md#11-operation-broker).

## Context

A public application can be taken over. If it holds a database connection or
a signing key, the attacker holds them too. The specification (§3.2, §5.3)
requires that a taken-over application can only invoke named operations on
single objects, and that a binding effect (a refund, a licence) happens at
most once even when requests are repeated, raced or interrupted.

The caller often cannot know whether an effect took place: the answer was
lost, the process crashed, a zone failed. It will ask again. The second
request is legitimate and must not produce a second effect.

## Decision

**A broker holds what the application must not.** Data access, the payment
ledger and the route to the licence signer are inside the broker. The
application calls `POST /v1/operations/{operation}` over mutual TLS with a
grant and a proof. Only operations registered in the broker exist. There is no
query interface.

**The decision is split.** The control plane decides everything that can be
decided without the object and issues a grant bound to the operation, the
object id, the hash of the parameters, the amount and the intent. The broker
loads the object from its own records and decides on the object itself:
ownership, business conditions, amount, budgets. The caller never describes
the object.

**Intent is the idempotency key of the effect.** A rule marked `binding`
requires the grant to carry `intent`, chosen by the caller for one business
effect. When the operation's own record shows that exactly this effect
already happened (same intent, amount and subject), the broker performs
nothing and returns the recorded outcome with `replayed: true`. No decision is
evaluated, no budget is charged, no approval is consumed. A different intent
or amount for an object that already has the effect is `outcome_conflict`.

**The effect is recorded first.** The audit event of a binding operation is
queued durably before the effect. If it cannot be queued, the effect does not
happen. The effect, its record, the audit event and the outbox message commit
in one transaction.

**Approval is bound to the exact operation.** An approval token names
audience, tenant, environment, workload, operation, object, parameter hash,
amount, intent and requester. Any difference is a refusal. The approver is not
the requester. One approval covers one execution.

**Licences go through a reservation.** Issuance is unique per purchase item
and right. The signer is asked by a stable id and returns the same licence for
the same id. When the signer's outcome is unknown, the issuance stays reserved
and is finished by looking the outcome up, never by signing again.

## Consequences

- A taken-over application can ask only for what its grant names, one object
  at a time, with fields and rows capped by the rule
  (`TestT05ForeignDataNeverLeaves`).
- Parallel presentations of one grant produce one effect
  (`TestT06OneGrantOneBindingResult`). An interrupted issuance produces one
  licence (`TestT14InterruptedIssuanceYieldsOneLicense`).
- A retry needs a new grant, because the first grant's use is spent. The
  caller has to keep the intent and send it again. A caller that generates a
  new intent for a retry gets `outcome_conflict`, not a second effect.
- The idempotency record is the business record itself (the refund, the
  issuance). There is no separate idempotency table for effects that could
  drift from the truth.
- Every binding operation needs the database and the local audit queue. When
  either is unavailable the operation is refused, not deferred.
- A new operation is code in the broker plus a rule in policy. It cannot be
  added by configuration.
- `license.issue` reports a repeated call inside `result`, not with the
  top-level `replayed` flag. The two binding operations are not uniform here.
- When the allow record of a delegated authorisation fails after the task
  budget was charged, the charge is not returned.

## Alternatives rejected

- **Database credentials in the application with row-level policies.** The
  attacker inherits the connection and every query the role may run. Limits on
  rows, fields and business conditions cannot be expressed per request.
- **Idempotency keyed by request id or grant id.** A retry after a lost answer
  has a new request and a new grant. The key has to identify the effect, not
  the attempt.
- **Idempotency by HTTP `Idempotency-Key` only.** It remembers answers of one
  API for a while. It does not survive a crash between the effect and the
  stored answer, and it does not stop a second effect requested through
  another path.
- **Exactly-once delivery by a message queue.** Moves the problem to the
  consumer, which still needs a uniqueness rule on the effect.
- **Approval as a flag on the request or a role check at execution.** A flag
  can be set by the taken-over application; a role check does not bind the
  approval to an object and an amount (`TestT07ApprovalIsBoundToWhatWasApproved`).
