# ADR 0010: Deterministic anomaly detection with a bounded automatic reaction

Status: accepted. Implemented in [`internal/anomaly`](../../internal/anomaly),
[`internal/control/anomalies.go`](../../internal/control/anomalies.go).
API: [contracts.md §10.6](../contracts.md#106-anomalies).

## Context

The specification (§6.2) asks for behavioural detection that cannot become a
tool for an attacker:

- An automatic reaction may make things stricter, for a limited time and a
  limited scope. It never widens access.
- Learning stops during an incident, so an attacker cannot teach the system
  that the attack is normal.
- A wide or lasting measure, and any change of the rules, needs people.
- Detection supplements the hard rules. It does not replace them.

A detector that blocks on its own judgement is a denial-of-service tool:
whoever can make a victim's traffic look unusual can lock the victim out.

## Decision

**Detection is arithmetic.** Events are counted per minute per key (identity
or process) and metric. A rule fires on an absolute threshold or on a multiple
of the key's own average. There is no model and no randomness. The same events
give the same findings.

**One automatic reaction.** A finding may create a **restriction**: the
per-principal and per-client budgets of one identity or one process are cut to
a percentage of their limit until a time. Limits are constants in code:

- at most 60 minutes,
- never below 10 % of the budget,
- scopes `identity` and `process` only.

A restriction lowers a budget. It cannot deny outright, revoke, change policy
or touch shared ceilings. There is no code path from a finding to a wider
measure.

**Finding and restriction are recorded together.** Both go to the audit chain
in one transaction, or the restriction is not applied.

**Learning stops in an incident.** A finding that opens an incident stops
profile updates. An operator or security reviewer can also stop and resume
learning, with strong and fresh authentication.

**Rules change with two people.** A new rule set is a proposal. It becomes
active when a different person confirms it. Proposals and confirmations are
refused while an incident is open.

## Consequences

- The worst an attacker can do through the detector is to slow one identity
  or one process to a tenth of its budget for an hour
  (`TestTheAutomaticReactionCannotBeWide`). An operator can lift a restriction
  early.
- A finding can be explained from its inputs: the rule, the count and the
  threshold or average.
- Threshold and deviation rules miss slow attacks that stay under both.
  Detection is a supplement; the limits that hold are the budgets and rules of
  the policy.
- The control plane feeds one metric, `refused`: refusals of the
  administrative API and deny events from instances. The default rules for
  unusual cost and unusual object counts have no source of observations in the
  tree.
- Counts (one ledger bucket per series and minute, kept about two hours),
  profiles, the incident state, pending proposals, active rules and
  restrictions are in the database. Replicas count into the same buckets and
  the first one to see a closed minute learns it, so an attempt spread over
  replicas is judged as one. Only the list of latest findings is per replica.
  Rules confirmed on one replica reach the others within five seconds.
- Restrictions are stored per organisation, not per environment.

Tests: `TestAbsoluteThresholdRestrictsOneIdentityForAWhile`,
`TestDeviationFromTheIdentitysOwnProfile`, `TestLearningStopsDuringAnIncident`,
`TestRulesChangeOnlyWithASecondPerson` in
[`internal/anomaly/anomaly_test.go`](../../internal/anomaly/anomaly_test.go);
`TestAnomalyReactionIsNarrowBoundedAndRecorded` in
[`internal/control/anomalies_test.go`](../../internal/control/anomalies_test.go).

## Alternatives rejected

- **A learned model (clustering, isolation forest, sequence model).** Not
  reproducible from the audit trail, hard to explain to the person who was
  restricted, and trainable by a patient attacker.
- **Automatic blocking or session revocation on a finding.** Turns a false
  positive, or a forged burst of refusals attributed to a victim, into loss of
  access.
- **Configurable bounds for the automatic reaction.** A bound that
  configuration can remove is absent in the installations where it matters.
- **Alert only, no reaction.** Leaves the time between detection and a human
  response uncovered. A small, bounded, reversible slowdown covers it at low
  risk.
- **Continuous learning without a freeze.** The profile would absorb the
  attack while it is under way.
