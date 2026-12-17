# ADR 0001: Native deterministic decision engine instead of OPA/Rego

Status: accepted. Implemented in [`internal/decision`](../../internal/decision),
[`internal/policy`](../../internal/policy), [`internal/compile`](../../internal/compile).

## Context

The specification (§3.1) names OPA with Rego as the policy engine and Envoy
`ext_authz` as the caller. The decisions STIT makes have a fixed shape: a
verified identity asks for one operation on one object, and the answer must be
the same on the control plane, the gateway and the broker.

Three properties are required of the engine:

- Default deny cannot be switched off by a policy author.
- A prohibition always wins over a permission.
- Refusals for "does not exist" and "belongs to somebody else" are
  indistinguishable to the caller.

A general policy language leaves each of these to the discipline of whoever
writes the rules.

## Decision

Policies are declarative documents of seven fixed kinds (`Service`, `Workload`,
`AccessPolicy`, `OperationPolicy`, `RoutePolicy`, `EgressPolicy`,
`MandatoryDeny`). The parser rejects unknown fields. The compiler rejects
conflicts and forbidden privileges.

The engine evaluates in one fixed order: identity, mandatory denies,
environment, service, object, quota. No document can change the order. The
order is code, not policy. Without a matching rule the answer is a refusal.
Object checks are a closed list of named checks
(`tenant_matches_verified_identity`, `owner_matches_verified_subject`,
`payment_confirmed`, `amount_within_limit`, …); an unknown check denies.

Every decision returns one reason code, the stage that produced it and a trace
of the stages passed.

Go enforcement points (gateway, broker) receive the approved policy source in
the bundle and compile it with the same code as the control plane. Rust agents
receive precomputed sections and carry no engine: a connector needs a service
table, a list of rule names and a revocation list.

## Consequences

- One implementation of the decision in the tree. The control plane, the
  cosigner, the gateway and the broker cannot disagree, because they run the
  same package on the same source.
- The cosigner can recompile the source and compare it byte for byte with the
  bundle content ([ADR 0002](0002-dsse-bundles-threshold-signatures.md)).
  This relies on compilation being deterministic.
- Evaluation is in process. `TestEvaluationLatency` holds the p99 of one
  evaluation under 3 ms. There is no sidecar and no network hop per request.
- A new kind of condition needs a code change and a release, not a policy
  edit. This is accepted: every new check is reviewed as code.
- Customers cannot bring existing Rego policies.
- The policy language is specific to STIT and has to be documented by STIT.

Tests: `TestOperationDenials`, `TestNoExistenceOracle`,
`TestExpiredPolicyDeniesEverything`, `TestEvaluationLatency` in
[`internal/decision/engine_test.go`](../../internal/decision/engine_test.go).

## Alternatives rejected

- **OPA as a sidecar with Rego bundles.** Adds a process and a local network
  call to every decision, and a second bundle format beside the STIT bundle.
  Default deny and the precedence of prohibitions would be conventions inside
  Rego files.
- **OPA embedded as a Go library.** Removes the network call but not the
  general language. The Rust agents would still need their own evaluator or a
  WASM runtime.
- **Cedar or another embedded language.** Same objection as embedded OPA: the
  fixed stage order and the single external reason for object refusals would
  have to be imposed around the language instead of being the language.
