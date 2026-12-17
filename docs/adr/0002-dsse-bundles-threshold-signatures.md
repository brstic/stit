# ADR 0002: DSSE-signed bundles with threshold signatures instead of xDS

Status: accepted. Implemented in [`internal/dsse`](../../internal/dsse),
[`internal/bundle`](../../internal/bundle), [`internal/signer`](../../internal/signer),
[`agent/crates/stit-core/src/bundle.rs`](../../agent/crates/stit-core/src/bundle.rs).
Wire format: [contracts.md §4](../contracts.md#4-dsse-envelope-policy-bundle-revocation-notice).

## Context

Policy has to reach enforcement points that keep working when the control
plane is down, and that must not obey a control plane that has been taken
over. The specification (§3.1, §6.3) names xDS for distribution and asks for a
threshold of signatures on critical configuration.

xDS authenticates the channel. Whoever controls the management server controls
what the data plane does. Nothing in an xDS resource proves that a second party
agreed to it, and a resource received yesterday carries no proof of how long it
may be used.

## Decision

Policy is distributed as a **bundle**: a DSSE envelope whose payload is a
manifest with tenant, environment, target, a per-target revision, a validity
window, the content, the content hash and the current revocation list.

A bundle is accepted only with signatures from every pinned bundle key. Two
keys are pinned: the release key of the control plane and the key of an
independent cosigner. Unknown key ids do not count. One key counts once.

The cosigner does not sign what it is given. It recompiles the approved policy
source and requires the bundle content to equal the result for that target. It
verifies approvals by people other than the author, signed with device keys
pinned at the cosigner. It refuses a revision it has already signed for the
target and a revocation list that shrinks. It persists what it signed before it
signs.

The instance verifies in a fixed order (signatures, schema, tenant and
environment, target, content hash, revision, revocation epoch, window, minimum
agent version) and activates atomically. It acknowledges every attempt with the
hash it actually runs or the reason it refused.

The transport is an authenticated long poll (`/agent/v1/sync`). It carries the
envelope and adds no trust.

Revocation notices use the same envelope with a threshold of one, because a
notice can only remove access.

## Consequences

- A control plane with its database and its release key cannot distribute a
  policy alone. `TestT10OldAndUnsignedPoliciesAreNotTaken` and
  `TestCosignRefusals` cover this.
- A bundle is self-contained. An instance that restarts without the control
  plane verifies the bundle on disk again with the same rules.
- Replay of an old bundle fails on revision, on revocation epoch or on the
  window. Rollback is therefore a new bundle with a higher revision that
  carries the previous policy and the current revocations
  (`TestRollbackKeepsRevocations`).
- If the cosigner is unreachable, no bundle is produced. Instances run the
  bundle they hold until it expires (default lifetime 15 min; the cosigner
  refuses a window longer than one hour). The cosigner is on the path of
  policy changes and of the periodic renewal of bundles.
- Two more secrets to protect, and a cosigner state file that must not be lost
  or rolled back.
- Go and Rust implement verification separately. Shared vectors in
  [`testdata/vectors/bundle.json`](../../testdata/vectors/bundle.json) pin
  both.
- Signing keys are Ed25519 seed files on disk. The threshold separates two
  processes; it does not replace hardware protection of each key.

## Alternatives rejected

- **xDS (ADS/SotW or delta).** Channel trust only, no second party, no
  validity carried by the resource. It also assumes Envoy-shaped resources,
  and the enforcement points here are a Rust connector, a Go gateway and a Go
  broker.
- **A single signature by the control plane.** One compromised process would
  be enough to change every enforcement point.
- **TUF.** Its roles and metadata solve repository freshness and key rotation
  for software updates. The needed properties (threshold, monotonic revision,
  expiry) fit in one manifest; the remaining TUF machinery had no user here.
- **Plain JWS over the bundle.** Compact JWS has one signature. JWS JSON
  serialisation allows several but signs a base64 payload with per-signature
  protected headers; DSSE signs the type and the payload once and is simpler
  to implement identically in two languages.
