# ADR 0005: Lease for critical services, with a fixed maximum of 60 seconds

Status: accepted. Implemented in [`internal/lease`](../../internal/lease),
[`agent/crates/stit-core/src/lease.rs`](../../agent/crates/stit-core/src/lease.rs),
[`agent/crates/stit-runtime/src/node.rs`](../../agent/crates/stit-runtime/src/node.rs),
[`internal/enforce`](../../internal/enforce).
Wire format: [contracts.md §5](../contracts.md#5-lease--typ-stit-leasejwt).

## Context

Enforcement points decide locally from the last bundle, so that an outage of
the control plane does not stop traffic. The same property means that an
instance cut off from the control plane does not hear about a revocation
until the bundle expires. The specification (§6.4) asks that a revocation be
effective everywhere within 10 seconds while transport works, and that a
critical service which loses the revocation channel stops serving after 60
seconds.

Availability during an outage and a bounded revocation delay cannot both be
kept for every service. The trade has to be made per service and it has to be
enforceable, not a recommendation.

## Decision

A `Service` may be marked `critical` in policy. A critical service is served
only while the instance holds a valid **lease** and its merged revocation
epoch is not behind the epoch named in the lease.

A lease is a compact JWS signed with a dedicated key. It names the instance,
tenant, environment, the bundle revision last issued to it and the latest
revocation epoch. It is returned with every sync answer.

The maximum lifetime is 60 seconds. It is a constant in both implementations.
The issuer clamps a longer configured value. The verifier rejects a lease
whose `exp − iat` exceeds 60 seconds, whoever signed it.

When the lease expires, new critical flows are refused and existing critical
flows are closed with reason `lease_expired`. Non-critical services continue
on the active bundle until it expires. A flow is critical when the bundle says
so or when the grant carries `critical: true`.

The server keeps the long-poll wait below a third of the lease lifetime, so an
instance that is connected renews in time.

## Consequences

- For a critical service, the worst case between a revocation and its effect
  on an isolated instance is the lease lifetime, at most 60 s
  (`TestT10ControlLinkLost`).
- A critical service is unavailable when the control plane is unreachable for
  longer than the lease. This is the intended price and it is paid only by
  services marked critical.
- No configuration, and no compromised control plane signing a long lease, can
  stretch the bound. The verifier side of the rule is what makes this hold.
- The control plane becomes part of the availability of critical services. It
  has to be deployed accordingly.
- A lease that names a newer epoch than the instance holds also closes
  critical flows (`revocations_behind`): a fresh lease is not accepted as
  proof of a fresh revocation list.
- An instance that restarts serves nothing until the control plane has
  answered once in this process lifetime (`state_unconfirmed`); see
  [ADR 0008](0008-revocation-epochs-and-recovery.md).
- Vectors: [`testdata/vectors/lease.json`](../../testdata/vectors/lease.json).

## Alternatives rejected

- **No lease; rely on the bundle window.** The bound would be the bundle
  lifetime (15 minutes by default), far above the requirement for critical
  services.
- **Very short bundle lifetime for everything.** Every service would stop
  within a minute of a control-plane outage. The requirement is to stop only
  what is marked critical.
- **Online check per flow at the control plane.** Puts the control plane on
  the data path and makes every flow fail with it.
- **Configurable maximum.** A limit that an operator or an attacker with
  configuration access can raise is not a limit. The lifetime below 60 s stays
  configurable; the ceiling does not.
- **OCSP-style stapled status for grants.** Solves freshness of one
  credential, not of the instance's whole revocation list.
