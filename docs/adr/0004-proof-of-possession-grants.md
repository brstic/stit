# ADR 0004: Proof-of-possession grants instead of bearer tokens

Status: accepted. Implemented in [`internal/grant`](../../internal/grant),
[`agent/crates/stit-core/src/grant.rs`](../../agent/crates/stit-core/src/grant.rs).
Wire format: [contracts.md §3](../contracts.md#3-grant-and-proof-of-possession).

## Context

Between the decision of the control plane and the enforcement point, an
authorisation travels through components that are not fully trusted: the
user's machine, a relay, an application that may have been taken over. A
bearer token is usable by whoever holds a copy. The specification (§5.4) asks
that a copied grant fails on another client and at another audience.

## Decision

An authorisation is a **grant**: a compact JWS signed with a pinned Ed25519
key, selected by `kid`. It names one audience, one tenant and environment, one
subject, one service or workload, one operation, optionally one resource, the
hash of the parameters, an amount and an intent. It carries the number of
uses, a lifetime of at most 12 hours, and `cnf.jkt`: the thumbprint of the
client's public key.

Every presentation comes with a **proof**: a second JWS signed by the client
key, with the public key in the header, bound to the exact grant string by its
hash (`ath`), to the audience, and fresh (30 s). A proof id is accepted once
per audience.

The verifier checks in a fixed order and returns one reason code. The header
of a grant never carries a key; the header of a proof never carries a key id.
`alg` is fixed to EdDSA. A missing or failing replay store denies.

For people, the key is the device key, registered with strong and fresh
authentication. For operations, the key belongs to the workload that asked.

The enforcement point also re-checks what the grant claims against its own
state: the rule named by `pol` must exist in its own bundle and still open the
service. The claim is a pointer, not an authority.

## Consequences

- A grant read from a log, a relay or a memory dump is not enough to use it.
  The private key is needed, and it never leaves the client.
- A captured grant with its proof is usable at most once, at the same
  audience, within 30 seconds, and only if the original presentation did not
  arrive first (`TestProofReplay`, `TestConcurrentSingleUse`,
  `TestT06OneGrantOneBindingResult`).
- A relay can pre-check a grant without spending it: inspection and proof
  verification are separate from consumption.
- Each enforcement point needs a replay store. A connector keeps it in
  memory, so a grant with several uses presented through two connectors of the
  same site is counted separately by each. Brokers use the shared database, so
  replicas count together.
- The client has to hold a key and sign on every request. Plain HTTP clients
  cannot use a grant; they need the client library or the CLI.
- Clock skew matters: 5 s tolerance on `iat`, 30 s on the proof.
- Go and Rust verify independently. Shared vectors in
  [`testdata/vectors/grant.json`](../../testdata/vectors/grant.json) pin the
  order of checks and the reason codes.

## Alternatives rejected

- **Bearer JWT.** Any holder can use it, at any time before expiry.
- **mTLS-bound tokens (RFC 8705).** The binding is to the TLS client
  certificate, and it breaks at every hop that terminates TLS. Here the grant
  crosses a relay and is verified by a connector that never sees the client's
  TLS session.
- **DPoP (RFC 9449) as specified.** The model is the same, but DPoP binds the
  proof to an HTTP method and URI. The verifier here is addressed by an
  audience name through a tunnel, not by a URL, and the grant itself is not an
  OAuth access token. The profile used here is narrower: one algorithm, strict
  claims, audience binding.
- **Macaroons.** Attenuation by the holder is not needed; narrowing is done by
  the issuer on each request, and the third-party caveat machinery would add
  an unverifiable surface.
