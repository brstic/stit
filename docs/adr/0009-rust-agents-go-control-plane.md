# ADR 0009: Rust for the connector, host agent and sandbox launcher; Go for the control plane

Status: accepted. Rust workspace: [`agent/`](../../agent). Go module:
[`internal/`](../../internal), [`cmd/`](../../cmd).

## Context

The specification (§15) proposes Rust for agents, connector and components
that handle network input, and Go for the control plane and integrations.

The components differ in where they run and what they need:

- The connector, the host agent and the sandbox launcher run on customer
  hosts, parse input from a less trusted side, and should be single static
  binaries with a small dependency set. The launcher issues `prctl`, Landlock
  and seccomp calls and then `execve`; it must not have a runtime that starts
  threads before those calls.
- The control plane, cosigner, relay, gateway and brokers run in the
  operator's environment. They are HTTP services around PostgreSQL, OIDC and
  TLS.

Two languages mean every wire contract is implemented twice.

## Decision

Rust for the three host-side binaries, in one workspace of five crates:

| Crate | Content |
|---|---|
| `stit-core` | wire contracts: strict and canonical JSON, JWS, DSSE, grant, bundle, lease, revocation, events. Synchronous, no I/O except atomic bundle activation and the event counter |
| `stit-runtime` | configuration, TLS with pinned CA and SPIFFE identity, node state, sync loop |
| `stit-connector` | reverse tunnel and flow enforcement |
| `stit-agent` | read-only inventory, isolation evidence, sync |
| `stit-sandbox` | profile parsing, requirement resolution, seccomp program generator, Landlock, launcher and probe |

`unsafe` is forbidden in `stit-core`, `stit-runtime` and `stit-connector`, and
denied in `stit-agent` and `stit-sandbox` outside their `sys` modules, which
hold the system calls. TLS is rustls with the ring provider. Release builds
abort on panic.

Go for everything else: control plane, cosigner, relay, gateway, brokers,
licence signer, CLI and the client library. Direct dependencies are the OIDC
library, the PostgreSQL driver, a YAML parser, `filippo.io/edwards25519` and
`golang.org/x` packages.

The contract between the two is [contracts.md](../contracts.md), and it is
pinned by shared golden vectors in [`testdata/vectors/`](../../testdata/vectors)
(`canon`, `grant`, `bundle`, `lease`, `revocation`). Both implementations run
the same vectors, including the expected reason code of every negative case.

## Consequences

- Memory-safety errors in the code that parses tunnel and control input on
  customer hosts are excluded by the compiler outside two small `sys` modules.
- The launcher is a small process without a garbage-collected runtime, so the
  order "restrict, then exec" is under its control.
- Verification of grants, bundles, leases and revocations exists twice. A
  change to a contract is a change in two places and in the vectors. A
  difference between the implementations that no vector covers stays
  unnoticed. Example present in the tree: the reason `bundle_activation_failed`
  exists only in Rust.
- The Rust verifier decodes the grant claims a connector needs and ignores
  the rest; the broker-side claims are verified only in Go.
- Go enforcement points (gateway, broker) share `internal/enforce` and the
  decision engine with the control plane. The Rust side has no decision
  engine; it receives precomputed bundle sections
  ([ADR 0001](0001-native-decision-engine.md)).
- Two toolchains, two dependency audits, two build pipelines. The acceptance
  tests in `internal/lab` start real connector processes, so they need the
  Rust build.
- Landlock and seccomp are Linux only. On other systems the launcher reports
  the mechanisms as missing and a profile that requires them does not start.

## Alternatives rejected

- **Go everywhere.** One implementation of each contract. Rejected for the
  launcher (the Go runtime is multi-threaded before `main`, which complicates
  per-thread restrictions before `execve`) and for the preference to keep
  host-side parsers free of a garbage collector and of data races the
  compiler does not exclude.
- **Rust everywhere.** Would remove the duplication. The control plane is
  mostly database, OIDC and HTTP handlers, where the Go standard library
  covers the need with very few dependencies.
- **Shared verification as a C library or WASM module used from both.** One
  implementation, but an FFI boundary or a WASM runtime inside each
  enforcement point, and `unsafe` in exactly the place that was meant to be
  free of it.
- **Protobuf or another IDL with generated code.** Generates data types, not
  the verification order and reason codes, which are the part that must agree.
