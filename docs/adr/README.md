# Architecture decision records

Each record has four parts: Context, Decision, Consequences, Alternatives
rejected.

These records were written after the implementation, from the code and the
technical specification. The Decision and Consequences sections describe what
the code does and were checked against it. The Alternatives sections give the
reasoning that follows from the requirements; they are not minutes of a
discussion.

| No. | Decision |
|---|---|
| [0001](0001-native-decision-engine.md) | Native deterministic decision engine instead of OPA/Rego |
| [0002](0002-dsse-bundles-threshold-signatures.md) | DSSE-signed bundles with threshold signatures instead of xDS |
| [0003](0003-reverse-tunnel.md) | Reverse tunnel instead of inbound ports or a VPN |
| [0004](0004-proof-of-possession-grants.md) | Proof-of-possession grants instead of bearer tokens |
| [0005](0005-lease-for-critical-services.md) | Lease for critical services, with a fixed maximum of 60 seconds |
| [0006](0006-postgresql-rls-audit-chain-outbox.md) | PostgreSQL with row-level security, a hash-chained audit and an outbox |
| [0007](0007-operation-broker-intent-idempotency.md) | Operation broker with intent-keyed idempotency |
| [0008](0008-revocation-epochs-and-recovery.md) | Revocation as monotonic epochs, and recovery after a restore |
| [0009](0009-rust-agents-go-control-plane.md) | Rust for the connector, host agent and sandbox launcher; Go for the control plane |
| [0010](0010-deterministic-anomaly-detection.md) | Deterministic anomaly detection with a bounded automatic reaction |
| [0011](0011-egress-proxy-resolves-names.md) | The egress proxy resolves names itself |
| [0012](0012-sql-proxy-and-hsm-process.md) | The SQL proxy and the HSM process are programs of their own |
| [0013](0013-ephemeral-profile-in-a-microvm.md) | The ephemeral profile is a Firecracker machine without a network |
| [0014](0014-certificates-for-pods.md) | Pods get certificates from a CA that can only name workloads |
