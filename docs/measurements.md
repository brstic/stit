# How long the ordinary flows take

Measured by `TestT16NormalFlows` ([flows_test.go](../internal/lab/flows_test.go))
on 2026-12-22. The limits of the example policy were in force; the test prints
them next to each step, and checks for several of them that what exceeds them is
refused.

The policy allows only a few sessions an hour, so one run gives too few samples
for a 95th percentile. One measurement is therefore 40 runs, each with a new
organisation, and there were three measurements. The table gives the lowest and
the highest result of the three, in milliseconds; "n" is the samples of one
measurement, and "longest" the longest single sample of all three.

| Scenario | Step | n | p50 | p95 | Longest |
|---|---|---|---|---|---|
| web | GET /products/{sku} straight to the application (no STIT, no TLS) | 12,000 | 0.03–0.04 | 0.12–0.15 | 54 |
| web | GET /products/{sku} through the gateway (TLS 1.3, ≈ 8 KiB response) | 12,000 | 0.09–0.10 | 0.30–0.44 | 63 |
| web | POST /cart/items (signed-in customer, JSON schema) | 8,000 | 0.08–0.09 | 0.25–0.43 | 132 |
| web | POST /webhooks/payment (HMAC over the raw body) | 4,000 | 0.07–0.09 | 0.22–0.32 | 59 |
| websocket | connection upgrade (TLS + identity check) | 40 | 0.13–0.16 | 0.28–2.09 | 7 |
| websocket | ≈ 220 B message round trip | 12,000 | 0.01 | 0.04–0.05 | 44 |
| ssh | session request to first executed command (decision, grant, tunnel, SSH handshake) | 120 | 4.28–5.63 | 20.20–41.21 | 109 |
| ssh | command over an open connection | 4,000 | 0.22–0.31 | 0.58–0.91 | 168 |
| database | connect to PostgreSQL through the tunnel (tunnel + database login) | 40 | 4.24–5.28 | 12.16–20.89 | 168 |
| database | INSERT of one row | 8,000 | 0.10–0.14 | 0.29–0.52 | 61 |
| database | SELECT by key | 8,000 | 0.10–0.13 | 0.29–0.44 | 79 |
| database | read 2,000 rows (≈ 2 MB) through the tunnel | 200 | 2.69–3.16 | 5.45–8.89 | 57 |
| scheduled job | one run: task session, tunnel, SSH, command | 200 | 4.66–5.95 | 16.38–20.08 | 214 |
| billing | payment confirmation from the provider (HMAC, ledger entry, signed receipt) | 800 | 0.03–0.04 | 0.11–0.13 | 25 |
| billing | licence issuance (grant, broker, isolated signer, record) | 800 | 0.41–0.55 | 3.07–4.42 | 73 |
| billing | refund below the approval threshold | 400 | 0.23–0.25 | 0.81–1.09 | 79 |

## What the numbers stand for

- **One machine.** Client, gateway, relay, connector, control plane, broker and
  the application ran in one Linux virtual machine (Ubuntu 24.04, arm64, 9 cores
  of an Apple M5), over loopback. Between real hosts every round trip of the
  network comes on top, several of them where a connection is opened.
- **Release build** of the Rust connector; the Go services ran inside the test
  process.
- **State in memory.** The control plane and the broker kept their state in
  memory. With PostgreSQL every confirmed change also waits for the disk. The
  "database" scenario is a real PostgreSQL 16 behind the tunnel.
- **Stand-ins** for the SSH server, the shop and the payment provider: small
  programs of the test that do no work of their own.
- **One request at a time.** The behaviour under load is measured by
  `TestReferenceLoad` ([status.md](status.md), §10.2).
- With 40 samples (WebSocket upgrade, database login) the 95th percentile rests
  on the two or three slowest, and it varied the most.

## Repeating it

```sh
(cd agent && cargo build --release -p stit-connector)
STIT_CONNECTOR_BIN=$PWD/agent/target/release/stit-connector STIT_T16_RUNS=40 \
STIT_TEST_DATABASE_URL=postgres://… STIT_REPORT_DIR=/tmp \
  go test -count=1 -v -timeout 30m -run TestT16NormalFlows ./internal/lab
```

Without a PostgreSQL that listens on TCP the database scenario is skipped. The
result is also written to `t16.json` in `STIT_REPORT_DIR`. Run it with nothing
else on the machine.
