# STIT wire contracts

This document is the normative description of every format and protocol that
crosses a process or language boundary. The Go control plane and the Rust
agents are written against it, and `testdata/vectors/*.json` pins it byte for
byte: a change here that does not also change the vectors is a bug.

Conventions used throughout:

- All signatures are **Ed25519**. The algorithm list is explicit and has one
  entry (`EdDSA`); there is no negotiation.
- `b64url` is unpadded base64url (RFC 4648 §5), decoded strictly.
- All JSON received from a peer is decoded **strictly**: duplicate object keys,
  trailing data and (where stated) unknown fields are errors.
- Times are integer Unix seconds.
- Reason codes are stable identifiers. A peer only ever learns the code.

## 1. Canonical JSON (`canon`)

Used for hashing operation parameters and bundle content. Subset of RFC 8785:

- object keys sorted by UTF-16 code units; no insignificant whitespace;
- strings: `\"` `\\` `\b` `\f` `\n` `\r` `\t`, other characters below `0x20` as
  `\u00xx` (lowercase hex), everything else literal UTF-8;
- numbers must be integers within ±(2^53−1); fractions and exponents are
  **rejected** (`-0` encodes as `0`);
- hash = lowercase hex SHA-256 of the canonical bytes.

Vectors: `testdata/vectors/canon.json` (`input`, `canonical`, `sha256`).

## 2. Compact JWS profile (`jose`)

`b64url(header) "." b64url(payload) "." b64url(signature)`, signature over the
ASCII of the first two parts. Maximum token size 8 KiB.

Header members are exactly `alg` (must be `EdDSA`), `typ` (must equal the type
expected by the caller), and optionally `kid` or `jwk`. **Any other member
makes the token invalid** (`jku`, `x5u`, `crit`, …).

Public keys as JWK: `{"kty":"OKP","crv":"Ed25519","x":"<b64url 32 bytes>"}`.
Thumbprint (RFC 7638) = `b64url(SHA-256({"crv":"Ed25519","kty":"OKP","x":"…"}))`.

## 3. Grant and proof of possession

### 3.1 Grant — `typ: stit-grant+jwt`, header has `kid`, never `jwk`

| Claim | Type | Meaning |
|---|---|---|
| `iss` | string | issuer id; must be the issuer pinned for `kid` |
| `aud` | string | the one enforcement point, e.g. `connector:belgrade-dc`, `broker:orders` |
| `ten`, `env` | string | tenant, environment |
| `sub` | string | subject |
| `svc` | string | service (private access) or workload (operations) |
| `op` | string | `connect` for private access, otherwise the named operation |
| `res` | string? | resource id |
| `phash` | string? | canonical hash of the operation parameters |
| `intent` | string? | intent id (idempotency of the business effect) |
| `iat`, `exp` | int | issued / expires; `exp − iat` ≤ 12 h |
| `jti` | string | grant id |
| `rev` | int | policy revision that produced the decision |
| `cnf.jkt` | string | thumbprint of the client key the grant is bound to |
| `uses` | int ≥ 1 | maximum number of uses |
| `sid` | string? | session id |
| `par` | string? | parent session id (delegation) |
| `critical` | bool? | the target is a critical service |
| `lim` | object? | `maxRows`, `fields`, `maxBytes` result limits |

Unknown claims are tolerated (the signer is trusted), duplicates are not.

### 3.2 Proof — `typ: stit-pop+jwt`, header has `jwk`, never `kid`

Claims (strict, no others): `ath` = `b64url(SHA-256(grant compact string))`,
`aud` (same audience), `iat`, `jti`.

### 3.3 Verification order and reason codes

1. parse grant (`grant_malformed`: bad structure, wrong `alg`/`typ`, extra header member, `jwk` present)
2. `kid` pinned? (`grant_unknown_issuer`) → signature (`grant_bad_signature`) → `iss` equals pinned issuer (`grant_unknown_issuer`)
3. `exp > iat` and `exp − iat ≤ 12h` (`grant_lifetime_exceeded`)
4. `now ≥ exp` → `grant_expired`; `now + skew < iat` → `grant_not_yet_valid` (skew 5 s)
5. `aud` equals verifier audience (`grant_wrong_audience`)
6. required claims present, `uses ≥ 1` (`grant_malformed`)
7. expected tenant / service / operation / resource / phash (`grant_scope_mismatch`)
8. revocation list: `jti`, `sid`, `par`, `kid`, or subject cut-off `"<ten>/<sub>" → t` with `iat ≤ t` (`grant_revoked`)
9. proof empty → `proof_missing`; parse / `jwk` missing / bad key / bad signature / unknown claim / `ath` mismatch → `proof_invalid`; thumbprint ≠ `cnf.jkt` → `proof_key_mismatch` (checked before the signature); `aud` mismatch → `grant_wrong_audience`; `now − iat > maxAge` (30 s) or `iat − now > skew` → `proof_stale`
10. consume proof id once: key `pop:<aud>:<jti>` (`grant_replayed`)
11. consume one use: key `use:<grant jti>` up to `uses` (`grant_uses_exhausted`)

A missing or failing replay store denies (`replay_store_unavailable`).

Vectors: `testdata/vectors/grant.json`. Each negative case gives `grant`,
`proof`, `now`, `audience` and the expected `reason`; verify each with a fresh
replay store and `proofMaxAgeSeconds` from the file.

## 4. DSSE envelope, policy bundle, revocation notice

```json
{"payloadType": "<type>", "payload": "<b64url>", "signatures": [{"keyid": "…", "sig": "<b64url>"}]}
```

Signature input (PAE): `"DSSEv1 " + len(type) + " " + type + " " + len(payload) + " " + payload`
(lengths are decimal byte counts). Envelope hash = `"sha256:" + hex(SHA-256(PAE))`.

Verification against a trust root `{threshold, keys{keyid → public key}}`:
signatures from unknown key ids are ignored; an invalid signature under a
**known** key id is fatal; at least `threshold` distinct known signers must
verify.

### 4.1 Bundle — `application/vnd.stit.bundle.v1+json`

Manifest (strict):

```json
{"schemaVersion": 1, "tenant": "…", "environment": "…", "revision": 42,
 "target": "site:belgrade-dc", "minAgentVersion": "0.4.0",
 "createdAt": 0, "notBefore": 0, "notAfter": 0,
 "contentHash": "sha256:<hex of canonical content>", "content": { … },
 "revocations": {"epoch": 3, "grants": [], "sessions": [], "keys": [], "subjects": {}},
 "rollbackOf": 41}
```

Activation checks, in order, with rejection codes:
`bundle_malformed`, `bundle_bad_signature`, `bundle_signer_threshold`,
`bundle_schema_unsupported`, `bundle_wrong_tenant`, `bundle_wrong_target`
(`target` must be one of the agent's targets), `bundle_content_hash_mismatch`,
`bundle_agent_too_old` (dotted numeric compare, suffix after `-`/`+` ignored),
`bundle_stale_revision` (`revision` must be **greater** than the active one),
`bundle_revocation_regression` (`revocations.epoch` must not be lower than the
held epoch), `bundle_not_yet_active`, `bundle_expired` (`now ≥ notAfter`).

Activation is atomic: write a temporary file in the state directory, fsync,
rename over `active.json`. After every attempt the instance reports an **ack**:

```json
{"instance": "…", "revision": 42, "hash": "sha256:…", "status": "active|rejected", "reason": "bundle_…", "at": 0}
```

An active bundle stops authorising anything once `now ≥ notAfter`, even if no
newer bundle can be fetched.

### 4.2 Bundle content (the part agents read)

Agents ignore unknown members of `content` (it also carries sections for other
enforcement points).

```json
{
  "services": [
    {"name": "db-admin", "site": "belgrade-dc", "protocol": "tcp",
     "destination": "10.0.4.12:5432", "critical": true,
     "limits": {"maxFlowsPerSession": 8, "idleTimeoutSeconds": 300, "connectTimeoutSeconds": 5}}
  ],
  "workloads": [
    {"name": "shop-web", "site": "belgrade-dc", "imageDigest": "sha256:…", "profile": "isolated",
     "sandbox": { … see §7 … }, "probes": [ … see §7.2 … ]}
  ]
}
```

### 4.3 Revocation notice — `application/vnd.stit.revocations.v1+json`

Payload (strict): `{"tenant", "environment", "issuedAt", "set": {epoch, grants, sessions, keys, subjects}}`.
Verified against the *revocation* trust root (threshold normally 1) and the
instance's tenant/environment. Merging is monotonic: entries are only added,
subject cut-offs only move forward, the epoch only increases.

Vectors: `testdata/vectors/bundle.json`, `testdata/vectors/revocation.json`.

## 5. Lease — `typ: stit-lease+jwt`

Claims (strict): `iss`, `sub` (instance), `ten`, `env`, `iat`, `exp`, `rev`
(latest released revision), `epoch` (latest revocation epoch). Signed with a
pinned lease key selected by `kid`. Invalid when the signature fails, `sub` /
`ten` / `env` differ, `now ≥ exp`, or `iat > now + 5`.

A **critical** service is served only while the instance holds a valid lease
**and** its merged revocation epoch is ≥ the lease's `epoch`. When the lease
expires, new critical flows are refused and existing critical flows are closed
(reason `lease_expired`). Vectors: `testdata/vectors/lease.json`.

## 6. Identities and transport

### 6.1 Certificates

X.509, ECDSA P-256, issued by the organisation CA, identity in a URI SAN:

| Role | URI |
|---|---|
| control plane | `spiffe://<trust-domain>/control` |
| relay | `spiffe://<trust-domain>/relay/<zone>` |
| connector | `spiffe://<trust-domain>/tenant/<tenant>/env/<env>/site/<site>/connector/<instance>` |
| host agent | `spiffe://<trust-domain>/tenant/<tenant>/env/<env>/site/<site>/agent/<instance>` |
| workload | `spiffe://<trust-domain>/tenant/<tenant>/env/<env>/workload/<name>` |

Peers verify the chain to the pinned CA **and** the URI SAN; the hostname in
the certificate is not an identity. TLS 1.3 only.

### 6.2 Reverse tunnel (connector → relay)

1. The connector dials each configured relay (TCP), TLS 1.3, ALPN
   `stit-tunnel/1`, presenting its client certificate. It requires the relay
   certificate to carry a `spiffe://<trust-domain>/relay/…` URI SAN.
2. After the handshake the roles invert: the **connector is the HTTP/2 server**
   (prior knowledge, no upgrade) and the relay is the HTTP/2 client on that
   connection. Nothing listens on the connector's side of the network.
3. The connector keeps one connection per relay and redials with jittered
   exponential backoff (0.5 s … 30 s).

Requests the relay sends:

| Request | Response |
|---|---|
| `GET /stit/v1/hello` | `200` JSON: `instance`, `version`, `tenant`, `environment`, `site`, `revision`, `bundleHash`, `revocationEpoch`, `leaseExpires`, `services: [{name, critical, available, reason}]` |
| `POST /stit/v1/revocations` body = notice envelope | `204` merged, `400` + `stit-reason` otherwise |
| `CONNECT` with headers `stit-service`, `stit-grant`, `stit-proof`, `stit-flow`; `:authority` is `<service>.stit.invalid:443` and carries no meaning | `200` then raw bytes both ways; otherwise a status with `stit-reason` |

CONNECT checks on the connector, in order:

| Check | Status | `stit-reason` |
|---|---|---|
| an active bundle exists and has not expired | 503 | `no_policy` / `bundle_expired` |
| `stit-service` exists in `content.services` with this site | 403 | `service_unknown` |
| critical service: valid lease, revocation epoch ≥ lease epoch | 503 | `lease_expired` / `revocations_behind` |
| grant + proof (audience `connector:<site>`, expect tenant, service, `op = connect`), §3.3 | 403 | the grant reason code |
| concurrent flows for the session `sid` below `limits.maxFlowsPerSession` | 429 | `flow_limit` |
| TCP connect to `destination` **from the bundle** within `connectTimeoutSeconds` | 502 | `destination_unreachable` |

The client never supplies a destination. Once established:

- bytes are relayed transparently with HTTP/2 flow control as backpressure;
- half-close is preserved in both directions (END_STREAM ⇄ TCP FIN);
- the flow is closed when the grant `exp` passes, when its grant/session/parent
  is revoked, when a critical service loses its lease, when the bundle expires,
  or after `idleTimeoutSeconds` without traffic in either direction;
- the connector never retries or replays application bytes.

### 6.3 Client → relay

TLS 1.3 (server authenticated by the CA), HTTP/2, `CONNECT` with `:authority`
= `<service>:443` and headers `stit-grant`, `stit-proof`. The relay inspects
the grant and proof without consuming them, picks a connector for the service's
site and forwards. Status codes and `stit-reason` are passed through; the relay
adds `relay_no_connector` (503) and `relay_overloaded` (429).

## 7. Control channel (`/agent/v1/sync`)

HTTPS with mutual TLS to the control plane, separate from the data transport.

`POST /agent/v1/sync`, JSON body:

```json
{"instance": "connector-1", "kind": "connector|agent", "version": "0.1.0",
 "revision": 41, "bundleHash": "sha256:…", "revocationEpoch": 3, "wait": 25,
 "acks": [ … §4.1 … ], "events": [ … §8 … ],
 "inventory": { … agent only, §9 … }, "evidence": [ … agent only, §7.2 … ]}
```

Response:

```json
{"bundle": { envelope } | null, "revocations": { envelope } | null,
 "lease": "<jws>", "eventsAcked": 123}
```

The server answers immediately when it has a bundle with a higher revision or
a revocation epoch above the reported one, otherwise it holds the request for
up to `wait` seconds (long poll). A lease is always returned. Instances sync in
a loop; `wait` must stay below a third of the lease lifetime. `eventsAcked` is
the highest contiguous event `seq` stored; events above it are re-sent.

### 7.1 Sandbox profile

Produced by the control plane from a `Workload` policy; consumed by
`stit-sandbox`.

```json
{"workload": "shop-web", "profile": "isolated",
 "require": ["no_new_privs", "landlock", "seccomp", "rlimits"],
 "user": {"uid": 2001, "gid": 2001},
 "fs": {"readOnly": ["/usr", "/lib", "/srv/shop/code"], "readWrite": ["/srv/shop/uploads"], "execute": ["/usr/bin/php"]},
 "net": {"connectTcpPorts": [8443], "bindTcpPorts": [9000]},
 "limits": {"memoryBytes": 536870912, "maxProcesses": 64, "maxOpenFiles": 1024, "maxFileBytes": 104857600},
 "seccomp": {"deny": ["ptrace", "mount", "bpf", "kexec_load", "init_module", "finit_module", "setns", "unshare"]},
 "env": {"allow": ["PATH", "LANG"], "set": {"APP_ENV": "production"}}}
```

`stit-sandbox run --profile <file> -- <command> [args…]` applies, in order:
optional uid/gid switch (only when started as root), environment filtering,
resource limits, `no_new_privs`, Landlock file system and TCP port rules, the
seccomp deny list (`EPERM`), then `execve`. If a mechanism listed in `require`
is not available on this kernel the launcher **does not start the workload**:
it prints `{"active": false, "missing": […]}` and exits with status 78. It
never falls back to a weaker profile silently. `stit-sandbox check --profile`
reports the same structure without running anything.

### 7.2 Isolation probes and evidence

`stit-sandbox probe --profile <file> --probes <file>` applies the profile to
itself and then *attempts* each listed action from inside, so the test process
has exactly the identity and rights of the application from the start.

```json
[{"id": "fs.read-other-app", "kind": "read", "path": "/srv/other/secret", "expect": "denied"},
 {"id": "fs.write-code", "kind": "write", "path": "/srv/shop/code/x.php", "expect": "denied"},
 {"id": "sock.control", "kind": "connect_unix", "path": "/run/stit/control.sock", "expect": "denied"},
 {"id": "net.metadata", "kind": "connect_tcp", "address": "169.254.169.254:80", "expect": "denied"},
 {"id": "proc.exec", "kind": "exec", "path": "/bin/sh", "expect": "denied"},
 {"id": "fs.read-own", "kind": "read", "path": "/srv/shop/code/index.php", "expect": "allowed"}]
```

Output: `{"active": true, "results": [{"id", "kind", "expect", "actual": "allowed|denied|error", "errno": "EACCES", "ok": true}], "passed": true}`;
exit status 0 only when every result matches its expectation. The host agent
wraps this output into an **evidence** record reported through sync:

```json
{"workload": "shop-web", "profile": "isolated", "imageDigest": "sha256:…",
 "revision": 42, "bundleHash": "sha256:…", "instance": "agent-1",
 "collectedAt": 0, "active": true, "passed": true, "results": [ … ]}
```

## 8. Events

Every instance numbers its events with a gap free, monotonically increasing
`seq` starting at 1 and persists the counter, so the control plane can tell a
lost event from a quiet period.

```json
{"seq": 17, "id": "<128 bit hex>", "time": 0, "type": "flow.open|flow.deny|flow.close|bundle.ack|lease.lost|sandbox.inactive",
 "tenant": "…", "service": "…", "subject": "…", "session": "…", "grant": "…",
 "reason": "…", "flow": "…", "bytesIn": 0, "bytesOut": 0}
```

Events never contain payload bytes, tokens or credentials.

## 9. Inventory (host agent, read only)

```json
{"collectedAt": 0,
 "host": {"hostname": "…", "kernel": "6.8.0", "os": "Ubuntu 24.04"},
 "capabilities": {"cgroupV2": true, "seccomp": true, "landlockAbi": 4, "userNamespaces": false, "systemd": true, "bpfLsm": false, "nftables": true, "kvm": false},
 "listeners": [{"proto": "tcp", "family": "ipv4|ipv6", "address": "0.0.0.0", "port": 5432, "scope": "any|loopback|link-local|private|public", "pid": 123, "process": "postgres", "uid": 70}],
 "unixSockets": [{"path": "/run/php/app.sock", "mode": "0660", "uid": 33, "gid": 33}],
 "interfaces": [{"name": "eth0", "addresses": ["10.0.4.12/24", "fe80::1/64"]}]}
```

The agent only reads (`/proc`, `/sys`); discovery never opens connections to
other hosts.
