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
| `intent` | string? | intent id (idempotency of the business effect, §11.3) |
| `iat`, `exp` | int | issued / expires; `exp − iat` ≤ 12 h |
| `jti` | string | grant id |
| `rev` | int | policy revision number that produced the decision |
| `cnf.jkt` | string | thumbprint of the client key the grant is bound to |
| `uses` | int ≥ 1 | maximum number of uses |
| `sid` | string? | session id; for an operation grant of a delegated task, the id of the task |
| `par` | string? | parent for revocation: the delegation (task) id on a delegated session grant (§10.3), the root task id on an operation grant of a child task |
| `critical` | bool? | the target is a critical service |
| `lim` | object? | `maxRows`, `fields`, `maxBytes` result limits |
| `pol` | string? | name of the rule the issuer matched (an `AccessPolicy` for `connect`, an `OperationPolicy` otherwise). A pointer, not an authority: the enforcement point looks the name up in its own bundle (§4.2, §11.2). The reserved value `break-glass` marks an emergency grant |
| `amt` | int? | business amount the decision was made for; the broker requires it to equal the request's `amount` |
| `grp`, `rol` | string[]? | verified groups and roles the decision used, so that the broker can evaluate prohibitions that name them |
| `bud` | int? | remaining spend of the delegated task after this grant (informational) |
| `tools` | string[]? | tools of the delegated task; when present, the broker refuses an operation that is not listed (`tool_not_delegated`) |

Unknown claims are tolerated (the signer is trusted), duplicates are not. The
Rust verifier decodes the claims a connector needs (everything above up to and
including `pol`) and ignores the rest.

Which claims the control plane sets:

| Grant for | `op` | `aud` | Set besides the required claims |
|---|---|---|---|
| private session (`POST /v1/sessions`) | `connect` | `connector:<site>` | `sid`, `pol`, `critical` |
| emergency session (`POST /v1/break-glass`) | `connect` | `connector:<site>` | `sid`, `pol = break-glass`, `critical`, `uses = 16` |
| delegated session (§10.3) | `connect` | `connector:<site>` | `sid`, `par` = task id, `pol`, `critical` |
| operation (`POST /v1/operations/{name}/authorize`) | operation name | audience of the rule's `grant.audience` | `res`, `phash`, `intent`, `amt`, `pol`, `lim`, `grp`, `rol`; for a task also `sid`, `par`, `bud`, `tools` |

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
7. expected tenant / environment / service / operation / resource / phash, each only when the verifier sets it (`grant_scope_mismatch`)
8. revocation list: `jti`, `sid`, `par` (looked up among revoked sessions), `kid`, subject cut-off `"<ten>/<sub>" → t` with `iat ≤ t`, or organisation-wide cut-off `"<ten>/*" → t` with `iat ≤ t` (`grant_revoked`, §4.3)
9. proof empty → `proof_missing`; parse / `jwk` missing / bad key / bad signature / unknown claim / `ath` mismatch → `proof_invalid`; thumbprint ≠ `cnf.jkt` → `proof_key_mismatch` (checked before the signature); `aud` mismatch → `grant_wrong_audience`; `now − iat > maxAge` (30 s) or `iat − now > skew` → `proof_stale`
10. consume proof id once: key `pop:<aud>:<jti>` (`grant_replayed`)
11. consume one use: key `use:<grant jti>` up to `uses` (`grant_uses_exhausted`)

A missing or failing replay store denies (`replay_store_unavailable`).

Steps 1–8 are `Inspect`, step 9 is `CheckProof`; neither consumes anything. A
relay runs both to turn away what no connector would accept and leaves steps
10–11 to the connector (§6.3). A connector runs its own check between steps 8
and 9: the rule named by `pol` must still open the service (`policy_withdrawn`,
§6.2).

The replay store of a connector is in process memory (one connector, one
store). A broker counts uses in the shared database, so one grant presented to
several broker replicas at once is accepted by one.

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

`bundle_wrong_tenant` also covers a different `environment`. An instance that
verified a bundle but could not write it reports `bundle_activation_failed`
(Rust agents only). A Go enforcement point additionally re-compiles
`content.source` before switching and reports `bundle_malformed` if that fails.

`revision` is a counter per target kept by the control plane; it is not the
policy revision number, which travels in `content.policy`. Targets are
`site:<site>` for connectors and host agents and `edge` for the Go enforcement
points (gateway, broker, egress proxy). The control plane mints a new bundle
for an instance when the policy for it changed, when the revocation epoch
moved, or when the bundle it holds is past half of its lifetime (default
lifetime 15 min, `notBefore` = issue time − 30 s). An issued bundle that was
not acknowledged is sent again unchanged instead of consuming a revision.

The control plane signs with its release key and then asks the independent
signer for the second signature. The signer re-compiles the approved policy
source and refuses with one of `request_malformed`, `not_signed_by_control`,
`validity_out_of_bounds`, `revision_not_increasing`, `revocations_regress`,
`source_invalid`, `content_differs_from_approved_policy`,
`approvals_insufficient`, `state_unavailable`. A refusal is recorded as
`bundle.refuse` and nothing is distributed.

Activation is atomic: write a temporary file in the state directory, fsync,
rename over `active.json`. After every attempt the instance reports an **ack**:

```json
{"instance": "…", "revision": 42, "hash": "sha256:…", "status": "active|rejected", "reason": "bundle_…", "at": 0}
```

A bundle that cannot be parsed at all is acknowledged with `revision: 0`. An
identical rejection (same envelope hash, same reason) is acknowledged at most
once per 60 s by a Rust agent. How the control plane reads acknowledgements is
in §10.5.

State read from disk after a process start is verified like a bundle from the
network, but it authorises nothing new until the control plane has answered
one sync in this process lifetime (`state_unconfirmed`, §6.2 and §7).

An active bundle stops authorising anything once `now ≥ notAfter`, even if no
newer bundle can be fetched.

### 4.2 Bundle content (the part agents read)

Agents ignore unknown members of `content` (it also carries sections for other
enforcement points).

```json
{
  "policy": {"number": 7, "hash": "sha256:…"},
  "source": "… policy source, target `edge` only …",
  "services": [
    {"name": "db-admin", "site": "belgrade-dc", "protocol": "tcp",
     "destination": "10.0.4.12:5432", "critical": true,
     "limits": {"maxFlowsPerSession": 8, "idleTimeoutSeconds": 300, "connectTimeoutSeconds": 5},
     "policies": ["dba-on-call", "ops-read"]}
  ],
  "workloads": [
    {"name": "shop-web", "site": "belgrade-dc", "imageDigest": "sha256:…", "profile": "isolated",
     "sandbox": { … see §7 … }, "probes": [ … see §7.2 … ]}
  ]
}
```

- `policy` identifies the policy revision the content was compiled from.
- `source` is the policy source. Only the `edge` target receives it; a site
  bundle carries only the services and workloads of that site.
- `services` lists services with `exposure: private`. The compiler fills in
  limits a policy leaves out: 8 flows per session, 600 s idle, 5 s connect. A
  zero in the bundle means "use the connector's default" (8 / 300 s / 5 s).
- `policies` is the sorted list of names of the `AccessPolicy` documents that
  open the service. It is always emitted (an empty list when no rule opens the
  service). A grant whose `pol` is not in the list opens nothing, so a release
  that withdraws a rule also ends what was issued under it.
- The rule name `break-glass` is reserved. It is never in `policies`; the
  connector admits it for every service, so an emergency grant is not withdrawn
  by a release. Policy validation rejects an `AccessPolicy` with that name
  (`reserved_name`).
- `protocol` is a label. The connector accepts ``, `tcp`, `http`, `https`,
  `ssh`, `postgres`, `mysql` and `redis` (all carried as TCP byte streams) and
  `udp` (§6.2.1) and `modbus` (§6.2.2, with the member `modbus` and only with
  it), and treats a service with any other label, or with an empty `destination`, as
  unknown.
- Two services with the same name at one site, or two workloads with the same
  name at one site, make the content invalid (`bundle_malformed`).

### 4.3 Revocation notice — `application/vnd.stit.revocations.v1+json`

Payload (strict): `{"tenant", "environment", "issuedAt", "set": {epoch, grants, sessions, keys, subjects, workloads}}`.
Verified against the *revocation* trust root (threshold normally 1) and the
instance's tenant/environment. Merging is monotonic: entries are only added,
subject and workload cut-offs only move forward, the epoch only increases.

`subjects` maps `"<tenant>/<subject>"` to a Unix time; grants of that subject
issued at or before it are void. The subject name `*` (`"<tenant>/*"`) is a
wildcard: everything issued to anyone in the organisation at or before the
instant is void. The control plane writes it when an operator reconciles after
a restore (§10.2).

`workloads` maps a workload's name to a Unix time; certificates of it with a
`notBefore` at or before that time are void: `workload_revoked` at the broker,
the egress proxy, the control plane, and as a backend of the gateway over mutual
TLS. The key is absent while empty. An enforcement point older than this field
refuses a notice that carries it, so upgrade all of them before the first use.

Epoch rules on the issuing side (the store): every change takes the next
epoch. A change may carry its own `epoch`; the store then uses
`max(current + 1, epoch)`, so the value is a floor and never moves the epoch
back. Entries are never deleted (in PostgreSQL a trigger rejects `DELETE`).

The newest accepted notice is kept, still signed, as `revocations.json` in the
state directory and merged again at start.

Vectors: `testdata/vectors/bundle.json`, `testdata/vectors/revocation.json`.

## 5. Lease — `typ: stit-lease+jwt`

Claims (strict): `iss`, `sub` (instance), `ten`, `env`, `iat`, `exp`, `rev`
(revision of the bundle last issued to the instance), `epoch` (latest
revocation epoch). Signed with a pinned lease key selected by `kid`. Invalid
when the signature fails, `sub` / `ten` / `env` differ, `now ≥ exp`,
`iat > now + 5`, or `exp − iat > 60`.

The maximum lifetime of a lease is **60 s** and it is enforced on both sides:
the issuer clamps a longer request to 60 s, and the verifier (Go and Rust)
rejects a lease that claims more, whoever signed it. No configuration can
stretch the time a critical service runs without the control plane beyond it.
A lease is returned with every sync answer; a holder never replaces a lease
with one that expires earlier.

A **critical** service is served only while the instance holds a valid lease
**and** its merged revocation epoch is ≥ the lease's `epoch`. When the lease
expires, new critical flows are refused and existing critical flows are closed
(reason `lease_expired`; `revocations_behind` when the lease is valid but names
a newer epoch than the instance holds). A flow counts as critical when the
bundle marks the service critical **or** the grant carries `critical: true`.
The connector reports the loss once as a `lease.lost` event. A Go enforcement
point stores a lease only if its revocation epoch is at least the lease's; a
broker configured as critical answers `lease_expired` (503) without one.
Vectors: `testdata/vectors/lease.json`.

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
| broker | `spiffe://<trust-domain>/tenant/<tenant>/env/<env>/broker/<name>` |
| gateway | `spiffe://<trust-domain>/tenant/<tenant>/env/<env>/gateway/<name>` |
| signer | `spiffe://<trust-domain>/signer/<name>` |

Peers verify the chain to the pinned CA **and** the URI SAN; the hostname in
the certificate is not an identity. TLS 1.3 only.

#### Workload CA

A CA whose certificate carries a `spiffe://` URI with a path,
`spiffe://<trust-domain>/tenant/<t>/env/<e>/workload` (`stit ca init --workloads
<t>/<e>`), vouches only for `<that URI>/<name>`. A certificate from it for any other
identity is refused, as a client and as a server. Connectors and host agents do not
start with a CA file that contains one.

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

Any other path answers `404 not_found`; another method on the two paths
answers `405 method_not_allowed`. A notice body above 4 MiB, or one that does
not parse, is refused with `revocation_malformed`. "Merged" (`204`) means the
live flows covered by the notice are already being closed. The relay offers
`Relay.Broadcast` to push a notice to every connector of an organisation; at
the time of writing no component in the tree calls it, so connectors learn
about revocations from the control channel (§7), which wakes waiting long
polls on every change.

CONNECT checks on the connector, in order:

| Check | Status | `stit-reason` |
|---|---|---|
| the connector is not shutting down | 503 | `shutting_down` |
| the control plane has answered one sync since the process started | 503 | `state_unconfirmed` |
| an active bundle exists and has not expired | 503 | `no_policy` / `bundle_expired` |
| `stit-service` exists in `content.services` with this site, has a TCP protocol label and a destination | 403 | `service_unknown` |
| critical service: valid lease, revocation epoch ≥ lease epoch | 503 | `lease_expired` / `revocations_behind` |
| grant (audience `connector:<site>`, expect tenant, environment, service, `op = connect`), §3.3 steps 1–8 | 403 | the grant reason code |
| the grant's `pol` is in the service's `policies`, or is `break-glass` | 403 | `policy_withdrawn` |
| the grant says `critical` but the bundle does not: the lease rule applies anyway | 503 | `lease_expired` / `revocations_behind` |
| proof, proof replay, one use, §3.3 steps 9–11 | 403 | the grant reason code |
| concurrent flows for the session `sid` below `limits.maxFlowsPerSession` (a grant without `sid` is counted per `<ten>/<sub>`) | 429 | `flow_limit` |
| TCP connect to `destination` **from the bundle** within `connectTimeoutSeconds` | 502 | `destination_unreachable` |
| nothing changed while the destination was dialled (the live-flow conditions below are evaluated once more) | 403 / 503 | the reason of the condition |
| the `flow.open` event can be queued | 503 | `audit_unavailable` |

`state_unconfirmed` exists because state read from disk may be a restored
backup, older than a revocation the instance once knew about. It ends with the
first successful sync and is not persisted: every process start begins
unconfirmed. `GET /stit/v1/hello` reports a service as `available: false` with
the same reason while the second or third row (or, for a critical service, the
lease row) fails.

`audit_unavailable` is returned when the local event queue is full (default
capacity 10 000 events) or the event counter cannot be persisted: a flow that
cannot be put on the record is not opened. Routine events (`flow.deny`,
`flow.close`, `bundle.ack`) are dropped instead, without consuming a sequence
number, and the next event that fits carries the count (§8).

A use of the grant is consumed before the destination is dialled. A failed
dial (`destination_unreachable`) therefore still costs one use.

The client never supplies a destination. Once established:

- bytes are relayed transparently with HTTP/2 flow control as backpressure;
- half-close is preserved in both directions (END_STREAM ⇄ TCP FIN);
- a reset from the connector ends the user's connection at once and drops what
  the relay still held; after a clean end everything is delivered;
- the flow is closed when the grant `exp` passes (`grant_expired`), when its
  grant, session, parent, key or subject is revoked (`grant_revoked`), when a
  critical service loses its lease (`lease_expired` / `revocations_behind`),
  when the bundle expires (`bundle_expired`), when a newer bundle no longer
  lists the service (`service_unknown`), lists it with another destination
  (`service_changed`) or no longer lists the rule the grant was issued under
  (`policy_withdrawn`), after `idleTimeoutSeconds` without traffic in either
  direction (`idle_timeout`), or when the connector shuts down (`shutdown`);
- conditions are re-evaluated on every change of bundle, lease or revocation
  list and every 250 ms for the ones that depend on time;
- a forced close resets the HTTP/2 stream; the reason is in the `flow.close`
  event (`closed`, `relay_reset` and `destination_error` are the unforced
  endings);
- the connector never retries or replays application bytes.

#### 6.2.1 Services over UDP

A private service with `protocol: udp` is reached with datagrams. Grant, proof,
revocation, limits and record are those of every flow. In the flow each datagram
is preceded by its length: two bytes, most significant first, in both directions.

- The connector's socket is connected to the destination, so nobody else's
  datagrams come in. The destination is one receiver: multicast and broadcast
  addresses are refused by the policy and again by the connector.
- What does not fit through the flow is lost at the socket, as on a network;
  nothing is stored or sent twice. A flow keeps the order of what it carries, and
  a lost packet of the tunnel delays what comes after it.
- `destination_unreachable` only means that the name has no address. That nobody
  listens does not end a flow: the service may come back.
- The flow ends when the client ends its direction. A datagram cut off by that is
  not sent.
- The answer that opens a session names the service's `protocol`. With `udp`,
  `stit connect SERVICE --udp -L PORT` forwards a local port. Every local address
  that sends to it gets a flow of its own, for as long as something passes at
  least every two minutes; each uses up one of the grant's uses.
- Not for workloads: an egress rule that names a udp service is an error
  (`udp_egress`). A connector without this section answers `service_unknown`.

#### 6.2.2 Industrial devices over Modbus TCP

A private service with `protocol: modbus` is read, and nothing else. What may be
read is in the policy, and the connector keeps to it on every request:

```yaml
  protocol: modbus
  destination: 10.0.7.20:502
  modbus:
    units: [1]                    # 1 to 247, or 255 for a device without units
    read:                         # addresses as they are sent, from 0
      - {table: holding-registers, from: 100, count: 20}
    maxRequestsPerSecond: 5       # for the service, over all flows of a connector
```

Tables are `coils`, `discrete-inputs`, `holding-registers` and
`input-registers` (functions 1 to 4). No policy can allow a write.

| Request | Answer of the connector | `flow.deny` with reason |
|---|---|---|
| any other function, also diagnostics and "write and read" | exception 1 | `modbus_not_a_read` |
| a unit that is not listed, or every unit (0) | exception 10 | `modbus_unit` |
| an address outside the ranges, also partly | exception 2 | `modbus_address` |
| a wrong length or number of values | exception 3 | `modbus_malformed` |

Such a request never reaches the device; the flow goes on, and each reason is
recorded once per flow. Requests above the rate wait. A stream that is not Modbus
TCP ends with `protocol_error`. An answer of the device that does not fit an open
request (transaction, unit, function, length) ends the flow with
`destination_error` and is not passed on. A release that changes the rule ends
the flows opened under the old one (`service_changed`).

Any Modbus program works through `stit connect SERVICE -L PORT`. The rule binds as
long as the device is reachable through the connector alone; an egress rule for a
workload that names such a service is an error (`modbus_egress`).

### 6.3 Client → relay

TLS 1.3, ALPN `h2` or `http/1.1`. The client presents a self-signed
certificate of the Ed25519 key its grant is bound to. Nothing in it is believed
but the key: the relay requires its thumbprint to equal `cnf.jkt` (after the
checks of the grant and the proof), so a grant and a proof caught on the way
open nothing on another connection. `clients.allowKeyless: true` admits clients
without a certificate while old ones are replaced. The client verifies the
relay's chain to the pinned CA and a `spiffe://<trust-domain>/relay/…` URI
SAN.

Over **HTTP/2** every flow is a stream (RFC 9113 §8.5), up to 100 on one
connection: `:method = CONNECT`, `:authority = <service>:443`, `stit-grant` and
`stit-proof`. All of them need grants of the key the connection was made with.
The relay takes no data before it has answered 200 (its initial window is 0),
and a stream whose request is still being decided counts as open also after a
reset. `END_STREAM` ends one direction and leaves the other open; a forced end is
`RST_STREAM` with `CANCEL`. Streams that would be too many are refused with
`REFUSED_STREAM`, and the client opens another connection. A connection that takes
no data for 30 s is ended with all its flows. `stit connect` closes a connection
with its last flow, and opens a new one for the next flow when the old one does
not answer a `PING` within 3 s.

Over **HTTP/1.1** one TLS connection carries one flow:

```
CONNECT <service>:443 HTTP/1.1
Host: <service>:443
Stit-Grant: <grant>
Stit-Proof: <proof, audience = the grant's aud>

```

The half-close of such a flow is the TLS `close_notify`. In both, `<service>`
must match
`[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?`, the port must be `443`, and each of the
two headers must appear exactly once. The request head is limited to 32 KiB.

The relay parses the grant only far enough to route: `aud` must be
`connector:<site>`. It then runs `Inspect` and `CheckProof` (§3.3 steps 1–9)
with the pinned grant keys, expecting the service and `op = connect`, without
consuming the proof or a use and without a revocation list. It picks a
connector of the grant's tenant, environment and site, preferring those whose
last hello reports the service available and spreading flows between them, and
forwards the CONNECT of §6.2 with a new `stit-flow` id.

Success: status 200 (`HTTP/1.1 200 Connection Established`) with a `Stit-Flow`
header, then raw bytes both ways. A clean end of the service's side is passed on as
`END_STREAM` or `close_notify`; a forced end (revocation, expiry, lost lease) as a
reset of the stream or of the TCP connection, so the client can tell the two
apart.

Refusal: a status, `Stit-Reason`, no body; over HTTP/1.1 also
`Connection: close`.

| Status | `Stit-Reason` | Raised by |
|---|---|---|
| 405 | `relay_bad_request` | relay: method is not CONNECT |
| 400 | `relay_bad_request` | relay: bad authority, port, service name or header count |
| 403 | `grant_malformed` | relay: grant unparsable or `aud` not `connector:<site>` |
| 403 | a grant or proof code of §3.3 | relay (steps 1–9) or connector |
| 403 | `client_certificate_required` | relay: the client showed no key in the TLS handshake |
| 403 | `client_key_mismatch` | relay: the key shown is not the one the grant is bound to |
| 429 | `relay_overloaded` | relay: flow limit of the relay or of every eligible connector reached |
| 503 | `relay_no_connector` | relay: no connector of that site attached, or the connector did not answer within the setup timeout (15 s) |
| any | the connector's code | connector (§6.2), passed on unchanged; `connector_refused` if the connector gave none |

`GET /healthz` on the same listener answers `{"zone", "connectors"}`.

A relay closing (`Relay.Close`, the way a lost zone looks) detaches every
connector and cuts every flow. Flows do not survive their relay.

#### Zone failover (`tunnel.Pool`)

The client library holds one dialer per relay (zone). `Pool.Dial` tries the
relays in random order, each attempt bounded (default 3 s), and makes a fresh
proof for every attempt. It moves on to the next relay when the failure is a
state of one relay or one connector, and returns at once when it is a
decision:

| Outcome of an attempt | Next relay tried |
|---|---|
| transport error (connect, TLS, reset, timeout) | yes |
| 503, 502, 504 or 429 with any reason except the two below | yes |
| 503 `lease_expired`, 503 `bundle_expired` | no |
| any other status (400, 403, 405, …) | no |

So `relay_no_connector`, `relay_overloaded`, `shutting_down`,
`state_unconfirmed`, `no_policy`, `revocations_behind`, `audit_unavailable`,
`flow_limit` and `destination_unreachable` are retried through another zone;
grant, proof and policy refusals are not. The last error is returned when
every relay failed.

### 6.4 `security.txt` at the gateway

With `securityTxt` configured the gateway answers `GET` and `HEAD`
`/.well-known/security.txt` itself (RFC 9116), on every host of the released
policy and before any route, so also when the policy has expired. `contact` and
`expires` are required. From the day `expires` on it answers 404
(`security_txt_expired`): nobody vouches for the addresses any more. At start it
warns from thirty days before. `Canonical` is added when clients use https. Not
available with `extAuthz`, where Envoy forwards the request.

### 6.5 HTTP/3 at the gateway

`stit-gateway-http3` ([`http3/`](../http3/), a separate module) is `stit-gateway`
with a QUIC listener beside the TCP one, configured in `http3`. `stit-gateway`
contains no QUIC and refuses such a configuration.

- A request over HTTP/3 is written as the HTTP/1.1 head it stands for and judged
  by the same rules as over HTTP/1.1 and HTTP/2; the refusal codes are the same.
  What the QUIC library finds malformed first ends the stream without an answer.
- Connections and open requests of all protocols count against one `maxConns`.
  Until a quarter of it is taken, a connection starts without a check that its
  sender can be reached at the address it writes; from then on the client has to
  answer a Retry packet first.
- Early data (0-RTT) is not accepted: a recording of it could be sent again.
- A request head has 10 s to arrive. WebSocket stays on HTTP/1.1.
- Answers over TCP carry `Alt-Svc: h3=":<port>"; ma=86400`; `http3.port` is the
  port clients are told if it is not the one listened on. An `Alt-Svc` header of
  the application is dropped, with every protocol.

## 7. Control channel (`/agent/v1/sync`)

HTTPS with mutual TLS to the control plane, separate from the data transport.

`POST /agent/v1/sync`, JSON body:

```json
{"instance": "connector-1", "kind": "connector|agent", "version": "0.1.0",
 "revision": 41, "bundleHash": "sha256:…", "revocationEpoch": 3, "wait": 25,
 "sentAt": 1797930000,
 "acks": [ … §4.1 … ], "events": [ … §8 … ],
 "latency": {"policy": "sha256:…", "counts": [0, 3, 12]},
 "answers": {"policy": "sha256:…", "counts": [0, 0, 9], "failed": 1},
 "inventory": { … agent only, §9 … }, "evidence": [ … agent only, §7.2 … ]}
```

Response:

```json
{"bundle": { envelope } | null, "revocations": { envelope } | null,
 "lease": "<jws>", "eventsAcked": 123}
```

The server answers immediately when it has a bundle for the instance or a
revocation epoch above the reported one, otherwise it holds the request for up
to `wait` seconds (long poll); it wakes early on any revocation, release step
or reconciliation of the environment. The server clamps `wait` to a third of
the configured lease lifetime (20 s with the 60 s default). A lease is always
returned. Instances sync in a loop. `eventsAcked` is the highest contiguous event `seq` stored; events above
it are re-sent.

The identity of the caller is the client certificate. Roles `connector`,
`agent`, `gateway` and `broker` may sync (`role_not_allowed` otherwise);
`instance` must equal the name in the certificate, and a name that was first
seen with another identity is refused (`instance_mismatch`), unless that one is
of another trust domain: then the record is of an installation that was given up,
and starts anew (`instance.replaced`). `kind` is
informational: the role recorded is the certificate's. `inventory` is taken
only from an agent. The body is limited to 8 MiB. The server decodes it
leniently: unknown members are ignored.

A bundle is returned when the policy meant for the instance differs from the
one it confirmed, when the bundle it holds is past half of its lifetime, or
as a repeat of a bundle that was issued and not yet acknowledged.

Errors use `{"error": {"code", "status"}}`: `identity_required` (401),
`role_not_allowed` (403), `instance_mismatch` (403), `body_too_large` (413),
`body_malformed` (400), `control_unavailable` (503).

An instance applies an answer in this order: revocations, bundle, lease,
event acknowledgement. The first answer that parses marks the instance
**confirmed** for this process lifetime (§6.2 `state_unconfirmed`). The Go
enforcement points follow the same rule through `enforce.Runner`: until the
first successful sync `Current()` returns no policy, and the gateway and
broker answer `policy_unavailable` (503), the egress proxy `no_policy` (503).

`latency` (gateway and broker; optional) counts how long decisions took since
the policy became active there: totals, not increments, so a repeated report
changes nothing. Bucket 0 is up to 10 µs and each following one reaches
2^(1/8) times further; at most 162 buckets, empty ones at the end left out.
Counts for another policy than the confirmed one, negative or oversized ones are
ignored. For the gateway a decision runs from the complete request head to the
route decision, token check included; for the broker from the parsed request to
the policy decision, its database reads included. The time of the application
behind them is not part of it.

`answers` (gateway; optional) counts in the same way how long the applications
took from the forwarded request to the head of their answer, and in `failed` how
many of those were server errors (5xx) or did not come. A request the visitor gave
up is not counted.

What the control plane derives from a sync besides storing the report:

- reported `revision` or `revocationEpoch` lower than the previous report →
  audit `instance.regressed`; the instance is treated as running nothing;
- reported `revocationEpoch` higher than the one in the database → the
  environment becomes inconsistent (§10.2);
- acknowledgements → §10.5;
- a gap in event `seq` → audit `audit.gap` (`events_missing`).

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
the private network (when required), optional uid/gid switch (only when started as root), environment filtering,
resource limits, `no_new_privs`, the ban on executable memory, Landlock file
system and TCP port rules, the seccomp deny list (`EPERM`), then `execve`. If a mechanism listed in `require`
is not available on this kernel the launcher **does not start the workload**:
it prints `{"active": false, "missing": […]}` and exits with status 78. It
never falls back to a weaker profile silently. `stit-sandbox check --profile`
reports the same structure without running anything.

A generated profile always has `/dev/null` in `readWrite`: PHP-FPM and other
services do not start without it.

**`denyExecutableMemory`** is `true` for every workload without `allowJit` and
left out otherwise. No memory of the process, its children and the programs they
execute can then be writable and executable at once, or become executable later
(`PR_SET_MDWE`, Linux 6.3). On an older kernel the workload starts, but the
profile reports `no_exec_memory` as missing and does not count as active; with
`no_exec_memory` in `require` it does not start.

**`cpuPercent`, `diskBytes` and `logBytes`** in `limits` (`cpuPercent`, `diskMiB`
and `logMiB` of the policy; absent when 0) are kept outside the process, before
the switch to the workload's account. Their names in `require` and `missing` are
`cpu_limit`, `disk_limit` and `log_limit`.

| Limit | Kept by | Missing when |
|---|---|---|
| `cpuPercent` | the control group `stit-w-<workload>` (`cpu.max`; 200 is two processors), shared by all copies of the workload | no cgroup v2 with the `cpu` controller; a systemd service without `Delegate=cpu` |
| `diskBytes` | the quota of `user` on every file system of `readWrite` | one of them does not enforce user quotas. In a `microvm` it is the size of the machine's disk |
| `logBytes` | `run --log <file>`: the output goes to `<file>` and the older half to `<file>.1`, written by a process outside the sandbox | neither `--log` nor `--output-bounded` was given; the workload may write where the file is |

The first two need a launcher started as root and a `user` that is not root, who
could lift them (in a `microvm` no `user`). `--output-bounded` says that the
reader of the output bounds it, as the job queue does. A quota stays in place
when the limit is later removed from the policy. `probe` neither applies nor
judges the three: the agent that calls it does not start the workload. A
launcher older than these members refuses the profile, so `stit-sandbox` is
updated before a policy that sets them is released.

**`private_network`** in `require` starts the workload in a network of its own in
which only a loopback interface exists. Landlock filters TCP alone; this also ends
UDP (DNS included), services on the host's loopback and abstract Unix sockets. Unix
sockets with a path still work and are the way in and out. A profile that also
lists ports is refused, as is a policy with destinations for that workload (policy
error `private_network_no_ports`). Started without root the launcher needs user
namespaces; where the distribution refuses them (Ubuntu 24.04 does by default) the
mechanism is missing and nothing starts. The systemd unit sets `PrivateNetwork=yes`.
In Kubernetes the pod's network and its NetworkPolicy take this place; the
generated objects do not change.

**`microvm`.** The command runs in a Firecracker machine of its own, without a
network device, whose disk holds the paths in `fs` and nothing else; the rest of
the profile is applied inside it. The host's part is `/etc/stit/microvm.json`
(another file: `STIT_MICROVM_CONFIG`), decoded strictly:

```json
{"firecracker": "/usr/local/bin/firecracker", "kernel": "/usr/lib/stit/vmlinux",
 "init": "/usr/lib/stit/stit-sandbox", "workDir": "/var/tmp",
 "memoryMib": 512, "scratchMib": 256, "maxImageMib": 4096, "maxSeconds": 3600}
```

`init` is a statically linked `stit-sandbox` (`stit-sandbox-static` in a
release). None of these files may be writable by others. `memoryMib` counts when
the profile sets no `memoryBytes`, and `scratchMib` when it sets no `diskBytes`
(`limits.diskMiB` of the policy). Standard output, standard error and the exit
status are passed on; standard input is empty and what the job writes to disk is
discarded. A profile that lists TCP ports is refused (`microvm:net`; policy error
`microvm_no_network`). Further exit statuses of `run`: 70 when the machine was
lost, 124 when it reached `maxSeconds`. In probes, an existing host path that is
absent from the machine, and any address, count as `denied`; a path that exists
nowhere stays an `error`.

#### 7.1.1 Job queue

`stit-sandbox jobs --profile <file> --queue <dir> [--max-seconds N]
[--max-result-mib N] [--once] -- <command> [args…]` starts the command anew for
every file in `<dir>/in`, oldest first and one at a time (Linux only).

| In the queue | Holds |
|---|---|
| `in/<name>` | a job: a regular file, name `[A-Za-z0-9._-]{1,128}` without a dot in front. Write it as `.<name>` and rename it when it is complete |
| `running/<name>` | the input of the job being worked on |
| `done/<name>` | the standard output of a job that ended with status 0; a newer job of the same name replaces it. Readable for the group of `done` when that directory is |
| `failed/<name>` | the input of a job that did not: another status, longer than `--max-seconds` (3600), more output than `--max-result-mib` (64) |
| `log/<name>` | the first 64 KiB of its standard error |

The job finds its input as `input` in the profile's writable directory. The
profile must have exactly one, must require `landlock` or `microvm`, and must not
make any part of the queue reachable; otherwise nothing starts (status 2). When a
job ends every process it started is killed and the directory is made anew. Started as
root, each job also has its own System V and POSIX IPC. A directory that is not
empty when a queue first uses it is refused.

A job is started at most once: one that was running when the dispatcher stopped is
in `failed` after the next start, and a person decides whether to move it back to
`in`. The dispatcher works with the profile it checked at the start and ends with
status 0 when the file is replaced; the unit
[stit-jobs@.service](../deploy/systemd/stit-jobs@.service) starts it again with the
new one. Status 78 means that the profile is not active on this host; no job is
lost by it. With `--once` it works off what is there and ends, with status 1 if a
job failed.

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

### 7.3 Network layer (nftables)

Each workload with an account of its own (`sandbox.user`) carries, in the
site bundle, `workloads[].nftables`: the output chain for that account,
generated by the control plane from the workload's EgressPolicy
([`internal/sandbox`](../internal/sandbox/sandbox.go) `Nftables`; golden copy
in `testdata/vectors/nftables-shop-web.nft`). The chain:

- returns at once for every other account (`meta skuid != <uid> return`);
- drops link-local and cloud metadata addresses before anything is accepted;
- accepts established traffic, the local DNS stub (`127.0.0.53:53`) and the
  registered destinations of the workload's service rules;
- rejects every other new connection (`admin-prohibited`), loopback included.

A host agent with `"network": {"apply": true}` (Linux) applies the chains of its site whenever the active bundle changes, in one
`nft -f` transaction: `table inet stit_<workload>` is replaced, and tables of
workloads that left the bundle are deleted (their names are kept in
`<stateDir>/nftables.applied.json` across restarts). A chain is applied only
if its text defines exactly the workload's own table. Events:
`network.applied` (`detail.tables`, `detail.revision`, `detail.contained`) and `network.refused`
with reason `chain_not_owned`, `nft_failed`, `nft_timeout` or
`nft_spawn_failed`, and with a helper also its reasons below. Host rules of an EgressPolicy (names, not addresses) are
not in the chain; the egress proxy enforces them.

With `"helper": "<socket>"` in `network` the agent does none of this itself
and needs no `CAP_NET_ADMIN`: it hands the signed bundle to `stit-nethelper`.
One connection carries one request: the DSSE bundle, or `{"bundle",
"revocations"}` with the newest signed notice (§5) beside it, end of stream, then
the answer `{"ok", "reason", "revision", "tables", "refused", "contained"}`. The helper refuses
with `caller_not_allowed` (the account the kernel reports is not `allowUid`),
with the reasons of §4.1 when the bundle does not verify against its own
`bundleSigners`, is older than the newest it has seen or has expired, and with
the `nft_*` reasons. A notice that does not verify against `revocationSigners` is
refused with `revocation_*`. The agent reports `helper_unreachable` once per bundle and
keeps asking.

A workload that a revocation voids gets, in place of its chain, one that drops
everything its account sends: open connections, answers to callers and loopback
included. Its processes keep running, so that somebody can look at them; UNIX
sockets are not packets and stay open. The helper remembers the revocation, so
leaving the notice out later changes nothing. It ends when the host's
configuration says that the application was installed anew after it:
`"reinstalled": {"<workload>": <unix time>}` in `nethelper.json`, or in `network`
of the agent that works without a helper, and a restart of that program. A chain
without the line that names the account cannot be closed; the workload is then in
`refused`.

### 7.4 Offline packages

For a site without a path to the control plane, an operator writes an
offline package (`stit instances offline-package -o x.stit-offline.json NAME`,
or `POST /v1/instances/{name}/offline-package`, privileged) and carries it
there:

```json
{"instance": "connector-1", "bundle": <DSSE bundle>, "revocations": <DSSE revocation notice>}
```

A connector with `"offline": {"inbox": DIR, "maxAgeSeconds": N}` (default
86,400) imports every `*.stit-offline.json` in DIR and renames it to
`.applied` or `.rejected`. The bundle is verified exactly as from a sync
(two signatures, target, revision, expiry); the notice must be signed, not
older than N seconds and not older than what the instance knows. A package
for another instance is refused. A successful import counts as the
confirmation a sync gives after a start, and is recorded as `offline.import`;
refusals as `offline.refused`. A package never carries a lease: critical
services stay suspended until the control link returns.

## 8. Events

Every instance numbers its events with a gap free, monotonically increasing
`seq` starting at 1 and persists the counter, so the control plane can tell a
lost event from a quiet period.

```json
{"seq": 17, "id": "<128 bit hex>", "time": 0, "type": "flow.open|flow.deny|flow.close|bundle.ack|lease.lost|sandbox.inactive",
 "tenant": "…", "service": "…", "subject": "…", "session": "…", "grant": "…",
 "reason": "…", "flow": "…", "bytesIn": 0, "bytesOut": 0, "detail": {}}
```

Events never contain payload bytes, tokens or credentials. `grant` is the
grant id (`jti`), never the token.

`detail` is a free-form object. Instances set one member themselves:
`eventsLostBefore`, the number of routine events dropped (without consuming a
`seq`) because the local queue was full. Go enforcement points use the same
envelope with their own types and details: `broker.operation`,
`broker.refused`, `gateway.request`, `gateway.refused`, `gateway.reported`, `egress.connect`,
`egress.request`, `egress.deny`.

The control plane stores every event in the audit chain with the instance as
`source` and the event's `seq` as `sourceSeq`; an event id seen before is not
stored twice. An instance whose counter is behind the acknowledged `seq`
(state directory lost) moves its counter forward to it.

## 9. Inventory (host agent, read only)

```json
{"collectedAt": 0,
 "host": {"hostname": "…", "kernel": "6.8.0", "os": "Ubuntu 24.04"},
 "capabilities": {"cgroupV2": true, "seccomp": true, "landlockAbi": 4, "userNamespaces": false, "systemd": true, "bpfLsm": false, "nftables": true, "kvm": false},
 "listeners": [{"proto": "tcp", "family": "ipv4|ipv6", "address": "0.0.0.0", "port": 5432, "scope": "any|loopback|link-local|private|public", "pid": 123, "process": "postgres", "uid": 70}],
 "unixSockets": [{"path": "/run/php/app.sock", "mode": "0660", "uid": 33, "gid": 33}],
 "interfaces": [{"name": "eth0", "addresses": ["10.0.4.12/24", "fe80::1/64"]}],
 "connections": [{"address": "10.0.5.10", "port": 8443, "uid": 2001, "count": 3}]}
```

`connections` are the outbound TCP connections that are open or being attempted
at that moment, per destination and account; loopback is left out. The control
plane attributes them to the workload of the site whose `sandbox.user` has that
uid and keeps each destination for seven days after it was last seen, with the
hosts that saw it (`GET /v1/dependencies`). One that the released EgressPolicy
does not name is an `unapproved-dependency` finding. Seeing a dependency never
allows it. A connection shorter than the interval between two reports can be
missed.

With `"watcher": "<socket>"` in the agent's configuration `stit-watcher` counts
in the kernel and misses none of those: `count` is then the number of attempts
since the last report, and two things are added.

- A connection may have `"proto"`: `udp` when datagrams were sent and
  `udp-connect` when a UDP socket was only given the address, which a resolver
  also does to compare routes. An EgressPolicy allows TCP only, so `udp` is
  `unapproved` except on port 53, which is `undetermined` like `udp-connect`.
- `"programs": [{"name": "sh", "uid": 2001, "count": 1}]` are the programs
  started under a workload's account that are not in its `sandbox.execute`; an
  account without that list is not compared. `name` is the first fifteen bytes of
  the file's name. The agent accepts every name a listed file has on the host,
  and every file below a listed directory. Each is an `unexpected-program`
  finding for seven days, at most fifty per workload and host. It is a name, not
  a proof: a program copied under a listed name is not noticed here, and it is
  the sandbox that keeps it from running.

The connections of the agent's own probes are taken out. A connection attempt
that the sandbox refuses does not get as far as the counter. Event `agent.watch`:
reason `watcher_unreachable` when the watcher stops answering, without a reason
when it answers again, and `watch_incomplete` with the number of calls in
`detail.lost` when there were more different destinations or programs than it
has room for (`room` in `watcher.json`, 16384).

The agent only reads (`/proc`, `/sys`); discovery never opens connections to
other hosts.

### 9.1 What a host does not see

Security groups, load balancers, VPN and ports published by a container runtime
come from the exports of the provider's own tool:

```
stit inventory network --site belgrade-dc --source aws-main \
  groups.json interfaces.json balancers.json vpn.json
stit inventory network --site belgrade-dc --source db-1 --address 10.0.4.12 containers.json
```

| File | Made by |
|---|---|
| security groups | `aws ec2 describe-security-groups` (with the next one) |
| network interfaces | `aws ec2 describe-network-interfaces` |
| load balancers | `aws elbv2 describe-load-balancers` |
| VPN | `aws ec2 describe-vpn-connections` |
| published ports | `docker inspect $(docker ps -q)`; `--address` is the host's |
| any other source | `{"openings": [...]}` in the form of `PUT /v1/network-inventory` |

STIT gets no access to the account. Only the openings leave the computer; the
exports also contain passwords and pre-shared keys, which are not read. `--dry-run`
shows what would be sent. A report replaces the previous one of the same site and
source and does not expire.

A private service is a `network-opening` finding when an opening leads to its
address and port from a network of more than one address (`medium`), or from the
internet (`high`): a machine with a public address, or an internet-facing load
balancer whose security group is let in. An opening for one address or for a named
group is taken for the connector's and is not a finding. Not seen: routes, network
ACLs, the targets of a balancer without a security group and the members of a
prefix list; the last two are noted. A destination that is a loopback address is
not compared.

## 10. Control API: recovery, delegation, revocation, rollout, anomalies

The full route list with request and response shapes is in
[`api/openapi.yaml`](../api/openapi.yaml). This section fixes the behaviour
other components depend on.

### 10.1 Envelope and proofs

Errors of the administrative API and of the workload calls of the instance API
(`/v1/operations/{name}/authorize`, `/v1/delegations/{id}/children`,
`/v1/delegations/{id}/sessions`):

```json
{"error": {"code": "…", "message": "…", "status": 403, "requestId": "<128 bit hex>"}}
```

Some codes add members (`stage` and `revision` on a denied decision, `active`
on `stale_revision`, `broken` on `release_breaks_management` and
`release_exceeds_limits`). `Retry-After`
is set when a budget refusal knows when to retry. `/agent/v1/sync` uses the
shorter form of §7.

Calls that bind something to a client key carry a proof of possession in the
`Stit-Proof` header. It is the proof of §3.2 with audience `stit-control` and
`ath` = `b64url(SHA-256(x))`, where `x` is the caller's bearer token (device
registration, opening a session, break-glass, approving an operation) or the
delegation id (calls of a delegated task). The window is 30 s old, 5 s ahead.
Each proof is accepted once. Codes, all 401: `proof_missing`, `proof_invalid`,
`proof_stale`, `proof_replayed`; `replay_store_unavailable` (503) when the
single-use record cannot be written.

With `webauthn.hardwareKeys: N`, approving a revision, writing the management
document and starting a release answer 403 `spare_key_required` to a person
with fewer than N registered keys that are bound to their device, and 403
`hardware_key_required` if the change was confirmed with a passkey that is not
one of them. With `webauthn.attestation` a key is bound to its device when its
registration carries a `packed` attestation whose certificate chains to one of
the configured makers and names (extension `1.3.6.1.4.1.45724.1.1.4`) a
configured model; without it, when the key says so. A model taken off the list
stops counting at once. Exempt are the
release of a revision that has been fully released before, and everything that
revokes, halts, contains, reconciles or opens emergency access.

### 10.2 Recovery after a restore

The control plane compares the revocation epoch every instance reports in a
sync with the epoch in its database. A reported epoch **higher** than the held
one means the database is older than what it once published (a restore from a
backup taken before a revocation). The first such report writes the recovery
record of the environment and the audit event `control.state_regressed`
(reason `revocations_older_than_published`); later reports only raise
`reported`.

While the record exists the environment is **inconsistent** and these calls
answer `503 state_inconsistent`:

| API | Call |
|---|---|
| administrative | `POST /v1/sessions` |
| administrative | `POST /v1/break-glass` |
| administrative | `POST /v1/operations/{name}/approvals` |
| administrative | `POST /v1/delegations` |
| administrative | `POST /v1/releases` |
| administrative | `POST /v1/policies/{number}/approvals` |
| instance | `POST /v1/operations/{name}/authorize` |
| instance | `POST /v1/delegations/{id}/children` |
| instance | `POST /v1/delegations/{id}/sessions` |

Reading, revoking, halting a release, containing an incident and reconciling
stay available. `/agent/v1/sync` keeps answering, so instances keep their
leases and bundles.

`GET /v1/recovery` (any administrative role):

```json
{"consistent": false,
 "recovery": {"environment": "production", "detectedAt": "…", "instance": "connector-1", "held": 3, "reported": 7}}
```

`recovery` is `null` when `consistent` is `true`.

`POST /v1/recovery/reconcile` (operator, strong and fresh authentication),
body `{"reason": "…", "incident": "…"}`; `reason` is required
(`reason_required`). In one transaction it appends a revocation with epoch
`reported + 1` and the wildcard subject `"<tenant>/*"` cut off at now (§4.3),
deletes the recovery record and writes the audit event `control.reconcile`.
Answer `202`:

```json
{"epoch": 8, "confirmations": "/v1/revocations?epoch=8"}
```

Every grant issued before that instant is void at every enforcement point, for
every subject of the organisation; what was revoked before the restore stays
revoked because enforcement points never drop an entry. With no recovery open
the call answers `404 not_found`.

### 10.3 Delegated tasks

A user creates a task for an AI agent with `POST /v1/delegations` (agent name,
description, `tools`, `budget` > 0, `minutes` ≤ 1440, the task's `jwk`). A tool
is either the name of an operation or `connect:<service>`. The task then acts
on the instance API with its workload certificate and a proof made with the
task's key over its delegation id (§10.1).

`POST /v1/delegations/{id}/sessions` — body
`{"service": "…", "purpose": "…", "jwk": {…}}`. Checks, in order:

| Check | Status | Code |
|---|---|---|
| workload certificate | 401 | `identity_required` |
| body has `service` | 400 | `body_malformed` |
| `jwk` is a usable key | 400 | `key_required` |
| environment consistent (§10.2) | 503 | `state_inconsistent` |
| proof over the delegation id | 401 | §10.1 |
| proof key = `jwk` = the task's key | 403 | `proof_key_mismatch` |
| task exists | 403 | `delegation_invalid` |
| task and every ancestor neither revoked nor expired | 403 | `delegation_ended` |
| `connect:<service>` is among the task's tools | 403 | `tool_not_delegated` |
| one unit of budget left on the task and on every ancestor | 429 | `delegation_budget_exhausted` |
| a policy is released | 403 | `no_matching_policy` |
| the service is not frozen by an incident | 403 | `service_frozen` |
| access decision for the **owner** (groups and roles as of task creation, `agent:<name>` principal, the task's key as the device) | 403 / 429 / 503 | the decision's reason code |

On allow, one unit is charged to the task and to every ancestor, and the
answer is `201`:

```json
{"session": { … }, "grant": "<jws>", "audience": "connector:<site>", "expiresAt": "…", "relays": ["…"]}
```

The grant is a `connect` grant (§3.1) with `sub` = the owner, `par` = the
task id and a lifetime that never exceeds the task's. Revoking the task or any
ancestor (`POST /v1/delegations/{id}/revoke`) lists the task and all of its
descendants as revoked sessions, so connectors close the flows (`par` match).

`POST /v1/delegations/{id}/children` creates a child task: tools are the
intersection with the parent's (`tool_not_delegated` when empty), the budget
is capped by what the parent has left, the deadline by the parent's, the depth
by the configured maximum (default 3, `delegation_too_deep`). A child's spend
is charged to every ancestor.

### 10.4 Subject revocation

`POST /v1/subjects/{subject}/revoke` (operator, strong and fresh
authentication) appends `"<tenant>/<subject>" → now` to the revocation set and
answers `202 {"subject", "epoch", "confirmations"}`. Consequences:

- every grant of the subject with `iat ≤ now` is refused and its live flows
  are closed (`grant_revoked`);
- the administrative API refuses a bearer token of that subject whose
  authentication time is at or before the cut-off, or unknown:
  `401 subject_revoked`. A new sign-in is accepted;
- `POST /v1/operations/{name}/authorize` refuses a `subjectToken` of that
  subject the same way (as `403 identity_unverified`).

`POST /v1/keys/{kid}/revoke` (same authentication) voids every grant signed by
that key and cuts the flows under them, in this organisation and environment.
The key that signs now is refused with `409 key_in_use` unless the body has
`"inUse": true`. The procedure is in [operations.md](operations.md).

`POST /v1/workloads/{name}/revoke` (same authentication) voids the certificates
an application holds. It works again with a certificate valid from a later
time; `stit ca issue` dates certificates back one minute, so issue it a minute
later. `stit-podsigner` gives a new certificate only to pods made after the
revocation ([ADR 0014](adr/0014-certificates-for-pods.md)). A sidecar egress proxy sees no certificate and counts its own start.
Tunnels already open through the egress proxy are cut within a second. With
`onWeakIsolation: revoke` in the Workload the control plane does the same when
the host agent of the workload's site reports the sandbox off or a probe
failing. It then also opens an incident and freezes the services that name the
workload, once per open incident; every further failing report moves the cut-off
on.

`GET /v1/revocations?epoch=N` lists which instances have reported an epoch
≥ N (`confirmed`, `pending`, `complete`). A revocation is done when every
enforcement point holds it, not when it was requested.

### 10.5 Acknowledgements and rollout

For each acknowledgement in a sync (§4.1) the control plane compares
`revision` with the bundle it last issued to that instance:

- equal → stored as the instance's acknowledgement, audit `bundle.ack`;
  `status: active` makes the issued policy the instance's active one;
- different → the answer is about a bundle this control plane did not send (a
  replay, a cache, a forged channel). It changes nothing and is recorded as
  audit `bundle.foreign` with the instance's reason;
- `status: rejected` with `revision: 0` (the instance could not read the
  bundle) while a bundle is on its way to the instance and not yet active → it
  is counted against that bundle.

A release moves through its stages (default 5 %, 25 %, 100 % of instances)
when every targeted instance reports the candidate active and the soak time
has passed. It halts, and the candidate is withdrawn, when

- an instance that was given the candidate rejects it — including the
  unreadable-bundle case above (audit `release.halt`, reason
  `bundle_rejected`), or
- an instance that was given the candidate stops syncing for longer than the
  silence limit (default 45 s; reason `instance_silent`), or
- instances on the candidate refuse markedly more than those on the stable
  policy (reason `refusals_rose`): at least 200 events, above 10 % and more
  than three times the stable share; or a rise of half a percentage point over
  both the same instances before and the stable ones, from 2,000 events on each
  side and only when it exceeds four standard errors, or
- decisions on the candidate take longer: with at least 2,000 of them, a p99
  above 5 ms and more than 20 % above both what the same instances had before
  and what the instances on the stable policy have (reason `latency_rose`), or
- the applications behind the gateways suffer under the candidate: their failures
  rise by half a percentage point (reason `answers_failing`, by the rule of
  refusals), or their p99 is above 5 ms and more than 20 % higher and more answers
  are beyond that limit than chance explains (four standard errors; reason
  `answers_slower`). Both against what the same instances had before and what the
  stable ones have, from 2,000 answers on each side, or
- an operator calls `POST /v1/releases/{id}/halt`.

After a halt, instances that received the candidate get the previous policy
back as a new signed bundle with a higher revision and the current revocation
set. `POST /v1/releases` itself refuses with `approval_required` (no approval
by somebody other than the author), `release_in_progress`, `stale_revision`
(412, when `expectedStable` does not match), `already_active`, `hash_mismatch`,
`policy_invalid`, `release_breaks_management` (422, the revision removes
access declared necessary to manage the system) and `release_exceeds_limits`
(422, the revision gives a right that is declared off limits). Both lists are
kept outside the policy, in `PUT /v1/management` (security reviewer):

```json
{"invariants": [{"service": "admin-ssh", "principal": "group:ops"}],
 "limits": [{"service": "orders-db", "only": ["group:dba", "workload:orders-api"]},
            {"operation": "order.refund", "only": ["role:support"]}]}
```

A limit names a service or an operation and everybody who may have it. A body
without `limits` leaves them as they are; `"limits": []` removes them.

### 10.6 Anomalies

Detection is deterministic: per-minute counts per key, compared with an
absolute threshold or with a multiple of the key's own average. The control
plane feeds one metric, `refused`: a 403 or 429 answer to a non-GET call of
the administrative API counts for the caller, and a `*.deny`, `*.refused`,
`lease.lost` or `sandbox.inactive` event from an instance counts for its
`subject` and, when the event names one, its workload.

A finding is written to the audit chain (`anomaly.finding`) together with the
restriction it caused, or not applied at all. A **restriction** cuts the
per-principal and per-client budgets of one identity or one process to
`percent` of their limit until `until`. Shared ceilings and amounts are not
touched. Fixed bounds: at most 60 minutes, at least 10 % left, scopes
`identity` and `process` only. Restrictions and rules are stored in the
database; profiles, findings and the incident state live in the memory of the
replica that saw the events. Another replica applies a restriction within 2 s.

| Call | Role | Effect |
|---|---|---|
| `GET /v1/anomalies` | any administrative | `{incident, findings, restrictions, rules, proposals, limits}` |
| `POST /v1/anomalies/incident` | operator or security reviewer, privileged | stop learning (`reason` required) |
| `POST /v1/anomalies/learning/resume` | same | resume learning |
| `POST /v1/anomalies/restrictions/{id}/lift` | operator, privileged | end a restriction early |
| `POST /v1/anomalies/rules` | operator or security reviewer, privileged | propose a rule set (`201`); `rules_invalid` (422), `incident_open` (409) |
| `POST /v1/anomalies/rules/{id}/confirm` | same, a different person | activate the proposal; `self_approval` (403), `incident_open` (409) |

Learning also stops on its own when a finding opens an incident. A proposal
lives in memory until it is confirmed.

## 11. Operation broker

A broker serves the named operations of one audience. It is called by a
workload over mutual TLS (role `workload`).

### 11.1 Request and response

```
POST /v1/operations/{operation}
Stit-Grant: <grant>
Stit-Proof: <proof, audience = the broker's audience>

{"resource": {"type": "order", "id": "A-1001"},
 "params": { … }, "amount": 0, "approval": "<jws>"}
```

The body is strict (unknown members are errors) and limited to 64 KiB.
`resource.type` must be the type of the operation; `params` must be
canonicalisable (§1); `amount` ≥ 0.

Success (`200`):

```json
{"operation": "order.refund", "policy": "refund-own-order", "revision": 7,
 "result": { … }, "replayed": true}
```

`result` is cut down by the rule: fields are a positive list, rows are capped
at `maxRows`, and a result above `maxBytes` is refused (`result_too_large`).
`replayed` is present only when `true` (§11.3).

Refusal: the status, a `Stit-Reason` header and
`{"error": {"code": "…", "status": 403}}`. The detail stays in the audit
record; the caller learns the code only. `GET /healthz` answers
`{"audience", "operations", "policy", "lease"}`.

### 11.2 Checks, in order

| Check | Status | Code |
|---|---|---|
| workload certificate | 401 | `identity_required` |
| operation is registered | 404 | `operation_unknown` |
| body | 413 / 400 | `request_malformed` |
| a verified, unexpired, confirmed policy is active | 503 | `policy_unavailable` |
| critical broker: a lease is held | 503 | `lease_expired` |
| grant and proof (§3.3) with audience = the broker's, tenant and environment of the certificate, `svc` = the workload, `op` = the operation, `res` = `resource.id`; uses counted in the shared store | 403 (503 for `replay_store_unavailable`) | the grant reason code |
| `phash` equals the hash of `params` (both absent counts as equal), `amt` equals `amount`, `pol` is set | 403 | `grant_not_bound_to_request` |
| `tools` absent or containing the operation | 403 | `tool_not_delegated` |
| the rule named by `pol` exists in the active policy with this audience | 403 | `no_matching_policy` |
| a binding rule needs `intent` | 403 | `grant_not_bound_to_request` |
| the record of the object can be loaded by the broker | 503 | `store_unavailable` |
| binding operation already completed for this intent → §11.3 | | |
| decision on the object (mandatory denies, ownership, business conditions, amount limit, budgets) | 403; 429 `budget_exhausted` (or 202, §11.7); 503 `policy_expired`, `dependency_unavailable` | the decision's reason code |
| approval when the decision requires one → §11.4 | | |
| binding operation: the event is queued before the effect | 503 | `audit_unavailable` |
| the operation itself | | `outcome_conflict` (409), `outcome_reconciling` (409 / 503), `store_unavailable` (503), `signer_refused` (403) |
| result limits | 422 | `result_too_large` |

The object is found by the broker in its own records from `resource.id` and
the tenant of the grant. The caller never describes it. Under a rule with a
tenant or owner check, an object that does not exist, one of another
organisation and one of another owner all end in the same refusal
(`object_not_accessible`), so the answer is not an existence oracle.

### 11.3 Intent and the `replayed` flag

A rule marked `binding` produces an effect that must exist at most once. Its
grant carries `intent`, chosen by the caller for one business effect.

When a binding operation is asked again and the operation's record shows that
exactly this effect already took place — same intent, same amount, same
subject — the broker performs nothing: no decision is evaluated, no budget is
charged, no approval is consumed, no effect is repeated. It answers `200` with
the recorded outcome and `"replayed": true`, and records `broker.operation`
with reason `replayed`. The repeated call needs a new grant (the first grant's
use is spent); the new grant must carry the same intent.

A different intent, amount or subject for an object that already has the
effect is not a replay. It goes through the checks and ends in
`outcome_conflict`.

Operations registered in the tree: `order.read`, `order.search`,
`report.generate`, `order.refund`, `mail.send` and `export.create` (binding,
replay as above), `export.read` (§11.5, §11.6),
`license.revoke` (binding, replay as above, §11.5),
`license.issue` (binding). `license.issue` has no intent-keyed replay: its
uniqueness is the purchase item and right, and a repeated call for a purchase
that already has a licence returns the same licence with `"replayed": true`
**inside `result`**, not at the top level.

### 11.4 Approval token — `typ: stit-approval+jwt`

Issued by `POST /v1/operations/{name}/approvals` on the control plane to a
person who holds the approver principal of the rule, signed in strongly and
recently, proved possession of their device key and is not the requester.
Signed with the grant key (`kid` header, never `jwk`). Lifetime 10 min as
issued; a verifier rejects more than 15 min.

**On the approval page.** With `approvals.origin` configured the call only prepares
a request (202, `url`), which is open for 10 minutes. The page at
`<origin>/a/<tenant>/<request>` shows it and asks for a user-verified passkey
assertion whose challenge is

`SHA-256(JCS({typ: "stit-operation-approval", origin, id, tenant, environment, operation, workload, resourceType, resource, paramsHash, amount, intent, requester, approver, expires}))`

(`amount` and `expires`, Unix seconds, as decimal strings). Only assertions made on
that origin by a key of the approver count. Policy, revocation of the person and
their keys are checked again when they sign, and the approval's lifetime starts
there. The caller reads the outcome from `GET /v1/operation-approvals/{id}`. Codes:
`params_required`, `passkey_none`, `already_decided`, `passkey_invalid`,
`wrong_origin`.

Claims (strict): `jti`, `iss`, `aud` (broker audience), `tnt`, `env`, `svc`
(workload), `op`, `res`, `phash`?, `amt`, `intent`, `sub` (requester), `apr`
(approver), `iat`, `exp`.

The broker requires an approval when the decision says so (amount above the
rule's `approvalAbove`). Codes, all 403 unless noted:

| Code | Meaning |
|---|---|
| `approval_required` | no token in `approval` |
| `approval_invalid` | bad signature, issuer, lifetime, expired, or approver equals the grant's subject |
| `approval_mismatch` | any of audience, tenant, environment, workload, operation, resource, `phash`, amount, intent, requester differs from the request. There is no "at most" for an approved amount |
| `approval_already_used` | the token id was consumed before (one approval, one execution) |
| `store_unavailable` (503) | the single-use record cannot be written |

### 11.5 Payment confirmation and entitlement

The licensing chain has three parties with separate keys.

**Payment ledger.** Receives notifications of the payment provider
(`X-Payment-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + body)>`,
accepted within ±300 s). Body (strict):
`{"type": "payment.confirmed|payment.refunded", "tenant", "purchase", "amount", "currency", "reference"}`.
Answers `204`, `401` (signature), `422` (unknown purchase, or amount or
currency different from the purchase record), `503`. On a confirmation it
signs a **payment confirmation**, `typ: stit-payment+jwt`, claims (strict):
`tnt`, `purchase`, `product`, `owner`, `amount`, `currency`, `ref`, `paidAt`.
The values come from the purchase record, not from the notification.

**Licence signer.** Reachable only by the licence broker.

| Request | Answer |
|---|---|
| `POST /v1/entitlements` body `{"payment": "<jws>", "right": "use"}` | `200` `{"entitlement": {…}, "license": "<jws>"}`; `403` `payment_not_accepted` or `right_unknown`; `403` `caller_not_allowed`; `400` `request_malformed`; `503` `unavailable` |
| `GET /v1/entitlements/{tenant}/{purchase}/{right}` | `200` the same document; `404` `not_found`; `503` `unavailable` |

| `POST /v1/revocations` body `{"refund": "<jws>", "right": "use"}` | `200` `{"revoked": "<jws>"}`, the list below; `403` `refund_not_accepted`; otherwise as above |
| `GET /v1/revocations/{tenant}` | `200` `{"revoked": "<jws>"}` |

Errors are `{"error": "<code>"}`. The signer builds the entitlement itself from
the payment confirmation and its product catalogue. The licence is
`typ: stit-entitlement+jwt` with claims (strict): `jti`, `tnt`, `purchase`,
`product`, `owner`, `right`, `iat`. `jti` is stable:
`"ent-" + hex(SHA-256("stit-entitlement-v1\n" + tenant + "\n" + purchase + "\n" + right))[0:24]`.
Asking again for the same purchase item and right returns the same licence.

**Licence broker** (`license.issue`): reserve (unique per purchase item and
right) → ask the signer → record licence, purchase state, audit event and
outbox message in one transaction → answer. When the signer's answer is lost
the broker asks by the stable id; if that fails too the issuance stays
reserved and the caller gets `outcome_reconciling` (503). A purchase marked
paid without a ledger confirmation gets `outcome_reconciling` (409). A signer
record that does not match the purchase, tenant or the grant's subject gets
`outcome_conflict` (409). Reconciliation finishes reserved issuances by
looking the outcome up; it never asks the signer to sign.

**Refund.** On `payment.refunded` the ledger signs a **refund confirmation**,
`typ: stit-refund+jwt`, claims (strict): `tnt`, `purchase`, `ref`, `refundedAt`.
If the purchase has a licence, a case opens (`license.revocation_opened` in the
outbox); a licence recorded after the refund opens it then. A refund alone
revokes nothing.

**Decision** (`license.revoke`, binding, resource `purchase`): params are exactly
`{"decision": "revoke"|"keep", "note": "<why>"}`. A case is decided once; the same
intent of the same person gets the same answer, anything else
`outcome_conflict` (409), as does a purchase without a case. For `revoke` the
broker shows the signer the refund confirmation. The signer accepts nothing else
as a reason, never issues that entitlement again (`entitlement_revoked`) and
returns the list of all revoked ones of the organisation:
`typ: stit-revoked-entitlements+jwt`, claims (strict) `tnt`, `iat`, `revoked`
(sorted `jti`s). The message `license.revoked` carries it to whoever distributes
it to the products. A product checks a licence with the newest list it has and
decides itself how old that list may be (`broker.CheckLicense`).

### 11.6 Fault points

`Broker.Fault` is a test hook called at named points of an operation; an error
stops the operation there as a crash would (`500 interrupted`). Points:
`after_verify`, `before_reply` (every operation), `after_reserve`,
`after_sign`, `after_record` (`license.issue`), `after_revoke` (`license.revoke`).

## 11a. Gateway as Envoy ext_authz

With `extAuthz: true` the gateway is an Envoy ext_authz HTTP service
(example: [`deploy/envoy/envoy.yaml`](../deploy/envoy/envoy.yaml)). Envoy
sends each request's method, path, headers and body (`with_request_body`)
to the gateway, which runs the same pipeline as in proxy mode: one reading
of the request, route, identity, schema, limits, budgets, webhook
signature.

- **Allowed:** `200`, no body. Response headers are those the gateway would
  have created for the application (`Stit-Request-Id`, `Stit-Route`,
  `Stit-Tenant`, `Stit-Subject` and `Authorization` for a verified identity,
  `X-Forwarded-*`, `traceparent`) plus `X-Envoy-Auth-Headers-To-Remove`
  listing the client-supplied headers only the gateway may create. Envoy
  must pass upstream only the gateway's headers (`allowed_upstream_headers`).
- **Refused:** the same status and error body (`{"error":{"code",…}}`) as in
  proxy mode; Envoy returns them to the client.
- **Over gRPC:** `stit-extauthz` ([`extauthz/`](../extauthz/)) serves
  `envoy.service.auth.v3.Authorization` with the same pipeline: `OkHttpResponse`
  carries the headers to set (overwriting) and `headers_to_remove`; a refusal
  is a `DeniedHttpResponse` with the gateway's status and error body. The
  client address is the one Envoy reports in the check's source, never a
  header.
- **xDS:** with an `xds` section `stit-extauthz` also serves Envoy its
  configuration over ADS (example:
  [`deploy/envoy/envoy-xds.yaml`](../deploy/envoy/envoy-xds.yaml)), rendered
  from the verified policy: one listener with ext_authz on every request
  (`failure_mode_allow: false`), one route per declared route and method in
  the engine's order of preference, 404 for everything else, one cluster per
  workload with a configured backend (an `mtls` backend must present the
  workload's SPIFFE identity) and the public certificate as a secret. Only
  the configured node id is answered, only on loopback. Nothing is served
  before a bundle was verified; a policy that cannot be rendered leaves the
  previous configuration, and the decision stays with ext_authz either way.
- **Not available in this mode:** upload routes (`501 upload_needs_gateway`;
  they need the gateway's quarantine), response schema and size limits, and
  WebSocket limits after the upgrade.

### 11.5 Mail by template

`mail.send` on an `order` takes one parameter, `template`, the name of a message
in the broker's configuration (`mail.templates`; `{{order_id}}`, `{{status}}`,
`{{total}}`, `{{currency}}`, `{{day}}` stand for fields of the order, anything else
is refused at start). The recipient is the address on the order's record and must
be confirmed. An unknown template or any further parameter is `template_unknown`
(403); each template goes out once per order (`outcome_conflict`, 409).

The answer says `queued`. The broker delivers by SMTP with STARTTLS and a
verified server name, retries with growing pauses and gives up after 12 attempts;
the message then stays in the queue marked as failed. After a crash a message
can go out twice with the same `Message-ID`.

### 11.6 Exports

An export takes two operations. `export.create` (binding) on `export-source`
`orders`, with `from`, `to` (days, both included) and an optional `status`, copies
the matching rows. The grant's **amount is the largest number of rows** the
caller wants, so `maxAmount`, `approvalAbove` and `tenantAmountPerDay` of the rule
bound rows; more matching rows are `export_too_large` (422), never a cut-off copy.
Only the columns in the rule's `result.fields` are stored. The answer is
`{"export_id", "rows", "expires_at"}`.

`export.read` on that id returns the rows to the person the export was made for,
at most three times (`export_already_read`, 403) and until it expires
(`exports.ttl`, default 15 minutes, at most 24 hours); afterwards it is
`object_not_accessible` and is deleted within a minute. Both steps are in the
audit trail with the number of rows.

### 11.7 Deferred operations

A binding rule with `deferSeconds` (1 to 3600) lets an operation that finds its
budget empty wait instead of being refused. The answer is `202`:

```json
{"operation": "order.refund", "policy": "refund-order", "revision": 7,
 "result": null, "deferred": {"until": 1787500000}}
```

It takes place as soon as the budget allows, or not at all after `until`. The
caller learns the outcome by asking again with the same intent and a new grant:
`200` with `replayed` when it took place, `202` while it waits, otherwise the
answer a new request gets. Another amount, object or parameters under a waiting
intent is `outcome_conflict` (409).

The grant is spent when the operation is accepted. When its turn comes, the
broker decides again with what is true then: revocations (of the grant, session,
person and signing key), the active policy and its prohibitions, the object read
anew, the amount limits and the budgets. It does nothing without a current
lease, also when the broker is not a critical one. Groups and roles are those of
the grant. An operation that is refused then ends, with the reason in the audit
trail (`operation.deferred`, outcome `denied`).

These never wait and get `429 budget_exhausted` with `Retry-After`: amounts above
`approvalAbove`, delegated tasks, operations without a record by intent
(`license.issue`), a budget that comes back only after `deferSeconds` (such as the
daily amount), and anything beyond 10 waiting operations of one person or 1000
of the organisation.

## 12. Egress proxy

An HTTP forward proxy for the connections a workload opens itself. The
starting state is refusal. It is served by `stit-egress`
([`cmd/stit-egress`](../cmd/stit-egress), configuration in
[`deploy/config/egress.yaml`](../deploy/config/egress.yaml)): either shared,
over mutual TLS, or as a sidecar of one workload on loopback.

**Identification.** The workload is named by something it cannot choose: the
verified client certificate of the connection to the proxy (role `workload`),
or the listener the request arrived on, as the deployment wires it. Without it
the proxy answers `407 identity_required`.

**Two forms of request.**

| Form | When | What the proxy does |
|---|---|---|
| `CONNECT host:port` | the rule for the destination has no `methods` or `paths` | checks the destination, dials the checked address, answers `200 Connection Established` and relays bytes (idle limit 5 min) |
| plain request with an absolute URL (`GET http://host/path`, `POST https://host/path`) | always possible; required when the rule restricts methods or paths | checks destination, method and path, forwards the request and returns the response |

For a plain request the proxy originates TLS itself when the URL scheme is
`https` **or the port is 443**: the workload sends `http://api.example:443/…`
in plain form to the proxy, and the request leaves encrypted with the
destination's certificate verified against its name (TLS 1.2 minimum). The
request body is limited to 1 MiB, the exchange to 30 s. Hop-by-hop headers are
removed in both directions. Redirects are **not followed**: the workload
receives the 3xx and asks again, and the new destination is checked like any
other.

**Destination checks.**

1. A host that is the name of a registered `Service` is addressed by name; the
   address comes from the registry, never from DNS.
2. Otherwise the name is resolved by the proxy (5 s limit) — but only after the
   policy says a rule could match this name and port. The proxy is not a way to
   ask the resolver questions.
3. **Every** address of the answer is checked. If any is loopback, link-local,
   cloud metadata, multicast, unspecified, reserved, private or CGNAT, the
   request is refused, even if other addresses are public. Internal
   destinations are reachable only as registered services.
4. The connection goes to exactly the first checked address, never to the
   name again. A literal IP in the request goes through the same checks.

**Refusals** carry the status, a `Stit-Reason` header and
`{"error": {"code", "status"}}`; `Retry-After` on a budget refusal.

| Status | Code | Meaning |
|---|---|---|
| 407 | `identity_required` | the workload could not be identified |
| 503 | `no_policy` | no verified, unexpired, confirmed policy |
| 503 | `policy_expired` | the active bundle is past `notAfter` |
| 403 | `caller_not_declared_workload` | the workload is not in the policy |
| 403 | `mandatory_deny` | a prohibition applies |
| 403 | `egress_not_allowed` | no rule allows this destination, method or path |
| 403 | `egress_destination_protected` | the name resolves to a protected or internal address |
| 403 | `method_control_required` | CONNECT to a destination whose rule restricts methods or paths; send the request in plain form |
| 429 | `budget_exhausted` | the rule's per-minute budget is used up |
| 503 | `dependency_unavailable` | the budget ledger cannot answer |
| 400 | `target_malformed` | host or port not usable |
| 400 | `absolute_url_required` | plain request without an absolute `http`/`https` URL |
| 400 | `path_ambiguous` | the path has an encoded form that differs from its decoded form, user info, a backslash or a NUL |
| 400 | `upgrade_not_forwarded` | plain request with an `Upgrade` header |
| 413 | `body_too_large` | request body above the limit |
| 502 | `name_not_resolved` | the resolver gave no address |
| 502 | `destination_unreachable` | dial or exchange failed |

Each decision produces one event: `egress.connect`, `egress.request` or
`egress.deny`.

## 13. Exposure evidence and direct-path probing

### 13.1 Probe

A probe answers whether a private service can be reached directly, around the
connector. It takes literal addresses (names are not resolved), a port, and
optionally reference `ip:port` pairs on the same host that are known to
accept connections. It is run from one of two vantages:

| Vantage | Where it runs | Claims it can support |
|---|---|---|
| `outside` | a machine not in the service's private segment | `path-closed:ipv4`, `path-closed:ipv6` |
| `segment` | a neighbour inside the private segment | `path-closed:segment` |

Each attempt ends as `connected`, `refused`, `timeout`, `unreachable` or
`error`. The verdict per claim:

| Verdict | Condition |
|---|---|
| `open` | at least one attempt connected |
| `closed` | every attempt was refused, or timed out while a reference of the same address family connected |
| `unverified` | no address of that family was tried, or any attempt was inconclusive (timeout without a live reference, unreachable, error) |

Report: `{"service", "vantage", "port", "at", "attempts": [{address, family, outcome, detail, millis}], "reference": […], "paths": [{claim, verdict, reason}]}`.
An `unverified` path yields **no evidence**; `closed` yields
`passed: true`, `open` yields `passed: false`.

The probe is a library (`internal/pathprobe`). No binary runs it on a
schedule; an operator turns its result into evidence with `POST /v1/evidence`
(operator role for `path-closed:*` and `recovery-test`, security reviewer with
strong authentication for `independent-review`; other claims are refused with
`unknown_claim`).

### 13.2 Evidence

```json
{"subject": "db-admin", "claim": "path-closed:ipv4", "passed": true, "active": true,
 "policyHash": "sha256:…", "imageDigest": "sha256:…", "network": "<fingerprint>",
 "source": "submitted:mila", "reference": "…", "collectedAt": "…", "expiresAt": "…", "detail": "…"}
```

Claims: `path-closed:ipv4`, `path-closed:ipv6`, `path-closed:segment`,
`sandbox-isolation` (from the probes of §7.2, reported by a host agent),
`recovery-test`, `independent-review`.

Validity:

- a `path-closed:*` record is valid while the network fingerprint of the
  service (`site|protocol|destination|exposure`) is unchanged and it has not
  expired. Unrelated policy changes do not invalidate it;
- every other record is valid only for the exact policy hash it was collected
  on, and for the image digest where one applies, until it expires.

**The latest evidence per source decides.** Records submitted by people count
as one source (`submitted:*`); every instance is a source of its own. For a
claim, take the newest valid record of each source: if any of them has
`passed: false`, the claim does not hold. An older success never outlives a
newer failure.

A check in the coverage report has one of four states: `ok`, `missing` (the
latest check failed), `stale` (evidence exists for another policy, image or
network, or has expired), `unknown` (no evidence). Level 1 of a private
service needs all three `path-closed:*` claims `ok`, at least one
`AccessPolicy` for the service, and a session limit on every such rule. A path
nobody tested keeps the service below level 1.

## 14. SQL proxy

A private service with `protocol: postgres` may carry `spec.sql`:

| Field | Meaning |
|---|---|
| `groups` | `read`, `write`, `ddl`, `admin`; none implies another |
| `maxRows` | rows one statement returns (COPY lines included) |
| `maxRowsPerConnection`, `maxBytesPerConnection` | everything a connection returns, however it is split |
| `statementTimeoutSeconds` | set on the database session |

`stit-sqlproxy` ([`sqlproxy/`](../sqlproxy/), configuration
[`deploy/config/sqlproxy.yaml`](../deploy/config/sqlproxy.yaml)) enforces it
on the PostgreSQL protocol. The rule binds only if the database is reachable
through the proxy alone; the proxy is the service's `destination`.

- **Reading statements.** `Query` and `Parse` texts go through PostgreSQL's
  own parser; the group is decided over the whole tree, so a `DELETE` in a
  `WITH`, a `PREPARE` or an `EXPLAIN` is a write. What is not parsed, or not
  known, is refused or counts as `admin`. `COPY` with a file or program,
  `ALTER SYSTEM` and `LOAD` never pass. Outside `admin`, functions that read
  files, signal processes, change settings or run SQL given as text do not
  pass. The function call message (`F`) and replication are refused.
- **What the database repeats.** Before the client's session starts the
  proxy sets `statement_timeout`, and `default_transaction_read_only = on`
  when the rule only reads: a function that writes fails in the database.
  Statements that would undo this (`READ WRITE`, `RESET ALL`, `DISCARD ALL`)
  are refused.
- **One reading.** Encodings in which a quote can hide inside a character,
  and `standard_conforming_strings = off`, end the connection however they
  were set.
- **Refusal.** `ERROR` with SQLSTATE `42501`, message `STIT: …` and the reason
  code as detail: `sql_group_not_allowed`, `sql_not_parsed`,
  `sql_function_not_allowed`, `sql_setting_not_allowed`,
  `sql_statement_forbidden`. Order of answers and transaction state are those
  of any failed statement. Over `maxRows` the statement is cancelled in the
  database and ends with `54000`, `sql_rows_exceeded`. `FATAL` ends the
  connection: `sql_connection_volume_exceeded`, `sql_protocol_refused`,
  `sql_policy_changed` (the rule changed), `sql_no_rule` (no rule, an
  expired policy, or no lease for a critical service).
- **Events.** `sql.open`, `sql.close` (rows, bytes), `sql.refused`,
  `sql.ended`, with the database user, the reason, the needed groups and a
  fingerprint of the statement without values; never its text.

Authentication passes through unchanged between client and database, and the
database role remains the last word on tables and rows.

## 15. Keys in an HSM

`stit-hsm` ([`hsm/`](../hsm/), configuration
[`deploy/config/hsm.yaml`](../deploy/config/hsm.yaml)) signs with Ed25519
keys inside a PKCS#11 device. It serves HTTP on a Unix socket:

| Request | Answer |
|---|---|
| `GET /v1/keys/{name}` | `{"publicKey": <base64url>}` |
| `POST /v1/keys/{name}/sign` with `{"message": <base64url>}` | `{"signature": <base64url>}`, pure Ed25519 over the message |

- The caller is the user id the kernel reports for the connection. Each key
  names the user ids it serves; for anyone else it answers `403` as for a key
  that does not exist.
- A key whose private half is not sensitive, or is extractable, is refused.
  Every signature is verified before it leaves `stit-hsm`, and again by the
  service that asked, against the public key it read at start.
- A lost session (device restart, login timeout) is reopened once.
- A service names its keys under `hsm` (`keys.hsm` in the control plane). A
  purpose may be in the HSM, in Vault or in a file, never in two.
- `stit keys public` prints the public half of a key wherever it is kept, and
  `stit keys trust` writes the trust file from public halves, so that nobody
  has to hold all private keys to make it.
