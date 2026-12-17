# ADR 0011: The egress proxy resolves names itself

Status: accepted as a library. Implemented in [`internal/egress`](../../internal/egress),
[`internal/netguard`](../../internal/netguard); decision in
[`internal/decision`](../../internal/decision) (`AuthorizeEgress`).
Contract: [contracts.md §12](../contracts.md#12-egress-proxy).
No binary in `cmd/` serves the proxy at the time of writing.

## Context

An application that fetches a URL on behalf of a user can be made to fetch an
internal address: the cloud metadata service, a database on loopback, an
administrative interface. The specification (§6.1, test T08) requires that
this fails whatever form the address takes: an IP literal, a name that
resolves to an internal address, a redirect, a name that resolves differently
the second time, an IPv6 or encoded form of the same address.

If the application resolves the name and the control point checks the name,
or the control point resolves once to check and the connection resolves again,
there is a gap between what was checked and what is connected to.

## Decision

Outgoing connections of a workload go through a proxy, and the proxy is the
only party that resolves.

1. The workload is identified by something it cannot choose (its client
   certificate or the listener). The starting state is refusal.
2. The policy is asked first whether a rule could match the name and port.
   Only then is the name resolved. The proxy does not answer resolver
   questions for names no rule mentions.
3. Every address in the answer is classified. If any one is loopback,
   link-local, metadata, multicast, unspecified, reserved, private or CGNAT,
   the request is refused, also when other addresses are public.
4. The connection is made to exactly the address that was checked, never to
   the name again.
5. A literal IP goes through the same classification.
6. An internal destination is reachable only as a registered `Service`, by its
   name; its address comes from the registry, not from DNS.
7. Redirects are not followed. The workload receives the 3xx and asks again;
   the new destination is checked like any other.
8. When a rule restricts methods or paths, `CONNECT` is refused
   (`method_control_required`). The workload sends the request in plain form
   and the proxy originates TLS, so it sees the method and the path it
   decides on.

## Consequences

- Resolve-then-connect races (DNS rebinding) have no window: there is one
  resolution and the connection uses its result
  (`TestTheFinalAddressDecides`).
- A name with one public and one internal address is refused. Some
  legitimately multi-homed names will be refused too; they have to be
  registered as services.
- The first checked address is used. There is no fallback to a second address
  when the first does not answer.
- With method or path control the proxy terminates the workload's request and
  opens its own TLS session to the destination. The workload does not see the
  destination's certificate and cannot pin it; the proxy verifies it against
  the name.
- The control works only if the workload has no other way out. That depends
  on the sandbox profile and on network rules of the host or cluster. The tree
  generates such rules as text and does not apply them.
- The proxy is a library with tests. Until a binary serves it and a deployment
  routes workloads through it, the guarantees above are properties of the
  handler, not of an installation.

Tests: `TestTheStartingStateIsRefusal`,
`TestAllowedRequestLeavesEncryptedAndChecked`, `TestTheFinalAddressDecides`,
`TestRegisteredServiceIsReachedByNameOnly` in
[`internal/egress/egress_test.go`](../../internal/egress/egress_test.go);
`TestClassify` in [`internal/netguard`](../../internal/netguard); `TestEgress`
in [`internal/decision/engine_test.go`](../../internal/decision/engine_test.go).

## Alternatives rejected

- **Allow-list of names enforced by a DNS filter.** Says nothing about the
  address the application finally connects to, and nothing about IP literals.
- **Allow-list of IP ranges in a firewall only.** Public services change
  addresses and share them with other customers of the same provider. A
  firewall also cannot restrict method and path.
- **Check in the application (a "safe fetch" library).** The application is
  the component assumed to be taken over.
- **Resolve in the proxy for the check, then let the HTTP client connect by
  name.** Two resolutions; the second may differ from the first.
- **Follow redirects inside the proxy with a check at each hop.** Possible,
  but it moves request semantics (method changes, body replay, credential
  headers across origins) into the proxy. Returning the redirect keeps one
  request equal to one decision.
- **Transparent interception without proxy configuration.** Method and path
  control would need TLS interception with a private CA trusted by every
  workload.
