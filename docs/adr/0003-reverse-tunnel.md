# ADR 0003: Reverse tunnel instead of inbound ports or a VPN

Status: accepted. Implemented in [`internal/relay`](../../internal/relay),
[`internal/tunnel`](../../internal/tunnel),
[`agent/crates/stit-connector`](../../agent/crates/stit-connector).
Wire format: [contracts.md §6](../contracts.md#6-identities-and-transport).

## Context

A private TCP service (database, SSH, internal API) has to be reachable by
authorised people without the site accepting connections from the Internet.
Scanning from outside must find nothing. Access must be to one service, not to
a network.

## Decision

The connector at the private site dials out to every configured relay over TLS
1.3 with its own certificate (ALPN `stit-tunnel/1`). After the handshake the
roles invert: the connector is the HTTP/2 server on that connection and the
relay is the client. Each flow is one `CONNECT` stream.

The client dials a relay over TLS 1.3 and sends an HTTP/2 `CONNECT` that
names a **service**, with a grant and a proof of possession. Flows of one key
share a connection, one stream each. HTTP/1.1, with a connection for each flow,
stays for clients that offer nothing else. The client never sends an address.

The relay holds no policy and no destination addresses. It checks the grant
and the proof without consuming them, picks a connector of the same tenant,
environment and site, and copies bytes. The connector makes the binding
decision and is the only component that knows where the service is: the
address comes from its signed bundle.

The connector keeps one connection per relay. The client library
(`tunnel.Pool`) tries the zones in order and moves on only when the refusal
describes the state of one relay or one connector, never when it is a decision.

## Consequences

- The private site has no listening port for STIT. A firewall that allows
  outbound TCP to the relays is enough.
- A relay that is taken over can drop, delay and read the bytes that pass
  through it. It cannot open a flow, because that needs a grant bound to a key
  it never sees, and it cannot choose a destination. Protocols that carry
  secrets should keep their own TLS or SSH end to end to the service.
- Losing a relay zone ends the flows through it. New flows go through another
  zone (`TestT15ZoneOutageAccess`, `TestOnlyStatesOfAZoneAreRetried`). The
  connector never replays application bytes; reconnecting is the client's
  business.
- Flow control is inherited from HTTP/2 on the relay–connector leg. A slow
  flow does not block the others on the same connection.
- Only TCP is carried. There is no UDP path.
- The connector consumes a grant use before it dials the destination. A
  destination that is down costs one use.
- TLS is mutual on the client leg too, but the client's certificate is
  self-signed: it shows the key of the grant, which the relay compares with
  `cnf.jkt`. Who the client is follows from the grant.
- The client leg does not use Go's HTTP/2 server. Its handler ends both
  directions of a stream at once, so a service that finishes first would cut off
  what the user is still sending. `internal/h2connect` holds the stream states
  and the flow control for CONNECT, on the frames and the header compression of
  `golang.org/x/net/http2`. It is code of our own that reads what an
  unauthenticated peer sends, and has to be treated as such.
- Flows that share a connection share its fate: a connection that takes no data
  for 30 seconds is ended with all of them.

## Alternatives rejected

- **Inbound port at the site (port forwarding, public load balancer).** The
  service or a proxy in front of it becomes reachable and scannable by
  everyone, and the site's firewall becomes part of the access policy.
- **Network-level VPN (IPsec, WireGuard).** Gives a device a route into a
  network. Reaching one service and not its neighbours then depends on
  firewall rules inside the VPN, and the decision is about packets, not about
  a named service and a verified person.
- **Relay that knows the destinations.** Would make the relay a place where
  policy and topology can be changed, and its compromise a way to reach
  arbitrary internal addresses.
- **QUIC between connector and relay.** Outbound UDP is blocked in more
  networks than outbound TCP 443, and HTTP/2 over TLS met the multiplexing
  need.
