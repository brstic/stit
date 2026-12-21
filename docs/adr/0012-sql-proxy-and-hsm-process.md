# ADR 0012: The SQL proxy and the HSM process are programs of their own

Status: accepted. Implemented in [`sqlproxy`](../../sqlproxy) and
[`hsm`](../../hsm).

## Context

Two controls need code STIT does not want inside its core programs. Deciding
what a SQL statement does needs PostgreSQL's grammar. Using a PKCS#11 device
needs the vendor's native library and a PIN that opens every key on the token.

## Decision

1. Statements are read by PostgreSQL's own parser (libpg_query as
   WebAssembly, so without cgo) and classified over the whole tree. What is
   not known counts as the most privileged group; what does not parse is
   refused. The database repeats what it can: read only and the timeout.
2. A refused statement is replaced by one that fails in the server with a
   text only that session can recognise, and the answer is rewritten. The
   order of answers and the transaction state are then the server's own, in
   the simple and the extended protocol and in pipelines.
3. The device's library and PIN live in one process per host. Services ask it
   over a Unix socket and are identified by the kernel. Their binaries stay
   static and without cgo.
4. Both are separate Go modules, as the Envoy adapter and the Terraform
   provider are, so that their dependencies stay out of the main module.

## Alternatives

- *Matching keywords or regular expressions.* Fails on comments, quoting,
  `WITH ... DELETE` and every construct nobody thought of.
- *Answering refusals from the proxy.* The proxy would have to model the
  server's transaction state and the order of pipelined answers.
- *Loading the PKCS#11 library in the control plane.* A fault or a hole in
  vendor code would be one in the control plane, and the control plane would
  hold the PIN that also opens the cosigner's key.

## Consequences

- Syntax newer than the parser's PostgreSQL version is refused until the
  library is updated.
- The SQL rule applies per service: the tunnel does not tell the proxy whose
  session it carries.
- A service that is taken over can still ask for signatures by its own keys.
