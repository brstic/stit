# Thin clients

For applications that perform operations through a STIT operation broker
(and for anything else that presents a grant with a proof of possession).
Each library does three things: holds the application's Ed25519 key, asks
the control plane for a grant over mutual TLS, and calls the broker with
the grant and a fresh proof. Decisions stay with STIT.

| Language | Where | Dependencies | Test |
|---|---|---|---|
| Go | [`internal/grant`](../internal/grant), [`internal/tunnel`](../internal/tunnel) | — | the Go suites |
| Python ≥ 3.9 | [`python/stit_client`](python/stit_client) | `cryptography` | `cd clients/python && python3 -m unittest discover -s tests` |
| TypeScript / Node ≥ 22.6 | [`typescript/src`](typescript/src) | none | `node --experimental-strip-types --test clients/typescript/test/*.test.ts` |
| PHP ≥ 8.1 | [`php/src/Stit.php`](php/src/Stit.php) | ext-sodium, ext-curl | `php clients/php/tests/run.php` |
| Java ≥ 17 | [`java/src/main/java/stit/Stit.java`](java/src/main/java/stit/Stit.java) | none (JDK Ed25519) | `javac … && java stit.StitTest` (see CI) |
| .NET ≥ 8 | [`dotnet/Stit.Client`](dotnet/Stit.Client) | BouncyCastle.Cryptography | `dotnet run --project clients/dotnet/Stit.Client.Tests` |

Every library's proof for the golden vector in
[`testdata/vectors/grant.json`](../testdata/vectors/grant.json) is
byte-identical to the Go implementation's, so a verifier cannot tell them
apart.

An operation whose rule has `deferSeconds` can be accepted without being done
yet. `call` then raises the library's error with status `202` and code
`deferred`; ask again with the same intent and a new grant to learn the outcome.

```python
from stit_client import Key, Control, Broker

key = Key.generate()                     # keep it for the life of the process
control = Control("https://control:9443", cert="app.crt", key="app.key", ca="ca.crt")
broker = Broker("https://orders-broker:8443", cert="app.crt", key="app.key", ca="ca.crt")

g = control.authorize("order.refund", "order", "o-1001", key,
                      subject_token=user_token, intent="refund-o-1001", amount=800000)
result = broker.call("order.refund", g, key, "order", "o-1001", amount=800000)
```

```ts
import { Key, Control, Broker } from "@stit/client";

const key = Key.generate();
const tls = { cert: readFileSync("app.crt"), key: readFileSync("app.key"), ca: readFileSync("ca.crt") };
const g = await new Control("https://control:9443", tls).authorize({
  operation: "order.refund", resourceType: "order", resourceId: "o-1001",
  key, subjectToken: userToken, intent: "refund-o-1001", amount: 800000,
});
const result = await new Broker("https://orders-broker:8443", tls).call({
  operation: "order.refund", grant: g, key, resourceType: "order", resourceId: "o-1001", amount: 800000,
});
```

