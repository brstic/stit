import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { Broker, Control, Key, StitError, grantHash } from "../src/index.ts";

const here = dirname(fileURLToPath(import.meta.url));
const vector = JSON.parse(readFileSync(join(here, "../../../testdata/vectors/grant.json"), "utf8"));

test("proofs are byte-identical to the Go implementation", () => {
  const key = Key.fromSeed(Buffer.from(vector.clientSeedHex, "hex"));
  assert.equal(key.thumbprint(), vector.clientThumbprint);
  const claims = JSON.parse(Buffer.from(vector.proof.split(".")[1], "base64url").toString());
  assert.equal(key.prove(vector.grant, vector.audience, claims.iat, claims.jti), vector.proof);
});

test("a proof is bound to one grant", () => {
  const key = Key.generate();
  assert.notEqual(key.prove("grant-a", "x", 1, "j").split(".")[1], key.prove("grant-b", "x", 1, "j").split(".")[1]);
  assert.throws(() => Key.fromSeed(Buffer.alloc(3)));
});

test("authorize and call speak the wire format", async () => {
  const seen: { path: string; headers: Record<string, any>; body: any }[] = [];
  let reply: [number, unknown] = [201, {}];
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({ path: req.url ?? "", headers: req.headers, body: JSON.parse(Buffer.concat(chunks).toString()) });
      res.writeHead(reply[0], { "Content-Type": "application/json" });
      res.end(JSON.stringify(reply[1]));
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(srv.address() as any).port}`;
  try {
    const key = Key.generate();
    reply = [201, { grant: "g.r.ant", audience: "orders-broker" }];
    const g = await new Control(url).authorize({ operation: "order.refund", resourceType: "order", resourceId: "o-1001", key, subjectToken: "tok", intent: "refund-o-1001", amount: 800000 });
    assert.equal(seen[0].path, "/v1/operations/order.refund/authorize");
    assert.deepEqual(seen[0].body.resource, { type: "order", id: "o-1001" });
    assert.deepEqual(seen[0].body.jwk, key.jwk());
    assert.equal(seen[0].body.intent, "refund-o-1001");
    assert.equal(g.grant, "g.r.ant");

    reply = [200, { operation: "order.refund", result: { status: "refunded" } }];
    const result = await new Broker(url).call({ operation: "order.refund", grant: g, key, resourceType: "order", resourceId: "o-1001", amount: 800000 });
    assert.deepEqual(result, { status: "refunded" });
    assert.equal(seen[1].headers["stit-grant"], "g.r.ant");
    const proof = JSON.parse(Buffer.from(String(seen[1].headers["stit-proof"]).split(".")[1], "base64url").toString());
    assert.equal(proof.aud, "orders-broker");
    assert.equal(proof.ath, grantHash("g.r.ant"));

    reply = [403, { error: { code: "business_condition_not_met", status: 403 } }];
    await assert.rejects(
      new Broker(url).call({ operation: "order.refund", grant: g, key, resourceType: "order", resourceId: "o-1" }),
      (e: unknown) => e instanceof StitError && e.status === 403 && e.code === "business_condition_not_met",
    );

    reply = [202, { operation: "order.refund", result: null, deferred: { until: 1787500000 } }];
    await assert.rejects(
      new Broker(url).call({ operation: "order.refund", grant: g, key, resourceType: "order", resourceId: "o-1" }),
      (e: unknown) => e instanceof StitError && e.status === 202 && e.code === "deferred" && e.message.endsWith("until 1787500000"),
    );
  } finally {
    srv.close();
  }
});
