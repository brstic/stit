/**
 * Thin STIT client for applications written in TypeScript / Node.js.
 *
 * An application that performs an operation through a STIT operation broker:
 *   1. holds an Ed25519 key of its own (Key); grants are bound to its thumbprint,
 *   2. asks the control plane for a grant (Control.authorize) over mutual TLS
 *      with its workload certificate, passing the end user's token,
 *   3. calls the broker (Broker.call) with the grant and a fresh proof of
 *      possession (Key.prove).
 *
 * The library only speaks the wire contract (docs/contracts.md); its proofs
 * are byte-identical to the Go implementation's (testdata/vectors/grant.json).
 * No dependencies beyond Node's standard library.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { request } from "node:https";
import { request as plainRequest } from "node:http";

export const PROOF_TYPE = "stit-pop+jwt";

/** base64url without padding, as JOSE uses it. */
export function b64(data: Uint8Array | string): string {
  return Buffer.from(data).toString("base64url");
}

function compact(obj: unknown): string {
  // The same bytes Go's encoding/json produces for these small objects.
  return JSON.stringify(obj);
}

/** The `ath` claim: base64url(SHA-256(grant)). */
export function grantHash(grant: string): string {
  return b64(createHash("sha256").update(grant, "ascii").digest());
}

// PKCS#8 prefix of an Ed25519 private key; the 32-byte seed follows.
const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");

export interface JWK {
  kty: "OKP";
  crv: "Ed25519";
  x: string;
}

/** An Ed25519 key that grants are bound to. */
export class Key {
  private readonly privateKey: KeyObject;
  readonly publicKey: Buffer;

  private constructor(privateKey: KeyObject, publicKey: Buffer) {
    this.privateKey = privateKey;
    this.publicKey = publicKey;
  }

  static generate(): Key {
    const { privateKey } = generateKeyPairSync("ed25519");
    return Key.fromKeyObject(privateKey);
  }

  static fromSeed(seed: Uint8Array): Key {
    if (seed.length !== 32) throw new Error("an Ed25519 seed is 32 bytes");
    const priv = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, Buffer.from(seed)]), format: "der", type: "pkcs8" });
    return Key.fromKeyObject(priv);
  }

  private static fromKeyObject(priv: KeyObject): Key {
    const jwk = createPublicKey(priv).export({ format: "jwk" }) as { x: string };
    return new Key(priv, Buffer.from(jwk.x, "base64url"));
  }

  jwk(): JWK {
    return { kty: "OKP", crv: "Ed25519", x: b64(this.publicKey) };
  }

  /** RFC 7638 thumbprint (the grant's `cnf.jkt`). */
  thumbprint(): string {
    const canonical = compact({ crv: "Ed25519", kty: "OKP", x: b64(this.publicKey) });
    return b64(createHash("sha256").update(canonical).digest());
  }

  /** A proof of possession for one use of `grant` at `audience`. */
  prove(grant: string, audience: string, now?: number, jti?: string): string {
    const header = { alg: "EdDSA", typ: PROOF_TYPE, jwk: this.jwk() };
    const claims = {
      ath: grantHash(grant),
      aud: audience,
      iat: now ?? Math.floor(Date.now() / 1000),
      jti: jti ?? randomBytes(16).toString("hex"),
    };
    const input = `${b64(compact(header))}.${b64(compact(claims))}`;
    return `${input}.${b64(sign(null, Buffer.from(input, "ascii"), this.privateKey))}`;
  }
}

/** A refusal: the HTTP status and STIT's reason code. */
export class StitError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message = "") {
    super(`${status} ${code}${message ? ": " + message : ""}`);
    this.status = status;
    this.code = code;
  }
}

export interface Grant {
  grant: string;
  audience: string;
  raw: Record<string, unknown>;
}

/** Workload identity for mutual TLS. */
export interface TLS {
  cert?: string | Buffer;
  key?: string | Buffer;
  ca?: string | Buffer;
}

function post(url: string, body: unknown, headers: Record<string, string>, tls: TLS, timeoutMs: number): Promise<any> {
  const raw = Buffer.from(compact(body));
  const u = new URL(url);
  const send = u.protocol === "http:" ? plainRequest : request;
  return new Promise((resolve, reject) => {
    const req = send(
      u,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "Content-Length": raw.length, ...headers },
        cert: tls.cert,
        key: tls.key,
        ca: tls.ca,
        minVersion: "TLSv1.2",
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: any = {};
          try {
            parsed = text ? JSON.parse(text) : {};
          } catch {
            parsed = {};
          }
          const status = res.statusCode ?? 0;
          if (status >= 200 && status < 300) resolve(parsed);
          else reject(new StitError(status, parsed?.error?.code ?? "unknown", parsed?.error?.message ?? ""));
        });
      },
    );
    req.on("timeout", () => req.destroy(new Error("timeout")));
    req.on("error", reject);
    req.end(raw);
  });
}

export interface AuthorizeRequest {
  operation: string;
  resourceType: string;
  resourceId: string;
  key: Key;
  subjectToken?: string;
  intent?: string;
  amount?: number;
  params?: Record<string, unknown>;
}

/** The control plane's instance API, reached with the workload certificate. */
export class Control {
  readonly url: string;
  readonly tls: TLS;
  readonly timeoutMs: number;

  constructor(url: string, tls: TLS = {}, timeoutMs = 10_000) {
    this.url = url;
    this.tls = tls;
    this.timeoutMs = timeoutMs;
  }

  async authorize(r: AuthorizeRequest): Promise<Grant> {
    const body: Record<string, unknown> = { resource: { type: r.resourceType, id: r.resourceId }, jwk: r.key.jwk() };
    if (r.subjectToken) body.subjectToken = r.subjectToken;
    if (r.intent) body.intent = r.intent;
    if (r.amount) body.amount = r.amount;
    if (r.params !== undefined) body.params = r.params;
    const out = await post(`${this.url.replace(/\/$/, "")}/v1/operations/${r.operation}/authorize`, body, {}, this.tls, this.timeoutMs);
    return { grant: out.grant, audience: out.audience, raw: out };
  }
}

export interface CallRequest {
  operation: string;
  grant: Grant;
  key: Key;
  resourceType: string;
  resourceId: string;
  params?: Record<string, unknown>;
  amount?: number;
  approval?: string;
}

/** An operation broker, reached with the workload certificate. */
export class Broker {
  readonly url: string;
  readonly tls: TLS;
  readonly timeoutMs: number;

  constructor(url: string, tls: TLS = {}, timeoutMs = 30_000) {
    this.url = url;
    this.tls = tls;
    this.timeoutMs = timeoutMs;
  }

  /**
   * Performs the operation; rejects with StitError on a refusal. A status of
   * 202 with the code "deferred" is not a refusal: the operation was accepted
   * and waits for its budget. Ask again with the same intent and a new grant.
   */
  async call(r: CallRequest): Promise<unknown> {
    const body: Record<string, unknown> = { resource: { type: r.resourceType, id: r.resourceId } };
    if (r.params !== undefined) body.params = r.params;
    if (r.amount) body.amount = r.amount;
    if (r.approval) body.approval = r.approval;
    const headers = { "Stit-Grant": r.grant.grant, "Stit-Proof": r.key.prove(r.grant.grant, r.grant.audience) };
    const out = await post(`${this.url.replace(/\/$/, "")}/v1/operations/${r.operation}`, body, headers, this.tls, this.timeoutMs);
    if (out?.deferred) throw new StitError(202, "deferred", `until ${out.deferred.until}`);
    return out?.result;
  }
}
