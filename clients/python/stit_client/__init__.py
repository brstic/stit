"""Thin STIT client for applications written in Python.

An application that wants to perform an operation through a STIT operation
broker does three things:

1. It holds an Ed25519 key of its own (``Key``). Grants are bound to the
   key's thumbprint; a stolen grant is useless without the key.
2. It asks the control plane for a grant (``Control.authorize``), over mutual
   TLS with its workload certificate, passing the end user's token and the
   object of the operation.
3. It calls the broker (``Broker.call``) with the grant and a fresh proof of
   possession (``Key.prove``).

Nothing here decides anything: the control plane and the broker do. The
library only speaks the wire contract (docs/contracts.md §3 and the broker
section), and its proofs are byte-identical to the Go implementation's
(checked against testdata/vectors/grant.json).

Dependencies: ``cryptography`` for Ed25519; HTTP uses the standard library.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

__all__ = ["Key", "Control", "Broker", "Grant", "StitError", "b64", "grant_hash"]

PROOF_TYPE = "stit-pop+jwt"


def b64(data: bytes) -> str:
    """base64url without padding, as JOSE uses it."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _compact(obj: Any) -> bytes:
    # The same bytes Go's encoding/json produces for these small objects:
    # no spaces, keys in the order given.
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def grant_hash(grant: str) -> str:
    """The ``ath`` claim: base64url(SHA-256(grant))."""
    return b64(hashlib.sha256(grant.encode("ascii")).digest())


class Key:
    """An Ed25519 key that grants are bound to."""

    def __init__(self, private: Ed25519PrivateKey):
        self._private = private
        self._public = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )

    @classmethod
    def generate(cls) -> "Key":
        return cls(Ed25519PrivateKey.generate())

    @classmethod
    def from_seed(cls, seed: bytes) -> "Key":
        if len(seed) != 32:
            raise ValueError("an Ed25519 seed is 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    def jwk(self) -> dict:
        return {"kty": "OKP", "crv": "Ed25519", "x": b64(self._public)}

    def thumbprint(self) -> str:
        """RFC 7638 thumbprint (the grant's ``cnf.jkt``)."""
        canonical = _compact({"crv": "Ed25519", "kty": "OKP", "x": b64(self._public)})
        return b64(hashlib.sha256(canonical).digest())

    def prove(self, grant: str, audience: str, now: Optional[int] = None, jti: Optional[str] = None) -> str:
        """A proof of possession for one use of ``grant`` at ``audience``."""
        header = {"alg": "EdDSA", "typ": PROOF_TYPE, "jwk": self.jwk()}
        claims = {
            "ath": grant_hash(grant),
            "aud": audience,
            "iat": int(time.time()) if now is None else int(now),
            "jti": jti or os.urandom(16).hex(),
        }
        signing_input = b64(_compact(header)) + "." + b64(_compact(claims))
        signature = self._private.sign(signing_input.encode("ascii"))
        return signing_input + "." + b64(signature)


class StitError(Exception):
    """A refusal: the HTTP status and STIT's reason code."""

    def __init__(self, status: int, code: str, message: str = ""):
        super().__init__(f"{status} {code}: {message}".strip(": "))
        self.status = status
        self.code = code
        self.message = message


@dataclass
class Grant:
    grant: str
    audience: str
    raw: dict


def _tls(cert: Optional[str], key: Optional[str], ca: Optional[str]) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def _post(url: str, body: dict, headers: dict, ctx: ssl.SSLContext, timeout: float) -> dict:
    req = urllib.request.Request(url, data=_compact(body), method="POST", headers={"Content-Type": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            err = json.loads(raw).get("error", {})
        except ValueError:
            err = {}
        raise StitError(e.code, err.get("code", "unknown"), err.get("message", "")) from None


class Control:
    """The control plane's instance API, reached with the workload's
    certificate (mutual TLS)."""

    def __init__(self, url: str, cert: str, key: str, ca: Optional[str] = None, timeout: float = 10.0):
        self.url = url.rstrip("/")
        self.ctx = _tls(cert, key, ca)
        self.timeout = timeout

    def authorize(
        self,
        operation: str,
        resource_type: str,
        resource_id: str,
        key: Key,
        subject_token: Optional[str] = None,
        intent: Optional[str] = None,
        amount: Optional[int] = None,
        params: Optional[dict] = None,
    ) -> Grant:
        """Asks for a grant for one operation on one object, bound to ``key``."""
        body: dict = {"resource": {"type": resource_type, "id": resource_id}, "jwk": key.jwk()}
        if subject_token:
            body["subjectToken"] = subject_token
        if intent:
            body["intent"] = intent
        if amount:
            body["amount"] = amount
        if params is not None:
            body["params"] = params
        out = _post(f"{self.url}/v1/operations/{operation}/authorize", body, {}, self.ctx, self.timeout)
        return Grant(grant=out["grant"], audience=out["audience"], raw=out)


class Broker:
    """An operation broker, reached with the workload's certificate."""

    def __init__(self, url: str, cert: str, key: str, ca: Optional[str] = None, timeout: float = 30.0):
        self.url = url.rstrip("/")
        self.ctx = _tls(cert, key, ca)
        self.timeout = timeout

    def call(
        self,
        operation: str,
        grant: Grant,
        key: Key,
        resource_type: str,
        resource_id: str,
        params: Optional[dict] = None,
        amount: Optional[int] = None,
        approval: Optional[str] = None,
    ) -> Any:
        """Performs the operation. Returns its result; raises ``StitError``
        on a refusal.

        A status of 202 with the code ``deferred`` is not a refusal: the
        operation was accepted and waits for its budget. Ask again with the
        same intent and a new grant to learn the outcome."""
        body: dict = {"resource": {"type": resource_type, "id": resource_id}}
        if params is not None:
            body["params"] = params
        if amount:
            body["amount"] = amount
        if approval:
            body["approval"] = approval
        headers = {"Stit-Grant": grant.grant, "Stit-Proof": key.prove(grant.grant, grant.audience)}
        out = _post(f"{self.url}/v1/operations/{operation}", body, headers, self.ctx, self.timeout)
        if out.get("deferred"):
            raise StitError(202, "deferred", f"until {out['deferred'].get('until')}")
        return out.get("result")
