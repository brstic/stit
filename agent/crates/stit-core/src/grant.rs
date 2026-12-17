//! Grants and proof of possession (contracts §3).
//!
//! A grant alone is useless: it is bound (`cnf.jkt`) to a key held by the
//! client and every use must be accompanied by a fresh proof signed with that
//! key. Each enforcement point verifies independently against its own trust
//! store; nothing here trusts that an upstream component already did.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::clock::SharedClock;
use crate::jose::{self, Header, Jwk, PrivateKey, PublicKey};
use crate::revocation;
use crate::strictjson;

pub const TYP_GRANT: &str = "stit-grant+jwt";
pub const TYP_PROOF: &str = "stit-pop+jwt";

/// Tolerated clock difference between issuer and verifier, seconds.
pub const DEFAULT_SKEW: i64 = 5;
/// How old a proof of possession may be, seconds.
pub const DEFAULT_PROOF_MAX_AGE: i64 = 30;
/// The longest lifetime any grant may have, seconds.
pub const MAX_TTL: i64 = 12 * 60 * 60;

/// Stable machine readable denial codes. A peer only ever learns the code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    Malformed,
    UnknownIssuer,
    BadSignature,
    Expired,
    NotYetValid,
    LifetimeExceeded,
    WrongAudience,
    ScopeMismatch,
    Revoked,
    ProofMissing,
    ProofInvalid,
    ProofStale,
    ProofKeyMismatch,
    Replayed,
    UsesExhausted,
    ReplayStoreUnavailable,
}

impl Reason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::Malformed => "grant_malformed",
            Reason::UnknownIssuer => "grant_unknown_issuer",
            Reason::BadSignature => "grant_bad_signature",
            Reason::Expired => "grant_expired",
            Reason::NotYetValid => "grant_not_yet_valid",
            Reason::LifetimeExceeded => "grant_lifetime_exceeded",
            Reason::WrongAudience => "grant_wrong_audience",
            Reason::ScopeMismatch => "grant_scope_mismatch",
            Reason::Revoked => "grant_revoked",
            Reason::ProofMissing => "proof_missing",
            Reason::ProofInvalid => "proof_invalid",
            Reason::ProofStale => "proof_stale",
            Reason::ProofKeyMismatch => "proof_key_mismatch",
            Reason::Replayed => "grant_replayed",
            Reason::UsesExhausted => "grant_uses_exhausted",
            Reason::ReplayStoreUnavailable => "replay_store_unavailable",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A denial. `detail` is for local logs only and never contains token
/// material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub reason: Reason,
    pub detail: &'static str,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            f.write_str(self.reason.as_str())
        } else {
            write!(f, "{}: {}", self.reason.as_str(), self.detail)
        }
    }
}

impl std::error::Error for Error {}

fn deny<T>(reason: Reason, detail: &'static str) -> Result<T, Error> {
    Err(Error { reason, detail })
}

/// Binds the grant to a client key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirm {
    #[serde(default)]
    pub jkt: String,
}

/// Result limits carried inside the grant.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    #[serde(rename = "maxRows", default, skip_serializing_if = "is_zero")]
    pub max_rows: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(rename = "maxBytes", default, skip_serializing_if = "is_zero")]
    pub max_bytes: i64,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// The full content of a grant. Unknown claims are tolerated (the signer is
/// trusted), duplicates are not. Absent claims decode to their zero value and
/// are rejected at the step of §3.3 that needs them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claims {
    #[serde(rename = "iss", default)]
    pub issuer: String,
    #[serde(rename = "aud", default)]
    pub audience: String,
    #[serde(rename = "ten", default)]
    pub tenant: String,
    #[serde(rename = "env", default)]
    pub environment: String,
    #[serde(rename = "sub", default)]
    pub subject: String,
    #[serde(rename = "svc", default)]
    pub service: String,
    #[serde(rename = "op", default)]
    pub operation: String,
    #[serde(rename = "res", default, skip_serializing_if = "String::is_empty")]
    pub resource: String,
    #[serde(rename = "phash", default, skip_serializing_if = "String::is_empty")]
    pub params_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub intent: String,
    #[serde(rename = "iat", default)]
    pub issued_at: i64,
    #[serde(rename = "exp", default)]
    pub expires: i64,
    #[serde(rename = "jti", default)]
    pub id: String,
    #[serde(rename = "rev", default)]
    pub policy_revision: i64,
    #[serde(rename = "cnf", default)]
    pub confirm: Confirm,
    #[serde(rename = "uses", default)]
    pub max_uses: i64,
    #[serde(rename = "sid", default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(rename = "par", default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub critical: bool,
    #[serde(rename = "lim", default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    /// The rule the issuer matched. A pointer, not an authority: the
    /// enforcement point looks it up in its own policy.
    #[serde(rename = "pol", default, skip_serializing_if = "String::is_empty")]
    pub policy: String,
}

/// The proof of possession payload. Strict: no other claims.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofClaims {
    /// `b64url(SHA-256(grant))`; ties the proof to one grant.
    #[serde(rename = "ath", default)]
    pub grant_hash: String,
    #[serde(rename = "aud", default)]
    pub audience: String,
    #[serde(rename = "iat", default)]
    pub issued_at: i64,
    #[serde(rename = "jti", default)]
    pub id: String,
}

/// An issuer key pinned in the verifier's own configuration.
#[derive(Debug, Clone)]
pub struct TrustedKey {
    pub issuer: String,
    pub key: PublicKey,
}

/// The replay store could not answer. Verification then denies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayUnavailable;

/// Atomically consumes uses. Implementations must be consistent across every
/// instance that can accept the same grant.
pub trait ReplayStore: Send + Sync {
    /// Records one use of `key`. Returns `Ok(true)` when the use was counted
    /// and `Ok(false)` when `max_uses` had already been reached. Entries may
    /// be forgotten after `expires_unix`.
    fn consume(
        &self,
        key: &str,
        max_uses: i64,
        expires_unix: i64,
    ) -> Result<bool, ReplayUnavailable>;
}

#[derive(Debug)]
struct ReplayEntry {
    uses: i64,
    expires: i64,
}

#[derive(Debug, Default)]
struct ReplayInner {
    entries: HashMap<String, ReplayEntry>,
    last_gc: i64,
}

/// An in-process [`ReplayStore`]. Correct for a single enforcement point (one
/// connector process); state is lost on restart.
pub struct MemoryReplay {
    clock: SharedClock,
    inner: Mutex<ReplayInner>,
}

impl MemoryReplay {
    pub fn new(clock: SharedClock) -> Self {
        Self {
            clock,
            inner: Mutex::new(ReplayInner::default()),
        }
    }

    /// Number of live entries (diagnostics and tests).
    pub fn len(&self) -> usize {
        self.inner.lock().map(|i| i.entries.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ReplayStore for MemoryReplay {
    fn consume(
        &self,
        key: &str,
        max_uses: i64,
        expires_unix: i64,
    ) -> Result<bool, ReplayUnavailable> {
        let now = self.clock.now_unix();
        // A poisoned lock means a panic happened mid-update: deny.
        let mut inner = self.inner.lock().map_err(|_| ReplayUnavailable)?;
        if now - inner.last_gc > 60 {
            inner.entries.retain(|_, e| now <= e.expires);
            inner.last_gc = now;
        }
        let e = inner.entries.entry(key.to_owned()).or_insert(ReplayEntry {
            uses: 0,
            expires: expires_unix,
        });
        if e.uses >= max_uses {
            return Ok(false);
        }
        e.uses += 1;
        Ok(true)
    }
}

/// The properties the enforcement point requires. Empty fields are not
/// checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Expect {
    pub tenant: String,
    /// Not part of the Go reference `Expect`; checked like the other fields
    /// (`grant_scope_mismatch`) when set.
    pub environment: String,
    pub service: String,
    pub operation: String,
    pub resource: String,
    pub params_hash: String,
}

/// A grant that passed [`Verifier::inspect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspected {
    pub claims: Claims,
    /// The `kid` of the issuer key that signed the grant.
    pub key_id: String,
}

impl Inspected {
    /// What to ask the revocation list about this grant.
    pub fn revocation_subject(&self) -> revocation::Subject {
        revocation::Subject {
            grant_id: self.claims.id.clone(),
            session: self.claims.session.clone(),
            parent: self.claims.parent.clone(),
            key_id: self.key_id.clone(),
            tenant: self.claims.tenant.clone(),
            subject: self.claims.subject.clone(),
            issued_at: self.claims.issued_at,
        }
    }
}

/// Validates grants for one audience.
pub struct Verifier {
    pub audience: String,
    /// Pinned issuer keys by `kid`.
    pub trusted: HashMap<String, TrustedKey>,
    pub replay: Option<Arc<dyn ReplayStore>>,
    pub revocations: Option<Arc<revocation::List>>,
    pub clock: SharedClock,
    /// Seconds; `0` means [`DEFAULT_SKEW`].
    pub skew: i64,
    /// Seconds; `0` means [`DEFAULT_PROOF_MAX_AGE`].
    pub proof_max_age: i64,
}

impl Verifier {
    fn skew(&self) -> i64 {
        if self.skew > 0 {
            self.skew
        } else {
            DEFAULT_SKEW
        }
    }

    fn max_age(&self) -> i64 {
        if self.proof_max_age > 0 {
            self.proof_max_age
        } else {
            DEFAULT_PROOF_MAX_AGE
        }
    }

    /// Steps 1–8 of §3.3: signature, lifetime, audience, scope and
    /// revocation. Does not require a proof and consumes nothing.
    pub fn inspect(&self, grant: &str, exp: &Expect) -> Result<Inspected, Error> {
        let tok = match jose::parse(grant, TYP_GRANT) {
            Ok(t) => t,
            Err(_) => return deny(Reason::Malformed, "token"),
        };
        if tok.header.jwk.is_some() {
            return deny(Reason::Malformed, "grant must not carry its own key");
        }
        let kid = tok.header.kid.clone().unwrap_or_default();
        let Some(tk) = self.trusted.get(&kid).filter(|_| !kid.is_empty()) else {
            return deny(Reason::UnknownIssuer, "kid not pinned");
        };
        if tok.verify(&tk.key).is_err() {
            return deny(Reason::BadSignature, "");
        }
        let c: Claims = match strictjson::decode(&tok.payload) {
            Ok(c) => c,
            Err(_) => return deny(Reason::Malformed, "claims"),
        };
        if c.issuer != tk.issuer {
            return deny(Reason::UnknownIssuer, "issuer does not own kid");
        }
        if c.expires <= c.issued_at || c.expires.saturating_sub(c.issued_at) > MAX_TTL {
            return deny(Reason::LifetimeExceeded, "");
        }
        let now = self.clock.now_unix();
        if now >= c.expires {
            return deny(Reason::Expired, "");
        }
        if now.saturating_add(self.skew()) < c.issued_at {
            return deny(Reason::NotYetValid, "");
        }
        if c.audience.is_empty() || c.audience != self.audience {
            return deny(Reason::WrongAudience, "");
        }
        if c.id.is_empty()
            || c.tenant.is_empty()
            || c.subject.is_empty()
            || c.service.is_empty()
            || c.operation.is_empty()
            || c.confirm.jkt.is_empty()
            || c.max_uses < 1
        {
            return deny(Reason::Malformed, "required claim missing");
        }
        let differs = |want: &str, have: &str| !want.is_empty() && want != have;
        if differs(&exp.tenant, &c.tenant)
            || differs(&exp.environment, &c.environment)
            || differs(&exp.service, &c.service)
            || differs(&exp.operation, &c.operation)
            || differs(&exp.resource, &c.resource)
            || differs(&exp.params_hash, &c.params_hash)
        {
            return deny(Reason::ScopeMismatch, "");
        }
        let inspected = Inspected {
            claims: c,
            key_id: kid,
        };
        if let Some(list) = &self.revocations {
            if list.revoked(&inspected.revocation_subject()) {
                return deny(Reason::Revoked, "");
            }
        }
        Ok(inspected)
    }

    /// Step 9 of §3.3: validates a proof of possession against already
    /// inspected claims, without consuming anything.
    pub fn check_proof(&self, grant: &str, proof: &str, c: &Claims) -> Result<ProofClaims, Error> {
        if proof.is_empty() {
            return deny(Reason::ProofMissing, "");
        }
        let tok = match jose::parse(proof, TYP_PROOF) {
            Ok(t) => t,
            Err(_) => return deny(Reason::ProofInvalid, "token"),
        };
        let jwk: &Jwk = match (&tok.header.jwk, &tok.header.kid) {
            (Some(jwk), None) => jwk,
            _ => {
                return deny(
                    Reason::ProofInvalid,
                    "proof must carry exactly its public key",
                )
            }
        };
        let Ok(raw) = jwk.raw_key() else {
            return deny(Reason::ProofInvalid, "key");
        };
        // The binding is checked before the signature (§3.3 step 9).
        if jwk.thumbprint() != c.confirm.jkt {
            return deny(Reason::ProofKeyMismatch, "");
        }
        let Ok(key) = PublicKey::from_bytes(&raw) else {
            return deny(Reason::ProofInvalid, "key");
        };
        if tok.verify(&key).is_err() {
            return deny(Reason::ProofInvalid, "signature");
        }
        let p: ProofClaims = match strictjson::decode(&tok.payload) {
            Ok(p) => p,
            Err(_) => return deny(Reason::ProofInvalid, "claims"),
        };
        if p.grant_hash != jose::hash(grant) {
            return deny(Reason::ProofInvalid, "proof is for another grant");
        }
        if p.audience != self.audience {
            return deny(Reason::WrongAudience, "proof audience");
        }
        if p.id.is_empty() {
            return deny(Reason::ProofInvalid, "jti");
        }
        let now = self.clock.now_unix();
        if now.saturating_sub(p.issued_at) > self.max_age()
            || p.issued_at.saturating_sub(now) > self.skew()
        {
            return deny(Reason::ProofStale, "");
        }
        Ok(p)
    }

    /// Steps 10–11 of §3.3: the proof id is single use for this audience and
    /// the grant has `uses` uses. A missing or failing store denies.
    pub fn consume(&self, c: &Claims, p: &ProofClaims) -> Result<(), Error> {
        let Some(replay) = &self.replay else {
            return deny(Reason::ReplayStoreUnavailable, "no replay store configured");
        };
        let now = self.clock.now_unix();
        let pop_key = format!("pop:{}:{}", self.audience, p.id);
        match replay.consume(&pop_key, 1, now.saturating_add(2 * self.max_age())) {
            Err(ReplayUnavailable) => return deny(Reason::ReplayStoreUnavailable, ""),
            Ok(false) => return deny(Reason::Replayed, ""),
            Ok(true) => {}
        }
        match replay.consume(
            &format!("use:{}", c.id),
            c.max_uses,
            c.expires.saturating_add(60),
        ) {
            Err(ReplayUnavailable) => deny(Reason::ReplayStoreUnavailable, ""),
            Ok(false) => deny(Reason::UsesExhausted, ""),
            Ok(true) => Ok(()),
        }
    }

    /// The complete check for one use. On success exactly one use has been
    /// consumed.
    pub fn verify(&self, grant: &str, proof: &str, exp: &Expect) -> Result<Inspected, Error> {
        let inspected = self.inspect(grant, exp)?;
        let p = self.check_proof(grant, proof, &inspected.claims)?;
        self.consume(&inspected.claims, &p)?;
        Ok(inspected)
    }
}

/// Signs a grant (authorization service side; used by tools and tests).
pub fn issue(claims: &Claims, key_id: &str, key: &PrivateKey) -> Result<String, jose::Error> {
    let payload = serde_json::to_vec(claims).map_err(|_| jose::Error::Malformed)?;
    let header = Header {
        alg: jose::ALG_EDDSA.into(),
        typ: TYP_GRANT.into(),
        kid: Some(key_id.to_owned()),
        jwk: None,
    };
    jose::sign(&header, &payload, key)
}

/// Creates the proof of possession a client attaches to one use of a grant.
pub fn prove(
    grant: &str,
    audience: &str,
    client_key: &PrivateKey,
    now: i64,
    id: &str,
) -> Result<String, jose::Error> {
    let claims = ProofClaims {
        grant_hash: jose::hash(grant),
        audience: audience.to_owned(),
        issued_at: now,
        id: id.to_owned(),
    };
    let payload = serde_json::to_vec(&claims).map_err(|_| jose::Error::Malformed)?;
    let header = Header {
        alg: jose::ALG_EDDSA.into(),
        typ: TYP_PROOF.into(),
        kid: None,
        jwk: Some(Jwk::from_key(&client_key.public())),
    };
    jose::sign(&header, &payload, client_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use serde_json::Value as J;

    const T0: i64 = 1_797_465_600;
    const AUD: &str = "connector:belgrade-dc";

    fn vectors() -> J {
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/vectors/grant.json"
        ))
        .unwrap();
        strictjson::validate(&raw).unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    fn vector_verifier(v: &J, audience: &str, now: i64) -> Verifier {
        let clock: SharedClock = Arc::new(ManualClock::new(now));
        let issuer = &v["issuer"];
        let mut trusted = HashMap::new();
        trusted.insert(
            issuer["kid"].as_str().unwrap().to_owned(),
            TrustedKey {
                issuer: issuer["id"].as_str().unwrap().to_owned(),
                key: PublicKey::from_b64url(issuer["publicKey"].as_str().unwrap()).unwrap(),
            },
        );
        Verifier {
            audience: audience.to_owned(),
            trusted,
            replay: Some(Arc::new(MemoryReplay::new(clock.clone()))),
            revocations: Some(Arc::new(revocation::List::new())),
            clock,
            skew: 0,
            proof_max_age: v["proofMaxAgeSeconds"].as_i64().unwrap(),
        }
    }

    #[test]
    fn golden_positive() {
        let v = vectors();
        let grant = v["grant"].as_str().unwrap();
        let proof = v["proof"].as_str().unwrap();
        let ver = vector_verifier(
            &v,
            v["audience"].as_str().unwrap(),
            v["now"].as_i64().unwrap(),
        );
        let exp = &v["expect"];
        let expect = Expect {
            tenant: exp["tenant"].as_str().unwrap().into(),
            environment: "production".into(),
            service: exp["service"].as_str().unwrap().into(),
            operation: exp["operation"].as_str().unwrap().into(),
            ..Default::default()
        };
        let got = ver.verify(grant, proof, &expect).unwrap();
        let c = &got.claims;
        assert_eq!(c.id, exp["jti"].as_str().unwrap());
        assert_eq!(c.expires, exp["exp"].as_i64().unwrap());
        assert_eq!(c.subject, exp["subject"].as_str().unwrap());
        assert_eq!(c.session, exp["session"].as_str().unwrap());
        assert_eq!(c.max_uses, exp["uses"].as_i64().unwrap());
        assert_eq!(c.tenant, "workshop");
        assert_eq!(c.service, "db-admin");
        assert_eq!(c.operation, "connect");
        assert_eq!(got.key_id, v["issuer"]["kid"].as_str().unwrap());
        assert_eq!(c.limits.as_ref().map(|l| l.max_rows), Some(1));

        // The client key from the vector file produces the pinned thumbprint.
        let seed: [u8; 32] = hex::decode(v["clientSeedHex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let client = PrivateKey::from_seed(&seed);
        assert_eq!(
            client.public().thumbprint(),
            v["clientThumbprint"].as_str().unwrap()
        );
        assert_eq!(c.confirm.jkt, client.public().thumbprint());

        // The same proof again is a replay; a fresh proof finds the single
        // use already consumed.
        assert_eq!(
            ver.verify(grant, proof, &expect).unwrap_err().reason,
            Reason::Replayed
        );
        let fresh = prove(grant, AUD, &client, T0, "proof-fresh").unwrap();
        assert_eq!(
            ver.verify(grant, &fresh, &expect).unwrap_err().reason,
            Reason::UsesExhausted
        );
    }

    #[test]
    fn golden_negative() {
        let v = vectors();
        let cases = v["negative"].as_array().unwrap();
        assert!(cases.len() >= 8);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            // A fresh replay store per case.
            let ver = vector_verifier(
                &v,
                case["audience"].as_str().unwrap(),
                case["now"].as_i64().unwrap(),
            );
            let err = ver
                .verify(
                    case["grant"].as_str().unwrap(),
                    case["proof"].as_str().unwrap(),
                    &Expect::default(),
                )
                .expect_err(name);
            assert_eq!(
                err.reason.as_str(),
                case["reason"].as_str().unwrap(),
                "case {name:?}"
            );
        }
    }

    // ---- self-issued cases covering every reason code and the check order ----

    struct Fx {
        issuer: PrivateKey,
        client: PrivateKey,
        clock: Arc<ManualClock>,
        verifier: Verifier,
        revocations: Arc<revocation::List>,
    }

    fn fx() -> Fx {
        let issuer = PrivateKey::from_seed(&[1; 32]);
        let client = PrivateKey::from_seed(&[2; 32]);
        let clock = Arc::new(ManualClock::new(T0));
        let revocations = Arc::new(revocation::List::new());
        let shared: SharedClock = clock.clone();
        let verifier = Verifier {
            audience: AUD.into(),
            trusted: [(
                "k1".to_owned(),
                TrustedKey {
                    issuer: "stit://authz/test".into(),
                    key: issuer.public(),
                },
            )]
            .into(),
            replay: Some(Arc::new(MemoryReplay::new(shared.clone()))),
            revocations: Some(revocations.clone()),
            clock: shared,
            skew: 0,
            proof_max_age: 0,
        };
        Fx {
            issuer,
            client,
            clock,
            verifier,
            revocations,
        }
    }

    fn claims(f: &Fx) -> Claims {
        Claims {
            issuer: "stit://authz/test".into(),
            audience: AUD.into(),
            tenant: "workshop".into(),
            environment: "production".into(),
            subject: "user:mila".into(),
            service: "db-admin".into(),
            operation: "connect".into(),
            issued_at: T0,
            expires: T0 + 60,
            id: "g1".into(),
            policy_revision: 1,
            confirm: Confirm {
                jkt: f.client.public().thumbprint(),
            },
            max_uses: 1,
            session: "s1".into(),
            ..Default::default()
        }
    }

    fn expect() -> Expect {
        Expect {
            tenant: "workshop".into(),
            environment: "production".into(),
            service: "db-admin".into(),
            operation: "connect".into(),
            ..Default::default()
        }
    }

    fn reason(f: &Fx, c: &Claims) -> Option<Reason> {
        let g = issue(c, "k1", &f.issuer).unwrap();
        let p = prove(
            &g,
            AUD,
            &f.client,
            f.clock.now_unix(),
            &crate::id::new_id().unwrap(),
        )
        .unwrap();
        f.verifier.verify(&g, &p, &expect()).err().map(|e| e.reason)
    }

    use crate::clock::Clock as _;

    #[test]
    fn accepts_and_counts_uses() {
        let f = fx();
        let mut c = claims(&f);
        c.max_uses = 2;
        assert_eq!(reason(&f, &c), None);
        assert_eq!(reason(&f, &c), None);
        assert_eq!(reason(&f, &c), Some(Reason::UsesExhausted));
    }

    #[test]
    fn issuer_checks() {
        let f = fx();
        let c = claims(&f);
        // Unknown kid.
        let g = issue(&c, "k2", &f.issuer).unwrap();
        assert_eq!(
            f.verifier.inspect(&g, &expect()).unwrap_err().reason,
            Reason::UnknownIssuer
        );
        // Known kid, wrong key.
        let g = issue(&c, "k1", &PrivateKey::from_seed(&[9; 32])).unwrap();
        assert_eq!(
            f.verifier.inspect(&g, &expect()).unwrap_err().reason,
            Reason::BadSignature
        );
        // Right key, issuer id that does not own it.
        let mut other = c.clone();
        other.issuer = "stit://authz/other".into();
        assert_eq!(reason(&f, &other), Some(Reason::UnknownIssuer));
        // A grant that brings its own key is malformed, even if signed by it.
        let payload = serde_json::to_vec(&c).unwrap();
        let h = Header {
            alg: "EdDSA".into(),
            typ: TYP_GRANT.into(),
            kid: Some("k1".into()),
            jwk: Some(Jwk::from_key(&f.issuer.public())),
        };
        let g = jose::sign(&h, &payload, &f.issuer).unwrap();
        assert_eq!(
            f.verifier.inspect(&g, &expect()).unwrap_err().reason,
            Reason::Malformed
        );
        // No kid at all.
        let h = Header {
            alg: "EdDSA".into(),
            typ: TYP_GRANT.into(),
            kid: None,
            jwk: None,
        };
        let g = jose::sign(&h, &payload, &f.issuer).unwrap();
        assert_eq!(
            f.verifier.inspect(&g, &expect()).unwrap_err().reason,
            Reason::UnknownIssuer
        );
        // A proof token presented as a grant.
        let g = issue(&c, "k1", &f.issuer).unwrap();
        let p = prove(&g, AUD, &f.client, T0, "p").unwrap();
        assert_eq!(
            f.verifier.inspect(&p, &expect()).unwrap_err().reason,
            Reason::Malformed
        );
        assert_eq!(
            f.verifier.inspect("", &expect()).unwrap_err().reason,
            Reason::Malformed
        );
    }

    #[test]
    fn lifetime_and_time_window() {
        let f = fx();
        let mut c = claims(&f);
        c.expires = c.issued_at;
        assert_eq!(reason(&f, &c), Some(Reason::LifetimeExceeded));
        c.expires = c.issued_at + MAX_TTL + 1;
        assert_eq!(reason(&f, &c), Some(Reason::LifetimeExceeded));
        c.expires = c.issued_at + MAX_TTL;
        assert_eq!(reason(&f, &c), None);

        let f = fx();
        let c = claims(&f);
        f.clock.set(T0 + 59);
        assert_eq!(reason(&f, &c), None);
        f.clock.set(T0 + 60);
        assert_eq!(reason(&f, &c), Some(Reason::Expired));
        // Issued in the future: tolerated within the skew only.
        let f = fx();
        let mut c = claims(&f);
        c.issued_at = T0 + 5;
        c.expires = T0 + 65;
        assert_eq!(reason(&f, &c), None);
        c.id = "g2".into();
        c.issued_at = T0 + 6;
        assert_eq!(reason(&f, &c), Some(Reason::NotYetValid));
        // Lifetime is checked before expiry, expiry before audience.
        let mut c = claims(&f);
        c.audience = "connector:elsewhere".into();
        c.expires = T0 - 1;
        c.issued_at = T0 - 10;
        assert_eq!(reason(&f, &c), Some(Reason::Expired));
    }

    #[test]
    fn audience_required_claims_and_scope() {
        let f = fx();
        let mut c = claims(&f);
        c.audience = "connector:novi-sad".into();
        assert_eq!(reason(&f, &c), Some(Reason::WrongAudience));
        c.audience = String::new();
        assert_eq!(reason(&f, &c), Some(Reason::WrongAudience));

        type Edit = fn(&mut Claims);
        let missing: [Edit; 7] = [
            |c| c.id.clear(),
            |c| c.tenant.clear(),
            |c| c.subject.clear(),
            |c| c.service.clear(),
            |c| c.operation.clear(),
            |c| c.confirm.jkt.clear(),
            |c| c.max_uses = 0,
        ];
        for edit in missing {
            let mut c = claims(&f);
            edit(&mut c);
            assert_eq!(reason(&f, &c), Some(Reason::Malformed));
        }

        let scope: [Edit; 4] = [
            |c| c.tenant = "other".into(),
            |c| c.environment = "staging".into(),
            |c| c.service = "payroll".into(),
            |c| c.operation = "orders.refund".into(),
        ];
        for edit in scope {
            let mut c = claims(&f);
            edit(&mut c);
            assert_eq!(reason(&f, &c), Some(Reason::ScopeMismatch));
        }
        // Resource and parameter hash are pinned only when expected.
        let mut c = claims(&f);
        c.resource = "order/1".into();
        c.params_hash = "abc".into();
        let g = issue(&c, "k1", &f.issuer).unwrap();
        let mut e = expect();
        e.resource = "order/2".into();
        assert_eq!(
            f.verifier.inspect(&g, &e).unwrap_err().reason,
            Reason::ScopeMismatch
        );
        e.resource = "order/1".into();
        e.params_hash = "abd".into();
        assert_eq!(
            f.verifier.inspect(&g, &e).unwrap_err().reason,
            Reason::ScopeMismatch
        );
        e.params_hash = "abc".into();
        assert!(f.verifier.inspect(&g, &e).is_ok());
    }

    #[test]
    fn claims_decoding() {
        let f = fx();
        let jkt = f.client.public().thumbprint();
        let base = format!(
            r#""iss":"stit://authz/test","aud":"{AUD}","ten":"workshop","env":"production","sub":"u","svc":"db-admin","op":"connect","iat":{T0},"exp":{},"jti":"g","rev":1,"cnf":{{"jkt":"{jkt}"}},"uses":1"#,
            T0 + 60
        );
        let token = |payload: String| {
            let h = Header {
                alg: "EdDSA".into(),
                typ: TYP_GRANT.into(),
                kid: Some("k1".into()),
                jwk: None,
            };
            jose::sign(&h, payload.as_bytes(), &f.issuer).unwrap()
        };
        // Unknown claims are tolerated.
        assert!(f
            .verifier
            .inspect(
                &token(format!("{{{base},\"future\":{{\"x\":[1,2]}}}}")),
                &expect()
            )
            .is_ok());
        // Duplicate claims are not, wherever they are.
        for bad in [
            format!("{{{base},\"svc\":\"payroll\"}}"),
            format!("{{{base},\"future\":{{\"a\":1,\"a\":2}}}}"),
            format!("{{{base}}} {{}}"),
            format!("{{{base},\"exp\":\"never\"}}").replacen(
                &format!("\"exp\":{},", T0 + 60),
                "",
                1,
            ),
            "[]".to_owned(),
        ] {
            assert_eq!(
                f.verifier
                    .inspect(&token(bad.clone()), &expect())
                    .unwrap_err()
                    .reason,
                Reason::Malformed,
                "{bad}"
            );
        }
    }

    #[test]
    fn revocation() {
        let f = fx();
        let c = claims(&f);
        assert_eq!(reason(&f, &c), None);
        let check = |set: revocation::Set, c: &Claims| {
            let f2 = fx();
            f2.revocations.merge(&set);
            reason(&f2, c)
        };
        let set = |edit: fn(&mut revocation::Set)| {
            let mut s = revocation::Set {
                epoch: 1,
                ..Default::default()
            };
            edit(&mut s);
            s
        };
        assert_eq!(
            check(set(|s| s.grants.push("g1".into())), &c),
            Some(Reason::Revoked)
        );
        assert_eq!(
            check(set(|s| s.sessions.push("s1".into())), &c),
            Some(Reason::Revoked)
        );
        assert_eq!(
            check(set(|s| s.keys.push("k1".into())), &c),
            Some(Reason::Revoked)
        );
        assert_eq!(
            check(
                set(|s| {
                    s.subjects.insert("workshop/user:mila".into(), T0);
                }),
                &c
            ),
            Some(Reason::Revoked)
        );
        assert_eq!(
            check(
                set(|s| {
                    s.subjects.insert("workshop/user:mila".into(), T0 - 1);
                }),
                &c
            ),
            None
        );
        assert_eq!(check(set(|s| s.grants.push("other".into())), &c), None);
        let mut delegated = c.clone();
        delegated.session = "child".into();
        delegated.parent = "s1".into();
        assert_eq!(
            check(set(|s| s.sessions.push("s1".into())), &delegated),
            Some(Reason::Revoked)
        );
        // Revocation is reported before any proof problem.
        f.revocations.merge(&set(|s| s.grants.push("g1".into())));
        let g = issue(&c, "k1", &f.issuer).unwrap();
        assert_eq!(
            f.verifier.verify(&g, "", &expect()).unwrap_err().reason,
            Reason::Revoked
        );
    }

    #[test]
    fn proof_checks() {
        let f = fx();
        let c = claims(&f);
        let g = issue(&c, "k1", &f.issuer).unwrap();
        let v = |proof: &str| {
            f.verifier
                .verify(&g, proof, &expect())
                .err()
                .map(|e| e.reason)
        };
        assert_eq!(v(""), Some(Reason::ProofMissing));
        assert_eq!(v("not.a.token"), Some(Reason::ProofInvalid));
        // The grant itself is not a proof.
        assert_eq!(v(&g), Some(Reason::ProofInvalid));
        // Another key: mismatch is reported even though the signature is fine.
        let thief = PrivateKey::from_seed(&[3; 32]);
        assert_eq!(
            v(&prove(&g, AUD, &thief, T0, "p1").unwrap()),
            Some(Reason::ProofKeyMismatch)
        );
        // Right key in the header, signed by someone else.
        let claims_json = serde_json::to_vec(&ProofClaims {
            grant_hash: jose::hash(&g),
            audience: AUD.into(),
            issued_at: T0,
            id: "p2".into(),
        })
        .unwrap();
        let hdr = Header {
            alg: "EdDSA".into(),
            typ: TYP_PROOF.into(),
            kid: None,
            jwk: Some(Jwk::from_key(&f.client.public())),
        };
        assert_eq!(
            v(&jose::sign(&hdr, &claims_json, &thief).unwrap()),
            Some(Reason::ProofInvalid)
        );
        // kid instead of / in addition to jwk.
        let mut with_kid = hdr.clone();
        with_kid.kid = Some("k1".into());
        assert_eq!(
            v(&jose::sign(&with_kid, &claims_json, &f.client).unwrap()),
            Some(Reason::ProofInvalid)
        );
        let mut no_jwk = hdr.clone();
        no_jwk.jwk = None;
        assert_eq!(
            v(&jose::sign(&no_jwk, &claims_json, &f.client).unwrap()),
            Some(Reason::ProofInvalid)
        );
        // Unknown claim in the proof.
        let extra = format!(
            r#"{{"ath":"{}","aud":"{AUD}","iat":{T0},"jti":"p3","nonce":"x"}}"#,
            jose::hash(&g)
        );
        assert_eq!(
            v(&jose::sign(&hdr, extra.as_bytes(), &f.client).unwrap()),
            Some(Reason::ProofInvalid)
        );
        // Empty proof id.
        assert_eq!(
            v(&prove(&g, AUD, &f.client, T0, "").unwrap()),
            Some(Reason::ProofInvalid)
        );
        // Proof for another audience.
        assert_eq!(
            v(&prove(&g, "connector:novi-sad", &f.client, T0, "p4").unwrap()),
            Some(Reason::WrongAudience)
        );
        // Proof for another grant.
        let mut c2 = c.clone();
        c2.id = "g2".into();
        let g2 = issue(&c2, "k1", &f.issuer).unwrap();
        assert_eq!(
            v(&prove(&g2, AUD, &f.client, T0, "p5").unwrap()),
            Some(Reason::ProofInvalid)
        );
        // Age window: 30 s back, 5 s ahead.
        assert_eq!(
            v(&prove(&g, AUD, &f.client, T0 - 31, "p6").unwrap()),
            Some(Reason::ProofStale)
        );
        assert_eq!(
            v(&prove(&g, AUD, &f.client, T0 + 6, "p7").unwrap()),
            Some(Reason::ProofStale)
        );
        // Nothing above consumed the single use.
        assert_eq!(v(&prove(&g, AUD, &f.client, T0 - 30, "p8").unwrap()), None);
    }

    #[test]
    fn replay_and_store_failures() {
        let f = fx();
        let mut c = claims(&f);
        c.max_uses = 5;
        let g = issue(&c, "k1", &f.issuer).unwrap();
        let p = prove(&g, AUD, &f.client, T0, "p1").unwrap();
        assert!(f.verifier.verify(&g, &p, &expect()).is_ok());
        assert_eq!(
            f.verifier.verify(&g, &p, &expect()).unwrap_err().reason,
            Reason::Replayed
        );

        // No store configured: deny.
        let mut f = fx();
        f.verifier.replay = None;
        assert_eq!(
            reason(&f, &claims(&f)),
            Some(Reason::ReplayStoreUnavailable)
        );

        // Failing store: deny.
        struct Down;
        impl ReplayStore for Down {
            fn consume(&self, _: &str, _: i64, _: i64) -> Result<bool, ReplayUnavailable> {
                Err(ReplayUnavailable)
            }
        }
        let mut f = fx();
        f.verifier.replay = Some(Arc::new(Down));
        assert_eq!(
            reason(&f, &claims(&f)),
            Some(Reason::ReplayStoreUnavailable)
        );
    }

    #[test]
    fn memory_replay_forgets_expired_entries() {
        let clock = Arc::new(ManualClock::new(T0));
        let store = MemoryReplay::new(clock.clone());
        assert_eq!(store.consume("a", 1, T0 + 10), Ok(true));
        assert_eq!(store.consume("a", 1, T0 + 10), Ok(false));
        assert_eq!(store.consume("b", 2, T0 + 500), Ok(true));
        assert_eq!(store.len(), 2);
        clock.set(T0 + 100);
        assert_eq!(store.consume("c", 1, T0 + 500), Ok(true));
        assert_eq!(store.len(), 2, "the expired entry was collected");
        assert_eq!(store.consume("b", 2, T0 + 500), Ok(true));
        assert_eq!(store.consume("b", 2, T0 + 500), Ok(false));
    }
}
