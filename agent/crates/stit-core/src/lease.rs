//! The short lived proof that an enforcement point is still in contact with
//! the control plane (contracts §5). Critical services are served only while
//! a valid lease is held.

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::jose::{self, Header, PrivateKey, PublicKey};
use crate::strictjson;

pub const TYP: &str = "stit-lease+jwt";
/// A lease issued up to this many seconds in the future is tolerated.
pub const SKEW: i64 = 5;

/// The longest lifetime (`exp − iat`, seconds) a lease may claim.
pub const MAX_TTL: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Malformed, unknown key, bad signature, unknown claim, or issued in
    /// the future.
    Invalid,
    /// `now ≥ exp`.
    Expired,
    /// Issued to another instance, tenant or environment.
    Subject,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Invalid => "lease: invalid",
            Error::Expired => "lease: expired",
            Error::Subject => "lease: issued to another instance",
        })
    }
}

impl std::error::Error for Error {}

/// The lease content. Strict: no other claims.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    #[serde(rename = "iss", default)]
    pub issuer: String,
    #[serde(rename = "sub", default)]
    pub instance: String,
    #[serde(rename = "ten", default)]
    pub tenant: String,
    #[serde(rename = "env", default)]
    pub environment: String,
    #[serde(rename = "iat", default)]
    pub issued_at: i64,
    #[serde(rename = "exp", default)]
    pub expires: i64,
    /// Latest released policy revision.
    #[serde(rename = "rev", default)]
    pub revision: i64,
    /// Latest revocation epoch.
    #[serde(rename = "epoch", default)]
    pub revocation_epoch: i64,
}

/// Checks a lease for the given instance at time `now`.
pub fn verify(
    compact: &str,
    keys: &HashMap<String, PublicKey>,
    tenant: &str,
    environment: &str,
    instance: &str,
    now: i64,
) -> Result<Claims, Error> {
    let tok = jose::parse(compact, TYP).map_err(|_| Error::Invalid)?;
    if tok.header.jwk.is_some() {
        return Err(Error::Invalid);
    }
    let key = tok
        .header
        .kid
        .as_deref()
        .and_then(|kid| keys.get(kid))
        .ok_or(Error::Invalid)?;
    tok.verify(key).map_err(|_| Error::Invalid)?;
    let c: Claims = strictjson::decode(&tok.payload).map_err(|_| Error::Invalid)?;
    if c.instance != instance || c.tenant != tenant || c.environment != environment {
        return Err(Error::Subject);
    }
    if now >= c.expires {
        return Err(Error::Expired);
    }
    if c.issued_at > now.saturating_add(SKEW) {
        return Err(Error::Invalid);
    }
    // The bound on how long a critical service runs without the control
    // plane is a property of the verifier: a lease that claims a longer life
    // is not a lease, whoever signed it.
    if c.expires.saturating_sub(c.issued_at) > MAX_TTL {
        return Err(Error::Invalid);
    }
    Ok(c)
}

/// Signs a lease (control plane side; used by tools and tests).
pub fn issue(claims: &Claims, key_id: &str, key: &PrivateKey) -> Result<String, jose::Error> {
    let payload = serde_json::to_vec(claims).map_err(|_| jose::Error::Malformed)?;
    let header = Header {
        alg: jose::ALG_EDDSA.into(),
        typ: TYP.into(),
        kid: Some(key_id.to_owned()),
        jwk: None,
    };
    jose::sign(&header, &payload, key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value as J;

    fn vectors() -> (J, HashMap<String, PublicKey>) {
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/vectors/lease.json"
        ))
        .unwrap();
        strictjson::validate(&raw).unwrap();
        let v: J = serde_json::from_slice(&raw).unwrap();
        let keys = v["keys"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, x)| {
                (
                    k.clone(),
                    PublicKey::from_b64url(x.as_str().unwrap()).unwrap(),
                )
            })
            .collect();
        (v, keys)
    }

    #[test]
    fn golden_vectors() {
        let (v, keys) = vectors();
        let lease = v["lease"].as_str().unwrap();
        let (ten, env, inst) = (
            v["tenant"].as_str().unwrap(),
            v["environment"].as_str().unwrap(),
            v["instance"].as_str().unwrap(),
        );
        let (iat, exp) = (
            v["issuedAt"].as_i64().unwrap(),
            v["expires"].as_i64().unwrap(),
        );

        let c = verify(lease, &keys, ten, env, inst, iat).unwrap();
        assert_eq!(c.revision, v["revision"].as_i64().unwrap());
        assert_eq!(c.revocation_epoch, v["revocationEpoch"].as_i64().unwrap());
        assert_eq!((c.issued_at, c.expires), (iat, exp));
        assert_eq!(c.instance, inst);

        // Valid until the last second, invalid from `exp` on.
        assert!(verify(lease, &keys, ten, env, inst, exp - 1).is_ok());
        assert_eq!(
            verify(lease, &keys, ten, env, inst, exp),
            Err(Error::Expired)
        );
        assert_eq!(
            verify(lease, &keys, ten, env, inst, exp + 3600),
            Err(Error::Expired)
        );
        // Issued in the future: 5 s of skew are tolerated.
        assert!(verify(lease, &keys, ten, env, inst, iat - 5).is_ok());
        assert_eq!(
            verify(lease, &keys, ten, env, inst, iat - 6),
            Err(Error::Invalid)
        );
        // Someone else's lease.
        assert_eq!(
            verify(lease, &keys, ten, env, "connector-2", iat),
            Err(Error::Subject)
        );
        assert_eq!(
            verify(lease, &keys, "other", env, inst, iat),
            Err(Error::Subject)
        );
        assert_eq!(
            verify(lease, &keys, ten, "staging", inst, iat),
            Err(Error::Subject)
        );
        // Forged: right kid, wrong key.
        assert_eq!(
            verify(v["forged"].as_str().unwrap(), &keys, ten, env, inst, iat),
            Err(Error::Invalid)
        );
        // Unknown key.
        assert_eq!(
            verify(lease, &HashMap::new(), ten, env, inst, iat),
            Err(Error::Invalid)
        );
        assert_eq!(verify("", &keys, ten, env, inst, iat), Err(Error::Invalid));
    }

    #[test]
    fn strict_claims_and_token_type() {
        let k = PrivateKey::from_seed(&[5; 32]);
        let keys: HashMap<String, PublicKey> = [("l".to_owned(), k.public())].into();
        let c = Claims {
            issuer: "c".into(),
            instance: "i".into(),
            tenant: "t".into(),
            environment: "e".into(),
            issued_at: 100,
            expires: 160,
            revision: 1,
            revocation_epoch: 2,
        };
        let ok = issue(&c, "l", &k).unwrap();
        assert_eq!(verify(&ok, &keys, "t", "e", "i", 100).unwrap(), c);

        let sign = |typ: &str, kid: Option<&str>, jwk: bool, payload: &str| {
            let h = Header {
                alg: "EdDSA".into(),
                typ: typ.into(),
                kid: kid.map(str::to_owned),
                jwk: jwk.then(|| jose::Jwk::from_key(&k.public())),
            };
            jose::sign(&h, payload.as_bytes(), &k).unwrap()
        };
        let payload = serde_json::to_string(&c).unwrap();
        // A grant typed token is not a lease.
        assert_eq!(
            verify(
                &sign("stit-grant+jwt", Some("l"), false, &payload),
                &keys,
                "t",
                "e",
                "i",
                100
            ),
            Err(Error::Invalid)
        );
        // A lease may not bring its own key.
        assert_eq!(
            verify(
                &sign(TYP, Some("l"), true, &payload),
                &keys,
                "t",
                "e",
                "i",
                100
            ),
            Err(Error::Invalid)
        );
        assert_eq!(
            verify(&sign(TYP, None, true, &payload), &keys, "t", "e", "i", 100),
            Err(Error::Invalid)
        );
        // Unknown claim.
        let extra = payload.replacen('{', "{\"admin\":true,", 1);
        assert_eq!(
            verify(
                &sign(TYP, Some("l"), false, &extra),
                &keys,
                "t",
                "e",
                "i",
                100
            ),
            Err(Error::Invalid)
        );
    }
}
