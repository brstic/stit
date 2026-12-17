//! The one JWS profile STIT uses (contracts §2): compact serialization,
//! EdDSA (Ed25519) only, strict headers. There is no algorithm negotiation and
//! a token can never point the verifier at a key.

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::canon::sha256;
use crate::strictjson;

/// The only accepted signature algorithm.
pub const ALG_EDDSA: &str = "EdDSA";
/// Upper bound for any compact token accepted from a peer.
pub const MAX_TOKEN_BYTES: usize = 8 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    Algorithm,
    Type,
    Signature,
    Key,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Malformed => "jose: malformed token",
            Error::Algorithm => "jose: algorithm not allowed",
            Error::Type => "jose: unexpected token type",
            Error::Signature => "jose: signature verification failed",
            Error::Key => "jose: invalid key",
        })
    }
}

impl std::error::Error for Error {}

/// Unpadded base64url.
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Strict unpadded base64url: padding, characters outside the alphabet
/// (including line breaks) and non-zero trailing bits are errors.
pub fn unb64(s: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(s).map_err(|_| Error::Malformed)
}

/// An Ed25519 public key that is known to be a valid curve point.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error> {
        let raw: &[u8; 32] = raw.try_into().map_err(|_| Error::Key)?;
        VerifyingKey::from_bytes(raw)
            .map(Self)
            .map_err(|_| Error::Key)
    }

    /// Decodes the `b64url` form used in configuration and trust roots.
    pub fn from_b64url(s: &str) -> Result<Self, Error> {
        Self::from_bytes(&unb64(s).map_err(|_| Error::Key)?)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn to_b64url(&self) -> String {
        b64(&self.to_bytes())
    }

    /// RFC 7638 thumbprint of this key.
    pub fn thumbprint(&self) -> String {
        Jwk::from_key(self).thumbprint()
    }

    /// Verifies `sig` over `msg`.
    ///
    /// Uses the strict RFC 8032 check: non-canonical signatures and small
    /// order keys are rejected, so a signature is valid for exactly one
    /// message.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let sig = Signature::from_slice(sig).map_err(|_| Error::Signature)?;
        self.0
            .verify_strict(msg, &sig)
            .map_err(|_| Error::Signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.to_b64url())
    }
}

/// An Ed25519 private key. Agents only verify; signing exists for clients,
/// tools and tests.
#[derive(Clone)]
pub struct PrivateKey(SigningKey);

impl PrivateKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key())
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

/// An Ed25519 public key in JWK form (RFC 8037). No other member is allowed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
}

impl Jwk {
    pub fn from_key(key: &PublicKey) -> Self {
        Self {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: key.to_b64url(),
        }
    }

    /// The 32 key bytes, without checking that they are a curve point.
    pub fn raw_key(&self) -> Result<[u8; 32], Error> {
        if self.kty != "OKP" || self.crv != "Ed25519" {
            return Err(Error::Key);
        }
        unb64(&self.x)
            .map_err(|_| Error::Key)?
            .try_into()
            .map_err(|_| Error::Key)
    }

    pub fn key(&self) -> Result<PublicKey, Error> {
        PublicKey::from_bytes(&self.raw_key()?)
    }

    /// RFC 7638 SHA-256 thumbprint, base64url. Only meaningful after
    /// [`Jwk::raw_key`] succeeded (the members then need no escaping).
    pub fn thumbprint(&self) -> String {
        let canonical = format!(
            r#"{{"crv":"{}","kty":"{}","x":"{}"}}"#,
            self.crv, self.kty, self.x
        );
        b64(&sha256(canonical.as_bytes()))
    }
}

/// The complete set of header parameters. Any other member (`jku`, `x5u`,
/// `crit`, …) makes the token invalid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub alg: String,
    pub typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Jwk>,
}

/// A parsed but not yet verified compact JWS.
#[derive(Debug, Clone)]
pub struct Token {
    pub header: Header,
    pub payload: Vec<u8>,
    signature: Vec<u8>,
    signing_input: String,
}

/// Splits and strictly decodes a compact JWS without verifying it. `want_typ`
/// must equal the `typ` header, which keeps a token minted for one purpose
/// from being replayed as another.
pub fn parse(compact: &str, want_typ: &str) -> Result<Token, Error> {
    if compact.is_empty() || compact.len() > MAX_TOKEN_BYTES {
        return Err(Error::Malformed);
    }
    let mut parts = compact.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Malformed);
    };
    let header: Header = strictjson::decode(&unb64(h)?).map_err(|_| Error::Malformed)?;
    if header.alg != ALG_EDDSA {
        return Err(Error::Algorithm);
    }
    if header.typ != want_typ {
        return Err(Error::Type);
    }
    let payload = unb64(p)?;
    let signature = unb64(s)?;
    if signature.len() != 64 {
        return Err(Error::Malformed);
    }
    Ok(Token {
        header,
        payload,
        signature,
        signing_input: format!("{h}.{p}"),
    })
}

impl Token {
    /// Checks the signature with a key chosen by the caller.
    pub fn verify(&self, key: &PublicKey) -> Result<(), Error> {
        key.verify(self.signing_input.as_bytes(), &self.signature)
    }
}

/// Produces a compact JWS over `payload`.
pub fn sign(header: &Header, payload: &[u8], key: &PrivateKey) -> Result<String, Error> {
    if header.alg != ALG_EDDSA {
        return Err(Error::Algorithm);
    }
    let hb = serde_json::to_vec(header).map_err(|_| Error::Malformed)?;
    let input = format!("{}.{}", b64(&hb), b64(payload));
    let sig = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64(&sig)))
}

/// `b64url(SHA-256(compact))`, used to bind a proof to a token.
pub fn hash(compact: &str) -> String {
    b64(&sha256(compact.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> PrivateKey {
        PrivateKey::from_seed(&[b; 32])
    }

    fn header(typ: &str) -> Header {
        Header {
            alg: ALG_EDDSA.into(),
            typ: typ.into(),
            kid: Some("k1".into()),
            jwk: None,
        }
    }

    fn forge(header_json: &str, k: &PrivateKey) -> String {
        let input = format!("{}.{}", b64(header_json.as_bytes()), b64(b"{}"));
        let sig = k.sign(input.as_bytes());
        format!("{input}.{}", b64(&sig))
    }

    #[test]
    fn round_trip() {
        let k = key(1);
        let t = sign(&header("x+jwt"), b"{\"a\":1}", &k).unwrap();
        let tok = parse(&t, "x+jwt").unwrap();
        assert_eq!(tok.payload, b"{\"a\":1}");
        assert_eq!(tok.header.kid.as_deref(), Some("k1"));
        tok.verify(&k.public()).unwrap();
        assert_eq!(tok.verify(&key(2).public()), Err(Error::Signature));
        assert_eq!(parse(&t, "y+jwt").err(), Some(Error::Type));
    }

    #[test]
    fn strict_header_member_set() {
        let k = key(1);
        for h in [
            r#"{"alg":"EdDSA","typ":"t","jku":"https://evil.example/keys"}"#,
            r#"{"alg":"EdDSA","typ":"t","x5u":"https://evil.example/c"}"#,
            r#"{"alg":"EdDSA","typ":"t","crit":["exp"]}"#,
            r#"{"alg":"EdDSA","typ":"t","kid":"a","kid":"b"}"#,
            r#"{"alg":"EdDSA","typ":"t","KID":"b"}"#,
            r#"{"alg":"EdDSA","typ":"t","jwk":{"kty":"OKP","crv":"Ed25519","x":"AA","d":"AA"}}"#,
            r#"{"typ":"t"}"#,
            r#"{"alg":"EdDSA"}"#,
            r#"["EdDSA"]"#,
        ] {
            assert_eq!(
                parse(&forge(h, &k), "t").err(),
                Some(Error::Malformed),
                "{h}"
            );
        }
        for alg in ["none", "HS256", "ES256", "eddsa", ""] {
            let h = format!(r#"{{"alg":"{alg}","typ":"t"}}"#);
            assert_eq!(
                parse(&forge(&h, &k), "t").err(),
                Some(Error::Algorithm),
                "{alg}"
            );
        }
        assert!(parse(&forge(r#"{"alg":"EdDSA","typ":"t"}"#, &k), "t").is_ok());
    }

    #[test]
    fn structural_limits() {
        let k = key(1);
        let good = sign(&header("t"), b"{}", &k).unwrap();
        assert_eq!(parse("", "t").err(), Some(Error::Malformed));
        assert_eq!(parse("a.b", "t").err(), Some(Error::Malformed));
        assert_eq!(
            parse(&format!("{good}.x"), "t").err(),
            Some(Error::Malformed)
        );
        assert_eq!(
            parse(&format!("{good}="), "t").err(),
            Some(Error::Malformed)
        );
        assert_eq!(
            parse(&format!("{good}\n"), "t").err(),
            Some(Error::Malformed)
        );
        // Truncated signature.
        assert_eq!(
            parse(&good[..good.len() - 4], "t").err(),
            Some(Error::Malformed)
        );
        let big = sign(&header("t"), &vec![b' '; MAX_TOKEN_BYTES], &k).unwrap();
        assert_eq!(parse(&big, "t").err(), Some(Error::Malformed));
    }

    #[test]
    fn base64_is_strict() {
        assert_eq!(unb64("AA").unwrap(), vec![0]);
        assert!(unb64("AA==").is_err());
        assert!(unb64("AB").is_err(), "non-zero trailing bits");
        assert!(unb64("A+/A").is_err(), "standard alphabet");
        assert!(unb64("AA\n").is_err());
        assert!(unb64("A").is_err());
    }

    #[test]
    fn jwk_and_thumbprint() {
        // RFC 8037 appendix A.3.
        let jwk = Jwk {
            kty: "OKP".into(),
            crv: "Ed25519".into(),
            x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into(),
        };
        assert_eq!(
            jwk.thumbprint(),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
        assert_eq!(jwk.key().unwrap().thumbprint(), jwk.thumbprint());
        assert!(Jwk {
            kty: "EC".into(),
            ..jwk.clone()
        }
        .key()
        .is_err());
        assert!(Jwk {
            crv: "X25519".into(),
            ..jwk.clone()
        }
        .key()
        .is_err());
        assert!(Jwk {
            x: "AAAA".into(),
            ..jwk
        }
        .key()
        .is_err());
        assert!(PublicKey::from_b64url("not base64").is_err());
    }
}
