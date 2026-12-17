//! DSSE signing envelope shared by policy bundles and revocation notices
//! (contracts §4). The pre-authentication encoding binds the payload type into
//! the signature, so a payload signed for one purpose cannot be replayed as
//! another.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::canon::sha256_hex;
use crate::jose::{b64, unb64, PrivateKey, PublicKey};
use crate::strictjson;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not an envelope, or the payload is not base64url.
    Malformed,
    /// The payload type is not the one the caller expects.
    Type,
    /// A signature under a *known* key id does not verify. Always fatal.
    Signature(String),
    /// Fewer than `threshold` distinct trusted signers.
    Threshold { valid: usize, need: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed => f.write_str("dsse: malformed envelope"),
            Error::Type => f.write_str("dsse: unexpected payload type"),
            Error::Signature(kid) => {
                write!(f, "dsse: invalid signature from trusted signer {kid:?}")
            }
            Error::Threshold { valid, need } => {
                write!(f, "dsse: {valid} of {need} trusted signatures")
            }
        }
    }
}

impl std::error::Error for Error {}

/// One signer's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    #[serde(default)]
    pub keyid: String,
    #[serde(default)]
    pub sig: String,
}

/// The wire and at-rest form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(rename = "payloadType", default)]
    pub payload_type: String,
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    pub signatures: Vec<Signature>,
}

/// Pinned signer keys and the number of distinct signers required.
#[derive(Debug, Clone, Default)]
pub struct TrustRoot {
    pub threshold: usize,
    pub keys: HashMap<String, PublicKey>,
}

/// The DSSE pre-authentication encoding.
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

impl Envelope {
    /// Wraps a payload in an unsigned envelope.
    pub fn new(payload_type: &str, payload: &[u8]) -> Self {
        Self {
            payload_type: payload_type.to_owned(),
            payload: b64(payload),
            signatures: Vec::new(),
        }
    }

    /// Decodes an envelope strictly.
    pub fn parse(raw: &[u8]) -> Result<Self, Error> {
        strictjson::decode(raw).map_err(|_| Error::Malformed)
    }

    /// Serialises the envelope (member order as produced by the Go reference).
    pub fn to_json(&self) -> Vec<u8> {
        // Serialising three strings and a list of string pairs cannot fail.
        serde_json::to_vec(self).unwrap_or_default()
    }

    /// Appends one signature; a key id may sign only once.
    pub fn sign(&mut self, key_id: &str, key: &PrivateKey) -> Result<(), Error> {
        let payload = unb64(&self.payload).map_err(|_| Error::Malformed)?;
        if self.signatures.iter().any(|s| s.keyid == key_id) {
            return Err(Error::Signature(key_id.to_owned()));
        }
        let sig = key.sign(&pae(&self.payload_type, &payload));
        self.signatures.push(Signature {
            keyid: key_id.to_owned(),
            sig: b64(&sig),
        });
        Ok(())
    }

    /// Identifies the exact signed content: `"sha256:" + hex(SHA-256(PAE))`.
    /// An envelope whose payload is not base64url hashes as an empty payload;
    /// such an envelope never verifies.
    pub fn hash(&self) -> String {
        let payload = unb64(&self.payload).unwrap_or_default();
        format!("sha256:{}", sha256_hex(&pae(&self.payload_type, &payload)))
    }

    /// Returns the payload if at least `root.threshold` distinct trusted
    /// signers signed it. Signatures by unknown key ids are ignored; a bad
    /// signature under a trusted key id is always fatal.
    pub fn verify(&self, want_type: &str, root: &TrustRoot) -> Result<Vec<u8>, Error> {
        if self.payload_type != want_type {
            return Err(Error::Type);
        }
        let payload = unb64(&self.payload).map_err(|_| Error::Malformed)?;
        if root.threshold < 1 {
            return Err(Error::Threshold {
                valid: 0,
                need: root.threshold,
            });
        }
        let msg = pae(&self.payload_type, &payload);
        let mut valid_ids: HashSet<&str> = HashSet::new();
        // The same key pinned under two ids is still one signer.
        let mut valid_keys: HashSet<[u8; 32]> = HashSet::new();
        for s in &self.signatures {
            let Some(key) = root.keys.get(&s.keyid) else {
                continue;
            };
            let ok = unb64(&s.sig)
                .ok()
                .is_some_and(|sig| key.verify(&msg, &sig).is_ok());
            if !ok {
                return Err(Error::Signature(s.keyid.clone()));
            }
            valid_ids.insert(&s.keyid);
            valid_keys.insert(key.to_bytes());
        }
        let valid = valid_ids.len().min(valid_keys.len());
        if valid < root.threshold {
            return Err(Error::Threshold {
                valid,
                need: root.threshold,
            });
        }
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> PrivateKey {
        PrivateKey::from_seed(&[b; 32])
    }

    fn root(threshold: usize, ids: &[(&str, u8)]) -> TrustRoot {
        TrustRoot {
            threshold,
            keys: ids
                .iter()
                .map(|(id, b)| ((*id).to_owned(), key(*b).public()))
                .collect(),
        }
    }

    #[test]
    fn pae_format() {
        assert_eq!(pae("t/x", b"hello"), b"DSSEv1 3 t/x 5 hello");
        assert_eq!(pae("", b""), b"DSSEv1 0  0 ");
    }

    #[test]
    fn threshold_and_fatal_signatures() {
        let mut e = Envelope::new("t", b"payload");
        let r = root(2, &[("a", 1), ("b", 2)]);
        assert_eq!(
            e.verify("t", &r),
            Err(Error::Threshold { valid: 0, need: 2 })
        );
        e.sign("a", &key(1)).unwrap();
        assert_eq!(
            e.verify("t", &r),
            Err(Error::Threshold { valid: 1, need: 2 })
        );
        // A stranger's signature neither counts nor hurts.
        e.sign("c", &key(3)).unwrap();
        assert_eq!(
            e.verify("t", &r),
            Err(Error::Threshold { valid: 1, need: 2 })
        );
        e.sign("b", &key(2)).unwrap();
        assert_eq!(e.verify("t", &r).unwrap(), b"payload");
        assert_eq!(e.verify("other", &r), Err(Error::Type));
        // Round trip through the wire form.
        let again = Envelope::parse(&e.to_json()).unwrap();
        assert_eq!(again, e);
        assert_eq!(again.hash(), e.hash());
        // A wrong key under a trusted id is fatal even if the threshold would
        // otherwise be met.
        let mut bad = Envelope::new("t", b"payload");
        bad.sign("a", &key(1)).unwrap();
        bad.sign("b", &key(2)).unwrap();
        bad.signatures.push(Signature {
            keyid: "a".into(),
            sig: b64(&key(9).sign(b"x")),
        });
        assert_eq!(bad.verify("t", &r), Err(Error::Signature("a".into())));
        // Threshold zero never verifies.
        assert!(matches!(
            e.verify("t", &root(0, &[("a", 1)])),
            Err(Error::Threshold { .. })
        ));
    }

    #[test]
    fn duplicate_signers_count_once() {
        let mut e = Envelope::new("t", b"p");
        e.sign("a", &key(1)).unwrap();
        let dup = e.signatures[0].clone();
        e.signatures.push(dup);
        assert_eq!(
            e.verify("t", &root(2, &[("a", 1), ("b", 2)])),
            Err(Error::Threshold { valid: 1, need: 2 })
        );
        // One key pinned under two ids is one signer.
        let mut e = Envelope::new("t", b"p");
        e.sign("a", &key(1)).unwrap();
        e.sign("a2", &key(1)).unwrap();
        assert_eq!(
            e.verify("t", &root(2, &[("a", 1), ("a2", 1)])),
            Err(Error::Threshold { valid: 1, need: 2 })
        );
    }

    #[test]
    fn strict_parsing() {
        assert!(Envelope::parse(br#"{"payloadType":"t","payload":"","signatures":[]}"#).is_ok());
        assert!(
            Envelope::parse(br#"{"payloadType":"t","payload":"","signatures":[],"x":1}"#).is_err()
        );
        assert!(Envelope::parse(
            br#"{"payloadType":"t","payload":"","signatures":[{"keyid":"a","sig":"","alg":"x"}]}"#
        )
        .is_err());
        assert!(Envelope::parse(
            br#"{"payloadType":"t","payloadType":"u","payload":"","signatures":[]}"#
        )
        .is_err());
        assert!(
            Envelope::parse(br#"{"payloadType":"t","payload":"","signatures":[]} "x""#).is_err()
        );
        let e = Envelope {
            payload_type: "t".into(),
            payload: "!!".into(),
            signatures: vec![],
        };
        assert_eq!(e.verify("t", &root(1, &[("a", 1)])), Err(Error::Malformed));
    }
}
