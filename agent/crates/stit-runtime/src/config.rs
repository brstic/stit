//! Configuration members shared by the connector and the host agent.
//!
//! Configuration files are local and trusted, but they are still decoded
//! strictly: an unknown or misspelled member is an error, never a silently
//! ignored security setting.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use stit_core::dsse::TrustRoot;
use stit_core::grant::TrustedKey;
use stit_core::jose::PublicKey;
use stit_core::strictjson;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "config: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

/// Reads and strictly decodes a JSON configuration file.
pub fn read<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ConfigError> {
    let raw = std::fs::read(path).map_err(|e| ConfigError(format!("{}: {e}", path.display())))?;
    strictjson::decode(&raw).map_err(|e| ConfigError(format!("{}: {e}", path.display())))
}

/// PEM files of this instance's certificate chain, its private key and the
/// organisation CA.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
    pub ca: PathBuf,
}

/// Where the control plane is and which DNS name its certificate carries.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlConfig {
    pub url: String,
    #[serde(rename = "serverName")]
    pub server_name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantIssuerConfig {
    pub issuer: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignerSetConfig {
    pub threshold: usize,
    pub keys: BTreeMap<String, String>,
}

/// The `trust` member: every key this instance believes, pinned locally.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustConfig {
    #[serde(rename = "grantIssuers", default)]
    pub grant_issuers: BTreeMap<String, GrantIssuerConfig>,
    #[serde(rename = "bundleSigners")]
    pub bundle_signers: SignerSetConfig,
    #[serde(rename = "revocationSigners")]
    pub revocation_signers: SignerSetConfig,
    #[serde(rename = "leaseKeys")]
    pub lease_keys: BTreeMap<String, String>,
}

/// Decoded trust material.
#[derive(Debug, Clone)]
pub struct Trust {
    pub grant_issuers: HashMap<String, TrustedKey>,
    pub bundle_signers: TrustRoot,
    pub revocation_signers: TrustRoot,
    pub lease_keys: HashMap<String, PublicKey>,
}

fn key(what: &str, kid: &str, b64: &str) -> Result<PublicKey, ConfigError> {
    if kid.is_empty() {
        return err(format!("{what}: empty key id"));
    }
    PublicKey::from_b64url(b64).map_err(|_| {
        ConfigError(format!(
            "{what}: key {kid:?} is not a base64url Ed25519 public key"
        ))
    })
}

/// Decodes a signer set and checks that its threshold can be met.
pub fn signer_set(what: &str, s: &SignerSetConfig) -> Result<TrustRoot, ConfigError> {
    let mut keys = HashMap::new();
    for (kid, b64) in &s.keys {
        keys.insert(kid.clone(), key(what, kid, b64)?);
    }
    // A threshold that can never be met (or is zero) is a configuration
    // mistake, not something to discover when the first bundle arrives. The
    // same key under two ids is one signer.
    let distinct: std::collections::HashSet<[u8; 32]> =
        keys.values().map(PublicKey::to_bytes).collect();
    if s.threshold < 1 || s.threshold > distinct.len() {
        return err(format!(
            "{what}: threshold {} with {} distinct keys",
            s.threshold,
            distinct.len()
        ));
    }
    Ok(TrustRoot {
        threshold: s.threshold,
        keys,
    })
}

impl TrustConfig {
    pub fn load(&self) -> Result<Trust, ConfigError> {
        let mut grant_issuers = HashMap::new();
        for (kid, g) in &self.grant_issuers {
            if g.issuer.is_empty() {
                return err(format!("trust.grantIssuers: {kid:?} has no issuer"));
            }
            grant_issuers.insert(
                kid.clone(),
                TrustedKey {
                    issuer: g.issuer.clone(),
                    key: key("trust.grantIssuers", kid, &g.public_key)?,
                },
            );
        }
        let mut lease_keys = HashMap::new();
        for (kid, b64) in &self.lease_keys {
            lease_keys.insert(kid.clone(), key("trust.leaseKeys", kid, b64)?);
        }
        Ok(Trust {
            grant_issuers,
            bundle_signers: signer_set("trust.bundleSigners", &self.bundle_signers)?,
            revocation_signers: signer_set("trust.revocationSigners", &self.revocation_signers)?,
            lease_keys,
        })
    }
}

/// Checks a name that ends up in an audience, a SPIFFE path or a file name.
pub fn check_name(what: &str, value: &str) -> Result<(), ConfigError> {
    let ok = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !value.starts_with('.');
    if ok {
        Ok(())
    } else {
        err(format!(
            "{what} must be 1-128 characters of [A-Za-z0-9._-] and not start with a dot"
        ))
    }
}

/// A parsed `https://host:port` control URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlEndpoint {
    pub host: String,
    pub port: u16,
}

impl ControlConfig {
    /// Only `https` is accepted; the path is fixed by the contract.
    pub fn endpoint(&self) -> Result<ControlEndpoint, ConfigError> {
        let uri: http::Uri = self
            .url
            .parse()
            .map_err(|_| ConfigError("control.url is not a URL".into()))?;
        if uri.scheme_str() != Some("https") {
            return err("control.url must use https");
        }
        if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
            return err("control.url must not carry a path or query");
        }
        let Some(host) = uri.host().filter(|h| !h.is_empty()) else {
            return err("control.url has no host");
        };
        if self.server_name.is_empty() {
            return err("control.serverName is required");
        }
        Ok(ControlEndpoint {
            host: host.to_owned(),
            port: uri.port_u16().unwrap_or(443),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";

    fn trust(json: &str) -> Result<Trust, ConfigError> {
        strictjson::decode::<TrustConfig>(json.as_bytes())
            .map_err(|e| ConfigError(e.to_string()))?
            .load()
    }

    #[test]
    fn trust_material() {
        let ok = format!(
            r#"{{"grantIssuers":{{"authz-1":{{"issuer":"stit://authz/eu-1","publicKey":"{KEY}"}}}},
                "bundleSigners":{{"threshold":1,"keys":{{"a":"{KEY}"}}}},
                "revocationSigners":{{"threshold":1,"keys":{{"r":"{KEY}"}}}},
                "leaseKeys":{{"l":"{KEY}"}}}}"#
        );
        let t = trust(&ok).unwrap();
        assert_eq!(t.grant_issuers["authz-1"].issuer, "stit://authz/eu-1");
        assert_eq!(t.bundle_signers.threshold, 1);
        assert!(t.lease_keys.contains_key("l"));

        assert!(
            trust(&ok.replace(
                "\"threshold\":1,\"keys\":{\"a\"",
                "\"threshold\":2,\"keys\":{\"a\""
            ))
            .is_err(),
            "unreachable threshold"
        );
        assert!(
            trust(&ok.replace(
                "\"threshold\":1,\"keys\":{\"r\"",
                "\"threshold\":0,\"keys\":{\"r\""
            ))
            .is_err(),
            "zero threshold"
        );
        let same_key_twice = ok.replace(
            &format!("\"threshold\":1,\"keys\":{{\"a\":\"{KEY}\"}}"),
            &format!("\"threshold\":2,\"keys\":{{\"a\":\"{KEY}\",\"b\":\"{KEY}\"}}"),
        );
        assert_ne!(same_key_twice, ok);
        assert!(
            trust(&same_key_twice).is_err(),
            "one key under two ids is one signer"
        );
        assert!(
            trust(&ok.replace(&format!("\"l\":\"{KEY}\""), "\"l\":\"AAAA\"")).is_err(),
            "short key"
        );
        assert!(
            trust(&ok.replace("\"leaseKeys\"", "\"leaseKeyz\"")).is_err(),
            "unknown member"
        );
        assert!(
            trust(&ok.replace("\"issuer\":\"stit://authz/eu-1\"", "\"issuer\":\"\"")).is_err(),
            "empty issuer"
        );
    }

    #[test]
    fn names_and_endpoints() {
        for good in ["connector-1", "belgrade-dc", "a.b_c", "X9"] {
            check_name("x", good).unwrap();
        }
        for bad in ["", "a/b", "..", ".hidden", "a b", "é", "a:b"] {
            assert!(check_name("x", bad).is_err(), "{bad:?}");
        }
        let c = |url: &str| {
            ControlConfig {
                url: url.into(),
                server_name: "control.stit.internal".into(),
            }
            .endpoint()
        };
        assert_eq!(
            c("https://127.0.0.1:8443").unwrap(),
            ControlEndpoint {
                host: "127.0.0.1".into(),
                port: 8443
            }
        );
        assert_eq!(
            c("https://control.example/").unwrap(),
            ControlEndpoint {
                host: "control.example".into(),
                port: 443
            }
        );
        assert!(c("http://127.0.0.1:8443").is_err());
        assert!(c("https://127.0.0.1:8443/other").is_err());
        assert!(c("127.0.0.1:8443").is_err());
        assert!(ControlConfig {
            url: "https://x".into(),
            server_name: String::new()
        }
        .endpoint()
        .is_err());
    }
}
