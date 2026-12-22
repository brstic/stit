//! TLS 1.3 client configuration with pinned CA and SPIFFE identity.
//!
//! Peers are authenticated by the chain to the organisation CA **and** the
//! URI SAN of the leaf certificate (contracts §6.1). The configured server
//! name is checked by rustls like a hostname, but it is not the identity: a
//! certificate from the right CA with the right DNS name and the wrong URI is
//! refused.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::config::TlsFiles;

/// ALPN protocol of the reverse tunnel (contracts §6.2).
pub const ALPN_TUNNEL: &[u8] = b"stit-tunnel/1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsError(pub String);

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tls: {}", self.0)
    }
}

impl std::error::Error for TlsError {}

/// The crypto provider (ring).
///
/// rustls deprecates this constructor only because *ring* has no
/// post-quantum key exchange; classical X25519/P-256 TLS 1.3 is what the
/// contract asks for. *ring* is kept because the alternative (aws-lc-rs)
/// needs a full C/CMake toolchain for every target.
pub fn provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

/// This instance's certificate chain and key plus the pinned CA.
pub struct Identity {
    pub chain: Vec<CertificateDer<'static>>,
    pub key: PrivateKeyDer<'static>,
    pub roots: Arc<RootCertStore>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("chain_len", &self.chain.len())
            .finish_non_exhaustive()
    }
}

/// Loads the PEM files named in the configuration.
pub fn load_identity(files: &TlsFiles) -> Result<Identity, TlsError> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&files.cert)
        .map_err(|e| TlsError(format!("{}: {e}", files.cert.display())))?
        .collect::<Result<_, _>>()
        .map_err(|e| TlsError(format!("{}: {e}", files.cert.display())))?;
    if chain.is_empty() {
        return Err(TlsError(format!(
            "{}: no certificate",
            files.cert.display()
        )));
    }
    // The error of a key file is reported without its content.
    let key = PrivateKeyDer::from_pem_file(&files.key)
        .map_err(|_| TlsError(format!("{}: no usable private key", files.key.display())))?;
    let mut roots = RootCertStore::empty();
    let cas = CertificateDer::pem_file_iter(&files.ca)
        .map_err(|e| TlsError(format!("{}: {e}", files.ca.display())))?;
    for ca in cas {
        let ca = ca.map_err(|e| TlsError(format!("{}: {e}", files.ca.display())))?;
        if is_workload_ca(&ca) {
            return Err(TlsError(format!(
                "{}: a workload CA cannot vouch for the control plane or a relay",
                files.ca.display()
            )));
        }
        roots
            .add(ca)
            .map_err(|e| TlsError(format!("{}: {e}", files.ca.display())))?;
    }
    if roots.is_empty() {
        return Err(TlsError(format!(
            "{}: no CA certificate",
            files.ca.display()
        )));
    }
    Ok(Identity {
        chain,
        key,
        roots: Arc::new(roots),
    })
}

/// A CA limited to the applications of one environment names them in its URI:
/// `spiffe://<trust-domain>/tenant/…`. This side only ever talks to the
/// control plane and to relays, for which such a CA must not count.
fn is_workload_ca(der: &[u8]) -> bool {
    uri_sans(der).is_ok_and(|uris| {
        uris.iter().any(|u| {
            u.strip_prefix("spiffe://")
                .and_then(|r| r.split_once('/'))
                .is_some_and(|(_, path)| !path.is_empty())
        })
    })
}

/// The SPIFFE identity a peer must present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpiffeId {
    /// The URI SAN must equal this string.
    Exact(String),
    /// The URI SAN must start with this string and continue with exactly one
    /// non-empty path segment.
    Child(String),
}

impl SpiffeId {
    /// `spiffe://<trust-domain>/control`
    pub fn control(trust_domain: &str) -> Self {
        SpiffeId::Exact(format!("spiffe://{trust_domain}/control"))
    }

    /// `spiffe://<trust-domain>/relay/<zone>`
    pub fn relay(trust_domain: &str) -> Self {
        SpiffeId::Child(format!("spiffe://{trust_domain}/relay/"))
    }

    pub fn matches(&self, uri: &str) -> bool {
        match self {
            SpiffeId::Exact(want) => uri == want,
            SpiffeId::Child(prefix) => uri.strip_prefix(prefix.as_str()).is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            }),
        }
    }
}

/// A trust domain is a lowercase DNS-like name; it is interpolated into the
/// expected URI, so anything else is refused at start-up.
pub fn check_trust_domain(td: &str) -> Result<(), TlsError> {
    let ok = !td.is_empty()
        && td.len() <= 255
        && td.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        });
    if ok {
        Ok(())
    } else {
        Err(TlsError(
            "trustDomain must be a lowercase name of [a-z0-9._-]".into(),
        ))
    }
}

/// The URI SANs of a DER certificate.
pub fn uri_sans(der: &[u8]) -> Result<Vec<String>, TlsError> {
    let (rest, cert) = X509Certificate::from_der(der)
        .map_err(|_| TlsError("certificate does not parse".into()))?;
    if !rest.is_empty() {
        return Err(TlsError("trailing data after certificate".into()));
    }
    let san = cert
        .subject_alternative_name()
        .map_err(|_| TlsError("invalid subjectAltName".into()))?;
    Ok(san
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    GeneralName::URI(u) => Some((*u).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default())
}

/// Requires exactly one URI SAN (as an X.509-SVID has) and that it matches.
pub fn check_spiffe(der: &[u8], expect: &SpiffeId) -> Result<String, TlsError> {
    let mut uris = uri_sans(der)?;
    match (uris.pop(), uris.is_empty()) {
        (Some(uri), true) if expect.matches(&uri) => Ok(uri),
        (Some(_), true) => Err(TlsError(
            "peer certificate carries another SPIFFE identity".into(),
        )),
        (None, _) => Err(TlsError("peer certificate carries no URI SAN".into())),
        (Some(_), false) => Err(TlsError(
            "peer certificate carries more than one URI SAN".into(),
        )),
    }
}

#[derive(Debug)]
struct SpiffeServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expect: SpiffeId,
}

impl ServerCertVerifier for SpiffeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Chain to the pinned CA, validity period and the configured name.
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        // And the identity.
        check_spiffe(end_entity.as_ref(), &self.expect).map_err(|_| {
            rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A TLS 1.3-only client configuration that presents `identity` and accepts
/// only a server that chains to the pinned CA and carries `expect`.
pub fn client_config(
    identity: &Identity,
    expect: SpiffeId,
    alpn: &[&[u8]],
) -> Result<ClientConfig, TlsError> {
    let provider = provider();
    let inner =
        WebPkiServerVerifier::builder_with_provider(identity.roots.clone(), provider.clone())
            .build()
            .map_err(|e| TlsError(format!("verifier: {e}")))?;
    let verifier = Arc::new(SpiffeServerVerifier { inner, expect });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TlsError(format!("protocol versions: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(identity.chain.clone(), identity.key.clone_key())
        .map_err(|e| TlsError(format!("client certificate: {e}")))?;
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

/// Parses the configured server name.
pub fn server_name(name: &str) -> Result<ServerName<'static>, TlsError> {
    ServerName::try_from(name.to_owned())
        .map_err(|_| TlsError(format!("{name:?} is not a valid server name")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spiffe_matching() {
        let control = SpiffeId::control("stit.example");
        assert!(control.matches("spiffe://stit.example/control"));
        assert!(!control.matches("spiffe://stit.example/control/"));
        assert!(!control.matches("spiffe://stit.example/controller"));
        assert!(!control.matches("spiffe://evil.example/control"));
        assert!(!control.matches("spiffe://stit.example/relay/eu-1"));

        let relay = SpiffeId::relay("stit.example");
        assert!(relay.matches("spiffe://stit.example/relay/eu-1"));
        assert!(!relay.matches("spiffe://stit.example/relay/"));
        assert!(!relay.matches("spiffe://stit.example/relay"));
        assert!(!relay.matches("spiffe://stit.example/relay/eu-1/extra"));
        assert!(!relay.matches("spiffe://stit.example/relay/eu-1?x=1"));
        assert!(!relay.matches("spiffe://stit.example/control"));
        assert!(!relay.matches("spiffe://stit.example.evil/relay/eu-1"));
        assert!(!relay.matches(
            "spiffe://stit.example/tenant/workshop/env/production/site/x/connector/relay"
        ));
    }

    #[test]
    fn trust_domain_syntax() {
        check_trust_domain("stit.example").unwrap();
        for bad in [
            "",
            "Stit.Example",
            "stit.example/relay",
            "a b",
            "stit.example:443",
        ] {
            assert!(check_trust_domain(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn uri_san_extraction_and_identity_check() {
        let pki = crate::testkit::Pki::new("stit.example");
        let relay = pki.issue("relay.stit.internal", &["spiffe://stit.example/relay/eu-1"]);
        let der = relay.cert_der();
        assert_eq!(
            uri_sans(&der).unwrap(),
            vec!["spiffe://stit.example/relay/eu-1".to_owned()]
        );
        assert!(check_spiffe(&der, &SpiffeId::relay("stit.example")).is_ok());
        assert!(check_spiffe(&der, &SpiffeId::control("stit.example")).is_err());
        assert!(check_spiffe(&der, &SpiffeId::relay("other.example")).is_err());

        let none = pki.issue("relay.stit.internal", &[]);
        assert!(check_spiffe(&none.cert_der(), &SpiffeId::relay("stit.example")).is_err());
        let two = pki.issue(
            "relay.stit.internal",
            &[
                "spiffe://stit.example/relay/eu-1",
                "spiffe://stit.example/control",
            ],
        );
        assert!(check_spiffe(&two.cert_der(), &SpiffeId::relay("stit.example")).is_err());
        assert!(check_spiffe(&two.cert_der(), &SpiffeId::control("stit.example")).is_err());
        assert!(uri_sans(b"not a certificate").is_err());
    }

    #[test]
    fn a_workload_ca_is_not_taken() {
        let pki = crate::testkit::Pki::with_uri(
            "stit.example",
            "spiffe://stit.example/tenant/t/env/e/workload",
        );
        let files = pki.control().write_files(&pki);
        let err = load_identity(&files).unwrap_err();
        assert!(err.0.contains("workload CA"), "{err}");
    }

    #[test]
    fn identity_loading() {
        let pki = crate::testkit::Pki::new("stit.example");
        let leaf = pki.issue(
            "connector",
            &["spiffe://stit.example/tenant/t/env/e/site/s/connector/c"],
        );
        let files = leaf.write_files(&pki);
        let id = load_identity(&files).unwrap();
        assert_eq!(id.chain.len(), 1);
        assert!(!format!("{id:?}").contains("BEGIN"));
        let cfg = client_config(&id, SpiffeId::control("stit.example"), &[ALPN_TUNNEL]).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![ALPN_TUNNEL.to_vec()]);

        let mut missing = files.clone();
        missing.key = files.ca.clone();
        assert!(
            load_identity(&missing).is_err(),
            "a certificate is not a key"
        );
        let mut missing = files.clone();
        missing.ca = files.key.clone();
        assert!(load_identity(&missing).is_err(), "a key is not a CA");
        let mut missing = files;
        missing.cert = "/nonexistent/cert.pem".into();
        assert!(load_identity(&missing).is_err());
    }
}
