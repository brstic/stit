//! Test support: a throwaway PKI, signing keys for every trust root and a
//! fake control plane. Compiled for this crate's own tests and, through the
//! `testkit` feature, for the integration tests of the binaries. Panics on
//! failure, as test code may.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::missing_panics_doc)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use serde_json::{json, Value as Json};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use stit_core::clock::SharedClock;
use stit_core::dsse::{Envelope, TrustRoot};
use stit_core::grant::{self, Claims, Confirm, TrustedKey};
use stit_core::jose::{unb64, PrivateKey};
use stit_core::{bundle, id, lease, revocation};

use crate::config::{TlsFiles, Trust};
use crate::node::{Kind, NodeConfig};
use crate::tls;

/// The instant the golden vectors use.
pub const T0: i64 = 1_797_465_600;
pub const TENANT: &str = "workshop";
pub const ENVIRONMENT: &str = "production";
pub const SITE: &str = "belgrade-dc";
pub const TRUST_DOMAIN: &str = "stit.example";
pub const ISSUER_ID: &str = "stit://authz/test";
pub const ISSUER_KID: &str = "authz-test";

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a fresh directory under `<workspace>/target/test-tmp`, so tests
/// never write outside the workspace and `cargo clean` removes whatever a
/// failed test leaves behind.
pub fn temp_dir(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-tmp");
    let dir = root.join(format!(
        "{name}-{}-{n}-{}",
        std::process::id(),
        id::new_id().unwrap()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

/// A directory removed on drop.
#[derive(Debug)]
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        Self(temp_dir(name))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---- PKI -------------------------------------------------------------------

/// A throwaway organisation CA.
pub struct Pki {
    pub trust_domain: String,
    issuer: Issuer<'static, KeyPair>,
    pub ca_pem: String,
    dir: TempDir,
}

/// A leaf certificate and its key.
#[derive(Clone)]
pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
}

impl Pki {
    pub fn new(trust_domain: &str) -> Self {
        Self::with_uri(trust_domain, &format!("spiffe://{trust_domain}"))
    }

    /// A CA whose certificate carries this URI.
    pub fn with_uri(trust_domain: &str, uri: &str) -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .subject_alt_names
            .push(SanType::URI(uri.try_into().unwrap()));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, format!("{trust_domain} test CA"));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca = params.self_signed(&key).unwrap();
        Self {
            trust_domain: trust_domain.to_owned(),
            ca_pem: ca.pem(),
            issuer: Issuer::new(params, key),
            dir: TempDir::new("pki"),
        }
    }

    /// Issues a leaf with one DNS SAN and the given URI SANs.
    pub fn issue(&self, dns_name: &str, uris: &[&str]) -> Leaf {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec![dns_name.to_owned()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, dns_name);
        for uri in uris {
            params
                .subject_alt_names
                .push(SanType::URI((*uri).try_into().unwrap()));
        }
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }

    pub fn control(&self) -> Leaf {
        self.issue(
            "control.stit.internal",
            &[&format!("spiffe://{}/control", self.trust_domain)],
        )
    }

    pub fn relay(&self, zone: &str) -> Leaf {
        self.issue(
            "relay.stit.internal",
            &[&format!("spiffe://{}/relay/{zone}", self.trust_domain)],
        )
    }

    pub fn instance(&self, role: &str, name: &str) -> Leaf {
        self.issue(
            name,
            &[&format!(
                "spiffe://{}/tenant/{TENANT}/env/{ENVIRONMENT}/site/{SITE}/{role}/{name}",
                self.trust_domain
            )],
        )
    }

    pub fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(self.ca_pem.as_bytes()).unwrap())
            .unwrap();
        Arc::new(roots)
    }
}

impl Leaf {
    pub fn cert_der(&self) -> Vec<u8> {
        CertificateDer::from_pem_slice(self.cert_pem.as_bytes())
            .unwrap()
            .as_ref()
            .to_vec()
    }

    /// Writes `cert.pem`, `key.pem` and `ca.pem` into a fresh directory owned
    /// by the PKI (removed when the PKI is dropped).
    pub fn write_files(&self, pki: &Pki) -> TlsFiles {
        let dir = pki
            .dir
            .path()
            .join(format!("leaf-{}", COUNTER.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        let files = TlsFiles {
            cert: dir.join("cert.pem"),
            key: dir.join("key.pem"),
            ca: dir.join("ca.pem"),
        };
        std::fs::write(&files.cert, &self.cert_pem).unwrap();
        std::fs::write(&files.key, &self.key_pem).unwrap();
        std::fs::write(&files.ca, &pki.ca_pem).unwrap();
        files
    }

    /// A TLS 1.3 server configuration that requires a client certificate
    /// from the PKI.
    pub fn server_config(&self, pki: &Pki, alpn: &[&[u8]]) -> Arc<ServerConfig> {
        let provider = tls::provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(pki.roots(), provider.clone())
            .build()
            .unwrap();
        let chain = vec![CertificateDer::from_pem_slice(self.cert_pem.as_bytes()).unwrap()];
        let key = PrivateKeyDer::from_pem_slice(self.key_pem.as_bytes()).unwrap();
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .unwrap();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(cfg)
    }
}

// ---- signers ---------------------------------------------------------------

/// Every private key the control plane, the authorization service and a
/// client would hold.
#[derive(Clone)]
pub struct Signers {
    pub bundle_a: PrivateKey,
    pub bundle_b: PrivateKey,
    pub revocation: PrivateKey,
    pub lease: PrivateKey,
    pub issuer: PrivateKey,
    pub client: PrivateKey,
    /// A key nobody trusts.
    pub stranger: PrivateKey,
}

impl Default for Signers {
    fn default() -> Self {
        Self::new()
    }
}

impl Signers {
    pub fn new() -> Self {
        let k = |b: u8| PrivateKey::from_seed(&[b; 32]);
        Self {
            bundle_a: k(11),
            bundle_b: k(12),
            revocation: k(21),
            lease: k(31),
            issuer: k(41),
            client: k(51),
            stranger: k(99),
        }
    }

    pub fn trust(&self) -> Trust {
        Trust {
            grant_issuers: [(
                ISSUER_KID.to_owned(),
                TrustedKey {
                    issuer: ISSUER_ID.into(),
                    key: self.issuer.public(),
                },
            )]
            .into(),
            bundle_signers: TrustRoot {
                threshold: 2,
                keys: [
                    ("policy-a".to_owned(), self.bundle_a.public()),
                    ("policy-b".to_owned(), self.bundle_b.public()),
                ]
                .into(),
            },
            revocation_signers: TrustRoot {
                threshold: 1,
                keys: [("revocation-1".to_owned(), self.revocation.public())].into(),
            },
            lease_keys: [("lease-1".to_owned(), self.lease.public())].into(),
        }
    }

    /// The `trust` member of a configuration file.
    pub fn trust_json(&self) -> Json {
        json!({
            "grantIssuers": {ISSUER_KID: {"issuer": ISSUER_ID, "publicKey": self.issuer.public().to_b64url()}},
            "bundleSigners": {"threshold": 2, "keys": {"policy-a": self.bundle_a.public().to_b64url(), "policy-b": self.bundle_b.public().to_b64url()}},
            "revocationSigners": {"threshold": 1, "keys": {"revocation-1": self.revocation.public().to_b64url()}},
            "leaseKeys": {"lease-1": self.lease.public().to_b64url()},
        })
    }

    pub fn node_config(&self, instance: &str, kind: Kind, state_dir: &Path) -> NodeConfig {
        NodeConfig {
            instance: instance.to_owned(),
            kind,
            tenant: TENANT.into(),
            environment: ENVIRONMENT.into(),
            site: SITE.into(),
            state_dir: state_dir.to_path_buf(),
            targets: vec!["all".into(), format!("site:{SITE}")],
            trust: self.trust(),
            version: stit_core::VERSION.into(),
            max_queued_events: 10_000,
        }
    }

    pub fn unsigned_bundle(
        &self,
        revision: i64,
        content: &str,
        epoch: i64,
        not_before: i64,
        not_after: i64,
    ) -> Envelope {
        let set = revocation::Set {
            epoch,
            ..Default::default()
        };
        bundle::seal(
            TENANT,
            ENVIRONMENT,
            revision,
            &format!("site:{SITE}"),
            "0.1.0",
            (not_before, not_after),
            content.as_bytes(),
            &set,
        )
        .unwrap()
    }

    /// A bundle signed by both policy signers.
    pub fn bundle(
        &self,
        revision: i64,
        content: &str,
        epoch: i64,
        not_before: i64,
        not_after: i64,
    ) -> Envelope {
        let mut e = self.unsigned_bundle(revision, content, epoch, not_before, not_after);
        e.sign("policy-a", &self.bundle_a).unwrap();
        e.sign("policy-b", &self.bundle_b).unwrap();
        e
    }

    fn notice_envelope(
        &self,
        tenant: &str,
        environment: &str,
        epoch: i64,
        grants: &[&str],
        sessions: &[&str],
        key: &PrivateKey,
    ) -> Envelope {
        let n = revocation::Notice {
            tenant: tenant.into(),
            environment: environment.into(),
            issued_at: T0,
            set: revocation::Set {
                epoch,
                grants: grants.iter().map(|s| (*s).to_owned()).collect(),
                sessions: sessions.iter().map(|s| (*s).to_owned()).collect(),
                ..Default::default()
            },
        };
        revocation::seal_notice(&n, "revocation-1", key).unwrap()
    }

    pub fn notice(&self, epoch: i64, grants: &[&str], sessions: &[&str]) -> Envelope {
        self.notice_envelope(
            TENANT,
            ENVIRONMENT,
            epoch,
            grants,
            sessions,
            &self.revocation,
        )
    }

    /// A notice that voids what `workload` was issued up to `at`.
    pub fn workload_notice(&self, epoch: i64, workload: &str, at: i64) -> Envelope {
        let n = revocation::Notice {
            tenant: TENANT.into(),
            environment: ENVIRONMENT.into(),
            issued_at: T0,
            set: revocation::Set {
                epoch,
                workloads: [(workload.to_owned(), at)].into(),
                ..Default::default()
            },
        };
        revocation::seal_notice(&n, "revocation-1", &self.revocation).unwrap()
    }

    /// A notice under the trusted key id, signed with a key nobody trusts.
    pub fn forged_notice(&self, epoch: i64, grants: &[&str]) -> Envelope {
        self.notice_envelope(TENANT, ENVIRONMENT, epoch, grants, &[], &self.stranger)
    }

    pub fn notice_for(&self, tenant: &str, environment: &str, epoch: i64) -> Envelope {
        self.notice_envelope(tenant, environment, epoch, &[], &[], &self.revocation)
    }

    fn lease_with(
        &self,
        instance: &str,
        iat: i64,
        ttl: i64,
        revision: i64,
        epoch: i64,
        key: &PrivateKey,
    ) -> String {
        let c = lease::Claims {
            issuer: "stit://control/test".into(),
            instance: instance.into(),
            tenant: TENANT.into(),
            environment: ENVIRONMENT.into(),
            issued_at: iat,
            expires: iat + ttl,
            revision,
            revocation_epoch: epoch,
        };
        lease::issue(&c, "lease-1", key).unwrap()
    }

    pub fn lease(&self, instance: &str, iat: i64, ttl: i64, revision: i64, epoch: i64) -> String {
        self.lease_with(instance, iat, ttl, revision, epoch, &self.lease)
    }

    pub fn forged_lease(&self, instance: &str, iat: i64, ttl: i64) -> String {
        self.lease_with(instance, iat, ttl, 0, 0, &self.stranger)
    }

    /// Valid claims for a private access grant to `service` at this site.
    pub fn grant_claims(&self, service: &str, now: i64, ttl: i64) -> Claims {
        Claims {
            issuer: ISSUER_ID.into(),
            audience: format!("connector:{SITE}"),
            tenant: TENANT.into(),
            environment: ENVIRONMENT.into(),
            subject: "user:mila".into(),
            service: service.into(),
            operation: "connect".into(),
            issued_at: now,
            expires: now + ttl,
            id: format!("grant-{}", id::new_id().unwrap()),
            policy_revision: 1,
            confirm: Confirm {
                jkt: self.client.public().thumbprint(),
            },
            max_uses: 1,
            session: "sess-1".into(),
            policy: "ops".into(),
            ..Default::default()
        }
    }

    pub fn grant(&self, claims: &Claims) -> String {
        grant::issue(claims, ISSUER_KID, &self.issuer).unwrap()
    }

    /// A fresh proof of possession by the client key.
    pub fn proof(&self, grant_token: &str, audience: &str, now: i64) -> String {
        grant::prove(
            grant_token,
            audience,
            &self.client,
            now,
            &id::new_id().unwrap(),
        )
        .unwrap()
    }
}

// ---- fake control plane ----------------------------------------------------

/// What the fake control plane offers and what it has seen.
#[derive(Default)]
pub struct ControlState {
    /// Offered when its revision is above the reported one (or always, with
    /// `force_bundle`).
    pub bundle: Option<Envelope>,
    pub force_bundle: bool,
    /// Offered when its epoch is above the reported one.
    pub notice: Option<Envelope>,
    /// Lifetime of issued leases; `0` issues none.
    pub lease_ttl: i64,
    pub lease_revision: i64,
    pub lease_epoch: i64,
    /// Answer `503` instead.
    pub fail: bool,
    pub requests: Vec<Json>,
    pub events: BTreeMap<u64, Json>,
    pub acks: Vec<Json>,
    pub evidence: Vec<Json>,
    pub inventories: Vec<Json>,
    /// URI SANs presented by clients.
    pub peers: Vec<String>,
}

impl ControlState {
    /// Highest contiguous event `seq` stored.
    pub fn events_acked(&self) -> u64 {
        let mut n = 0;
        while self.events.contains_key(&(n + 1)) {
            n += 1;
        }
        n
    }

    pub fn events_of(&self, kind: &str) -> Vec<Json> {
        self.events
            .values()
            .filter(|e| e["type"] == kind)
            .cloned()
            .collect()
    }
}

fn peek(e: &Envelope, pointer: &str) -> i64 {
    let payload: Json = serde_json::from_slice(&unb64(&e.payload).unwrap()).unwrap();
    payload.pointer(pointer).and_then(Json::as_i64).unwrap_or(0)
}

/// A minimal HTTPS control plane with mutual TLS. It answers immediately
/// (no long poll).
pub struct FakeControl {
    pub addr: SocketAddr,
    pub state: Arc<Mutex<ControlState>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeControl {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeControl {
    pub async fn start(pki: &Pki, signers: Signers, clock: SharedClock) -> Self {
        Self::start_with_cert(pki, &pki.control(), signers, clock).await
    }

    /// Like [`FakeControl::start`] with a chosen server certificate, to test
    /// that a wrong identity is refused.
    pub async fn start_with_cert(
        pki: &Pki,
        leaf: &Leaf,
        signers: Signers,
        clock: SharedClock,
    ) -> Self {
        let acceptor = TlsAcceptor::from(leaf.server_config(pki, &[b"h2", b"http/1.1"]));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(ControlState {
            lease_ttl: 60,
            ..Default::default()
        }));
        let shared = state.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, state, signers, clock) = (
                    acceptor.clone(),
                    shared.clone(),
                    signers.clone(),
                    clock.clone(),
                );
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let peer = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|c| tls::uri_sans(c.as_ref()).ok())
                        .and_then(|mut u| u.pop())
                        .unwrap_or_default();
                    let service = service_fn(move |req: Request<Incoming>| {
                        let (state, signers, clock, peer) =
                            (state.clone(), signers.clone(), clock.clone(), peer.clone());
                        async move {
                            Ok::<_, std::convert::Infallible>(
                                handle(req, &state, &signers, &clock, peer).await,
                            )
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        Self { addr, state, task }
    }

    pub fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    /// Runs `f` on the state.
    pub fn with<R>(&self, f: impl FnOnce(&mut ControlState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }
}

fn respond(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

async fn handle(
    req: Request<Incoming>,
    state: &Mutex<ControlState>,
    signers: &Signers,
    clock: &SharedClock,
    peer: String,
) -> Response<Full<Bytes>> {
    if req.method() != Method::POST || req.uri().path() != crate::control::SYNC_PATH {
        return respond(StatusCode::NOT_FOUND, "{}".into());
    }
    let Ok(body) = req.into_body().collect().await else {
        return respond(StatusCode::BAD_REQUEST, "{}".into());
    };
    let Ok(body) = serde_json::from_slice::<Json>(&body.to_bytes()) else {
        return respond(StatusCode::BAD_REQUEST, "{}".into());
    };
    let mut st = state.lock().unwrap();
    st.peers.push(peer);
    if st.fail {
        return respond(StatusCode::SERVICE_UNAVAILABLE, "{}".into());
    }
    for e in body["events"].as_array().into_iter().flatten() {
        if let Some(seq) = e["seq"].as_u64() {
            st.events.entry(seq).or_insert_with(|| e.clone());
        }
    }
    st.acks
        .extend(body["acks"].as_array().into_iter().flatten().cloned());
    st.evidence
        .extend(body["evidence"].as_array().into_iter().flatten().cloned());
    if let Some(inv) = body.get("inventory") {
        st.inventories.push(inv.clone());
    }
    let reported_revision = body["revision"].as_i64().unwrap_or(0);
    let reported_epoch = body["revocationEpoch"].as_i64().unwrap_or(0);
    let instance = body["instance"].as_str().unwrap_or_default().to_owned();
    let bundle = st
        .bundle
        .as_ref()
        .filter(|b| st.force_bundle || peek(b, "/revision") > reported_revision)
        .map(|b| serde_json::from_slice::<Json>(&b.to_json()).unwrap());
    let notice = st
        .notice
        .as_ref()
        .filter(|n| peek(n, "/set/epoch") > reported_epoch)
        .map(|n| serde_json::from_slice::<Json>(&n.to_json()).unwrap());
    let lease = if st.lease_ttl > 0 {
        signers.lease(
            &instance,
            clock.now_unix(),
            st.lease_ttl,
            st.lease_revision,
            st.lease_epoch,
        )
    } else {
        String::new()
    };
    let response = json!({"bundle": bundle, "revocations": notice, "lease": lease, "eventsAcked": st.events_acked()});
    st.requests.push(body);
    respond(StatusCode::OK, response.to_string())
}
