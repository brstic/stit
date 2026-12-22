//! The signed policy bundle (contracts §4.1, §4.2).
//!
//! An agent activates a bundle only if a threshold of independently held
//! signer keys signed it, it is addressed to this agent, the content hash
//! matches, the agent is new enough, the revision is strictly greater than the
//! active one, the embedded revocation list is not older than the one already
//! held and the activation window is open.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::canon;
use crate::clock::SharedClock;
use crate::dsse::{self, Envelope, TrustRoot};
use crate::fsutil;
use crate::jose::unb64;
use crate::revocation;
use crate::strictjson::{self, Value};

/// DSSE payload type of a bundle manifest.
pub const PAYLOAD_TYPE: &str = "application/vnd.stit.bundle.v1+json";
/// The manifest schema this build understands.
pub const SCHEMA_VERSION: i64 = 1;
/// File name of the active bundle inside the state directory.
pub const ACTIVE_NAME: &str = "active.json";

/// Stable rejection codes reported back to the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    Malformed,
    BadSignature,
    SignerThreshold,
    SchemaUnsupported,
    WrongTenant,
    WrongTarget,
    ContentHashMismatch,
    AgentTooOld,
    StaleRevision,
    RevocationRegression,
    NotYetActive,
    Expired,
    /// Not a verification result: the verified bundle could not be written.
    ActivationFailed,
}

impl Reason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::Malformed => "bundle_malformed",
            Reason::BadSignature => "bundle_bad_signature",
            Reason::SignerThreshold => "bundle_signer_threshold",
            Reason::SchemaUnsupported => "bundle_schema_unsupported",
            Reason::WrongTenant => "bundle_wrong_tenant",
            Reason::WrongTarget => "bundle_wrong_target",
            Reason::ContentHashMismatch => "bundle_content_hash_mismatch",
            Reason::AgentTooOld => "bundle_agent_too_old",
            Reason::StaleRevision => "bundle_stale_revision",
            Reason::RevocationRegression => "bundle_revocation_regression",
            Reason::NotYetActive => "bundle_not_yet_active",
            Reason::Expired => "bundle_expired",
            Reason::ActivationFailed => "bundle_activation_failed",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for Reason {}

/// The manifest members other than `content`, decoded strictly.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestWire {
    #[serde(rename = "schemaVersion", default)]
    schema_version: i64,
    #[serde(default)]
    tenant: String,
    #[serde(default)]
    environment: String,
    #[serde(default)]
    revision: i64,
    #[serde(default)]
    target: String,
    #[serde(rename = "minAgentVersion", default)]
    min_agent_version: String,
    #[serde(rename = "createdAt", default)]
    created_at: i64,
    #[serde(rename = "notBefore", default)]
    not_before: i64,
    #[serde(rename = "notAfter", default)]
    not_after: i64,
    #[serde(rename = "contentHash", default)]
    content_hash: String,
    #[serde(default)]
    #[allow(dead_code)]
    content: Option<IgnoredAny>,
    #[serde(default)]
    revocations: revocation::Set,
    #[serde(rename = "rollbackOf", default)]
    rollback_of: i64,
}

/// The signed payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub schema_version: i64,
    pub tenant: String,
    pub environment: String,
    pub revision: i64,
    pub target: String,
    pub min_agent_version: String,
    pub created_at: i64,
    pub not_before: i64,
    pub not_after: i64,
    pub content_hash: String,
    /// The content exactly as signed (member order preserved).
    pub content: Option<Value>,
    pub revocations: revocation::Set,
    pub rollback_of: i64,
}

impl Manifest {
    /// Decodes a manifest strictly (unknown members are errors).
    pub fn decode(payload: &[u8]) -> Result<Self, strictjson::Error> {
        let v = strictjson::parse(payload)?;
        let w: ManifestWire = strictjson::from_value(&v)?;
        Ok(Self {
            schema_version: w.schema_version,
            tenant: w.tenant,
            environment: w.environment,
            revision: w.revision,
            target: w.target,
            min_agent_version: w.min_agent_version,
            created_at: w.created_at,
            not_before: w.not_before,
            not_after: w.not_after,
            content_hash: w.content_hash,
            content: v.get("content").cloned(),
            revocations: w.revocations,
            rollback_of: w.rollback_of,
        })
    }

    /// The part agents read (§4.2).
    pub fn parsed_content(&self) -> Result<Content, strictjson::Error> {
        match &self.content {
            Some(v) => Content::from_value(v),
            None => Err(strictjson::Error::Type("bundle has no content".into())),
        }
    }
}

/// `"sha256:<hex>"` over the canonical form of `content`.
pub fn content_hash(content: &Value) -> Result<String, canon::Error> {
    Ok(format!("sha256:{}", canon::hash(content)?))
}

/// Per service limits. A zero value means "use the enforcement point's
/// default".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
pub struct ServiceLimits {
    #[serde(rename = "maxFlowsPerSession", default)]
    pub max_flows_per_session: u32,
    #[serde(rename = "idleTimeoutSeconds", default)]
    pub idle_timeout_seconds: u32,
    #[serde(rename = "connectTimeoutSeconds", default)]
    pub connect_timeout_seconds: u32,
}

/// What may be read from a service with protocol `modbus`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ModbusRule {
    pub units: Vec<u8>,
    pub read: Vec<ModbusRange>,
    #[serde(rename = "maxRequestsPerSecond")]
    pub max_requests_per_second: u32,
}

/// `count` values of a table, starting at address `from`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ModbusRange {
    pub table: String,
    pub from: u32,
    pub count: u32,
}

/// A privately reachable service. Unknown members are ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Service {
    pub name: String,
    #[serde(default)]
    pub site: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub critical: bool,
    #[serde(default)]
    pub limits: ServiceLimits,
    /// Names of the access rules that currently open this service. A grant
    /// issued under a rule that is no longer listed opens nothing.
    #[serde(default)]
    pub policies: Vec<String>,
    #[serde(default)]
    pub modbus: Option<ModbusRule>,
}

/// The rule name carried by emergency ("break-glass") grants. It is not a
/// rule of the policy and is therefore never withdrawn by a release.
pub const BREAK_GLASS: &str = "break-glass";

impl Service {
    /// Whether a grant issued under `rule` may still be used here.
    pub fn admits(&self, rule: &str) -> bool {
        // The control plane emits the names sorted; a list that is not sorted
        // is still answered correctly, only more slowly.
        rule == BREAK_GLASS
            || self
                .policies
                .binary_search_by(|p| p.as_str().cmp(rule))
                .is_ok()
            || (!self.policies.is_sorted() && self.policies.iter().any(|p| p == rule))
    }
}

#[derive(Debug, Deserialize)]
struct WorkloadWire {
    name: String,
    #[serde(default)]
    site: String,
    #[serde(rename = "imageDigest", default)]
    image_digest: String,
    #[serde(default)]
    profile: String,
}

/// A workload whose isolation the host agent verifies. Unknown members are
/// ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workload {
    pub name: String,
    pub site: String,
    pub image_digest: String,
    pub profile: String,
    /// The sandbox profile (§7.1) exactly as signed.
    pub sandbox: Option<Value>,
    /// The isolation probes (§7.2) exactly as signed.
    pub probes: Option<Value>,
    /// The nftables output chain for the workload's account (contracts
    /// §7.3), when the workload has an account of its own.
    pub nftables: Option<String>,
}

/// The sections of `content` agents read; everything else is ignored.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Content {
    pub services: Vec<Service>,
    pub workloads: Vec<Workload>,
}

impl Content {
    pub fn from_value(v: &Value) -> Result<Self, strictjson::Error> {
        let Value::Object(_) = v else {
            return Err(strictjson::Error::Type(
                "bundle content is not an object".into(),
            ));
        };
        let mut out = Content::default();
        if let Some(services) = v.get("services") {
            out.services = strictjson::from_value(services)?;
        }
        if let Some(workloads) = v.get("workloads") {
            let Some(items) = workloads.as_array() else {
                return Err(strictjson::Error::Type("workloads is not an array".into()));
            };
            for item in items {
                let w: WorkloadWire = strictjson::from_value(item)?;
                out.workloads.push(Workload {
                    name: w.name,
                    site: w.site,
                    image_digest: w.image_digest,
                    profile: w.profile,
                    sandbox: item.get("sandbox").filter(|s| **s != Value::Null).cloned(),
                    probes: item.get("probes").filter(|s| **s != Value::Null).cloned(),
                    nftables: item
                        .get("nftables")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                });
            }
        }
        // Two entries with the same name at one site would make "the"
        // destination of a service ambiguous.
        let mut seen = std::collections::HashSet::new();
        for s in &out.services {
            if s.name.is_empty() || !seen.insert((s.name.as_str(), s.site.as_str())) {
                return Err(strictjson::Error::Type(
                    "empty or duplicate service name".into(),
                ));
            }
        }
        let mut seen = std::collections::HashSet::new();
        for w in &out.workloads {
            if w.name.is_empty() || !seen.insert((w.name.as_str(), w.site.as_str())) {
                return Err(strictjson::Error::Type(
                    "empty or duplicate workload name".into(),
                ));
            }
        }
        Ok(out)
    }

    /// The service `name` at `site`, if any.
    pub fn service(&self, name: &str, site: &str) -> Option<&Service> {
        self.services
            .iter()
            .find(|s| s.name == name && s.site == site)
    }
}

/// What an agent remembers about its active configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    pub revision: i64,
    pub hash: String,
    pub revocation_epoch: i64,
}

/// Checks bundles for one agent.
pub struct Verifier {
    pub root: TrustRoot,
    pub tenant: String,
    pub environment: String,
    /// Targets this agent belongs to, e.g. `all`, `site:belgrade-dc`.
    pub targets: Vec<String>,
    pub agent_version: String,
    pub clock: SharedClock,
}

impl Verifier {
    /// Checks signatures and static properties and returns the manifest. It
    /// does not look at revision ordering or the activation window.
    pub fn authenticate(&self, e: &Envelope) -> Result<Manifest, Reason> {
        let payload = e
            .verify(PAYLOAD_TYPE, &self.root)
            .map_err(|err| match err {
                dsse::Error::Signature(_) => Reason::BadSignature,
                dsse::Error::Threshold { .. } => Reason::SignerThreshold,
                dsse::Error::Malformed | dsse::Error::Type => Reason::Malformed,
            })?;
        let m = Manifest::decode(&payload).map_err(|_| Reason::Malformed)?;
        if m.schema_version != SCHEMA_VERSION {
            return Err(Reason::SchemaUnsupported);
        }
        if m.tenant != self.tenant || m.environment != self.environment {
            return Err(Reason::WrongTenant);
        }
        if !self.targets.contains(&m.target) {
            return Err(Reason::WrongTarget);
        }
        let hash_ok = m
            .content
            .as_ref()
            .and_then(|c| content_hash(c).ok())
            .is_some_and(|h| h == m.content_hash);
        if !hash_ok {
            return Err(Reason::ContentHashMismatch);
        }
        if !m.min_agent_version.is_empty()
            && compare_versions(&self.agent_version, &m.min_agent_version).is_lt()
        {
            return Err(Reason::AgentTooOld);
        }
        Ok(m)
    }

    /// Decides whether `e` may replace the configuration described by `cur`.
    pub fn verify(&self, e: &Envelope, cur: &State) -> Result<Manifest, Reason> {
        let m = self.authenticate(e)?;
        if m.revision <= cur.revision {
            return Err(Reason::StaleRevision);
        }
        if m.revocations.epoch < cur.revocation_epoch {
            return Err(Reason::RevocationRegression);
        }
        let now = self.clock.now_unix();
        if now < m.not_before {
            return Err(Reason::NotYetActive);
        }
        if now >= m.not_after {
            return Err(Reason::Expired);
        }
        Ok(m)
    }

    /// Whether an already active manifest may keep being used now. Called on
    /// every decision: a bundle past its expiry stops authorising anything
    /// even when no newer bundle can be fetched.
    pub fn still_valid(&self, m: &Manifest) -> bool {
        self.clock.now_unix() < m.not_after
    }
}

/// Compares dotted numeric versions; missing parts are zero, a leading `v`
/// and any suffix after `-` or `+` are ignored, and a version that does not
/// parse compares as `0.0.0`.
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    version_parts(a).cmp(&version_parts(b))
}

fn version_parts(s: &str) -> [u64; 3] {
    let s = s.strip_prefix('v').unwrap_or(s);
    let s = s.find(['-', '+']).map_or(s, |i| &s[..i]);
    let mut out = [0u64; 3];
    for (i, part) in s.splitn(3, '.').enumerate() {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return [0; 3];
        }
        match part.parse() {
            Ok(n) => out[i] = n,
            Err(_) => return [0; 3],
        }
    }
    out
}

/// What an instance reports after trying to apply a bundle: either the hash
/// that is really active or the reason it refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub instance: String,
    pub revision: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
    /// `active` or `rejected`.
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub at: i64,
}

pub const STATUS_ACTIVE: &str = "active";
pub const STATUS_REJECTED: &str = "rejected";

/// A directory holding the active bundle. Activation prepares the new bundle
/// next to the old one and switches with a single rename.
#[derive(Debug, Clone)]
pub struct Dir {
    pub path: PathBuf,
}

impl Dir {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    /// The active envelope, or `None` when nothing has been activated yet.
    /// A file that is not an envelope is an `InvalidData` error.
    pub fn load(&self) -> io::Result<Option<Envelope>> {
        match std::fs::read(self.path.join(ACTIVE_NAME)) {
            Ok(raw) => Envelope::parse(&raw)
                .map(Some)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Atomically replaces the active bundle: temporary file, fsync, rename.
    pub fn activate(&self, e: &Envelope) -> io::Result<()> {
        fsutil::atomic_write(&self.path, ACTIVE_NAME, &e.to_json())
    }
}

/// A successfully activated bundle.
#[derive(Debug, Clone)]
pub struct Activated {
    pub manifest: Manifest,
    pub content: Content,
    pub state: State,
}

/// The complete agent side procedure: verify against the current state, check
/// that the content is usable, activate atomically and produce the
/// acknowledgement to publish. On rejection nothing on disk changes.
pub fn apply(
    v: &Verifier,
    dir: &Dir,
    instance: &str,
    e: &Envelope,
    cur: &State,
) -> (Option<Activated>, Ack) {
    let mut ack = Ack {
        instance: instance.to_owned(),
        revision: 0,
        hash: String::new(),
        status: STATUS_REJECTED.to_owned(),
        reason: String::new(),
        at: v.clock.now_unix(),
    };
    let verified = v.verify(e, cur).and_then(|m| match m.parsed_content() {
        Ok(c) => Ok((m, c)),
        Err(_) => Err(Reason::Malformed),
    });
    let (manifest, content) = match verified {
        Ok(ok) => ok,
        Err(reason) => {
            ack.reason = reason.as_str().to_owned();
            ack.revision = peek_revision(e).unwrap_or(0);
            return (None, ack);
        }
    };
    ack.revision = manifest.revision;
    if dir.activate(e).is_err() {
        ack.reason = Reason::ActivationFailed.as_str().to_owned();
        return (None, ack);
    }
    let state = State {
        revision: manifest.revision,
        hash: e.hash(),
        revocation_epoch: manifest.revocations.epoch,
    };
    ack.status = STATUS_ACTIVE.to_owned();
    ack.hash.clone_from(&state.hash);
    (
        Some(Activated {
            manifest,
            content,
            state,
        }),
        ack,
    )
}

/// [`apply`] for raw bytes as received from a peer.
pub fn apply_raw(
    v: &Verifier,
    dir: &Dir,
    instance: &str,
    raw: &[u8],
    cur: &State,
) -> (Option<Activated>, Ack) {
    match Envelope::parse(raw) {
        Ok(e) => apply(v, dir, instance, &e, cur),
        Err(_) => (
            None,
            Ack {
                instance: instance.to_owned(),
                revision: 0,
                hash: String::new(),
                status: STATUS_REJECTED.to_owned(),
                reason: Reason::Malformed.as_str().to_owned(),
                at: v.clock.now_unix(),
            },
        ),
    }
}

/// The revision an unverified envelope claims, for the rejection ack only.
fn peek_revision(e: &Envelope) -> Option<i64> {
    let payload = unb64(&e.payload).ok()?;
    strictjson::parse(&payload).ok()?.get("revision")?.as_i64()
}

/// Builds an unsigned bundle envelope (control plane side; used by tools and
/// tests). `content` is raw JSON; the content hash and schema version are
/// filled in.
#[allow(clippy::too_many_arguments)]
pub fn seal(
    tenant: &str,
    environment: &str,
    revision: i64,
    target: &str,
    min_agent_version: &str,
    window: (i64, i64),
    content: &[u8],
    revocations: &revocation::Set,
) -> Result<Envelope, canon::Error> {
    let parsed = strictjson::parse(content).map_err(canon::Error::Json)?;
    let hash = content_hash(&parsed)?;
    let mut payload = Vec::new();
    payload.extend_from_slice(b"{\"schemaVersion\":1,\"tenant\":");
    let push_str = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(serde_json::to_string(s).unwrap_or_default().as_bytes())
    };
    push_str(&mut payload, tenant);
    payload.extend_from_slice(b",\"environment\":");
    push_str(&mut payload, environment);
    payload.extend_from_slice(format!(",\"revision\":{revision},\"target\":").as_bytes());
    push_str(&mut payload, target);
    payload.extend_from_slice(b",\"minAgentVersion\":");
    push_str(&mut payload, min_agent_version);
    payload.extend_from_slice(
        format!(
            ",\"createdAt\":{0},\"notBefore\":{0},\"notAfter\":{1},\"contentHash\":",
            window.0, window.1
        )
        .as_bytes(),
    );
    push_str(&mut payload, &hash);
    payload.extend_from_slice(b",\"content\":");
    payload.extend_from_slice(content);
    payload.extend_from_slice(b",\"revocations\":");
    payload.extend_from_slice(&serde_json::to_vec(revocations).unwrap_or_default());
    payload.push(b'}');
    Ok(Envelope::new(PAYLOAD_TYPE, &payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::jose::{PrivateKey, PublicKey};
    use serde_json::Value as J;
    use std::cmp::Ordering;
    use std::sync::Arc;

    const T0: i64 = 1_797_465_600;

    fn vectors() -> J {
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/vectors/bundle.json"
        ))
        .unwrap();
        strictjson::validate(&raw).unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    fn vector_verifier(v: &J, now: i64) -> Verifier {
        Verifier {
            root: TrustRoot {
                threshold: v["trustRoot"]["threshold"].as_u64().unwrap() as usize,
                keys: v["trustRoot"]["keys"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(k, x)| {
                        (
                            k.clone(),
                            PublicKey::from_b64url(x.as_str().unwrap()).unwrap(),
                        )
                    })
                    .collect(),
            },
            tenant: v["tenant"].as_str().unwrap().into(),
            environment: v["environment"].as_str().unwrap().into(),
            targets: serde_json::from_value(v["targets"].clone()).unwrap(),
            agent_version: v["agentVersion"].as_str().unwrap().into(),
            clock: Arc::new(ManualClock::new(now)),
        }
    }

    fn vector_state(v: &J) -> State {
        State {
            revision: v["current"]["revision"].as_i64().unwrap(),
            hash: v["current"]["hash"].as_str().unwrap().into(),
            revocation_epoch: v["current"]["revocationEpoch"].as_i64().unwrap(),
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("stit-core-{name}-{}", crate::id::new_id().unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn golden_positive_and_atomic_activation() {
        let v = vectors();
        let ver = vector_verifier(&v, v["now"].as_i64().unwrap());
        let cur = vector_state(&v);
        let raw = v["envelope"].as_str().unwrap().as_bytes();
        let e = Envelope::parse(raw).unwrap();
        assert_eq!(e.hash(), v["hash"].as_str().unwrap());
        let m = ver.verify(&e, &cur).unwrap();
        assert_eq!(m.revision, v["revision"].as_i64().unwrap());
        assert_eq!(m.revocations.epoch, 3);
        assert_eq!(m.revocations.sessions, vec!["sess-9".to_owned()]);
        let content = m.parsed_content().unwrap();
        assert_eq!(content.services.len(), 1);
        assert_eq!(content.services[0].name, "db-admin");
        assert_eq!(content.services[0].destination, "10.0.4.12:5432");

        let path = tmp("activate");
        let dir = Dir::new(&path);
        assert!(dir.load().unwrap().is_none());
        let (activated, ack) = apply_raw(&ver, &dir, "connector-1", raw, &cur);
        let activated = activated.expect("activated");
        assert_eq!(ack.status, "active");
        assert_eq!(ack.revision, 42);
        assert_eq!(ack.hash, v["hash"].as_str().unwrap());
        assert_eq!(ack.reason, "");
        assert_eq!(ack.at, T0);
        assert_eq!(ack.instance, "connector-1");
        assert_eq!(
            activated.state,
            State {
                revision: 42,
                hash: ack.hash.clone(),
                revocation_epoch: 3
            }
        );
        // The active file holds exactly the envelope and no temporary file
        // is left behind.
        let loaded = dir.load().unwrap().unwrap();
        assert_eq!(loaded.hash(), e.hash());
        assert_eq!(
            std::fs::read(path.join(ACTIVE_NAME)).unwrap(),
            raw,
            "re-serialisation is byte identical to the Go form"
        );
        let names: Vec<_> = std::fs::read_dir(&path)
            .unwrap()
            .map(|d| d.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(ACTIVE_NAME)]);
        // The ack serialises without the empty reason.
        assert_eq!(
            serde_json::to_string(&ack).unwrap(),
            format!(
                r#"{{"instance":"connector-1","revision":42,"hash":"{}","status":"active","at":{T0}}}"#,
                ack.hash
            )
        );

        // Re-applying the same revision is refused and changes nothing.
        let (again, ack2) = apply_raw(&ver, &dir, "connector-1", raw, &activated.state);
        assert!(again.is_none());
        assert_eq!(
            (ack2.status.as_str(), ack2.reason.as_str(), ack2.revision),
            ("rejected", "bundle_stale_revision", 42)
        );
        assert_eq!(ack2.hash, "");
        assert_eq!(dir.load().unwrap().unwrap().hash(), e.hash());
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn golden_negative() {
        let v = vectors();
        let cur = vector_state(&v);
        let cases = v["negative"].as_array().unwrap();
        assert!(cases.len() >= 5);
        let path = tmp("negative");
        let dir = Dir::new(&path);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let ver = vector_verifier(&v, case["now"].as_i64().unwrap());
            let raw = case["envelope"].as_str().unwrap().as_bytes();
            let e = Envelope::parse(raw).unwrap();
            let got = ver.verify(&e, &cur).expect_err(name);
            assert_eq!(
                got.as_str(),
                case["reason"].as_str().unwrap(),
                "case {name:?}"
            );
            let (activated, ack) = apply_raw(&ver, &dir, "connector-1", raw, &cur);
            assert!(activated.is_none());
            assert_eq!(ack.status, "rejected");
            assert_eq!(ack.reason, case["reason"].as_str().unwrap());
            assert!(
                dir.load().unwrap().is_none(),
                "a rejected bundle never reaches the disk"
            );
        }
        std::fs::remove_dir_all(path).unwrap();
    }

    // ---- self-sealed cases covering every rejection code and the order ----

    fn keys() -> (PrivateKey, PrivateKey, PrivateKey) {
        (
            PrivateKey::from_seed(&[11; 32]),
            PrivateKey::from_seed(&[12; 32]),
            PrivateKey::from_seed(&[13; 32]),
        )
    }

    fn verifier(now: i64) -> Verifier {
        let (a, b, _) = keys();
        Verifier {
            root: TrustRoot {
                threshold: 2,
                keys: [("a".to_owned(), a.public()), ("b".to_owned(), b.public())].into(),
            },
            tenant: "workshop".into(),
            environment: "production".into(),
            targets: vec!["all".into(), "site:belgrade-dc".into()],
            agent_version: "0.4.2".into(),
            clock: Arc::new(ManualClock::new(now)),
        }
    }

    const CONTENT: &str = r#"{"services":[{"name":"db-admin","site":"belgrade-dc","protocol":"tcp","destination":"10.0.4.12:5432","critical":true,"limits":{"maxFlowsPerSession":8,"idleTimeoutSeconds":300,"connectTimeoutSeconds":5}}],"workloads":[{"name":"shop-web","site":"belgrade-dc","imageDigest":"sha256:ab","profile":"isolated","sandbox":{"workload":"shop-web"},"probes":[{"id":"p"}]}],"brokers":{"x":1}}"#;

    fn sign_payload(payload: &[u8]) -> Envelope {
        let (a, b, _) = keys();
        let mut e = Envelope::new(PAYLOAD_TYPE, payload);
        e.sign("a", &a).unwrap();
        e.sign("b", &b).unwrap();
        e
    }

    fn manifest_json(edit: impl FnOnce(&mut serde_json::Map<String, J>)) -> Vec<u8> {
        let e = seal(
            "workshop",
            "production",
            42,
            "site:belgrade-dc",
            "0.4.0",
            (T0, T0 + 900),
            CONTENT.as_bytes(),
            &revocation::Set {
                epoch: 3,
                ..Default::default()
            },
        )
        .unwrap();
        let mut m: serde_json::Map<String, J> =
            serde_json::from_slice(&unb64(&e.payload).unwrap()).unwrap();
        edit(&mut m);
        serde_json::to_vec(&m).unwrap()
    }

    fn cur() -> State {
        State {
            revision: 41,
            hash: String::new(),
            revocation_epoch: 3,
        }
    }

    fn rejects(payload: Vec<u8>, now: i64) -> Option<Reason> {
        verifier(now).verify(&sign_payload(&payload), &cur()).err()
    }

    #[test]
    fn every_rejection_code() {
        assert_eq!(rejects(manifest_json(|_| {}), T0), None);
        assert_eq!(rejects(b"not json".to_vec(), T0), Some(Reason::Malformed));
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("surprise".into(), J::Null))),
                T0
            ),
            Some(Reason::Malformed)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("schemaVersion".into(), 2.into()))),
                T0
            ),
            Some(Reason::SchemaUnsupported)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("tenant".into(), "other".into()))),
                T0
            ),
            Some(Reason::WrongTenant)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("environment".into(), "staging".into()))),
                T0
            ),
            Some(Reason::WrongTenant)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("target".into(), "site:novi-sad".into()))),
                T0
            ),
            Some(Reason::WrongTarget)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(
                    m.insert("content".into(), serde_json::json!({"services": []}))
                )),
                T0
            ),
            Some(Reason::ContentHashMismatch)
        );
        assert_eq!(
            rejects(manifest_json(|m| drop(m.remove("content"))), T0),
            Some(Reason::ContentHashMismatch)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("minAgentVersion".into(), "0.4.3".into()))),
                T0
            ),
            Some(Reason::AgentTooOld)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("revision".into(), 41.into()))),
                T0
            ),
            Some(Reason::StaleRevision)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(m.insert("revision".into(), 7.into()))),
                T0
            ),
            Some(Reason::StaleRevision)
        );
        assert_eq!(
            rejects(
                manifest_json(|m| drop(
                    m.insert("revocations".into(), serde_json::json!({"epoch": 2}))
                )),
                T0
            ),
            Some(Reason::RevocationRegression)
        );
        assert_eq!(
            rejects(manifest_json(|_| {}), T0 - 1),
            Some(Reason::NotYetActive)
        );
        assert_eq!(rejects(manifest_json(|_| {}), T0 + 899), None);
        assert_eq!(
            rejects(manifest_json(|_| {}), T0 + 900),
            Some(Reason::Expired)
        );
        // Order: tenant before target before hash before version before
        // revision before window.
        let all_wrong = manifest_json(|m| {
            m.insert("target".into(), "site:novi-sad".into());
            m.insert("minAgentVersion".into(), "9.0.0".into());
            m.insert("revision".into(), 1.into());
        });
        assert_eq!(rejects(all_wrong, T0 + 10_000), Some(Reason::WrongTarget));
        let stale_and_expired = manifest_json(|m| drop(m.insert("revision".into(), 1.into())));
        assert_eq!(
            rejects(stale_and_expired, T0 + 10_000),
            Some(Reason::StaleRevision)
        );
    }

    #[test]
    fn signature_rules() {
        let (a, b, c) = keys();
        let payload = manifest_json(|_| {});
        let v = verifier(T0);
        let sign = |signers: &[(&str, &PrivateKey)]| {
            let mut e = Envelope::new(PAYLOAD_TYPE, &payload);
            for (id, k) in signers {
                e.sign(id, k).unwrap();
            }
            e
        };
        assert_eq!(
            v.verify(&sign(&[]), &cur()).err(),
            Some(Reason::SignerThreshold)
        );
        assert_eq!(
            v.verify(&sign(&[("a", &a)]), &cur()).err(),
            Some(Reason::SignerThreshold)
        );
        assert_eq!(
            v.verify(&sign(&[("a", &a), ("c", &c)]), &cur()).err(),
            Some(Reason::SignerThreshold)
        );
        assert_eq!(
            v.verify(&sign(&[("a", &a), ("b", &c)]), &cur()).err(),
            Some(Reason::BadSignature)
        );
        assert!(v
            .verify(&sign(&[("c", &c), ("b", &b), ("a", &a)]), &cur())
            .is_ok());
        // Payload swapped after signing.
        let mut swapped = sign(&[("a", &a), ("b", &b)]);
        swapped.payload = Envelope::new(
            PAYLOAD_TYPE,
            &manifest_json(|m| drop(m.insert("revision".into(), 43.into()))),
        )
        .payload;
        assert_eq!(v.verify(&swapped, &cur()).err(), Some(Reason::BadSignature));
        // A revocation notice signed by the bundle signers is not a bundle.
        let mut notice = Envelope::new(revocation::NOTICE_TYPE, &payload);
        notice.sign("a", &a).unwrap();
        notice.sign("b", &b).unwrap();
        assert_eq!(v.verify(&notice, &cur()).err(), Some(Reason::Malformed));
        // Unparsable envelope bytes.
        let dir = Dir::new(tmp("raw"));
        let (none, ack) = apply_raw(&v, &dir, "i", b"{\"payloadType\":1}", &cur());
        assert!(none.is_none());
        assert_eq!((ack.reason.as_str(), ack.revision), ("bundle_malformed", 0));
        std::fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn content_is_read_leniently_but_must_be_usable() {
        let m = Manifest::decode(&manifest_json(|_| {})).unwrap();
        let c = m.parsed_content().unwrap();
        let s = c.service("db-admin", "belgrade-dc").unwrap();
        assert!(s.critical);
        assert_eq!(
            s.limits,
            ServiceLimits {
                max_flows_per_session: 8,
                idle_timeout_seconds: 300,
                connect_timeout_seconds: 5
            }
        );
        assert!(c.service("db-admin", "novi-sad").is_none());
        assert_eq!(c.workloads[0].name, "shop-web");
        assert_eq!(c.workloads[0].image_digest, "sha256:ab");
        assert!(c.workloads[0].sandbox.is_some() && c.workloads[0].probes.is_some());

        let parse = |s: &str| Content::from_value(&strictjson::parse(s.as_bytes()).unwrap());
        assert_eq!(parse("{}").unwrap(), Content::default());
        assert!(parse("[]").is_err());
        assert!(parse(r#"{"services":{}}"#).is_err());
        assert!(parse(r#"{"services":[{"site":"x"}]}"#).is_err());
        assert!(
            parse(r#"{"services":[{"name":"a","site":"x"},{"name":"a","site":"x"}]}"#).is_err()
        );
        assert!(parse(r#"{"services":[{"name":"a","site":"x"},{"name":"a","site":"y"}]}"#).is_ok());
        assert!(
            parse(r#"{"services":[{"name":"a","limits":{"maxFlowsPerSession":-1}}]}"#).is_err()
        );

        // A correctly signed bundle whose content cannot be used is refused
        // before activation.
        let bad_content = br#"{"services":"all of them"}"#;
        let e = {
            let mut e = seal(
                "workshop",
                "production",
                42,
                "site:belgrade-dc",
                "",
                (T0, T0 + 900),
                bad_content,
                &revocation::Set {
                    epoch: 3,
                    ..Default::default()
                },
            )
            .unwrap();
            let (a, b, _) = keys();
            e.sign("a", &a).unwrap();
            e.sign("b", &b).unwrap();
            e
        };
        let dir = Dir::new(tmp("content"));
        let (none, ack) = apply(&verifier(T0), &dir, "i", &e, &cur());
        assert!(none.is_none());
        assert_eq!(
            (ack.reason.as_str(), ack.revision),
            ("bundle_malformed", 42)
        );
        assert!(dir.load().unwrap().is_none());
        std::fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn activation_replaces_atomically_and_load_is_strict() {
        let dir = Dir::new(tmp("replace"));
        let v = verifier(T0);
        let first = sign_payload(&manifest_json(|_| {}));
        let (a1, _) = apply(&v, &dir, "i", &first, &cur());
        let a1 = a1.unwrap();
        let second = sign_payload(&manifest_json(|m| {
            drop(m.insert("revision".into(), 43.into()))
        }));
        let (a2, ack) = apply(&v, &dir, "i", &second, &a1.state);
        assert_eq!(a2.unwrap().state.revision, 43);
        assert_eq!(ack.hash, second.hash());
        assert_eq!(dir.load().unwrap().unwrap(), second);
        assert_eq!(std::fs::read_dir(&dir.path).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path.join(ACTIVE_NAME))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(
            dir.path.join(ACTIVE_NAME),
            b"{\"payloadType\":\"x\",\"junk\":1}",
        )
        .unwrap();
        assert_eq!(dir.load().unwrap_err().kind(), io::ErrorKind::InvalidData);
        // Activation into a path that cannot be a directory fails and is
        // acked as such.
        let blocked = Dir::new(dir.path.join(ACTIVE_NAME).join("sub"));
        let (none, ack) = apply(&v, &blocked, "i", &first, &cur());
        assert!(none.is_none());
        assert_eq!(ack.reason, "bundle_activation_failed");
        std::fs::remove_dir_all(&dir.path).unwrap();
    }

    #[test]
    fn version_comparison() {
        for (a, b, want) in [
            ("0.4.2", "0.4.0", Ordering::Greater),
            ("0.4.0", "0.4.0", Ordering::Equal),
            ("0.3.9", "0.4.0", Ordering::Less),
            ("v1.2.3", "1.2.3", Ordering::Equal),
            ("1.2.3-rc1", "1.2.3", Ordering::Equal),
            ("1.2.3+build.5", "1.2.3", Ordering::Equal),
            ("1.2", "1.2.0", Ordering::Equal),
            ("1", "0.99.99", Ordering::Greater),
            ("0.10.0", "0.9.0", Ordering::Greater),
            ("garbage", "0.0.1", Ordering::Less),
            ("1.2.3.4", "0.0.1", Ordering::Less),
            ("1..3", "0.0.1", Ordering::Less),
            ("", "0.0.0", Ordering::Equal),
        ] {
            assert_eq!(compare_versions(a, b), want, "{a} vs {b}");
        }
    }
}
