//! The set of things that must stop working immediately (contracts §4.3):
//! individual grants, whole sessions (with everything derived from them),
//! subjects and issuer keys. The list is monotonic: entries are only added,
//! subject cut-offs only move forward and the epoch only increases.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};

use crate::dsse::{self, Envelope, TrustRoot};
use crate::jose::PrivateKey;
use crate::strictjson;

/// DSSE payload type of a signed revocation notice.
pub const NOTICE_TYPE: &str = "application/vnd.stit.revocations.v1+json";

/// The serialisable revocation state carried in every bundle and notice.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Set {
    #[serde(default)]
    pub epoch: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sessions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    /// `"tenant/subject"` → Unix time; grants issued at or before it are void.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub subjects: BTreeMap<String, i64>,
    /// Workload name → Unix time; certificates issued to it at or before it
    /// are void. The connector passes no such certificate; it keeps the entry
    /// so that a snapshot is complete.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workloads: BTreeMap<String, i64>,
}

/// In place of a subject name (`"tenant/*"`) voids everything issued to
/// anyone in the organisation at or before the instant.
pub const ALL_SUBJECTS: &str = "*";

/// What a verifier asks about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Subject {
    pub grant_id: String,
    pub session: String,
    pub parent: String,
    pub key_id: String,
    pub tenant: String,
    pub subject: String,
    pub issued_at: i64,
}

#[derive(Debug, Default)]
struct Inner {
    epoch: i64,
    grants: BTreeSet<String>,
    sessions: BTreeSet<String>,
    keys: BTreeSet<String>,
    subjects: BTreeMap<String, i64>,
    workloads: BTreeMap<String, i64>,
}

/// A concurrency safe, monotonic view of a [`Set`].
#[derive(Debug, Default)]
pub struct List {
    inner: RwLock<Inner>,
}

impl List {
    pub fn new() -> Self {
        Self::default()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        // A panic while holding the lock cannot leave the sets inconsistent
        // in a way that un-revokes anything, so poisoning is ignored.
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The highest epoch merged so far.
    pub fn epoch(&self) -> i64 {
        self.read().epoch
    }

    /// Adds everything in `s`. Entries are never removed: merging an older
    /// set is harmless and cannot shrink the list. Reports whether anything
    /// changed.
    pub fn merge(&self, s: &Set) -> bool {
        let mut l = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for g in &s.grants {
            changed |= l.grants.insert(g.clone());
        }
        for x in &s.sessions {
            changed |= l.sessions.insert(x.clone());
        }
        for k in &s.keys {
            changed |= l.keys.insert(k.clone());
        }
        for (k, &t) in &s.subjects {
            match l.subjects.get_mut(k) {
                Some(cur) if t > *cur => {
                    *cur = t;
                    changed = true;
                }
                Some(_) => {}
                None => {
                    l.subjects.insert(k.clone(), t);
                    changed = true;
                }
            }
        }
        for (k, &t) in &s.workloads {
            let cur = l.workloads.entry(k.clone()).or_insert(i64::MIN);
            if t > *cur {
                *cur = t;
                changed = true;
            }
        }
        if s.epoch > l.epoch {
            l.epoch = s.epoch;
            changed = true;
        }
        changed
    }

    /// Reports whether the subject is covered: its own grant id, its session,
    /// its parent session, its signing key, or its subject for grants issued
    /// at or before the cut-off.
    pub fn revoked(&self, s: &Subject) -> bool {
        let l = self.read();
        (!s.grant_id.is_empty() && l.grants.contains(&s.grant_id))
            || (!s.session.is_empty() && l.sessions.contains(&s.session))
            || (!s.parent.is_empty() && l.sessions.contains(&s.parent))
            || (!s.key_id.is_empty() && l.keys.contains(&s.key_id))
            || l.subjects
                .get(&format!("{}/{}", s.tenant, s.subject))
                .is_some_and(|&t| s.issued_at <= t)
            || (!s.tenant.is_empty()
                && l.subjects
                    .get(&format!("{}/{}", s.tenant, ALL_SUBJECTS))
                    .is_some_and(|&t| s.issued_at <= t))
    }

    /// A deterministic copy.
    pub fn snapshot(&self) -> Set {
        let l = self.read();
        Set {
            epoch: l.epoch,
            grants: l.grants.iter().cloned().collect(),
            sessions: l.sessions.iter().cloned().collect(),
            keys: l.keys.iter().cloned().collect(),
            subjects: l.subjects.clone(),
            workloads: l.workloads.clone(),
        }
    }
}

/// A signed [`Set`] scoped to one tenant and environment.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    #[serde(default)]
    pub tenant: String,
    #[serde(default)]
    pub environment: String,
    #[serde(rename = "issuedAt", default)]
    pub issued_at: i64,
    #[serde(default)]
    pub set: Set,
}

/// Why a notice was refused. The contract leaves the `stit-reason` values for
/// `POST /stit/v1/revocations` open; these are the codes this implementation
/// answers with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeError {
    Malformed,
    BadSignature,
    SignerThreshold,
    WrongTenant,
}

impl NoticeError {
    pub fn reason(self) -> &'static str {
        match self {
            NoticeError::Malformed => "revocation_malformed",
            NoticeError::BadSignature => "revocation_bad_signature",
            NoticeError::SignerThreshold => "revocation_signer_threshold",
            NoticeError::WrongTenant => "revocation_wrong_tenant",
        }
    }
}

impl fmt::Display for NoticeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for NoticeError {}

/// Verifies a notice against the pinned revocation keys and checks that it is
/// addressed to this tenant and environment.
pub fn open_notice(
    e: &Envelope,
    root: &TrustRoot,
    tenant: &str,
    environment: &str,
) -> Result<Notice, NoticeError> {
    let payload = e.verify(NOTICE_TYPE, root).map_err(|err| match err {
        dsse::Error::Signature(_) => NoticeError::BadSignature,
        dsse::Error::Threshold { .. } => NoticeError::SignerThreshold,
        dsse::Error::Malformed | dsse::Error::Type => NoticeError::Malformed,
    })?;
    let n: Notice = strictjson::decode(&payload).map_err(|_| NoticeError::Malformed)?;
    if n.tenant != tenant || n.environment != environment {
        return Err(NoticeError::WrongTenant);
    }
    Ok(n)
}

/// Wraps and signs a notice (control plane side; used by tools and tests).
pub fn seal_notice(n: &Notice, key_id: &str, key: &PrivateKey) -> Result<Envelope, dsse::Error> {
    let payload = serde_json::to_vec(n).map_err(|_| dsse::Error::Malformed)?;
    let mut e = Envelope::new(NOTICE_TYPE, &payload);
    e.sign(key_id, key)?;
    Ok(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::PublicKey;
    use serde_json::Value as J;

    fn vectors() -> J {
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/vectors/revocation.json"
        ))
        .unwrap();
        strictjson::validate(&raw).unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    fn root_of(v: &J) -> TrustRoot {
        TrustRoot {
            threshold: v["threshold"].as_u64().unwrap() as usize,
            keys: v["keys"]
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
        }
    }

    #[test]
    fn golden_notice() {
        let v = vectors();
        let root = root_of(&v["trustRoot"]);
        let tenant = v["tenant"].as_str().unwrap();
        let env = v["environment"].as_str().unwrap();
        let e = Envelope::parse(v["notice"].as_str().unwrap().as_bytes()).unwrap();
        let n = open_notice(&e, &root, tenant, env).unwrap();
        assert_eq!(n.set.epoch, v["epoch"].as_i64().unwrap());
        let grants: Vec<String> = serde_json::from_value(v["grants"].clone()).unwrap();
        let sessions: Vec<String> = serde_json::from_value(v["sessions"].clone()).unwrap();
        assert_eq!(n.set.grants, grants);
        assert_eq!(n.set.sessions, sessions);

        let list = List::new();
        assert!(list.merge(&n.set));
        assert!(
            !list.merge(&n.set),
            "merging the same set again changes nothing"
        );
        assert_eq!(list.epoch(), 4);
        assert!(list.revoked(&Subject {
            grant_id: "grant-0001".into(),
            ..Default::default()
        }));
        assert!(list.revoked(&Subject {
            session: "sess-1".into(),
            ..Default::default()
        }));
        assert!(list.revoked(&Subject {
            parent: "sess-1".into(),
            ..Default::default()
        }));
        assert!(!list.revoked(&Subject {
            grant_id: "grant-0002".into(),
            session: "sess-2".into(),
            ..Default::default()
        }));

        // Addressed to someone else.
        assert_eq!(
            open_notice(&e, &root, "other", env),
            Err(NoticeError::WrongTenant)
        );
        assert_eq!(
            open_notice(&e, &root, tenant, "staging"),
            Err(NoticeError::WrongTenant)
        );
        // No trusted signer.
        let empty = TrustRoot {
            threshold: 1,
            keys: Default::default(),
        };
        assert_eq!(
            open_notice(&e, &empty, tenant, env),
            Err(NoticeError::SignerThreshold)
        );
        // A notice is not a bundle.
        let mut retyped = e.clone();
        retyped.payload_type = crate::bundle::PAYLOAD_TYPE.into();
        assert_eq!(
            open_notice(&retyped, &root, tenant, env),
            Err(NoticeError::Malformed)
        );
    }

    #[test]
    fn golden_forged_notice() {
        let v = vectors();
        let root = root_of(&v["trustRoot"]);
        let e = Envelope::parse(v["forged"].as_str().unwrap().as_bytes()).unwrap();
        assert_eq!(
            open_notice(
                &e,
                &root,
                v["tenant"].as_str().unwrap(),
                v["environment"].as_str().unwrap()
            ),
            Err(NoticeError::BadSignature)
        );
    }

    #[test]
    fn list_is_monotonic() {
        let l = List::new();
        let mut s = Set {
            epoch: 5,
            grants: vec!["g1".into()],
            keys: vec!["k1".into()],
            ..Default::default()
        };
        s.subjects.insert("t/alice".into(), 100);
        assert!(l.merge(&s));
        // An older, smaller set removes nothing and does not lower the epoch.
        let mut older = Set {
            epoch: 2,
            sessions: vec!["s1".into()],
            ..Default::default()
        };
        older.subjects.insert("t/alice".into(), 50);
        assert!(l.merge(&older));
        assert_eq!(l.epoch(), 5);
        let snap = l.snapshot();
        assert_eq!(snap.grants, vec!["g1".to_owned()]);
        assert_eq!(snap.sessions, vec!["s1".to_owned()]);
        assert_eq!(snap.subjects.get("t/alice"), Some(&100));
        assert!(l.revoked(&Subject {
            key_id: "k1".into(),
            ..Default::default()
        }));
        // Subject cut-off: issued at or before the instant is void.
        let sub = |iat| Subject {
            tenant: "t".into(),
            subject: "alice".into(),
            issued_at: iat,
            ..Default::default()
        };
        assert!(l.revoked(&sub(99)));
        assert!(l.revoked(&sub(100)));
        assert!(!l.revoked(&sub(101)));
        assert!(!l.revoked(&Subject {
            tenant: "u".into(),
            subject: "alice".into(),
            issued_at: 1,
            ..Default::default()
        }));
        // Empty identifiers never match.
        assert!(!l.revoked(&Subject::default()));
        let l2 = List::new();
        l2.merge(&Set {
            grants: vec![String::new()],
            sessions: vec![String::new()],
            keys: vec![String::new()],
            ..Default::default()
        });
        assert!(!l2.revoked(&Subject::default()));
    }

    #[test]
    fn notice_payload_is_strict() {
        let k = PrivateKey::from_seed(&[7; 32]);
        let root = TrustRoot {
            threshold: 1,
            keys: [("r".to_owned(), k.public())].into(),
        };
        for payload in [
            r#"{"tenant":"t","environment":"e","issuedAt":1,"set":{"epoch":1},"extra":true}"#,
            r#"{"tenant":"t","environment":"e","issuedAt":1,"set":{"epoch":1,"unknown":[]}}"#,
            r#"{"tenant":"t","environment":"e","issuedAt":1,"set":{"epoch":1,"epoch":2}}"#,
            r#"{"tenant":"t","environment":"e","issuedAt":1,"set":{"epoch":1,"subjects":{"a":1,"a":2}}}"#,
        ] {
            let mut e = Envelope::new(NOTICE_TYPE, payload.as_bytes());
            e.sign("r", &k).unwrap();
            assert_eq!(
                open_notice(&e, &root, "t", "e"),
                Err(NoticeError::Malformed),
                "{payload}"
            );
        }
        let n = Notice {
            tenant: "t".into(),
            environment: "e".into(),
            issued_at: 1,
            set: Set {
                epoch: 1,
                ..Default::default()
            },
        };
        let e = seal_notice(&n, "r", &k).unwrap();
        assert_eq!(open_notice(&e, &root, "t", "e").unwrap(), n);
    }
}
