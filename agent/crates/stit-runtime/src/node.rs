//! The state of one instance (connector or host agent): active bundle,
//! revocation list, lease, pending acknowledgements and the event queue.
//!
//! Everything that changes what the instance is allowed to do goes through
//! this type and bumps a watch channel, so enforcement code can re-evaluate
//! live flows the moment a revocation, a bundle or a lease changes.

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value as Json};
use tokio::sync::watch;

use stit_core::bundle::{self, Ack, Content, Manifest};
use stit_core::clock::SharedClock;
use stit_core::dsse::Envelope;
use stit_core::event::{self, Event, Sequencer};
use stit_core::revocation::{self, NoticeError};
use stit_core::strictjson::{self, Value};
use stit_core::{fsutil, id, lease};

use crate::config::Trust;
use crate::{error, info, warn};

/// File holding the most recent accepted revocation notice (still signed).
pub const NOTICE_NAME: &str = "revocations.json";

/// At most this many events travel in one sync request.
const MAX_EVENTS_PER_SYNC: usize = 512;
/// Pending acknowledgements and evidence records are bounded.
const MAX_PENDING_ACKS: usize = 64;
const MAX_PENDING_EVIDENCE: usize = 256;
/// An identical rejection is not acknowledged again within this many seconds.
const REJECTION_REPEAT_SECONDS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Connector,
    Agent,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Connector => "connector",
            Kind::Agent => "agent",
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeConfig {
    pub instance: String,
    pub kind: Kind,
    pub tenant: String,
    pub environment: String,
    pub site: String,
    pub state_dir: PathBuf,
    /// Bundle targets this instance belongs to.
    pub targets: Vec<String>,
    pub trust: Trust,
    /// Compared against a bundle's `minAgentVersion` and reported in sync.
    pub version: String,
    /// Capacity of the local event queue. When it is full, routine events
    /// are dropped (and counted) and actions that must be recorded are
    /// refused.
    pub max_queued_events: usize,
}

/// An event that must be recorded could not be queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditUnavailable;

#[derive(Debug)]
pub struct NodeError(pub String);

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NodeError {}

/// The bundle that is active on this instance.
#[derive(Debug)]
pub struct ActiveBundle {
    pub manifest: Manifest,
    pub content: Content,
    pub hash: String,
}

#[derive(Default)]
struct Inner {
    active: Option<Arc<ActiveBundle>>,
    revision: i64,
    hash: String,
    lease: Option<lease::Claims>,
    /// A valid lease was held and its loss has not been reported yet.
    lease_held: bool,
    acks: Vec<Ack>,
    events: VecDeque<Event>,
    /// Highest `seq` that was part of a delivered sync request.
    events_sent: u64,
    events_dropped: u64,
    queue_full_logged: bool,
    last_rejection: Option<(String, String, i64)>,
    notice_epoch: i64,
    inventory: Option<Json>,
    inventory_gen: u64,
    evidence: Vec<Json>,
    /// The control plane answered at least once since this process started.
    confirmed: bool,
}

/// What a sync request carried, so that delivery can be confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Receipt {
    acks: usize,
    evidence: usize,
    inventory_gen: Option<u64>,
    max_event_seq: u64,
}

/// What a sync response changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncSummary {
    /// `Some(ack)` when the response carried a bundle.
    pub bundle: Option<Ack>,
    pub revocations_merged: bool,
    pub lease_stored: bool,
    pub events_acked: u64,
}

pub struct Node {
    cfg: NodeConfig,
    clock: SharedClock,
    revocations: Arc<revocation::List>,
    verifier: bundle::Verifier,
    dir: bundle::Dir,
    sequencer: Sequencer,
    inner: Mutex<Inner>,
    changed: watch::Sender<u64>,
}

impl fmt::Debug for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Node")
            .field("instance", &self.cfg.instance)
            .field("kind", &self.cfg.kind)
            .finish_non_exhaustive()
    }
}

impl Node {
    /// Opens the state directory and restores what survives a restart: the
    /// active bundle (re-authenticated; revision ordering is not checked for
    /// a bundle this instance already activated), the last revocation notice
    /// and the event counter.
    pub fn open(cfg: NodeConfig, clock: SharedClock) -> Result<Arc<Self>, NodeError> {
        fsutil::create_private_dir(&cfg.state_dir)
            .map_err(|e| NodeError(format!("state directory {}: {e}", cfg.state_dir.display())))?;
        let sequencer = Sequencer::open(&cfg.state_dir)
            .map_err(|e| NodeError(format!("event counter: {e}")))?;
        let verifier = bundle::Verifier {
            root: cfg.trust.bundle_signers.clone(),
            tenant: cfg.tenant.clone(),
            environment: cfg.environment.clone(),
            targets: cfg.targets.clone(),
            agent_version: cfg.version.clone(),
            clock: clock.clone(),
        };
        let node = Self {
            dir: bundle::Dir::new(&cfg.state_dir),
            cfg,
            clock,
            revocations: Arc::new(revocation::List::new()),
            verifier,
            sequencer,
            inner: Mutex::new(Inner::default()),
            changed: watch::channel(0).0,
        };
        node.restore_bundle();
        node.restore_notice();
        Ok(Arc::new(node))
    }

    fn restore_bundle(&self) {
        let envelope = match self.dir.load() {
            Ok(Some(e)) => e,
            Ok(None) => return,
            Err(e) => {
                error!(
                    "stored bundle is unreadable; starting without policy",
                    error = e.to_string()
                );
                return;
            }
        };
        let restored =
            self.verifier
                .authenticate(&envelope)
                .and_then(|m| match m.parsed_content() {
                    Ok(c) => Ok((m, c)),
                    Err(_) => Err(bundle::Reason::Malformed),
                });
        match restored {
            Ok((manifest, content)) => {
                self.revocations.merge(&manifest.revocations);
                let hash = envelope.hash();
                info!(
                    "restored active bundle",
                    revision = manifest.revision,
                    hash = hash,
                    expired = !self.verifier.still_valid(&manifest)
                );
                let mut inner = self.lock();
                inner.revision = manifest.revision;
                inner.hash.clone_from(&hash);
                inner.active = Some(Arc::new(ActiveBundle {
                    manifest,
                    content,
                    hash,
                }));
            }
            Err(reason) => {
                error!(
                    "stored bundle no longer verifies; starting without policy",
                    reason = reason.as_str()
                );
            }
        }
    }

    fn restore_notice(&self) {
        let raw = match std::fs::read(self.cfg.state_dir.join(NOTICE_NAME)) {
            Ok(raw) => raw,
            Err(_) => return,
        };
        let opened = Envelope::parse(&raw)
            .map_err(|_| NoticeError::Malformed)
            .and_then(|e| {
                revocation::open_notice(
                    &e,
                    &self.cfg.trust.revocation_signers,
                    &self.cfg.tenant,
                    &self.cfg.environment,
                )
            });
        match opened {
            Ok(notice) => {
                self.revocations.merge(&notice.set);
                self.lock().notice_epoch = notice.set.epoch;
                info!("restored revocation notice", epoch = notice.set.epoch);
            }
            Err(e) => warn!(
                "stored revocation notice no longer verifies; ignored",
                reason = e.reason()
            ),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn bump(&self) {
        self.changed.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Resolves whenever bundle, revocations or lease change.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    pub fn clock(&self) -> &SharedClock {
        &self.clock
    }

    pub fn now(&self) -> i64 {
        self.clock.now_unix()
    }

    pub fn revocations(&self) -> &Arc<revocation::List> {
        &self.revocations
    }

    // ---- policy -----------------------------------------------------------

    /// The active bundle, whether or not it has expired.
    pub fn active(&self) -> Option<Arc<ActiveBundle>> {
        self.lock().active.clone()
    }

    /// The active bundle if it may authorise something right now. An active
    /// bundle stops authorising anything once `now ≥ notAfter`.
    pub fn policy(&self) -> Result<Arc<ActiveBundle>, &'static str> {
        match self.active() {
            None => Err("no_policy"),
            Some(b) if !self.verifier.still_valid(&b.manifest) => Err("bundle_expired"),
            Some(b) => Ok(b),
        }
    }

    /// Whether the control plane has confirmed this instance's state since
    /// the process started.
    pub fn confirmed(&self) -> bool {
        self.lock().confirmed
    }

    /// The active bundle if this instance may open new flows with it. State
    /// read from disk after a start may be a restored backup: older than a
    /// revocation the instance once knew about. Until the control plane has
    /// answered once in this process lifetime, that state is used for
    /// nothing new (`state_unconfirmed`).
    pub fn serving(&self) -> Result<Arc<ActiveBundle>, &'static str> {
        if !self.confirmed() {
            return Err("state_unconfirmed");
        }
        self.policy()
    }

    pub fn revision(&self) -> i64 {
        self.lock().revision
    }

    /// The active bundle as it was signed, for handing on to a process that
    /// verifies it itself.
    pub fn bundle_envelope(&self) -> std::io::Result<Option<Envelope>> {
        self.dir.load()
    }

    /// The newest accepted revocation notice as it was signed, if any.
    pub fn notice_envelope(&self) -> Option<Envelope> {
        let raw = std::fs::read(self.cfg.state_dir.join(NOTICE_NAME)).ok()?;
        Envelope::parse(&raw).ok()
    }

    pub fn bundle_hash(&self) -> String {
        self.lock().hash.clone()
    }

    /// Verifies and activates a bundle, queues the acknowledgement and emits
    /// `bundle.ack`. Rejected bundles change nothing.
    pub fn apply_bundle(&self, e: &Envelope) -> Ack {
        let now = self.now();
        let mut inner = self.lock();
        let cur = bundle::State {
            revision: inner.revision,
            hash: inner.hash.clone(),
            revocation_epoch: self.revocations.epoch(),
        };
        let (activated, ack) =
            bundle::apply(&self.verifier, &self.dir, &self.cfg.instance, e, &cur);
        self.finish_apply(&mut inner, activated, &ack, e.hash(), now);
        drop(inner);
        self.bump();
        ack
    }

    fn finish_apply(
        &self,
        inner: &mut Inner,
        activated: Option<bundle::Activated>,
        ack: &Ack,
        envelope_hash: String,
        now: i64,
    ) {
        match activated {
            Some(a) => {
                self.revocations.merge(&a.manifest.revocations);
                info!(
                    "bundle activated",
                    revision = a.state.revision,
                    hash = a.state.hash
                );
                inner.revision = a.state.revision;
                inner.hash.clone_from(&a.state.hash);
                inner.active = Some(Arc::new(ActiveBundle {
                    manifest: a.manifest,
                    content: a.content,
                    hash: a.state.hash,
                }));
                inner.last_rejection = None;
            }
            None => {
                // A control plane that keeps offering the same unacceptable
                // bundle gets one acknowledgement per minute, not one per sync.
                let repeat = inner.last_rejection.as_ref().is_some_and(|(h, r, at)| {
                    *h == envelope_hash
                        && *r == ack.reason
                        && now - *at < REJECTION_REPEAT_SECONDS
                        && now >= *at
                });
                if repeat {
                    return;
                }
                warn!(
                    "bundle rejected",
                    revision = ack.revision,
                    reason = ack.reason
                );
                inner.last_rejection = Some((envelope_hash, ack.reason.clone(), now));
            }
        }
        if inner.acks.len() >= MAX_PENDING_ACKS {
            inner.acks.remove(0);
        }
        inner.acks.push(ack.clone());
        self.emit_locked(
            inner,
            Event {
                kind: event::BUNDLE_ACK.into(),
                reason: ack.reason.clone(),
                ..Default::default()
            },
        );
    }

    fn reject_unparsable_bundle(&self) -> Ack {
        let now = self.now();
        let ack = Ack {
            instance: self.cfg.instance.clone(),
            revision: 0,
            hash: String::new(),
            status: bundle::STATUS_REJECTED.into(),
            reason: bundle::Reason::Malformed.as_str().into(),
            at: now,
        };
        let mut inner = self.lock();
        self.finish_apply(&mut inner, None, &ack, String::new(), now);
        ack
    }

    // ---- revocations ------------------------------------------------------

    /// Verifies a revocation notice and merges it. Returns whether the list
    /// changed. The newest notice is kept (still signed) for restarts.
    pub fn apply_notice(&self, e: &Envelope) -> Result<bool, NoticeError> {
        let notice = revocation::open_notice(
            e,
            &self.cfg.trust.revocation_signers,
            &self.cfg.tenant,
            &self.cfg.environment,
        )?;
        // Stored first: whoever sees the new list finds its notice on disk.
        let persist = {
            let mut inner = self.lock();
            let newer = notice.set.epoch > inner.notice_epoch;
            if newer {
                inner.notice_epoch = notice.set.epoch;
            }
            newer
        };
        if persist {
            if let Err(err) = fsutil::atomic_write(&self.cfg.state_dir, NOTICE_NAME, &e.to_json()) {
                // The list in memory is updated all the same; a restart and
                // the network helper are affected.
                warn!(
                    "revocation notice could not be stored",
                    error = err.to_string()
                );
            }
        }
        let changed = self.revocations.merge(&notice.set);
        if changed {
            info!("revocations merged", epoch = self.revocations.epoch());
            self.bump();
        }
        Ok(changed)
    }

    // ---- offline packages -------------------------------------------------

    /// Takes an offline package in place of a sync: a signed revocation
    /// notice no older than `max_age_seconds` and a signed bundle for this
    /// instance. Both are verified exactly as from the control plane; the
    /// notice must not be older than what the instance already knows. On
    /// success the state counts as confirmed - the property a sync gives
    /// after a start (nothing restored from a backup is used unless fresher
    /// signed state arrived) - and `offline.import` is recorded. A package
    /// never carries a lease: critical services stay suspended.
    pub fn import_offline(
        &self,
        bundle: &Envelope,
        notice: &Envelope,
        max_age_seconds: i64,
    ) -> Result<(), String> {
        let opened = revocation::open_notice(
            notice,
            &self.cfg.trust.revocation_signers,
            &self.cfg.tenant,
            &self.cfg.environment,
        )
        .map_err(|e| format!("revocations_invalid: {e}"))?;
        let now = self.now();
        if opened.issued_at + max_age_seconds < now || opened.issued_at > now + 60 {
            return Err("offline_package_stale".into());
        }
        if opened.set.epoch < self.revocations.epoch() {
            return Err("revocations_regress".into());
        }
        let ack = self.apply_bundle(bundle);
        let same = ack.reason == "bundle_stale_revision" && bundle.hash() == self.bundle_hash();
        if ack.status != bundle::STATUS_ACTIVE && !same {
            return Err(format!(
                "bundle_{}",
                ack.reason.trim_start_matches("bundle_")
            ));
        }
        self.apply_notice(notice)
            .map_err(|e| format!("revocations_invalid: {e}"))?;
        let first = {
            let mut inner = self.lock();
            let first = !inner.confirmed;
            inner.confirmed = true;
            let revision = inner.revision;
            self.emit_locked(
                &mut inner,
                Event {
                    kind: "offline.import".into(),
                    reason: "ok".into(),
                    detail: [
                        ("revision".to_owned(), Json::from(revision)),
                        ("revocationEpoch".to_owned(), Json::from(opened.set.epoch)),
                    ]
                    .into(),
                    ..Default::default()
                },
            );
            first
        };
        info!(
            "offline package imported",
            revision = self.revision(),
            epoch = opened.set.epoch
        );
        if first {
            self.bump();
        }
        Ok(())
    }

    // ---- lease ------------------------------------------------------------

    /// Verifies and stores a lease. An older lease never replaces a newer one.
    pub fn set_lease(&self, compact: &str) -> Result<(), lease::Error> {
        let claims = lease::verify(
            compact,
            &self.cfg.trust.lease_keys,
            &self.cfg.tenant,
            &self.cfg.environment,
            &self.cfg.instance,
            self.now(),
        )?;
        let mut inner = self.lock();
        if inner
            .lease
            .as_ref()
            .is_some_and(|cur| cur.expires > claims.expires)
        {
            return Ok(());
        }
        inner.lease = Some(claims);
        inner.lease_held = true;
        drop(inner);
        self.bump();
        Ok(())
    }

    fn valid_lease(&self, inner: &Inner) -> Option<lease::Claims> {
        let now = self.now();
        inner
            .lease
            .as_ref()
            .filter(|l| now < l.expires && l.issued_at <= now.saturating_add(lease::SKEW))
            .cloned()
    }

    /// The lease, if one is held and valid right now.
    pub fn lease(&self) -> Option<lease::Claims> {
        self.valid_lease(&self.lock())
    }

    /// Whether a critical service may be served right now: a valid lease is
    /// held **and** the merged revocation epoch is at least the lease's.
    pub fn critical_ok(&self) -> Result<(), &'static str> {
        match self.lease() {
            None => Err("lease_expired"),
            Some(l) if self.revocations.epoch() < l.revocation_epoch => Err("revocations_behind"),
            Some(_) => Ok(()),
        }
    }

    /// Time based transitions. Call periodically: reports a lost lease once
    /// (`lease.lost`) and wakes subscribers.
    pub fn tick(&self) {
        let mut inner = self.lock();
        if inner.lease_held && self.valid_lease(&inner).is_none() {
            inner.lease_held = false;
            warn!("lease lost; critical services suspended");
            self.emit_locked(
                &mut inner,
                Event {
                    kind: event::LEASE_LOST.into(),
                    reason: "lease_expired".into(),
                    ..Default::default()
                },
            );
            drop(inner);
            self.bump();
        }
    }

    // ---- events -----------------------------------------------------------

    /// Records a routine event. This never fails the caller: when the queue
    /// is full or the counter cannot be persisted the event is dropped
    /// *without consuming a sequence number*, the drop is counted, and the
    /// next event that fits carries the count (`detail.eventsLostBefore`).
    pub fn emit(&self, e: Event) {
        let seq = {
            let mut inner = self.lock();
            self.queue_locked(&mut inner, e)
        };
        if let Some(seq) = seq {
            // Routine: a failure leaves the number reserved; the next write
            // covers it, and nothing unwritten leaves the instance.
            if let Err(err) = self.sequencer.persist_through(seq) {
                error!("event counter cannot be persisted", error = err.to_string());
            }
        }
    }

    /// Records an event that must not be lost. Fails when it cannot be
    /// queued; the caller then refuses the action it was about to perform
    /// (a flow that cannot be recorded is not opened).
    pub fn record(&self, e: Event) -> Result<(), AuditUnavailable> {
        let seq = {
            let mut inner = self.lock();
            self.push_locked(&mut inner, e)?
        };
        // The number is written outside the instance lock, together with
        // the numbers of every other caller waiting at the same time.
        if let Err(err) = self.sequencer.persist_through(seq) {
            error!("event counter cannot be persisted", error = err.to_string());
            // The number is taken and the event is queued, so it stays -
            // gap free - but it now says what happened: the action was
            // refused because it could not be recorded.
            let mut inner = self.lock();
            if let Some(ev) = inner.events.iter_mut().find(|ev| ev.seq == seq) {
                let intended = std::mem::replace(&mut ev.kind, event::EVENT_VOID.to_owned());
                ev.reason = "audit_unavailable".to_owned();
                ev.detail
                    .insert("intended".to_owned(), Json::from(intended));
            }
            return Err(AuditUnavailable);
        }
        Ok(())
    }

    /// Queues a routine event under the instance lock and leaves making its
    /// number durable to the caller (outside the lock).
    fn queue_locked(&self, inner: &mut Inner, e: Event) -> Option<u64> {
        match self.push_locked(inner, e) {
            Ok(seq) => Some(seq),
            Err(_) => {
                inner.events_dropped += 1;
                None
            }
        }
    }

    /// Queues a routine event from a state change that already holds the
    /// instance lock (bundle acks, lease loss: rare) and makes its number
    /// durable at once, so it survives a restart that follows immediately.
    fn emit_locked(&self, inner: &mut Inner, e: Event) {
        if let Some(seq) = self.queue_locked(inner, e) {
            if let Err(err) = self.sequencer.persist_through(seq) {
                error!("event counter cannot be persisted", error = err.to_string());
            }
        }
    }

    fn push_locked(&self, inner: &mut Inner, mut e: Event) -> Result<u64, AuditUnavailable> {
        if inner.events.len() >= self.cfg.max_queued_events.max(1) {
            if !inner.queue_full_logged {
                inner.queue_full_logged = true;
                warn!("event queue full; routine events are dropped and new flows refused until the control plane acknowledges", queued = inner.events.len());
            }
            return Err(AuditUnavailable);
        }
        inner.queue_full_logged = false;
        // Numbering and queueing happen under one lock so that queue order is
        // sequence order. `seq`, `id`, `time` and `tenant` are filled in here.
        e.seq = match self.sequencer.reserve() {
            Ok(seq) => seq,
            Err(err) => {
                error!(
                    "event counter cannot be persisted",
                    kind = e.kind,
                    error = err.to_string()
                );
                return Err(AuditUnavailable);
            }
        };
        e.id = id::new_id().unwrap_or_default();
        e.time = self.now();
        e.tenant.clone_from(&self.cfg.tenant);
        if inner.events_dropped > 0 {
            e.detail.insert(
                event::DETAIL_EVENTS_LOST.to_owned(),
                Json::from(inner.events_dropped),
            );
            inner.events_dropped = 0;
        }
        let seq = e.seq;
        inner.events.push_back(e);
        Ok(seq)
    }

    /// Events not yet acknowledged by the control plane (tests, diagnostics).
    pub fn queued_events(&self) -> Vec<Event> {
        self.lock().events.iter().cloned().collect()
    }

    // ---- agent extras -------------------------------------------------------

    /// Replaces the inventory to send with the next sync.
    pub fn set_inventory(&self, inventory: Json) {
        let mut inner = self.lock();
        inner.inventory = Some(inventory);
        inner.inventory_gen += 1;
    }

    /// Queues an evidence record for the next sync.
    pub fn push_evidence(&self, evidence: Json) {
        let mut inner = self.lock();
        if inner.evidence.len() >= MAX_PENDING_EVIDENCE {
            inner.evidence.remove(0);
        }
        inner.evidence.push(evidence);
    }

    // ---- sync ---------------------------------------------------------------

    /// Whether something is waiting to be delivered (then the next sync
    /// should not long poll).
    pub fn has_pending(&self) -> bool {
        let inner = self.lock();
        !inner.acks.is_empty()
            || !inner.evidence.is_empty()
            || inner.inventory.is_some()
            || inner
                .events
                .back()
                .is_some_and(|e| e.seq > inner.events_sent && e.seq <= self.sequencer.persisted())
    }

    /// Builds the `/agent/v1/sync` request body (contracts §7).
    pub fn build_sync_request(&self, wait_seconds: u64) -> (Vec<u8>, Receipt) {
        // Events numbered on paths that do not wait for the disk (state
        // changes recorded under the instance lock) are made durable here,
        // before anything is sent.
        if let Err(err) = self.sequencer.persist_through(self.sequencer.issued()) {
            error!("event counter cannot be persisted", error = err.to_string());
        }
        let inner = self.lock();
        // Only numbers already on disk leave the instance: a number that was
        // sent and then lost in a crash would be handed out again.
        let persisted = self.sequencer.persisted();
        let events: Vec<&Event> = inner
            .events
            .iter()
            .take_while(|e| e.seq <= persisted)
            .take(MAX_EVENTS_PER_SYNC)
            .collect();
        let receipt = Receipt {
            acks: inner.acks.len(),
            evidence: inner.evidence.len(),
            inventory_gen: inner.inventory.as_ref().map(|_| inner.inventory_gen),
            max_event_seq: events.last().map_or(0, |e| e.seq),
        };
        let mut body = json!({
            "instance": self.cfg.instance,
            "kind": self.cfg.kind.as_str(),
            "version": self.cfg.version,
            "revision": inner.revision,
            "bundleHash": inner.hash,
            "revocationEpoch": self.revocations.epoch(),
            "wait": wait_seconds,
            "sentAt": self.now(),
            "acks": inner.acks,
            "events": events,
        });
        if self.cfg.kind == Kind::Agent {
            if let Some(inv) = &inner.inventory {
                body["inventory"] = inv.clone();
            }
            body["evidence"] = Json::Array(inner.evidence.clone());
        }
        (body.to_string().into_bytes(), receipt)
    }

    /// Applies a sync response: revocations first (so a bundle or lease that
    /// refers to the new epoch is judged against it), then the bundle, then
    /// the lease, then the event acknowledgement.
    pub fn handle_sync_response(
        &self,
        receipt: Receipt,
        body: &[u8],
    ) -> Result<SyncSummary, NodeError> {
        let doc = strictjson::parse(body).map_err(|e| NodeError(format!("sync response: {e}")))?;
        let Value::Object(_) = doc else {
            return Err(NodeError("sync response is not an object".into()));
        };
        let member = |name: &str| doc.get(name).filter(|v| **v != Value::Null);
        let events_acked = match member("eventsAcked") {
            None => 0,
            Some(v) => strictjson::from_value::<u64>(v).map_err(|_| {
                NodeError("sync response: eventsAcked is not a non-negative integer".into())
            })?,
        };
        let lease_jws = match member("lease") {
            None => None,
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => return Err(NodeError("sync response: lease is not a string".into())),
        };

        // The request was delivered: what it carried need not be sent again.
        {
            let mut inner = self.lock();
            let n = receipt.acks.min(inner.acks.len());
            inner.acks.drain(..n);
            let n = receipt.evidence.min(inner.evidence.len());
            inner.evidence.drain(..n);
            if receipt.inventory_gen == Some(inner.inventory_gen) {
                inner.inventory = None;
            }
            inner.events_sent = inner.events_sent.max(receipt.max_event_seq);
        }

        let mut summary = SyncSummary {
            events_acked,
            ..Default::default()
        };

        if let Some(v) = member("revocations") {
            match strictjson::from_value::<Envelope>(v)
                .map_err(|_| NoticeError::Malformed)
                .and_then(|e| self.apply_notice(&e))
            {
                Ok(changed) => summary.revocations_merged = changed,
                Err(e) => warn!(
                    "revocation notice from control refused",
                    reason = e.reason()
                ),
            }
        }
        if let Some(v) = member("bundle") {
            summary.bundle = Some(match strictjson::from_value::<Envelope>(v) {
                Ok(e) => self.apply_bundle(&e),
                Err(_) => self.reject_unparsable_bundle(),
            });
        }
        match lease_jws {
            Some(jws) if !jws.is_empty() => match self.set_lease(jws) {
                Ok(()) => summary.lease_stored = true,
                Err(e) => warn!("lease from control refused", error = e.to_string()),
            },
            _ => warn!("sync response carried no lease"),
        }
        self.acknowledge_events(events_acked);
        let first = {
            let mut inner = self.lock();
            let first = !inner.confirmed;
            inner.confirmed = true;
            first
        };
        if first {
            self.bump();
        }
        Ok(summary)
    }

    fn acknowledge_events(&self, acked: u64) {
        let last = self.sequencer.persisted().max(self.sequencer.last());
        if acked > last {
            // The control plane has seen numbers this instance does not
            // remember handing out (state directory lost). Its `seq` values
            // up to `acked` would be taken for duplicates, so the counter
            // moves past them.
            warn!(
                "control plane acknowledged events beyond the local counter; counter advanced",
                acked = acked,
                local = last
            );
            if let Err(e) = self.sequencer.advance_to(acked) {
                error!("event counter cannot be advanced", error = e.to_string());
            }
        }
        let mut inner = self.lock();
        while inner.events.front().is_some_and(|e| e.seq <= acked) {
            inner.events.pop_front();
        }
    }

    /// The `GET /stit/v1/hello` view of this instance, without `services`.
    pub fn status(&self) -> Json {
        let (revision, hash) = {
            let inner = self.lock();
            (inner.revision, inner.hash.clone())
        };
        json!({
            "instance": self.cfg.instance,
            "version": self.cfg.version,
            "tenant": self.cfg.tenant,
            "environment": self.cfg.environment,
            "site": self.cfg.site,
            "revision": revision,
            "bundleHash": hash,
            "revocationEpoch": self.revocations.epoch(),
            "leaseExpires": self.lease().map_or(0, |l| l.expires),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{Signers, T0};
    use stit_core::clock::ManualClock;

    struct Fx {
        signers: Signers,
        clock: Arc<ManualClock>,
        dir: PathBuf,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                signers: Signers::new(),
                clock: Arc::new(ManualClock::new(T0)),
                dir: crate::testkit::temp_dir("node"),
            }
        }

        fn open(&self, kind: Kind) -> Arc<Node> {
            Node::open(
                self.signers.node_config("connector-1", kind, &self.dir),
                self.clock.clone(),
            )
            .unwrap()
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    const CONTENT: &str = r#"{"services":[{"name":"db","site":"belgrade-dc","protocol":"tcp","destination":"127.0.0.1:1"}]}"#;

    #[test]
    fn bundle_lifecycle_and_restart() {
        let f = Fx::new();
        let node = f.open(Kind::Connector);
        assert_eq!(node.policy().unwrap_err(), "no_policy");

        let b42 = f.signers.bundle(42, CONTENT, 3, T0, T0 + 900);
        let ack = node.apply_bundle(&b42);
        assert_eq!((ack.status.as_str(), ack.revision), ("active", 42));
        assert_eq!(node.revision(), 42);
        assert_eq!(node.bundle_hash(), b42.hash());
        assert_eq!(node.revocations().epoch(), 3);
        assert_eq!(node.policy().unwrap().content.services[0].name, "db");

        // Stale revision: rejected, acked as rejected, nothing changes.
        let b41 = f.signers.bundle(41, CONTENT, 3, T0, T0 + 900);
        let ack = node.apply_bundle(&b41);
        assert_eq!(
            (ack.status.as_str(), ack.reason.as_str(), ack.revision),
            ("rejected", "bundle_stale_revision", 41)
        );
        assert_eq!(node.revision(), 42);
        // The same rejection again is not acknowledged a second time.
        node.apply_bundle(&b41);
        let (body, _) = node.build_sync_request(0);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["acks"].as_array().unwrap().len(), 2);
        assert_eq!(req["acks"][1]["reason"], "bundle_stale_revision");
        let kinds: Vec<_> = node
            .queued_events()
            .iter()
            .map(|e| (e.seq, e.kind.clone(), e.reason.clone()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                (1, "bundle.ack".to_owned(), String::new()),
                (
                    2,
                    "bundle.ack".to_owned(),
                    "bundle_stale_revision".to_owned()
                )
            ]
        );

        // Revocation regression is judged against the merged list.
        let n = f.signers.notice(5, &["g-1"], &[]);
        assert_eq!(node.apply_notice(&n), Ok(true));
        let b43 = f.signers.bundle(43, CONTENT, 4, T0, T0 + 900);
        assert_eq!(
            node.apply_bundle(&b43).reason,
            "bundle_revocation_regression"
        );

        // Expiry: the bundle stays active but authorises nothing.
        f.clock.set(T0 + 900);
        assert_eq!(node.policy().unwrap_err(), "bundle_expired");
        assert!(node.active().is_some());
        f.clock.set(T0 + 10);
        drop(node);

        // Restart: bundle, notice and event counter are restored.
        let node = f.open(Kind::Connector);
        assert_eq!(node.revision(), 42);
        assert_eq!(node.bundle_hash(), b42.hash());
        assert_eq!(node.revocations().epoch(), 5);
        assert!(node.revocations().revoked(&revocation::Subject {
            grant_id: "g-1".into(),
            ..Default::default()
        }));
        node.emit(Event {
            kind: event::FLOW_DENY.into(),
            ..Default::default()
        });
        assert_eq!(
            node.queued_events()[0].seq,
            4,
            "the counter continues after bundle.ack x3"
        );
        // The monotonic rule still holds after the restart.
        assert_eq!(node.apply_bundle(&b42).reason, "bundle_stale_revision");
    }

    #[test]
    fn restart_with_expired_or_tampered_bundle() {
        let f = Fx::new();
        let node = f.open(Kind::Connector);
        node.apply_bundle(&f.signers.bundle(7, CONTENT, 0, T0, T0 + 60));
        drop(node);
        // Expired on load: still loaded (so the revision is remembered), but
        // it authorises nothing.
        f.clock.set(T0 + 3600);
        let node = f.open(Kind::Connector);
        assert_eq!(node.revision(), 7);
        assert_eq!(node.policy().unwrap_err(), "bundle_expired");
        drop(node);
        // Tampered on disk: ignored.
        let path = f.dir.join(bundle::ACTIVE_NAME);
        let text = std::fs::read_to_string(&path).unwrap();
        let forged = f.signers.unsigned_bundle(99, CONTENT, 0, T0, T0 + 99_999);
        let mut env = Envelope::parse(text.as_bytes()).unwrap();
        env.payload = forged.payload;
        std::fs::write(&path, env.to_json()).unwrap();
        let node = f.open(Kind::Connector);
        assert_eq!(node.revision(), 0);
        assert_eq!(node.policy().unwrap_err(), "no_policy");
        drop(node);
        std::fs::write(&path, b"garbage").unwrap();
        assert_eq!(f.open(Kind::Connector).policy().unwrap_err(), "no_policy");
        // A corrupt event counter refuses to start instead of reusing numbers.
        std::fs::write(f.dir.join(event::SEQ_NAME), b"x").unwrap();
        assert!(Node::open(
            f.signers
                .node_config("connector-1", Kind::Connector, &f.dir),
            f.clock.clone()
        )
        .is_err());
    }

    #[test]
    fn notices() {
        let f = Fx::new();
        let node = f.open(Kind::Connector);
        let mut rx = node.subscribe();
        assert_eq!(
            node.apply_notice(&f.signers.notice(4, &["g1"], &["s1"])),
            Ok(true)
        );
        assert!(rx.has_changed().unwrap());
        rx.mark_unchanged();
        assert_eq!(
            node.apply_notice(&f.signers.notice(4, &["g1"], &["s1"])),
            Ok(false)
        );
        assert!(!rx.has_changed().unwrap());
        // An older notice with new entries still adds them, the epoch stays.
        assert_eq!(
            node.apply_notice(&f.signers.notice(2, &["g0"], &[])),
            Ok(true)
        );
        assert_eq!(node.revocations().epoch(), 4);
        // Forged, foreign and malformed notices.
        assert_eq!(
            node.apply_notice(&f.signers.forged_notice(9, &["g9"])),
            Err(NoticeError::BadSignature)
        );
        assert_eq!(
            node.apply_notice(&f.signers.notice_for("other", "production", 9)),
            Err(NoticeError::WrongTenant)
        );
        let bundle_as_notice = f.signers.bundle(1, CONTENT, 0, T0, T0 + 1);
        assert_eq!(
            node.apply_notice(&bundle_as_notice),
            Err(NoticeError::Malformed)
        );
        assert_eq!(node.revocations().epoch(), 4);
        // The stored notice is the newest one.
        let stored = Envelope::parse(&std::fs::read(f.dir.join(NOTICE_NAME)).unwrap()).unwrap();
        assert_eq!(stored, f.signers.notice(4, &["g1"], &["s1"]));
    }

    #[test]
    fn lease_and_critical_services() {
        let f = Fx::new();
        let node = f.open(Kind::Connector);
        assert_eq!(node.critical_ok(), Err("lease_expired"));
        assert_eq!(node.status()["leaseExpires"], 0);

        node.set_lease(&f.signers.lease("connector-1", T0, 60, 1, 0))
            .unwrap();
        assert_eq!(node.critical_ok(), Ok(()));
        assert_eq!(node.status()["leaseExpires"], T0 + 60);
        // Refused leases leave the held one in place.
        assert_eq!(
            node.set_lease(&f.signers.lease("connector-2", T0, 600, 1, 0)),
            Err(lease::Error::Subject)
        );
        assert_eq!(
            node.set_lease(&f.signers.forged_lease("connector-1", T0, 600)),
            Err(lease::Error::Invalid)
        );
        assert_eq!(node.set_lease("junk"), Err(lease::Error::Invalid));
        // An older lease does not shorten the newer one.
        node.set_lease(&f.signers.lease("connector-1", T0, 30, 1, 0))
            .unwrap();
        assert_eq!(node.lease().unwrap().expires, T0 + 60);

        // The lease names an epoch this instance has not merged yet.
        node.set_lease(&f.signers.lease("connector-1", T0 + 1, 60, 1, 7))
            .unwrap();
        assert_eq!(node.critical_ok(), Err("revocations_behind"));
        node.apply_notice(&f.signers.notice(7, &[], &[])).unwrap();
        assert_eq!(node.critical_ok(), Ok(()));

        // Expiry: reported exactly once.
        let mut rx = node.subscribe();
        rx.mark_unchanged();
        f.clock.set(T0 + 60);
        node.tick();
        assert!(!rx.has_changed().unwrap(), "valid until the last second");
        f.clock.set(T0 + 61);
        node.tick();
        assert!(rx.has_changed().unwrap());
        assert_eq!(node.critical_ok(), Err("lease_expired"));
        f.clock.set(T0 + 62);
        node.tick();
        node.tick();
        let lost: Vec<_> = node
            .queued_events()
            .into_iter()
            .filter(|e| e.kind == event::LEASE_LOST)
            .collect();
        assert_eq!(lost.len(), 1);
        assert_eq!(lost[0].reason, "lease_expired");
        // A fresh lease restores service and arms the report again.
        node.set_lease(&f.signers.lease("connector-1", T0 + 62, 60, 1, 7))
            .unwrap();
        assert_eq!(node.critical_ok(), Ok(()));
    }

    #[test]
    fn sync_request_and_response() {
        let f = Fx::new();
        let node = f.open(Kind::Connector);
        node.emit(Event {
            kind: event::FLOW_DENY.into(),
            reason: "service_unknown".into(),
            flow: "f1".into(),
            ..Default::default()
        });
        node.emit(Event {
            kind: event::FLOW_DENY.into(),
            reason: "service_unknown".into(),
            flow: "f2".into(),
            ..Default::default()
        });
        assert!(node.has_pending());
        let (body, receipt) = node.build_sync_request(25);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["instance"], "connector-1");
        assert_eq!(req["kind"], "connector");
        assert_eq!(req["version"], stit_core::VERSION);
        assert_eq!(req["revision"], 0);
        assert_eq!(req["bundleHash"], "");
        assert_eq!(req["revocationEpoch"], 0);
        assert_eq!(req["wait"], 25);
        assert_eq!(req["acks"], json!([]));
        assert_eq!(req["events"].as_array().unwrap().len(), 2);
        assert_eq!(req["events"][0]["seq"], 1);
        assert_eq!(req["events"][0]["tenant"], "workshop");
        assert_eq!(req["events"][0]["time"], T0);
        assert_eq!(req["events"][0]["id"].as_str().unwrap().len(), 32);
        assert!(
            req.get("inventory").is_none() && req.get("evidence").is_none(),
            "connector sends neither"
        );

        // The response carries everything at once.
        let bundle = f.signers.bundle(42, CONTENT, 4, T0, T0 + 900);
        let notice = f.signers.notice(4, &["g1"], &[]);
        let lease = f.signers.lease("connector-1", T0, 60, 42, 4);
        let resp = json!({"bundle": serde_json::from_slice::<Json>(&bundle.to_json()).unwrap(),
                          "revocations": serde_json::from_slice::<Json>(&notice.to_json()).unwrap(),
                          "lease": lease, "eventsAcked": 1, "futureMember": {"ignored": true}});
        let s = node
            .handle_sync_response(receipt, resp.to_string().as_bytes())
            .unwrap();
        assert_eq!(s.bundle.as_ref().map(|a| a.status.as_str()), Some("active"));
        assert!(s.revocations_merged && s.lease_stored);
        assert_eq!(s.events_acked, 1);
        assert_eq!(node.revision(), 42);
        assert_eq!(node.critical_ok(), Ok(()));
        // Event 1 is gone, event 2 is kept for re-sending, the bundle ack and
        // its event are pending.
        let seqs: Vec<u64> = node.queued_events().iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![2, 3]);
        let (body, receipt) = node.build_sync_request(25);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["revision"], 42);
        assert_eq!(req["bundleHash"], bundle.hash());
        assert_eq!(req["revocationEpoch"], 4);
        assert_eq!(req["acks"].as_array().unwrap().len(), 1);
        assert_eq!(req["acks"][0]["status"], "active");
        assert_eq!(req["events"].as_array().unwrap().len(), 2);

        // Delivered: the ack is not sent twice; unacknowledged events are.
        node.handle_sync_response(
            receipt,
            json!({"bundle": null, "revocations": null, "lease": lease, "eventsAcked": 2})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert!(!node.has_pending());
        let (body, _) = node.build_sync_request(25);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["acks"], json!([]));
        assert_eq!(req["events"].as_array().unwrap().len(), 1);
        assert_eq!(req["events"][0]["seq"], 3);
    }

    #[test]
    fn hostile_sync_responses() {
        let f = Fx::new();
        let node = f.open(Kind::Connector);
        let (_, receipt) = node.build_sync_request(0);
        for bad in [
            &b"[]"[..],
            b"",
            b"{\"lease\":1}",
            b"{\"eventsAcked\":-1}",
            b"{\"eventsAcked\":1,\"eventsAcked\":2}",
            b"{} {}",
        ] {
            assert!(
                node.handle_sync_response(receipt, bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // An envelope with an unknown member is a malformed bundle: acked as
        // rejected, never activated.
        let mut env: Json =
            serde_json::from_slice(&f.signers.bundle(42, CONTENT, 0, T0, T0 + 900).to_json())
                .unwrap();
        env["extra"] = json!(1);
        let s = node
            .handle_sync_response(
                receipt,
                json!({"bundle": env, "lease": ""}).to_string().as_bytes(),
            )
            .unwrap();
        let ack = s.bundle.unwrap();
        assert_eq!(
            (ack.status.as_str(), ack.reason.as_str()),
            ("rejected", "bundle_malformed")
        );
        assert_eq!(node.revision(), 0);
        assert!(!s.lease_stored);
        // A forged notice or lease is ignored without failing the sync.
        let forged =
            serde_json::from_slice::<Json>(&f.signers.forged_notice(9, &["x"]).to_json()).unwrap();
        let s = node
            .handle_sync_response(receipt, json!({"revocations": forged, "lease": f.signers.forged_lease("connector-1", T0, 60)}).to_string().as_bytes())
            .unwrap();
        assert!(!s.revocations_merged && !s.lease_stored);
        assert_eq!(node.revocations().epoch(), 0);
        assert_eq!(node.critical_ok(), Err("lease_expired"));
    }

    #[test]
    fn event_queue_bounds_and_counter_recovery() {
        let f = Fx::new();
        let mut cfg = f
            .signers
            .node_config("connector-1", Kind::Connector, &f.dir);
        cfg.max_queued_events = 3;
        let node = Node::open(cfg, f.clock.clone()).unwrap();
        for _ in 0..3 {
            node.record(Event {
                kind: event::FLOW_OPEN.into(),
                ..Default::default()
            })
            .unwrap();
        }
        // Full: an event that must be recorded is refused, routine events are
        // dropped and counted. Neither consumes a sequence number.
        assert_eq!(
            node.record(Event {
                kind: event::FLOW_OPEN.into(),
                ..Default::default()
            }),
            Err(AuditUnavailable)
        );
        node.emit(Event {
            kind: event::FLOW_DENY.into(),
            ..Default::default()
        });
        node.emit(Event {
            kind: event::FLOW_CLOSE.into(),
            ..Default::default()
        });
        assert_eq!(
            node.queued_events()
                .iter()
                .map(|e| e.seq)
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        // Once there is room again the loss itself goes on the record.
        let (_, receipt) = node.build_sync_request(0);
        node.handle_sync_response(receipt, br#"{"lease":"","eventsAcked":3}"#)
            .unwrap();
        node.emit(Event {
            kind: event::FLOW_OPEN.into(),
            ..Default::default()
        });
        node.emit(Event {
            kind: event::FLOW_OPEN.into(),
            ..Default::default()
        });
        let q = node.queued_events();
        assert_eq!(
            q.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![4, 5],
            "numbering stays gap free"
        );
        assert_eq!(q[0].detail.get(event::DETAIL_EVENTS_LOST), Some(&json!(2)));
        assert!(q[1].detail.is_empty());
        // The control plane remembers more than this instance: move past it.
        let (_, receipt) = node.build_sync_request(0);
        node.handle_sync_response(receipt, br#"{"lease":"","eventsAcked":100}"#)
            .unwrap();
        assert!(node.queued_events().is_empty());
        node.emit(Event {
            kind: event::FLOW_OPEN.into(),
            ..Default::default()
        });
        assert_eq!(node.queued_events()[0].seq, 101);
    }

    #[test]
    fn agent_extras() {
        let f = Fx::new();
        let node = Node::open(
            f.signers.node_config("agent-1", Kind::Agent, &f.dir),
            f.clock.clone(),
        )
        .unwrap();
        let (body, _) = node.build_sync_request(5);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["kind"], "agent");
        assert_eq!(req["evidence"], json!([]));
        assert!(req.get("inventory").is_none());

        node.set_inventory(json!({"collectedAt": 1}));
        node.push_evidence(json!({"workload": "shop-web"}));
        assert!(node.has_pending());
        let (body, receipt) = node.build_sync_request(5);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["inventory"]["collectedAt"], 1);
        assert_eq!(req["evidence"][0]["workload"], "shop-web");
        // New data arriving while the request is in flight is kept.
        node.set_inventory(json!({"collectedAt": 2}));
        node.push_evidence(json!({"workload": "other"}));
        node.handle_sync_response(receipt, br#"{"lease":""}"#)
            .unwrap();
        let (body, receipt) = node.build_sync_request(5);
        let req: Json = serde_json::from_slice(&body).unwrap();
        assert_eq!(req["inventory"]["collectedAt"], 2);
        assert_eq!(req["evidence"], json!([{"workload": "other"}]));
        node.handle_sync_response(receipt, br#"{"lease":""}"#)
            .unwrap();
        assert!(!node.has_pending());
    }
}
