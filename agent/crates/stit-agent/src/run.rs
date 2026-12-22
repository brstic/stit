//! `stit-agent run --config <path>`: the long-running host agent.
//!
//! * syncs with the control plane (contracts §7) exactly like a connector,
//!   with `kind: "agent"`;
//! * periodically sends the read-only host inventory (§9);
//! * for every workload the active bundle places at this site, writes the
//!   signed sandbox profile to `<stateDir>/profiles/<workload>.json`, runs
//!   `stit-sandbox probe` against it and reports the evidence (§7.2), plus a
//!   `sandbox.inactive` event when the profile is not in force.
//!
//! The only connection this process opens is the one to the control plane.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value as Json;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

use stit_core::bundle::Workload;
use stit_core::clock::SharedClock;
use stit_core::event::{self, Event};
use stit_core::{canon, fsutil};
use stit_runtime::backoff::Backoff;
use stit_runtime::config::{self, check_name, ConfigError, ControlConfig, TlsFiles, TrustConfig};
use stit_runtime::control::ControlClient;
use stit_runtime::node::{ActiveBundle, Kind, Node, NodeConfig};
use stit_runtime::shutdown::{self, Shutdown, Trigger};
use stit_runtime::sync::{self, SyncOptions};
use stit_runtime::{error, info, log, tls, warn};

use crate::nethelper::{self, Answer};
use crate::netlayer;

use crate::evidence::{self, Collected, Evidence, EvidenceMeta, ProbeRun};
use crate::inventory;
use crate::watch::{self, Listed, Probed};

/// Directory under `stateDir` that holds the profile and probe files.
pub const PROFILES_DIR: &str = "profiles";

fn default_sync_wait() -> u64 {
    25
}

fn default_interval() -> u64 {
    300
}

fn default_probe_timeout() -> u64 {
    30
}

fn default_root() -> PathBuf {
    PathBuf::from("/")
}

/// Agent configuration (JSON, decoded strictly).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub instance: String,
    pub tenant: String,
    pub environment: String,
    pub site: String,
    #[serde(rename = "trustDomain")]
    pub trust_domain: String,
    pub control: ControlConfig,
    pub tls: TlsFiles,
    pub trust: TrustConfig,
    #[serde(rename = "stateDir")]
    pub state_dir: PathBuf,
    pub targets: Vec<String>,
    #[serde(rename = "syncWaitSeconds", default = "default_sync_wait")]
    pub sync_wait_seconds: u64,
    /// How often the inventory is collected and sent.
    #[serde(rename = "inventoryIntervalSeconds", default = "default_interval")]
    pub inventory_interval_seconds: u64,
    /// How often every workload is probed again. A new bundle is probed at
    /// once.
    #[serde(rename = "probeIntervalSeconds", default = "default_interval")]
    pub probe_interval_seconds: u64,
    /// One `stit-sandbox probe` run is killed after this long.
    #[serde(rename = "probeTimeoutSeconds", default = "default_probe_timeout")]
    pub probe_timeout_seconds: u64,
    /// Path of `stit-sandbox`. Default: next to this executable, else `PATH`.
    #[serde(rename = "sandboxBin", default)]
    pub sandbox_bin: Option<PathBuf>,
    /// File system tree the inventory reads (`/`; another tree for tests).
    #[serde(rename = "inventoryRoot", default = "default_root")]
    pub inventory_root: PathBuf,
    /// The independent network layer: apply the nftables chains of the
    /// bundle (Linux). Off by default.
    #[serde(default)]
    pub network: NetworkConfig,
    /// Socket of `stit-watcher`: the inventory then holds every connection
    /// and program since the last one, not only what is there at the moment.
    #[serde(rename = "watcher", default)]
    pub watcher: Option<PathBuf>,
    #[serde(default)]
    pub tuning: Tuning,
}

/// Applying the bundle's nftables chains.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    #[serde(default)]
    pub apply: bool,
    /// Path of `nft` (default: `nft` from `PATH`).
    #[serde(default)]
    pub nft: Option<PathBuf>,
    /// Socket of `stit-nethelper`. With it the agent only hands the signed
    /// bundle over; without it the agent runs `nft` and needs CAP_NET_ADMIN.
    #[serde(default)]
    pub helper: Option<PathBuf>,
    /// When a revoked workload was installed anew (without a helper, which
    /// has its own): an earlier revocation closes its network no longer.
    #[serde(default)]
    pub reinstalled: netlayer::Times,
}

/// Operational knobs; every member has a default.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tuning {
    /// Pause between two control syncs.
    #[serde(rename = "syncMinIntervalMillis")]
    pub sync_min_interval_millis: u64,
    #[serde(rename = "retryMinMillis")]
    pub retry_min_millis: u64,
    #[serde(rename = "retryMaxMillis")]
    pub retry_max_millis: u64,
    /// How often the lease is checked.
    #[serde(rename = "tickMillis")]
    pub tick_millis: u64,
    #[serde(rename = "maxQueuedEvents")]
    pub max_queued_events: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            sync_min_interval_millis: 1000,
            retry_min_millis: 500,
            retry_max_millis: 30_000,
            tick_millis: 1000,
            max_queued_events: 10_000,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let cfg: Config = config::read(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        check_name("instance", &self.instance)?;
        check_name("tenant", &self.tenant)?;
        check_name("environment", &self.environment)?;
        check_name("site", &self.site)?;
        tls::check_trust_domain(&self.trust_domain).map_err(|e| ConfigError(e.to_string()))?;
        self.control.endpoint()?;
        tls::server_name(&self.control.server_name).map_err(|e| ConfigError(e.to_string()))?;
        if self.targets.is_empty() {
            return Err(ConfigError("targets must not be empty".into()));
        }
        if self.sync_wait_seconds > 300 {
            return Err(ConfigError("syncWaitSeconds must be at most 300".into()));
        }
        for (name, v) in [
            ("inventoryIntervalSeconds", self.inventory_interval_seconds),
            ("probeIntervalSeconds", self.probe_interval_seconds),
            ("probeTimeoutSeconds", self.probe_timeout_seconds),
        ] {
            if !(1..=86_400).contains(&v) {
                return Err(ConfigError(format!("{name} must be between 1 and 86400")));
            }
        }
        if self
            .sandbox_bin
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(ConfigError("sandboxBin must not be empty".into()));
        }
        self.trust.load()?;
        Ok(())
    }
}

#[derive(Debug)]
pub struct StartError(pub String);

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StartError {}

fn start_err(e: impl fmt::Display) -> StartError {
    StartError(e.to_string())
}

/// A running agent.
pub struct Agent {
    pub node: Arc<Node>,
    stop_workers: Trigger,
    stop_sync: Trigger,
    workers: Vec<JoinHandle<()>>,
    sync: JoinHandle<()>,
}

impl Agent {
    pub async fn start(cfg: Config, clock: SharedClock) -> Result<Self, StartError> {
        cfg.validate().map_err(start_err)?;
        let trust = cfg.trust.load().map_err(start_err)?;
        let identity = tls::load_identity(&cfg.tls).map_err(start_err)?;
        let node = Node::open(
            NodeConfig {
                instance: cfg.instance.clone(),
                kind: Kind::Agent,
                tenant: cfg.tenant.clone(),
                environment: cfg.environment.clone(),
                site: cfg.site.clone(),
                state_dir: cfg.state_dir.clone(),
                targets: cfg.targets.clone(),
                trust,
                version: stit_core::VERSION.to_owned(),
                max_queued_events: cfg.tuning.max_queued_events,
            },
            clock,
        )
        .map_err(start_err)?;
        let profiles = cfg.state_dir.join(PROFILES_DIR);
        fsutil::create_private_dir(&profiles)
            .map_err(|e| StartError(format!("{}: {e}", profiles.display())))?;

        let control =
            ControlClient::new(&cfg.control, &identity, &cfg.trust_domain).map_err(start_err)?;
        let (stop_sync, sync_shutdown) = shutdown::channel();
        let (stop_workers, worker_shutdown) = shutdown::channel();
        let opts = SyncOptions {
            wait_seconds: cfg.sync_wait_seconds,
            min_interval: Duration::from_millis(cfg.tuning.sync_min_interval_millis.max(1)),
            timeout_margin: Duration::from_secs(10),
            backoff: Backoff::new(
                Duration::from_millis(cfg.tuning.retry_min_millis.max(1)),
                Duration::from_millis(cfg.tuning.retry_max_millis.max(1)),
            ),
        };
        let sync = tokio::spawn(sync::run(node.clone(), control, opts, sync_shutdown));

        let sandbox_bin = cfg
            .sandbox_bin
            .clone()
            .unwrap_or_else(evidence::default_sandbox_bin);
        let probed = Arc::new(Mutex::new(Probed::default()));
        let workers = vec![
            tokio::spawn(lease_watch(
                node.clone(),
                Duration::from_millis(cfg.tuning.tick_millis.max(10)),
                worker_shutdown.clone(),
            )),
            tokio::spawn(inventory_loop(
                node.clone(),
                cfg.inventory_root.clone(),
                cfg.watcher.clone().map(|socket| (socket, probed.clone())),
                Duration::from_secs(cfg.inventory_interval_seconds),
                worker_shutdown.clone(),
            )),
            tokio::spawn(network_loop(
                node.clone(),
                cfg.network.clone(),
                cfg.state_dir.clone(),
                worker_shutdown.clone(),
            )),
            tokio::spawn(evidence_loop(
                node.clone(),
                Prober {
                    profiles,
                    sandbox_bin: sandbox_bin.clone(),
                    timeout: Duration::from_secs(cfg.probe_timeout_seconds),
                    announced: HashMap::new(),
                    probed,
                },
                Duration::from_secs(cfg.probe_interval_seconds),
                worker_shutdown,
            )),
        ];
        info!(
            "agent started",
            instance = cfg.instance,
            site = cfg.site,
            revision = node.revision(),
            sandbox_bin = sandbox_bin.display().to_string()
        );
        Ok(Self {
            node,
            stop_workers,
            stop_sync,
            workers,
            sync,
        })
    }

    /// Stops the workers, then delivers what is still queued.
    pub async fn shutdown(self) {
        self.stop_workers.trigger();
        for w in self.workers {
            // A probe in flight ends within its own timeout.
            let _ = tokio::time::timeout(Duration::from_secs(5), w).await;
        }
        self.stop_sync.trigger();
        let _ = tokio::time::timeout(Duration::from_secs(8), self.sync).await;
        info!("stopped");
    }
}

/// Notices the loss of the lease (`lease.lost` event).
async fn lease_watch(node: Arc<Node>, every: Duration, mut shutdown: Shutdown) {
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => node.tick(),
            () = shutdown.wait() => return,
        }
    }
}

/// Collects the inventory now and then every `every`.
async fn inventory_loop(
    node: Arc<Node>,
    root: PathBuf,
    watcher: Option<(PathBuf, Arc<Mutex<Probed>>)>,
    every: Duration,
    mut shutdown: Shutdown,
) {
    let (mut watching, mut first) = (true, true);
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            () = shutdown.wait() => return,
        }
        let (root, now) = (root.clone(), node.now());
        let (active, site) = (node.policy().ok(), node.config().site.clone());
        let mut seen = None;
        if let Some((socket, probed)) = &watcher {
            let mut probed = probed.lock().await;
            if std::mem::take(&mut first) {
                // The watcher may have counted probes of the agent before
                // this one; how many is not known.
                for w in active.iter().flat_map(|a| &a.content.workloads) {
                    probed.add(w, u32::MAX);
                }
            }
            match watch::ask(socket).await {
                Ok(mut s) => {
                    probed.remove_from(&mut s);
                    seen = Some(s);
                }
                Err(e) => warn!("the watcher does not answer", error = e.to_string()),
            }
        }
        // Silence must not look like a host on which nothing happens.
        let lost = seen.as_ref().map_or(0, |s| s.lost);
        if watcher.is_some() && (lost > 0 || seen.is_some() != watching) {
            watching = seen.is_some();
            node.emit(Event {
                kind: "agent.watch".into(),
                reason: match (watching, lost) {
                    (false, _) => "watcher_unreachable".into(),
                    (_, 0) => String::new(),
                    _ => "watch_incomplete".into(),
                },
                detail: [("lost".to_owned(), serde_json::json!(lost))].into(),
                ..Default::default()
            });
        }
        // Reading /proc and /sys is blocking work.
        let collected = tokio::task::spawn_blocking(move || {
            let mut inv = inventory::collect(&root, now);
            if let Some(mut seen) = seen {
                let workloads = active.iter().flat_map(|a| &a.content.workloads);
                Listed::new(workloads.filter(|w| w.site == site), &root).remove_from(&mut seen);
                seen.join(&mut inv);
            }
            serde_json::to_value(inv)
        })
        .await;
        match collected {
            Ok(Ok(inv)) => node.set_inventory(inv),
            Ok(Err(e)) => warn!("inventory could not be encoded", error = e.to_string()),
            Err(e) => warn!("inventory collection failed", error = e.to_string()),
        }
    }
}

/// One attempt to put the active bundle's chains in place.
async fn apply_network(node: &Node, cfg: &NetworkConfig, state_dir: &Path) -> Answer {
    let failed = |reason: String| Answer {
        reason,
        ..Answer::default()
    };
    if let Some(socket) = &cfg.helper {
        return match node.bundle_envelope() {
            Ok(Some(e)) => nethelper::request(socket, &e, node.notice_envelope()).await,
            Ok(None) => failed("bundle_unreadable: no active bundle on disk".into()),
            Err(e) => failed(format!("bundle_unreadable: {e}")),
        };
    }
    let active = match node.policy() {
        Ok(a) => a,
        Err(reason) => return failed(reason.into()),
    };
    let site = &node.config().site;
    let (mut chains, mut refused) =
        netlayer::chains(active.content.workloads.iter().filter(|w| &w.site == site));
    let contained = netlayer::contain(
        &mut chains,
        &node.revocations().snapshot().workloads,
        &cfg.reinstalled,
        &mut refused,
    );
    let script = netlayer::script(&chains, &netlayer::load_applied(state_dir));
    let nft = cfg.nft.clone().unwrap_or_else(|| PathBuf::from("nft"));
    let res = tokio::task::spawn_blocking(move || {
        netlayer::apply(&nft, &script, Duration::from_secs(10))
    })
    .await
    .unwrap_or_else(|_| Err("nft_task_failed".into()));
    let mut answer = Answer {
        refused,
        contained,
        revision: active.manifest.revision,
        ..Answer::default()
    };
    match res {
        Ok(()) => {
            let tables: BTreeSet<String> = chains.into_iter().map(|c| c.table).collect();
            if let Err(e) = netlayer::store_applied(state_dir, &tables) {
                warn!("applied nftables state not stored", error = e.to_string());
            }
            answer.ok = true;
            answer.tables = tables.len();
        }
        Err(reason) => answer.reason = reason,
    }
    answer
}

/// Applies the nftables chains of this site's workloads whenever the active
/// bundle or the list of revoked workloads changes. Each outcome is an event: `network.applied` with the
/// number of tables, or `network.refused` with the reason (a chain that is
/// not the workload's own table, nft failing, or the helper refusing).
async fn network_loop(
    node: Arc<Node>,
    cfg: NetworkConfig,
    state_dir: PathBuf,
    mut shutdown: Shutdown,
) {
    if !cfg.apply {
        return;
    }
    let mut changed = node.subscribe();
    // The bundle that was dealt with, and whether its outcome was reported.
    let mut done: Option<String> = None;
    let mut reported: Option<String> = None;
    loop {
        let hash = format!(
            "{} {:?}",
            node.bundle_hash(),
            node.revocations().snapshot().workloads
        );
        let mut again = false;
        if done.as_deref() != Some(hash.as_str()) && node.policy().is_ok() {
            let answer = apply_network(&node, &cfg, &state_dir).await;
            // A helper that is not up yet is asked again; it is reported once.
            again = answer.reason.starts_with(nethelper::UNREACHABLE);
            if !again || reported.as_deref() != Some(hash.as_str()) {
                report_network(&node, &answer);
                reported = Some(hash.clone());
            }
            if !again {
                done = Some(hash);
            }
        }
        tokio::select! {
            r = changed.changed() => {
                if r.is_err() {
                    return;
                }
            }
            () = tokio::time::sleep(HELPER_RETRY), if again => {}
            () = shutdown.wait() => return,
        }
    }
}

/// Pause before an unreachable helper is asked again.
const HELPER_RETRY: Duration = Duration::from_secs(2);

fn report_network(node: &Node, answer: &Answer) {
    let event = |kind: &str, reason: &str, detail: Vec<(&str, serde_json::Value)>| Event {
        kind: kind.into(),
        reason: reason.into(),
        detail: detail.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        ..Default::default()
    };
    for name in &answer.refused {
        node.emit(event(
            "network.refused",
            "chain_not_owned",
            vec![("workload", name.clone().into())],
        ));
    }
    if answer.ok {
        for name in &answer.contained {
            warn!("a revoked workload has no network", workload = name.clone());
        }
        info!(
            "network layer applied",
            tables = answer.tables,
            revision = answer.revision
        );
        node.emit(event(
            "network.applied",
            "ok",
            vec![
                ("tables", answer.tables.into()),
                ("revision", answer.revision.into()),
                ("contained", answer.contained.clone().into()),
            ],
        ));
        return;
    }
    warn!("network layer not applied", reason = answer.reason);
    let code = answer.reason.split(':').next().unwrap_or("nft_failed");
    let text: String = answer.reason.chars().take(300).collect();
    node.emit(event(
        "network.refused",
        code,
        vec![("detail", text.into())],
    ));
}

/// Probes every workload when the active bundle changes and every `every`.
async fn evidence_loop(
    node: Arc<Node>,
    mut prober: Prober,
    every: Duration,
    mut shutdown: Shutdown,
) {
    let mut changed = node.subscribe();
    let mut probed_hash: Option<String> = None;
    let mut next_full = Instant::now();
    loop {
        let hash = node.bundle_hash();
        if probed_hash.as_deref() != Some(hash.as_str()) || Instant::now() >= next_full {
            let active = node.policy().ok();
            tokio::select! {
                () = prober.probe_all(&node, active.as_deref()) => {}
                () = shutdown.wait() => return,
            }
            probed_hash = Some(hash);
            next_full = Instant::now() + every;
        }
        tokio::select! {
            r = changed.changed() => {
                if r.is_err() {
                    return;
                }
            }
            () = tokio::time::sleep_until(next_full) => {}
            () = shutdown.wait() => return,
        }
    }
}

/// A workload name becomes a file name; anything else is refused.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

struct Prober {
    profiles: PathBuf,
    sandbox_bin: PathBuf,
    timeout: Duration,
    /// Per workload: the bundle hash and reason last put on the record, so a
    /// standing condition is one event, not one per probe run.
    announced: HashMap<String, (String, String)>,
    probed: Arc<Mutex<Probed>>,
}

impl Prober {
    async fn probe_all(&mut self, node: &Arc<Node>, active: Option<&ActiveBundle>) {
        let site = node.config().site.clone();
        let workloads: Vec<&Workload> = active
            .map(|a| {
                a.content
                    .workloads
                    .iter()
                    .filter(|w| w.site == site)
                    .collect()
            })
            .unwrap_or_default();
        let mut keep = HashSet::new();
        for w in &workloads {
            let Some(active) = active else { break };
            let meta = EvidenceMeta {
                workload: w.name.clone(),
                profile: w.profile.clone(),
                image_digest: w.image_digest.clone(),
                revision: active.manifest.revision,
                bundle_hash: active.hash.clone(),
                instance: node.config().instance.clone(),
                collected_at: node.now(),
            };
            let collected = match self.write_files(w) {
                Ok((profile_path, probes_path)) => {
                    keep.extend([profile_path.clone(), probes_path.clone()]);
                    let (bin, timeout) = (self.sandbox_bin.clone(), self.timeout);
                    let run_meta = meta.clone();
                    let mut probed = self.probed.lock().await;
                    probed.add(w, 1);
                    let joined = tokio::task::spawn_blocking(move || {
                        evidence::collect(
                            run_meta,
                            &ProbeRun {
                                sandbox_bin: &bin,
                                profile_path: &profile_path,
                                probes_path: &probes_path,
                                timeout,
                            },
                        )
                    })
                    .await;
                    joined.unwrap_or_else(|_| not_active(meta, "probe_failed"))
                }
                Err(reason) => not_active(meta, reason),
            };
            self.report(node, w, &active.hash, collected);
        }
        self.announced
            .retain(|name, _| workloads.iter().any(|w| w.name == *name));
        self.remove_stale(&keep);
    }

    /// Writes the profile and the probes exactly as signed (canonical JSON).
    fn write_files(&self, w: &Workload) -> Result<(PathBuf, PathBuf), &'static str> {
        if !safe_name(&w.name) {
            return Err("workload_name_invalid");
        }
        let Some(sandbox) = &w.sandbox else {
            return Err("profile_missing");
        };
        let profile = canon::marshal(sandbox).map_err(|_| "profile_invalid")?;
        let probes = match &w.probes {
            Some(p) => canon::marshal(p).map_err(|_| "probes_invalid")?,
            None => b"[]".to_vec(),
        };
        let profile_name = format!("{}.json", w.name);
        let probes_name = format!("{}.probes.json", w.name);
        fsutil::atomic_write(&self.profiles, &profile_name, &profile)
            .map_err(|_| "profile_write_failed")?;
        fsutil::atomic_write(&self.profiles, &probes_name, &probes)
            .map_err(|_| "profile_write_failed")?;
        Ok((
            self.profiles.join(profile_name),
            self.profiles.join(probes_name),
        ))
    }

    fn report(&mut self, node: &Node, w: &Workload, bundle_hash: &str, collected: Collected) {
        let Collected {
            evidence,
            inactive_reason,
        } = collected;
        let (active, passed, revision) = (evidence.active, evidence.passed, evidence.revision);
        match serde_json::to_value(&evidence) {
            Ok(v) => node.push_evidence(v),
            Err(e) => error!(
                "evidence could not be encoded",
                workload = w.name,
                error = e.to_string()
            ),
        }
        let reason = match inactive_reason {
            Some(reason) => reason,
            None if !active => "inactive".to_owned(),
            None => {
                self.announced.remove(&w.name);
                if passed {
                    info!("isolation verified", workload = w.name, revision = revision);
                } else {
                    warn!(
                        "isolation probes failed",
                        workload = w.name,
                        revision = revision
                    );
                }
                return;
            }
        };
        warn!(
            "sandbox profile not active",
            workload = w.name,
            revision = revision,
            reason = reason
        );
        let state = (bundle_hash.to_owned(), reason.clone());
        if self.announced.get(&w.name) == Some(&state) {
            return;
        }
        self.announced.insert(w.name.clone(), state);
        let mut detail = BTreeMap::new();
        detail.insert("workload".to_owned(), Json::from(w.name.clone()));
        detail.insert("profile".to_owned(), Json::from(w.profile.clone()));
        detail.insert("revision".to_owned(), Json::from(revision));
        node.emit(Event {
            kind: event::SANDBOX_INACTIVE.into(),
            subject: format!("workload:{}", w.name),
            reason,
            detail,
            ..Default::default()
        });
    }

    /// Removes files of workloads the bundle no longer places here.
    fn remove_stale(&self, keep: &HashSet<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(&self.profiles) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let is_ours = path.extension().is_some_and(|e| e == "json")
                && entry.file_type().is_ok_and(|t| t.is_file());
            if is_ours && !keep.contains(&path) {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

fn not_active(meta: EvidenceMeta, reason: &str) -> Collected {
    Collected {
        evidence: Evidence {
            workload: meta.workload,
            profile: meta.profile,
            image_digest: meta.image_digest,
            revision: meta.revision,
            bundle_hash: meta.bundle_hash,
            instance: meta.instance,
            collected_at: meta.collected_at,
            active: false,
            passed: false,
            results: Vec::new(),
        },
        inactive_reason: Some(reason.to_owned()),
    }
}

/// Entry point of the `run` subcommand; returns the process exit status.
pub fn main(config: &Path) -> i32 {
    log::init("stit-agent");
    let cfg = match Config::load(config) {
        Ok(c) => c,
        Err(e) => {
            error!("configuration rejected", error = e.to_string());
            return 2;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!("runtime could not start", error = e.to_string());
            return 1;
        }
    };
    runtime.block_on(async {
        let agent = match Agent::start(cfg, stit_core::clock::system()).await {
            Ok(a) => a,
            Err(e) => {
                error!("start failed", error = e.to_string());
                return 1;
            }
        };
        shutdown::signal().await;
        agent.shutdown().await;
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workload_names_that_may_become_file_names() {
        for ok in ["shop-web", "a", "billing_worker.v2", &"x".repeat(128)] {
            assert!(safe_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "a/b",
            "../etc/passwd",
            "a b",
            "a\0b",
            "naïve",
            &"x".repeat(129),
        ] {
            assert!(!safe_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn config_is_strict_and_has_defaults() {
        let base = serde_json::json!({
            "instance": "agent-1", "tenant": "workshop", "environment": "production", "site": "belgrade-dc",
            "trustDomain": "stit.example",
            "control": {"url": "https://127.0.0.1:8443", "serverName": "control.stit.internal"},
            "tls": {"cert": "/c.pem", "key": "/k.pem", "ca": "/ca.pem"},
            "trust": {
                "bundleSigners": {"threshold": 1, "keys": {"a": "Zr5-Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo"}},
                "revocationSigners": {"threshold": 1, "keys": {"r": "Zr5-Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo"}},
                "leaseKeys": {"l": "Zr5-Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo"}
            },
            "stateDir": "/var/lib/stit/agent", "targets": ["all", "site:belgrade-dc"]
        });
        let decode = |v: &Json| {
            stit_core::strictjson::decode::<Config>(v.to_string().as_bytes())
                .map_err(|e| e.to_string())
                .and_then(|c| c.validate().map(|()| c).map_err(|e| e.to_string()))
        };
        let cfg = decode(&base).unwrap();
        assert_eq!(
            (
                cfg.sync_wait_seconds,
                cfg.inventory_interval_seconds,
                cfg.probe_interval_seconds,
                cfg.probe_timeout_seconds
            ),
            (25, 300, 300, 30)
        );
        assert_eq!(cfg.inventory_root, PathBuf::from("/"));
        assert!(cfg.sandbox_bin.is_none());

        let with = |k: &str, v: Json| {
            let mut c = base.clone();
            c[k] = v;
            c
        };
        assert!(decode(&with("sandboxBin", "/usr/local/bin/stit-sandbox".into())).is_ok());
        assert!(
            decode(&with("relays", serde_json::json!([]))).is_err(),
            "unknown members are refused"
        );
        assert!(decode(&with("probeIntervalSeconds", 0.into())).is_err());
        assert!(decode(&with("targets", serde_json::json!([]))).is_err());
        assert!(decode(&with("site", "a/b".into())).is_err());
        assert!(decode(&with("sandboxBin", "".into())).is_err());
        assert!(
            decode(&with(
                "control",
                serde_json::json!({"url": "http://127.0.0.1:1", "serverName": "x"})
            ))
            .is_err(),
            "plain HTTP is refused"
        );
    }
}
