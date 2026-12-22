//! The STIT connector: reverse tunnel to the relays (contracts §6.2) and the
//! control sync loop (§7).
#![forbid(unsafe_code)]

pub mod config;
pub mod datagram;
pub mod flows;
pub mod handler;
pub mod modbus;
pub mod tunnel;

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use stit_core::clock::SharedClock;
use stit_core::grant;
use stit_runtime::backoff::Backoff;
use stit_runtime::control::ControlClient;
use stit_runtime::info;
use stit_runtime::node::{Kind, Node, NodeConfig};
use stit_runtime::shutdown::{self, Shutdown, Trigger};
use stit_runtime::sync::{self, SyncOptions};
use stit_runtime::tls::{self, SpiffeId, ALPN_TUNNEL};

use crate::config::Config;
use crate::flows::Flows;
use crate::handler::Ctx;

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

/// A running connector.
pub struct Connector {
    pub node: Arc<Node>,
    pub flows: Arc<Flows>,
    ctx: Arc<Ctx>,
    grace: Duration,
    stop_tunnels: Trigger,
    stop_sync: Trigger,
    stop_supervisor: Trigger,
    tunnels: Vec<JoinHandle<()>>,
    sync: JoinHandle<()>,
    supervisor: JoinHandle<()>,
}

impl Connector {
    /// Loads identity and state, then starts the sync loop, the flow
    /// supervisor and one tunnel per configured relay.
    pub async fn start(cfg: Config, clock: SharedClock) -> Result<Self, StartError> {
        cfg.validate().map_err(start_err)?;
        let trust = cfg.trust.load().map_err(start_err)?;
        let identity = tls::load_identity(&cfg.tls).map_err(start_err)?;
        let node = Node::open(
            NodeConfig {
                instance: cfg.instance.clone(),
                kind: Kind::Connector,
                tenant: cfg.tenant.clone(),
                environment: cfg.environment.clone(),
                site: cfg.site.clone(),
                state_dir: cfg.state_dir.clone(),
                targets: cfg.targets.clone(),
                trust: trust.clone(),
                version: stit_core::VERSION.to_owned(),
                max_queued_events: cfg.tuning.max_queued_events,
            },
            clock.clone(),
        )
        .map_err(start_err)?;

        let verifier = grant::Verifier {
            audience: cfg.audience(),
            trusted: trust.grant_issuers,
            replay: Some(Arc::new(grant::MemoryReplay::new(clock.clone()))),
            revocations: Some(node.revocations().clone()),
            clock,
            skew: 0,
            proof_max_age: cfg.proof_max_age_seconds,
        };
        let flows = Flows::new();
        let ctx = Arc::new(Ctx {
            node: node.clone(),
            flows: flows.clone(),
            verifier,
            tuning: cfg.tuning.clone(),
            draining: AtomicBool::new(false),
            pace: Arc::default(),
        });

        let (stop_sync, sync_shutdown) = shutdown::channel();
        let (stop_tunnels, tunnel_shutdown) = shutdown::channel();
        let (stop_supervisor, supervisor_shutdown) = shutdown::channel();

        let control =
            ControlClient::new(&cfg.control, &identity, &cfg.trust_domain).map_err(start_err)?;
        let opts = SyncOptions {
            wait_seconds: cfg.sync_wait_seconds,
            min_interval: Duration::from_millis(cfg.tuning.sync_min_interval_millis.max(1)),
            timeout_margin: Duration::from_secs(10),
            backoff: Backoff::new(
                Duration::from_millis(cfg.tuning.redial_min_millis),
                Duration::from_millis(cfg.tuning.redial_max_millis),
            ),
        };
        let sync = tokio::spawn(sync::run(node.clone(), control, opts, sync_shutdown));
        if let Some(off) = cfg.offline.clone() {
            tokio::spawn(offline_inbox(node.clone(), off));
        }
        let supervisor = tokio::spawn(supervise(
            node.clone(),
            flows.clone(),
            cfg.tuning.enforce_interval(),
            supervisor_shutdown,
        ));

        let relay_tls = Arc::new(
            tls::client_config(
                &identity,
                SpiffeId::relay(&cfg.trust_domain),
                &[ALPN_TUNNEL],
            )
            .map_err(start_err)?,
        );
        let mut tunnels = Vec::new();
        for relay in &cfg.relays {
            let server_name = tls::server_name(&relay.server_name).map_err(start_err)?;
            tunnels.push(tokio::spawn(tunnel::run(
                ctx.clone(),
                relay.clone(),
                server_name,
                relay_tls.clone(),
                tunnel_shutdown.clone(),
            )));
        }
        info!(
            "connector started",
            instance = cfg.instance,
            site = cfg.site,
            relays = cfg.relays.len(),
            revision = node.revision()
        );
        Ok(Self {
            node,
            flows,
            ctx,
            grace: Duration::from_secs(cfg.tuning.shutdown_grace_seconds),
            stop_tunnels,
            stop_sync,
            stop_supervisor,
            tunnels,
            sync,
            supervisor,
        })
    }

    /// Stops everything at once, without grace and without delivering
    /// queued events. For callers that cannot await [`Connector::shutdown`].
    pub fn abort(&self) {
        self.ctx.draining.store(true, Ordering::Relaxed);
        self.flows.close_all("shutdown");
        for t in &self.tunnels {
            t.abort();
        }
        self.sync.abort();
        self.supervisor.abort();
    }

    /// Graceful shutdown: refuse new flows, let live ones finish within the
    /// grace period, close the rest, deliver the remaining events.
    pub async fn shutdown(self) {
        info!("shutting down", live_flows = self.flows.len());
        self.ctx.draining.store(true, Ordering::Relaxed);
        self.stop_tunnels.trigger();
        let deadline = tokio::time::Instant::now() + self.grace;
        while !self.flows.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.flows.close_all("shutdown");
        // Give the flow tasks a moment to record their close events.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !self.flows.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.stop_supervisor.trigger();
        let _ = self.supervisor.await;
        for t in self.tunnels {
            if tokio::time::timeout(Duration::from_secs(3), t)
                .await
                .is_err()
            {
                // The tunnel task is past its own drain deadline; nothing to
                // wait for.
            }
        }
        self.stop_sync.trigger();
        let _ = tokio::time::timeout(Duration::from_secs(8), self.sync).await;
        info!("stopped");
    }
}

/// Re-evaluates live flows whenever the node state changes and on a timer
/// for the conditions that depend on time (grant `exp`, lease, bundle
/// expiry).
async fn supervise(node: Arc<Node>, flows: Arc<Flows>, every: Duration, mut shutdown: Shutdown) {
    let mut changed = node.subscribe();
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            r = changed.changed() => {
                if r.is_err() {
                    return;
                }
            }
            _ = tick.tick() => node.tick(),
            () = shutdown.wait() => return,
        }
        flows.evaluate(&node);
    }
}

/// Watches the offline inbox: each `*.stit-offline.json` file is imported
/// once and renamed to `.applied` or `.rejected`, so that an operator sees
/// what happened to it.
async fn offline_inbox(node: Arc<Node>, cfg: config::OfflineConfig) {
    loop {
        if let Ok(entries) = std::fs::read_dir(&cfg.inbox) {
            for entry in entries.flatten() {
                let path = entry.path();
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_owned();
                if !name.ends_with(".stit-offline.json") {
                    continue;
                }
                let outcome = import_file(&node, &path, cfg.max_age_seconds);
                let suffix = match &outcome {
                    Ok(()) => "applied",
                    Err(reason) => {
                        stit_runtime::warn!(
                            "offline package refused",
                            file = name,
                            reason = reason
                        );
                        node.emit(stit_core::event::Event {
                            kind: "offline.refused".into(),
                            reason: reason.split(':').next().unwrap_or("invalid").to_owned(),
                            ..Default::default()
                        });
                        "rejected"
                    }
                };
                let _ = std::fs::rename(&path, path.with_extension(format!("json.{suffix}")));
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

fn import_file(node: &Node, path: &std::path::Path, max_age: i64) -> Result<(), String> {
    #[derive(serde::Deserialize)]
    struct Package {
        instance: String,
        bundle: serde_json::Value,
        revocations: serde_json::Value,
    }
    let raw = std::fs::read(path).map_err(|e| format!("unreadable: {e}"))?;
    if raw.len() > 16 << 20 {
        return Err("too_large".into());
    }
    let pkg: Package = serde_json::from_slice(&raw).map_err(|_| "malformed".to_owned())?;
    if pkg.instance != node.config().instance {
        return Err("for_another_instance".into());
    }
    let bundle = stit_core::dsse::Envelope::parse(pkg.bundle.to_string().as_bytes())
        .map_err(|_| "bundle_malformed".to_owned())?;
    let notice = stit_core::dsse::Envelope::parse(pkg.revocations.to_string().as_bytes())
        .map_err(|_| "revocations_malformed".to_owned())?;
    node.import_offline(&bundle, &notice, max_age)
}
