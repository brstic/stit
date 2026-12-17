//! The control sync loop (contracts §7): report state, acknowledgements and
//! events; receive bundle, revocations and lease.

use std::sync::Arc;
use std::time::Duration;

use crate::backoff::Backoff;
use crate::control::{ControlClient, ControlError};
use crate::node::{Node, NodeError, SyncSummary};
use crate::shutdown::Shutdown;
use crate::{debug, warn};

#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Long poll time asked of the control plane (`wait`).
    pub wait_seconds: u64,
    /// Pause between two syncs, so a control plane that answers immediately
    /// is not hammered.
    pub min_interval: Duration,
    /// Added to `wait` to form the request timeout.
    pub timeout_margin: Duration,
    pub backoff: Backoff,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            wait_seconds: 25,
            min_interval: Duration::from_secs(1),
            timeout_margin: Duration::from_secs(10),
            backoff: Backoff::standard(),
        }
    }
}

#[derive(Debug)]
pub enum SyncError {
    Control(ControlError),
    Response(NodeError),
}

impl std::fmt::Display for SyncError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncError::Control(e) => e.fmt(f),
            SyncError::Response(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for SyncError {}

/// `wait` must stay below a third of the lease lifetime, otherwise one slow
/// long poll lets the lease run out. The configured value is lowered when
/// the lease in hand is shorter than expected.
pub fn effective_wait(configured: u64, lease_lifetime: Option<i64>) -> u64 {
    match lease_lifetime {
        Some(life) if life > 0 => {
            let third = u64::try_from(life).unwrap_or(0) / 3;
            configured.min(third.saturating_sub(1))
        }
        _ => configured,
    }
}

/// One request/response exchange.
pub async fn sync_once(
    node: &Node,
    client: &ControlClient,
    wait_seconds: u64,
    margin: Duration,
) -> Result<SyncSummary, SyncError> {
    let (body, receipt) = node.build_sync_request(wait_seconds);
    let timeout = Duration::from_secs(wait_seconds) + margin;
    let response = client
        .sync(body, timeout)
        .await
        .map_err(SyncError::Control)?;
    node.handle_sync_response(receipt, &response)
        .map_err(SyncError::Response)
}

/// Syncs until shutdown, then makes one short attempt to deliver what is
/// still queued.
pub async fn run(
    node: Arc<Node>,
    client: ControlClient,
    mut opts: SyncOptions,
    mut shutdown: Shutdown,
) {
    loop {
        if shutdown.is_triggered() {
            break;
        }
        // Something to deliver: do not ask the control plane to hold the
        // request.
        let wait = if node.has_pending() {
            0
        } else {
            effective_wait(
                opts.wait_seconds,
                node.lease().map(|l| l.expires.saturating_sub(l.issued_at)),
            )
        };
        let result = tokio::select! {
            r = sync_once(&node, &client, wait, opts.timeout_margin) => r,
            _ = shutdown.wait() => break,
        };
        let pause = match result {
            Ok(summary) => {
                debug!(
                    "sync ok",
                    wait = wait,
                    events_acked = summary.events_acked,
                    bundle = summary.bundle.is_some()
                );
                opts.backoff.reset();
                opts.min_interval
            }
            Err(e) => {
                let delay = opts.backoff.next_delay();
                warn!(
                    "sync failed",
                    error = e.to_string(),
                    retry_ms = delay.as_millis() as u64
                );
                delay
            }
        };
        tokio::select! {
            _ = tokio::time::sleep(pause) => {}
            _ = shutdown.wait() => break,
        }
    }
    if node.has_pending() {
        let flush = sync_once(&node, &client, 0, Duration::from_secs(3));
        if let Ok(Err(e)) = tokio::time::timeout(Duration::from_secs(3), flush).await {
            warn!("final sync failed", error = e.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ControlConfig;
    use crate::node::Kind;
    use crate::testkit::{FakeControl, Pki, Signers, TempDir, T0, TRUST_DOMAIN};
    use crate::tls;
    use stit_core::clock::{ManualClock, SharedClock};

    const CONTENT: &str = r#"{"services":[]}"#;

    struct Fx {
        pki: Pki,
        signers: Signers,
        clock: Arc<ManualClock>,
        state: TempDir,
    }

    impl Fx {
        fn new() -> Self {
            Self {
                pki: Pki::new(TRUST_DOMAIN),
                signers: Signers::new(),
                clock: Arc::new(ManualClock::new(T0)),
                state: TempDir::new("sync"),
            }
        }

        fn node(&self) -> Arc<Node> {
            Node::open(
                self.signers
                    .node_config("connector-1", Kind::Connector, self.state.path()),
                self.clock.clone(),
            )
            .unwrap()
        }

        fn client(&self, control: &FakeControl, server_name: &str) -> ControlClient {
            let files = self
                .pki
                .instance("connector", "connector-1")
                .write_files(&self.pki);
            let identity = tls::load_identity(&files).unwrap();
            ControlClient::new(
                &ControlConfig {
                    url: control.url(),
                    server_name: server_name.into(),
                },
                &identity,
                TRUST_DOMAIN,
            )
            .unwrap()
        }

        fn shared_clock(&self) -> SharedClock {
            self.clock.clone()
        }
    }

    #[tokio::test]
    async fn sync_over_mutual_tls() {
        let f = Fx::new();
        let control = FakeControl::start(&f.pki, f.signers.clone(), f.shared_clock()).await;
        control.with(|s| {
            s.bundle = Some(f.signers.bundle(42, CONTENT, 4, T0, T0 + 900));
            s.notice = Some(f.signers.notice(4, &["g1"], &[]));
            s.lease_epoch = 4;
        });
        let node = f.node();
        let client = f.client(&control, "control.stit.internal");
        let s = sync_once(&node, &client, 0, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(s.bundle.map(|a| a.status), Some("active".to_owned()));
        assert!(s.revocations_merged && s.lease_stored);
        assert_eq!(node.revision(), 42);
        assert_eq!(node.critical_ok(), Ok(()));
        // The second exchange delivers the ack and the bundle.ack event.
        let s = sync_once(&node, &client, 0, Duration::from_secs(5))
            .await
            .unwrap();
        assert!(
            s.bundle.is_none(),
            "the active revision is not offered again"
        );
        control.with(|c| {
            assert_eq!(c.acks.len(), 1);
            assert_eq!(c.acks[0]["status"], "active");
            assert_eq!(c.acks[0]["revision"], 42);
            assert_eq!(c.events_of("bundle.ack").len(), 1);
            assert_eq!(c.requests[1]["revision"], 42);
            assert_eq!(c.requests[1]["revocationEpoch"], 4);
            // The server saw this instance's SPIFFE identity.
            assert!(c.peers.iter().all(|p| p == "spiffe://stit.example/tenant/workshop/env/production/site/belgrade-dc/connector/connector-1"));
        });
        let s = sync_once(&node, &client, 0, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(s.events_acked, 1);
        assert!(node.queued_events().is_empty());
    }

    #[tokio::test]
    async fn control_identity_is_enforced() {
        let f = Fx::new();
        let node = f.node();
        // Right CA and DNS name, but a relay identity instead of control.
        let relay_cert = f.pki.issue(
            "control.stit.internal",
            &["spiffe://stit.example/relay/eu-1"],
        );
        let impostor =
            FakeControl::start_with_cert(&f.pki, &relay_cert, f.signers.clone(), f.shared_clock())
                .await;
        let err = sync_once(
            &node,
            &f.client(&impostor, "control.stit.internal"),
            0,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, SyncError::Control(ControlError::Transport(_))),
            "{err}"
        );
        // No URI SAN at all.
        let plain = f.pki.issue("control.stit.internal", &[]);
        let impostor =
            FakeControl::start_with_cert(&f.pki, &plain, f.signers.clone(), f.shared_clock()).await;
        assert!(sync_once(
            &node,
            &f.client(&impostor, "control.stit.internal"),
            0,
            Duration::from_secs(5)
        )
        .await
        .is_err());
        // Right identity from another CA.
        let other_pki = Pki::new(TRUST_DOMAIN);
        let foreign = FakeControl::start(&other_pki, f.signers.clone(), f.shared_clock()).await;
        assert!(sync_once(
            &node,
            &f.client(&foreign, "control.stit.internal"),
            0,
            Duration::from_secs(5)
        )
        .await
        .is_err());
        // Right certificate, wrong configured server name.
        let control = FakeControl::start(&f.pki, f.signers.clone(), f.shared_clock()).await;
        assert!(sync_once(
            &node,
            &f.client(&control, "other.stit.internal"),
            0,
            Duration::from_secs(5)
        )
        .await
        .is_err());
        assert!(sync_once(
            &node,
            &f.client(&control, "control.stit.internal"),
            0,
            Duration::from_secs(5)
        )
        .await
        .is_ok());
        for c in [&impostor, &foreign] {
            assert!(
                c.with(|s| s.requests.is_empty()),
                "nothing was sent to an unauthenticated server"
            );
        }
    }

    #[tokio::test]
    async fn loop_retries_and_stops() {
        let f = Fx::new();
        let control = FakeControl::start(&f.pki, f.signers.clone(), f.shared_clock()).await;
        control.with(|s| s.fail = true);
        let node = f.node();
        let (trigger, shutdown) = crate::shutdown::channel();
        let opts = SyncOptions {
            wait_seconds: 1,
            min_interval: Duration::from_millis(20),
            timeout_margin: Duration::from_secs(5),
            backoff: Backoff::new(Duration::from_millis(10), Duration::from_millis(40)),
        };
        let task = tokio::spawn(run(
            node.clone(),
            f.client(&control, "control.stit.internal"),
            opts,
            shutdown,
        ));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(node.lease().is_none(), "503 answers store nothing");
        control.with(|s| s.fail = false);
        for _ in 0..200 {
            if node.lease().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            node.lease().is_some(),
            "the loop recovered after the control plane came back"
        );
        // An event emitted now is flushed on shutdown.
        node.emit(stit_core::event::Event {
            kind: "flow.deny".into(),
            ..Default::default()
        });
        trigger.trigger();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(control.with(|s| s.events_of("flow.deny").len()), 1);
    }

    #[test]
    fn wait_stays_below_a_third_of_the_lease() {
        assert_eq!(effective_wait(25, None), 25);
        assert_eq!(effective_wait(25, Some(60)), 19);
        assert_eq!(effective_wait(25, Some(300)), 25);
        assert_eq!(effective_wait(25, Some(3)), 0);
        assert_eq!(effective_wait(25, Some(0)), 25);
        assert_eq!(effective_wait(25, Some(-5)), 25);
    }
}
