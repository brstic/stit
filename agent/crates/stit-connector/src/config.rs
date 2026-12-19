//! Connector configuration (`--config <path>`, JSON, decoded strictly).

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;

use stit_runtime::config::{self, check_name, ConfigError, ControlConfig, TlsFiles, TrustConfig};
use stit_runtime::tls;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayConfig {
    /// `host:port` to dial.
    pub address: String,
    /// DNS name the relay certificate carries (not its identity).
    #[serde(rename = "serverName")]
    pub server_name: String,
}

fn default_sync_wait() -> u64 {
    25
}

fn default_proof_max_age() -> i64 {
    stit_core::grant::DEFAULT_PROOF_MAX_AGE
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub instance: String,
    pub tenant: String,
    pub environment: String,
    pub site: String,
    #[serde(rename = "trustDomain")]
    pub trust_domain: String,
    pub relays: Vec<RelayConfig>,
    pub control: ControlConfig,
    pub tls: TlsFiles,
    pub trust: TrustConfig,
    #[serde(rename = "stateDir")]
    pub state_dir: PathBuf,
    pub targets: Vec<String>,
    #[serde(rename = "syncWaitSeconds", default = "default_sync_wait")]
    pub sync_wait_seconds: u64,
    #[serde(rename = "proofMaxAgeSeconds", default = "default_proof_max_age")]
    pub proof_max_age_seconds: i64,
    /// Offline packages: an operator may drop signed packages into a
    /// directory for a site without a path to the control plane. Off unless
    /// configured.
    #[serde(default)]
    pub offline: Option<OfflineConfig>,
    /// Optional operational knobs; every member has a default.
    #[serde(default)]
    pub tuning: Tuning,
}

/// Offline operation (contracts §7.4).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineConfig {
    /// Directory watched for `*.stit-offline.json` files.
    pub inbox: PathBuf,
    /// A package whose revocation notice is older than this is refused.
    #[serde(rename = "maxAgeSeconds", default = "default_offline_max_age")]
    pub max_age_seconds: i64,
}

fn default_offline_max_age() -> i64 {
    86_400
}

/// Operational knobs. None of them changes what is authorised, only how
/// quickly the connector reacts and how much it buffers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tuning {
    /// How often time based conditions (grant `exp`, lease, bundle expiry)
    /// are re-evaluated for live flows.
    #[serde(rename = "enforceIntervalMillis")]
    pub enforce_interval_millis: u64,
    /// Pause between two control syncs.
    #[serde(rename = "syncMinIntervalMillis")]
    pub sync_min_interval_millis: u64,
    #[serde(rename = "redialMinMillis")]
    pub redial_min_millis: u64,
    #[serde(rename = "redialMaxMillis")]
    pub redial_max_millis: u64,
    /// TCP connect, TLS and HTTP/2 handshake timeout towards a relay.
    #[serde(rename = "dialTimeoutSeconds")]
    pub dial_timeout_seconds: u64,
    /// HTTP/2 PING interval on a relay connection; an unanswered ping drops
    /// the connection.
    #[serde(rename = "keepaliveSeconds")]
    pub keepalive_seconds: u64,
    #[serde(rename = "maxStreamsPerRelay")]
    pub max_streams_per_relay: u32,
    /// How long live flows may finish on their own after SIGTERM.
    #[serde(rename = "shutdownGraceSeconds")]
    pub shutdown_grace_seconds: u64,
    /// Used when a service's `limits` omit a value (or give `0`).
    #[serde(rename = "defaultMaxFlowsPerSession")]
    pub default_max_flows_per_session: u32,
    #[serde(rename = "defaultIdleTimeoutSeconds")]
    pub default_idle_timeout_seconds: u32,
    #[serde(rename = "defaultConnectTimeoutSeconds")]
    pub default_connect_timeout_seconds: u32,
    #[serde(rename = "maxQueuedEvents")]
    pub max_queued_events: usize,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            enforce_interval_millis: 250,
            sync_min_interval_millis: 1000,
            redial_min_millis: 500,
            redial_max_millis: 30_000,
            dial_timeout_seconds: 10,
            keepalive_seconds: 20,
            max_streams_per_relay: 1024,
            shutdown_grace_seconds: 5,
            default_max_flows_per_session: 8,
            default_idle_timeout_seconds: 300,
            default_connect_timeout_seconds: 5,
            max_queued_events: 10_000,
        }
    }
}

impl Tuning {
    pub fn enforce_interval(&self) -> Duration {
        Duration::from_millis(self.enforce_interval_millis.clamp(10, 60_000))
    }

    pub fn dial_timeout(&self) -> Duration {
        Duration::from_secs(self.dial_timeout_seconds.clamp(1, 300))
    }

    pub fn keepalive(&self) -> Duration {
        Duration::from_secs(self.keepalive_seconds.clamp(1, 3600))
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let cfg: Self = config::read(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        check_name("instance", &self.instance)?;
        check_name("tenant", &self.tenant)?;
        check_name("environment", &self.environment)?;
        check_name("site", &self.site)?;
        tls::check_trust_domain(&self.trust_domain).map_err(|e| ConfigError(e.to_string()))?;
        if self.relays.is_empty() {
            return Err(ConfigError("at least one relay is required".into()));
        }
        for r in &self.relays {
            if r.address.is_empty() || !r.address.contains(':') {
                return Err(ConfigError(format!(
                    "relay address {:?} is not host:port",
                    r.address
                )));
            }
            tls::server_name(&r.server_name).map_err(|e| ConfigError(e.to_string()))?;
        }
        self.control.endpoint()?;
        tls::server_name(&self.control.server_name).map_err(|e| ConfigError(e.to_string()))?;
        if self.targets.is_empty() {
            return Err(ConfigError("targets must not be empty".into()));
        }
        if !(1..=3600).contains(&self.proof_max_age_seconds) {
            return Err(ConfigError(
                "proofMaxAgeSeconds must be between 1 and 3600".into(),
            ));
        }
        if self.sync_wait_seconds > 300 {
            return Err(ConfigError("syncWaitSeconds must be at most 300".into()));
        }
        let trust = self.trust.load()?;
        if trust.grant_issuers.is_empty() {
            return Err(ConfigError(
                "trust.grantIssuers must not be empty: the connector could not accept any grant"
                    .into(),
            ));
        }
        Ok(())
    }

    /// The audience grants and proofs must carry.
    pub fn audience(&self) -> String {
        format!("connector:{}", self.site)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stit_core::strictjson;

    const KEY: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";
    const KEY_A: &str = "Zr5-Myx6RTMyvZ0Kf32wVfXF7xoGraZtmLOftoEMRzo";
    const KEY_B: &str = "C1E62bSSQBXKCQLtB5BE06xdvsIwbwaUjBDajrbjny0";

    fn sample() -> String {
        format!(
            r#"{{"instance":"connector-1","tenant":"workshop","environment":"production","site":"belgrade-dc",
      "trustDomain":"stit.example",
      "relays":[{{"address":"127.0.0.1:7443","serverName":"relay.stit.internal"}}],
      "control":{{"url":"https://127.0.0.1:8443","serverName":"control.stit.internal"}},
      "tls":{{"cert":"/path/cert.pem","key":"/path/key.pem","ca":"/path/ca.pem"}},
      "trust":{{"grantIssuers":{{"authz-1":{{"issuer":"stit://authz/eu-1","publicKey":"{KEY}"}}}},
               "bundleSigners":{{"threshold":2,"keys":{{"a":"{KEY_A}","b":"{KEY_B}"}}}},
               "revocationSigners":{{"threshold":1,"keys":{{"r":"{KEY}"}}}},
               "leaseKeys":{{"l":"{KEY}"}}}},
      "stateDir":"/var/lib/stit/connector","targets":["all","site:belgrade-dc"],
      "syncWaitSeconds":25,"proofMaxAgeSeconds":30}}"#
        )
    }

    fn parse(json: &str) -> Result<Config, String> {
        let cfg: Config = strictjson::decode(json.as_bytes()).map_err(|e| e.to_string())?;
        cfg.validate().map_err(|e| e.to_string())?;
        Ok(cfg)
    }

    #[test]
    fn the_documented_example_loads() {
        let cfg = parse(&sample()).unwrap();
        assert_eq!(cfg.audience(), "connector:belgrade-dc");
        assert_eq!(cfg.relays[0].server_name, "relay.stit.internal");
        assert_eq!(cfg.tuning.enforce_interval_millis, 250);
        assert_eq!(cfg.sync_wait_seconds, 25);
        let with_tuning = sample().replacen(
            "\"syncWaitSeconds\":25",
            "\"tuning\":{\"keepaliveSeconds\":5},\"syncWaitSeconds\":25",
            1,
        );
        let cfg = parse(&with_tuning).unwrap();
        assert_eq!(cfg.tuning.keepalive_seconds, 5);
        assert_eq!(cfg.tuning.max_streams_per_relay, 1024);
    }

    #[test]
    fn mistakes_are_refused() {
        for (from, to) in [
            ("\"site\":\"belgrade-dc\"", "\"site\":\"belgrade/dc\""),
            ("\"trustDomain\":\"stit.example\"", "\"trustDomain\":\"stit.example/relay\""),
            ("\"relays\":[{\"address\":\"127.0.0.1:7443\",\"serverName\":\"relay.stit.internal\"}]", "\"relays\":[]"),
            ("https://127.0.0.1:8443", "http://127.0.0.1:8443"),
            ("\"proofMaxAgeSeconds\":30", "\"proofMaxAgeSeconds\":0"),
            ("\"proofMaxAgeSeconds\":30", "\"proofMaxAgeSeconds\":30,\"proofMaxAge\":1"),
            ("\"targets\":[\"all\",\"site:belgrade-dc\"]", "\"targets\":[]"),
            ("\"stateDir\"", "\"statedir\""),
            ("\"syncWaitSeconds\":25", "\"syncWaitSeconds\":25,\"tuning\":{\"keepAlive\":1}"),
            ("\"instance\":\"connector-1\"", "\"instance\":\"connector-1\",\"instance\":\"connector-2\""),
        ] {
            let bad = sample().replacen(from, to, 1);
            assert_ne!(bad, sample(), "replacement {from:?} did not apply");
            assert!(parse(&bad).is_err(), "accepted {to}");
        }
        let no_issuers = sample().replacen(&format!("\"grantIssuers\":{{\"authz-1\":{{\"issuer\":\"stit://authz/eu-1\",\"publicKey\":\"{KEY}\"}}}},"), "", 1);
        assert_ne!(no_issuers, sample());
        assert!(parse(&no_issuers).unwrap_err().contains("grantIssuers"));
    }
}
