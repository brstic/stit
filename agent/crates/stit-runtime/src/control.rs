//! HTTPS client for the control channel (contracts §7): mutual TLS 1.3 to
//! the pinned CA, server identity `spiffe://<trust-domain>/control`.

use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use http::{header, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::{FixedServerNameResolver, HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;

use crate::config::ControlConfig;
use crate::tls::{self, Identity, SpiffeId, TlsError};

/// The path fixed by the contract.
pub const SYNC_PATH: &str = "/agent/v1/sync";
/// Responses larger than this are refused.
const MAX_RESPONSE_BYTES: usize = 16 << 20;

#[derive(Debug)]
pub enum ControlError {
    Setup(String),
    /// Connection, TLS or protocol failure. The text never contains request
    /// or response bodies.
    Transport(String),
    Timeout,
    Status(u16),
    TooLarge,
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ControlError::Setup(m) => write!(f, "control client: {m}"),
            ControlError::Transport(m) => write!(f, "control transport: {m}"),
            ControlError::Timeout => f.write_str("control request timed out"),
            ControlError::Status(s) => write!(f, "control answered HTTP {s}"),
            ControlError::TooLarge => f.write_str("control response too large"),
        }
    }
}

impl std::error::Error for ControlError {}

impl From<TlsError> for ControlError {
    fn from(e: TlsError) -> Self {
        ControlError::Setup(e.to_string())
    }
}

pub struct ControlClient {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
    uri: Uri,
}

impl fmt::Debug for ControlClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlClient")
            .field("uri", &self.uri)
            .finish_non_exhaustive()
    }
}

impl ControlClient {
    pub fn new(
        cfg: &ControlConfig,
        identity: &Identity,
        trust_domain: &str,
    ) -> Result<Self, ControlError> {
        let endpoint = cfg
            .endpoint()
            .map_err(|e| ControlError::Setup(e.to_string()))?;
        let tls_config = tls::client_config(identity, SpiffeId::control(trust_domain), &[])?;
        let server_name = tls::server_name(&cfg.server_name)?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_nodelay(true);
        http.set_connect_timeout(Some(Duration::from_secs(10)));
        let connector = HttpsConnectorBuilder::new()
            .with_tls_config(tls_config)
            .https_only()
            .with_server_name_resolver(FixedServerNameResolver::new(server_name))
            .enable_http1()
            .enable_http2()
            .wrap_connector(http);
        let client = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(Duration::from_secs(90))
            .build(connector);
        let host = if endpoint.host.contains(':') {
            format!("[{}]", endpoint.host.trim_matches(['[', ']']))
        } else {
            endpoint.host
        };
        let uri: Uri = format!("https://{host}:{}{SYNC_PATH}", endpoint.port)
            .parse()
            .map_err(|_| ControlError::Setup("control.url is not a URL".into()))?;
        Ok(Self { client, uri })
    }

    /// `POST /agent/v1/sync` with a JSON body; returns the response body of a
    /// `200` answer.
    pub async fn sync(&self, body: Vec<u8>, timeout: Duration) -> Result<Bytes, ControlError> {
        let req = Request::builder()
            .method(Method::POST)
            .uri(self.uri.clone())
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| ControlError::Setup(e.to_string()))?;
        let exchange = async {
            let resp = self
                .client
                .request(req)
                .await
                .map_err(|e| ControlError::Transport(describe(&e)))?;
            if resp.status() != StatusCode::OK {
                return Err(ControlError::Status(resp.status().as_u16()));
            }
            match Limited::new(resp.into_body(), MAX_RESPONSE_BYTES)
                .collect()
                .await
            {
                Ok(collected) => Ok(collected.to_bytes()),
                Err(e)
                    if e.downcast_ref::<http_body_util::LengthLimitError>()
                        .is_some() =>
                {
                    Err(ControlError::TooLarge)
                }
                Err(e) => Err(ControlError::Transport(e.to_string())),
            }
        };
        match tokio::time::timeout(timeout, exchange).await {
            Ok(r) => r,
            Err(_) => Err(ControlError::Timeout),
        }
    }
}

/// Flattens an error and its sources into one line.
fn describe(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut cur = e.source();
    while let Some(s) = cur {
        out.push_str(": ");
        out.push_str(&s.to_string());
        cur = s.source();
    }
    out
}
