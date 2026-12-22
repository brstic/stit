//! In-process test world: a fake relay (TLS acceptor + HTTP/2 *client*), a
//! fake control plane, TCP destinations and a connector wired to them.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use h2::client::SendRequest;
use h2::{RecvStream, SendStream};
use http::{Method, Request};
use serde_json::{json, Value as Json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

use stit_connector::config::Config;
use stit_connector::Connector;
use stit_core::clock::{ManualClock, SharedClock};
use stit_core::dsse::Envelope;
use stit_core::grant::Claims;
use stit_core::strictjson;
use stit_runtime::testkit::{FakeControl, Leaf, Pki, Signers, TempDir, SITE, T0, TRUST_DOMAIN};
use stit_runtime::tls::{self, ALPN_TUNNEL};

pub const AUDIENCE: &str = "connector:belgrade-dc";
pub const WAIT: Duration = Duration::from_secs(10);

/// Polls `cond` until it holds or [`WAIT`] passes.
pub async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

// ---- destinations ----------------------------------------------------------

/// Echoes every byte; after the client's FIN it appends `|eof` and closes.
pub async fn echo_server() -> (SocketAddr, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicU64::new(0));
    let counter = connections.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            let _ = sock.write_all(b"|eof").await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
        }
    });
    (addr, connections)
}

/// Answers every datagram with the same one, and before that with one from
/// another port, which nobody asked for.
pub async fn datagram_server() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let _ = stranger.send_to(b"forged", from).await;
            let _ = socket.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// Sends a greeting, closes its write side at once and then records what the
/// client still sends until the client's FIN.
pub async fn greeter_server() -> (SocketAddr, Arc<Mutex<Vec<u8>>>, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let saw_fin = Arc::new(AtomicBool::new(false));
    let (rec, fin) = (received.clone(), saw_fin.clone());
    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let (rec, fin) = (rec.clone(), fin.clone());
            tokio::spawn(async move {
                let (mut r, mut w) = sock.into_split();
                let _ = w.write_all(b"greeting").await;
                let _ = w.shutdown().await;
                let mut buf = vec![0u8; 4096];
                loop {
                    match r.read(&mut buf).await {
                        Ok(0) => {
                            fin.store(true, Ordering::SeqCst);
                            return;
                        }
                        Ok(n) => rec.lock().unwrap().extend_from_slice(&buf[..n]),
                        Err(_) => return,
                    }
                }
            });
        }
    });
    (addr, received, saw_fin)
}

/// Accepts connections and reads nothing until told to; then drains and
/// counts.
pub async fn stalled_server() -> (SocketAddr, Arc<AtomicBool>, Arc<AtomicU64>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let go = Arc::new(AtomicBool::new(false));
    let total = Arc::new(AtomicU64::new(0));
    let (go2, total2) = (go.clone(), total.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (go, total) = (go2.clone(), total2.clone());
            tokio::spawn(async move {
                while !go.load(Ordering::SeqCst) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            total.fetch_add(n as u64, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });
    (addr, go, total)
}

/// A local port with nothing listening on it.
pub async fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

// ---- fake relay ------------------------------------------------------------

/// One connector connection as seen by the relay.
pub struct RelayConn {
    pub client: SendRequest<Bytes>,
    /// URI SAN of the connector's client certificate.
    pub peer: String,
}

/// TLS acceptor that speaks HTTP/2 as the *client* on accepted connections.
pub struct FakeRelay {
    pub addr: SocketAddr,
    conns: mpsc::UnboundedReceiver<RelayConn>,
    /// TLS handshakes that failed (the connector refused this relay).
    pub failed_handshakes: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeRelay {
    pub async fn start(pki: &Pki, leaf: &Leaf, alpn: &[&[u8]]) -> Self {
        let acceptor = TlsAcceptor::from(leaf.server_config(pki, alpn));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, conns) = mpsc::unbounded_channel();
        let failed_handshakes = Arc::new(AtomicU64::new(0));
        let failed = failed_handshakes.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, tx, failed) = (acceptor.clone(), tx.clone(), failed.clone());
                tokio::spawn(async move {
                    let stream = match acceptor.accept(tcp).await {
                        Ok(s) => s,
                        Err(_) => {
                            failed.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                    };
                    let peer = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .and_then(|c| tls::uri_sans(c.as_ref()).ok())
                        .and_then(|mut u| u.pop())
                        .unwrap_or_default();
                    let Ok((client, connection)) = h2::client::handshake(stream).await else {
                        failed.fetch_add(1, Ordering::SeqCst);
                        return;
                    };
                    let _ = tx.send(RelayConn { client, peer });
                    let _ = connection.await;
                });
            }
        });
        Self {
            addr,
            conns,
            failed_handshakes,
            task,
        }
    }

    /// The next connector connection.
    pub async fn next_conn(&mut self) -> RelayConn {
        tokio::time::timeout(WAIT, self.conns.recv())
            .await
            .expect("connector did not connect to the relay")
            .expect("relay stopped")
    }

    /// Whether a connector connection arrives within `d`.
    pub async fn conn_within(&mut self, d: Duration) -> Option<RelayConn> {
        tokio::time::timeout(d, self.conns.recv())
            .await
            .ok()
            .flatten()
    }
}

// ---- relay side requests ---------------------------------------------------

/// An established tunnel flow, relay side.
pub struct Flow {
    pub send: SendStream<Bytes>,
    pub recv: RecvStream,
}

/// How a flow ended, as seen by the relay.
#[derive(Debug, PartialEq, Eq)]
pub enum FlowEnd {
    /// END_STREAM with everything received before it.
    Eof(Vec<u8>),
    /// RST_STREAM (or connection error) after these bytes.
    Reset(Vec<u8>, Option<h2::Reason>),
}

impl Flow {
    pub fn write(&mut self, data: &[u8], end: bool) {
        self.send
            .send_data(Bytes::copy_from_slice(data), end)
            .unwrap();
    }

    /// Reads exactly `n` bytes.
    pub async fn read_exact(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        while out.len() < n {
            let chunk = tokio::time::timeout(WAIT, self.recv.data())
                .await
                .expect("timed out reading from flow");
            let chunk = chunk.expect("flow ended early").expect("flow reset");
            let _ = self.recv.flow_control().release_capacity(chunk.len());
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out.len(), n, "read more than expected");
        out
    }

    /// Reads until the stream ends one way or the other.
    pub async fn read_to_end(&mut self) -> FlowEnd {
        let mut out = Vec::new();
        loop {
            match tokio::time::timeout(WAIT, self.recv.data())
                .await
                .expect("timed out waiting for the flow to end")
            {
                None => return FlowEnd::Eof(out),
                Some(Ok(chunk)) => {
                    let _ = self.recv.flow_control().release_capacity(chunk.len());
                    out.extend_from_slice(&chunk);
                }
                Some(Err(e)) => return FlowEnd::Reset(out, e.reason()),
            }
        }
    }

    /// Round trip through the echo destination.
    pub async fn echo(&mut self, data: &[u8]) {
        self.write(data, false);
        assert_eq!(self.read_exact(data.len()).await, data);
    }
}

/// A refused request: status and `stit-reason`.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused {
    pub status: u16,
    pub reason: String,
}

pub fn refused(status: u16, reason: &str) -> Refused {
    Refused {
        status,
        reason: reason.to_owned(),
    }
}

/// `CONNECT` with the given `stit-*` headers.
pub async fn connect_raw(
    client: &SendRequest<Bytes>,
    authority: &str,
    headers: &[(&str, &str)],
) -> Result<Flow, Refused> {
    let mut req = Request::builder().method(Method::CONNECT).uri(authority);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let mut client = client.clone().ready().await.unwrap();
    let (response, send) = client.send_request(req.body(()).unwrap(), false).unwrap();
    let response = tokio::time::timeout(WAIT, response)
        .await
        .expect("no answer to CONNECT")
        .expect("CONNECT failed at the HTTP/2 level");
    if response.status() == 200 {
        return Ok(Flow {
            send,
            recv: response.into_body(),
        });
    }
    let reason = response
        .headers()
        .get("stit-reason")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    Err(Refused {
        status: response.status().as_u16(),
        reason,
    })
}

pub async fn get_json(client: &SendRequest<Bytes>, path: &str) -> (u16, Json) {
    let mut client = client.clone().ready().await.unwrap();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("https://connector.stit.invalid{path}"))
        .body(())
        .unwrap();
    let (response, _) = client.send_request(req, true).unwrap();
    let response = tokio::time::timeout(WAIT, response).await.unwrap().unwrap();
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        raw.extend_from_slice(&chunk);
    }
    (status, serde_json::from_slice(&raw).unwrap_or(Json::Null))
}

/// Sends a request with a body and returns status and `stit-reason`.
pub async fn request(
    client: &SendRequest<Bytes>,
    method: Method,
    path: &str,
    body: &[u8],
) -> Refused {
    let mut client = client.clone().ready().await.unwrap();
    let req = Request::builder()
        .method(method)
        .uri(format!("https://connector.stit.invalid{path}"))
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(req, false).unwrap();
    // The connector may answer (and close the stream) before the body is
    // sent - a refusal does not wait for it - so a body that can no longer
    // be sent is not an error of the request.
    let _ = send.send_data(Bytes::copy_from_slice(body), true);
    let response = tokio::time::timeout(WAIT, response).await.unwrap().unwrap();
    Refused {
        status: response.status().as_u16(),
        reason: response
            .headers()
            .get("stit-reason")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned(),
    }
}

pub async fn post_notice(client: &SendRequest<Bytes>, notice: &Envelope) -> Refused {
    request(
        client,
        Method::POST,
        "/stit/v1/revocations",
        &notice.to_json(),
    )
    .await
}

// ---- the world ---------------------------------------------------------------

pub struct Destinations {
    pub echo: SocketAddr,
    pub datagrams: SocketAddr,
    pub echo_connections: Arc<AtomicU64>,
    pub greeter: SocketAddr,
    pub greeter_received: Arc<Mutex<Vec<u8>>>,
    pub greeter_saw_fin: Arc<AtomicBool>,
    pub stalled: SocketAddr,
    pub stalled_go: Arc<AtomicBool>,
    pub stalled_total: Arc<AtomicU64>,
    pub dead: SocketAddr,
}

pub struct World {
    pub pki: Pki,
    pub signers: Signers,
    pub clock: Arc<ManualClock>,
    pub control: FakeControl,
    pub relay: FakeRelay,
    pub dest: Destinations,
    pub state: TempDir,
    pub connector: Option<Connector>,
    pub conn: Option<RelayConn>,
    pub next_revision: i64,
}

impl Drop for World {
    fn drop(&mut self) {
        // A test that ends with the connector running: stop it before the
        // state directory goes away.
        if let Some(c) = self.connector.take() {
            c.abort();
            // Let the flow tasks record their close events while the
            // directory still exists.
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl World {
    /// Control plane, relay and destinations, but no connector yet and no
    /// bundle on offer.
    pub async fn bare() -> Self {
        let pki = Pki::new(TRUST_DOMAIN);
        let signers = Signers::new();
        let clock = Arc::new(ManualClock::new(T0));
        let shared: SharedClock = clock.clone();
        let control = FakeControl::start(&pki, signers.clone(), shared).await;
        let relay = FakeRelay::start(&pki, &pki.relay("eu-1"), &[ALPN_TUNNEL]).await;
        let datagrams = datagram_server().await;
        let (echo, echo_connections) = echo_server().await;
        let (greeter, greeter_received, greeter_saw_fin) = greeter_server().await;
        let (stalled, stalled_go, stalled_total) = stalled_server().await;
        let dead = closed_port().await;
        Self {
            pki,
            signers,
            clock,
            control,
            relay,
            dest: Destinations {
                echo,
                datagrams,
                echo_connections,
                greeter,
                greeter_received,
                greeter_saw_fin,
                stalled,
                stalled_go,
                stalled_total,
                dead,
            },
            state: TempDir::new("connector-state"),
            connector: None,
            conn: None,
            next_revision: 42,
        }
    }

    /// The default world: bundle revision 42 active, lease held, connector
    /// connected to the relay.
    pub async fn start() -> Self {
        let mut w = Self::bare().await;
        w.offer_bundle(&w.content(), 3, T0 + 86_400);
        w.start_connector().await;
        w.wait_revision(42).await;
        w.wait_lease().await;
        w
    }

    /// The services every test can use.
    pub fn content(&self) -> String {
        let d = &self.dest;
        json!({
            "services": [
                {"name": "echo", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": d.echo.to_string(), "critical": false,
                 "limits": {"maxFlowsPerSession": 2, "idleTimeoutSeconds": 300, "connectTimeoutSeconds": 2}},
                {"name": "vault", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": d.echo.to_string(), "critical": true,
                 "limits": {"maxFlowsPerSession": 8, "idleTimeoutSeconds": 300, "connectTimeoutSeconds": 2}},
                {"name": "greeter", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": d.greeter.to_string()},
                {"name": "stalled", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": d.stalled.to_string()},
                {"name": "dead", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": d.dead.to_string(),
                 "limits": {"connectTimeoutSeconds": 1}},
                {"name": "quiet", "site": SITE, "protocol": "tcp", "policies": ["ops"], "destination": d.echo.to_string(),
                 "limits": {"idleTimeoutSeconds": 1}},
                {"name": "elsewhere", "site": "novi-sad", "protocol": "tcp", "policies": ["ops"], "destination": d.echo.to_string()},
                {"name": "datagrams", "site": SITE, "protocol": "udp", "policies": ["ops"], "destination": d.datagrams.to_string()},
                {"name": "newer", "site": SITE, "protocol": "sctp", "policies": ["ops"], "destination": d.echo.to_string()}
            ],
            "workloads": [],
            "sectionForAnotherEnforcementPoint": {"ignored": true}
        })
        .to_string()
    }

    /// Puts the next revision on offer at the control plane.
    pub fn offer_bundle(&mut self, content: &str, epoch: i64, not_after: i64) -> Envelope {
        let revision = self.next_revision;
        self.next_revision += 1;
        let e = self.signers.bundle(revision, content, epoch, T0, not_after);
        let offered = e.clone();
        self.control.with(|s| {
            s.bundle = Some(offered);
            s.lease_revision = revision;
            s.lease_epoch = epoch;
        });
        e
    }

    pub fn config(&self) -> Config {
        let files = self
            .pki
            .instance("connector", "connector-1")
            .write_files(&self.pki);
        let cfg = json!({
            "instance": "connector-1", "tenant": "workshop", "environment": "production", "site": SITE,
            "trustDomain": TRUST_DOMAIN,
            "relays": [{"address": self.relay.addr.to_string(), "serverName": "relay.stit.internal"}],
            "control": {"url": self.control.url(), "serverName": "control.stit.internal"},
            "tls": {"cert": files.cert, "key": files.key, "ca": files.ca},
            "trust": self.signers.trust_json(),
            "stateDir": self.state.path(),
            "targets": ["all", format!("site:{SITE}")],
            "syncWaitSeconds": 1,
            "proofMaxAgeSeconds": 30,
            "tuning": {"enforceIntervalMillis": 20, "syncMinIntervalMillis": 25, "redialMinMillis": 20, "redialMaxMillis": 100,
                       "dialTimeoutSeconds": 5, "keepaliveSeconds": 1, "shutdownGraceSeconds": 0}
        });
        let cfg: Config = strictjson::decode(cfg.to_string().as_bytes()).unwrap();
        cfg.validate().unwrap();
        cfg
    }

    pub async fn start_connector(&mut self) {
        let connector = Connector::start(self.config(), self.clock.clone())
            .await
            .unwrap();
        self.connector = Some(connector);
        self.conn = Some(self.relay.next_conn().await);
    }

    pub async fn stop_connector(&mut self) {
        if let Some(c) = self.connector.take() {
            c.shutdown().await;
        }
        self.conn = None;
    }

    pub fn connector(&self) -> &Connector {
        self.connector.as_ref().expect("connector not started")
    }

    pub fn client(&self) -> &SendRequest<Bytes> {
        &self
            .conn
            .as_ref()
            .expect("relay has no connector connection")
            .client
    }

    pub fn now(&self) -> i64 {
        use stit_core::clock::Clock as _;
        self.clock.now_unix()
    }

    pub async fn wait_revision(&self, revision: i64) {
        eventually("bundle revision", || {
            self.connector().node.revision() == revision
        })
        .await;
    }

    /// Waits for the lease and for the first sync to complete: the lease
    /// arrives with that sync, but the connector serves only after it.
    pub async fn wait_lease(&self) {
        eventually("lease", || {
            let node = &self.connector().node;
            node.lease().is_some() && node.confirmed()
        })
        .await;
    }

    /// Valid claims for `service`, lifetime one hour.
    pub fn claims(&self, service: &str) -> Claims {
        self.signers.grant_claims(service, self.now(), 3600)
    }

    /// `CONNECT` with a fresh proof for `claims`.
    pub async fn connect_with(&self, service: &str, claims: &Claims) -> Result<Flow, Refused> {
        let grant = self.signers.grant(claims);
        let proof = self.signers.proof(&grant, AUDIENCE, self.now());
        self.connect_tokens(service, &grant, &proof).await
    }

    pub async fn connect_tokens(
        &self,
        service: &str,
        grant: &str,
        proof: &str,
    ) -> Result<Flow, Refused> {
        let authority = format!("{service}.stit.invalid:443");
        connect_raw(
            self.client(),
            &authority,
            &[
                ("stit-service", service),
                ("stit-grant", grant),
                ("stit-proof", proof),
                ("stit-flow", "flow-test"),
            ],
        )
        .await
    }

    /// `CONNECT` to `service` with a fresh single use grant.
    pub async fn connect(&self, service: &str) -> Result<Flow, Refused> {
        self.connect_with(service, &self.claims(service)).await
    }

    /// Events of one type that have reached the control plane.
    pub fn control_events(&self, kind: &str) -> Vec<Json> {
        self.control.with(|s| s.events_of(kind))
    }

    /// Waits until the control plane holds an event of `kind` with `reason`.
    pub async fn wait_event(&self, kind: &str, reason: &str) -> Json {
        let mut found = None;
        eventually(
            &format!("event {kind} reason {reason:?} at the control plane"),
            || {
                found = self
                    .control_events(kind)
                    .into_iter()
                    .find(|e| e["reason"].as_str().unwrap_or_default() == reason);
                found.is_some()
            },
        )
        .await;
        found.unwrap()
    }
}
