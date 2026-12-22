//! Requests a relay sends over the inverted HTTP/2 connection (contracts
//! §6.2): `GET /stit/v1/hello`, `POST /stit/v1/revocations` and `CONNECT`.

use std::future::{poll_fn, Future};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use h2::server::SendResponse;
use h2::{Reason, RecvStream, SendStream};
use http::header::{HeaderValue, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

use stit_core::dsse::Envelope;
use stit_core::event::{self, Event};
use stit_core::{grant, id};
use stit_runtime::node::Node;
use stit_runtime::{debug, info};

use crate::config::Tuning;
use crate::datagram;
use crate::flows::{FlowMeta, Flows};
use crate::modbus;

pub const HELLO_PATH: &str = "/stit/v1/hello";
pub const REVOCATIONS_PATH: &str = "/stit/v1/revocations";
pub const REASON_HEADER: &str = "stit-reason";

/// A notice larger than this is refused unread.
const MAX_NOTICE_BYTES: usize = 4 << 20;
/// Read buffer per flow for the destination → client direction.
const READ_BUFFER: usize = 32 * 1024;

/// Everything a request handler needs.
pub struct Ctx {
    pub node: Arc<Node>,
    pub flows: Arc<Flows>,
    pub verifier: grant::Verifier,
    pub tuning: Tuning,
    /// Set on shutdown: no new flows.
    pub draining: AtomicBool,
    pub pace: Arc<modbus::Pace>,
}

fn refuse(respond: &mut SendResponse<Bytes>, status: StatusCode, reason: &str) {
    let mut resp = Response::new(());
    *resp.status_mut() = status;
    if let Ok(v) = HeaderValue::from_str(reason) {
        resp.headers_mut().insert(REASON_HEADER, v);
    }
    // The relay may be gone already; there is nobody left to tell.
    let _ = respond.send_response(resp, true);
}

fn send_json(respond: &mut SendResponse<Bytes>, body: &serde_json::Value) {
    let mut resp = Response::new(());
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(mut stream) = respond.send_response(resp, false) {
        let _ = stream.send_data(Bytes::from(body.to_string()), true);
    }
}

/// Dispatches one request.
pub async fn handle(ctx: Arc<Ctx>, req: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    if req.method() == Method::CONNECT {
        return connect(ctx, req, respond).await;
    }
    let path = req.uri().path();
    match (req.method(), path) {
        (&Method::GET, HELLO_PATH) => send_json(&mut respond, &hello(&ctx)),
        (&Method::POST, REVOCATIONS_PATH) => revocations(&ctx, req.into_body(), &mut respond).await,
        (_, HELLO_PATH | REVOCATIONS_PATH) => refuse(
            &mut respond,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        ),
        _ => refuse(&mut respond, StatusCode::NOT_FOUND, "not_found"),
    }
}

/// `GET /stit/v1/hello`.
fn hello(ctx: &Ctx) -> serde_json::Value {
    let node = &ctx.node;
    let mut out = node.status();
    let policy = node.serving();
    let critical = node.critical_ok();
    let site = node.config().site.as_str();
    let services: Vec<serde_json::Value> = node
        .active()
        .map(|b| {
            b.content
                .services
                .iter()
                .filter(|s| s.site == site)
                .map(|s| {
                    let reason = match (&policy, s.critical, &critical) {
                        (Err(r), _, _) => *r,
                        (Ok(_), true, Err(r)) => *r,
                        _ if !is_carried(s) => "service_unknown",
                        _ => "",
                    };
                    json!({"name": s.name, "critical": s.critical, "available": reason.is_empty(), "reason": reason})
                })
                .collect()
        })
        .unwrap_or_default();
    out["services"] = serde_json::Value::Array(services);
    out
}

/// The protocol of a service is a label for people and for reports; the
/// connector carries bytes and understands none of them. The set of labels is
/// closed; these run over TCP. The exceptions are `udp` and `modbus`, whose
/// requests are checked. An unknown label is refused rather than guessed at.
const TCP_PROTOCOLS: [&str; 8] = [
    "", "tcp", "http", "https", "ssh", "postgres", "mysql", "redis",
];

fn is_carried(s: &stit_core::bundle::Service) -> bool {
    // A rule and its protocol go together: a rule nobody would keep opens
    // nothing.
    let known = if s.modbus.is_some() {
        s.protocol == modbus::PROTOCOL
    } else {
        TCP_PROTOCOLS.contains(&s.protocol.as_str()) || s.protocol == datagram::PROTOCOL
    };
    known && !s.destination.is_empty()
}

/// The open way to a destination.
enum Way {
    Stream(TcpStream),
    Datagrams(UdpSocket),
    Modbus(TcpStream),
}

async fn dial(svc: &stit_core::bundle::Service) -> std::io::Result<Way> {
    if svc.protocol == datagram::PROTOCOL {
        return datagram::open(&svc.destination).await.map(Way::Datagrams);
    }
    let tcp = TcpStream::connect(svc.destination.as_str()).await?;
    let _ = tcp.set_nodelay(true);
    Ok(match svc.modbus {
        Some(_) => Way::Modbus(tcp),
        None => Way::Stream(tcp),
    })
}

/// `POST /stit/v1/revocations`: `204` when merged, `400` + reason otherwise.
async fn revocations(ctx: &Ctx, mut body: RecvStream, respond: &mut SendResponse<Bytes>) {
    let mut raw = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else {
            return;
        };
        let _ = body.flow_control().release_capacity(chunk.len());
        if raw.len() + chunk.len() > MAX_NOTICE_BYTES {
            return refuse(respond, StatusCode::BAD_REQUEST, "revocation_malformed");
        }
        raw.extend_from_slice(&chunk);
    }
    let Ok(envelope) = Envelope::parse(&raw) else {
        return refuse(respond, StatusCode::BAD_REQUEST, "revocation_malformed");
    };
    match ctx.node.apply_notice(&envelope) {
        Ok(_) => {
            // Enforce before answering: "merged" means live flows covered by
            // the notice are already being closed.
            ctx.flows.evaluate(&ctx.node);
            let mut resp = Response::new(());
            *resp.status_mut() = StatusCode::NO_CONTENT;
            let _ = respond.send_response(resp, true);
        }
        Err(e) => refuse(respond, StatusCode::BAD_REQUEST, e.reason()),
    }
}

/// Keeps a peer supplied identifier only if it is short and printable.
fn printable(s: &str, max: usize) -> &str {
    if !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic()) {
        s
    } else {
        ""
    }
}

/// The status for a reason that turned up after the grant was verified.
fn status_for(reason: &str) -> StatusCode {
    match reason {
        "no_policy" | "state_unconfirmed" | "bundle_expired" | "lease_expired"
        | "revocations_behind" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::FORBIDDEN,
    }
}

/// `CONNECT`: the checks of §6.2 in order, then the relay loop.
async fn connect(ctx: Arc<Ctx>, req: Request<RecvStream>, mut respond: SendResponse<Bytes>) {
    let (parts, recv) = req.into_parts();
    let header = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    };
    let service_name = header("stit-service");
    // Tokens stay in these two locals; they are never logged or stored.
    let grant_token = header("stit-grant");
    let proof_token = header("stit-proof");
    let flow_id = match printable(header("stit-flow"), 128) {
        "" => id::new_id().unwrap_or_default(),
        given => given.to_owned(),
    };
    let node = &ctx.node;
    let mut ev = Event {
        service: printable(service_name, 128).to_owned(),
        flow: flow_id,
        ..Default::default()
    };

    macro_rules! deny {
        ($status:expr, $reason:expr) => {{
            let reason: &str = $reason;
            refuse(&mut respond, $status, reason);
            info!(
                "flow denied",
                flow = ev.flow,
                service = ev.service,
                subject = ev.subject,
                grant = ev.grant,
                reason = reason
            );
            node.emit(Event {
                kind: event::FLOW_DENY.into(),
                reason: reason.to_owned(),
                ..ev
            });
            return;
        }};
    }

    if ctx.draining.load(Ordering::Relaxed) {
        deny!(StatusCode::SERVICE_UNAVAILABLE, "shutting_down");
    }
    // 1. An active bundle exists and has not expired.
    let active = match node.serving() {
        Ok(a) => a,
        Err(reason) => deny!(StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    // 2. The service exists in the bundle for this site. The destination is
    //    taken from here and from nowhere else.
    let Some(svc) = active
        .content
        .service(service_name, &node.config().site)
        .filter(|s| is_carried(s))
    else {
        deny!(StatusCode::FORBIDDEN, "service_unknown");
    };
    // 3. Critical service: valid lease and revocations not behind it.
    if svc.critical {
        if let Err(reason) = node.critical_ok() {
            deny!(StatusCode::SERVICE_UNAVAILABLE, reason);
        }
    }
    // 4. Grant and proof of possession.
    let expect = grant::Expect {
        tenant: node.config().tenant.clone(),
        environment: node.config().environment.clone(),
        service: svc.name.clone(),
        operation: "connect".into(),
        ..Default::default()
    };
    let inspected = match ctx.verifier.inspect(grant_token, &expect) {
        Ok(i) => i,
        Err(e) => deny!(StatusCode::FORBIDDEN, e.reason.as_str()),
    };
    let claims = &inspected.claims;
    ev.subject.clone_from(&claims.subject);
    ev.session.clone_from(&claims.session);
    ev.grant.clone_from(&claims.id);
    // The rule the grant was issued under must still open this service. A
    // release that withdraws a rule takes the access it gave with it, for
    // grants already in somebody's hands too.
    if !svc.admits(&claims.policy) {
        deny!(StatusCode::FORBIDDEN, "policy_withdrawn");
    }
    // A grant that calls the target critical is held to the lease rule even
    // if this bundle does not (yet) mark the service.
    let critical = svc.critical || claims.critical;
    if critical && !svc.critical {
        if let Err(reason) = node.critical_ok() {
            deny!(StatusCode::SERVICE_UNAVAILABLE, reason);
        }
    }
    let consumed = ctx
        .verifier
        .check_proof(grant_token, proof_token, claims)
        .and_then(|p| ctx.verifier.consume(claims, &p));
    if let Err(e) = consumed {
        deny!(StatusCode::FORBIDDEN, e.reason.as_str());
    }
    // 5. Concurrent flows of the session.
    let or_default = |v: u32, d: u32| if v == 0 { d } else { v };
    let max_flows = or_default(
        svc.limits.max_flows_per_session,
        ctx.tuning.default_max_flows_per_session,
    );
    let session_key = if claims.session.is_empty() {
        format!("sub:{}/{}", claims.tenant, claims.subject)
    } else {
        format!("sid:{}", claims.session)
    };
    let Some(mut slot) = ctx.flows.reserve(&session_key, max_flows) else {
        deny!(StatusCode::TOO_MANY_REQUESTS, "flow_limit");
    };
    // 6. The destination from the bundle. For datagrams there is no answer
    //    to wait for: this only finds the address.
    let connect_timeout = Duration::from_secs(u64::from(or_default(
        svc.limits.connect_timeout_seconds,
        ctx.tuning.default_connect_timeout_seconds,
    )));
    let way = match tokio::time::timeout(connect_timeout, dial(svc)).await {
        Ok(Ok(way)) => way,
        _ => deny!(StatusCode::BAD_GATEWAY, "destination_unreachable"),
    };

    let cancel = ctx.flows.activate(
        &mut slot,
        FlowMeta {
            service: svc.name.clone(),
            destination: svc.destination.clone(),
            datagrams: matches!(way, Way::Datagrams(_)),
            modbus: svc.modbus.clone(),
            critical,
            subject: inspected.revocation_subject(),
            grant_expires: claims.expires,
            policy: claims.policy.clone(),
        },
    );
    // The world may have moved while the destination was being dialled.
    ctx.flows.evaluate_slot(node, &slot);
    let moved = *cancel.borrow();
    if let Some(reason) = moved {
        deny!(status_for(reason), reason);
    }
    if ctx.draining.load(Ordering::Relaxed) {
        deny!(StatusCode::SERVICE_UNAVAILABLE, "shutting_down");
    }

    // A flow that cannot be put on the record is not opened.
    if node
        .record(Event {
            kind: event::FLOW_OPEN.into(),
            ..ev.clone()
        })
        .is_err()
    {
        deny!(StatusCode::SERVICE_UNAVAILABLE, "audit_unavailable");
    }
    info!(
        "flow open",
        flow = ev.flow,
        service = ev.service,
        subject = ev.subject,
        session = ev.session,
        grant = ev.grant
    );
    let send = match respond.send_response(Response::new(()), false) {
        Ok(s) => s,
        Err(_) => {
            // The relay went away between the checks and the answer.
            node.emit(Event {
                kind: event::FLOW_CLOSE.into(),
                reason: "relay_reset".into(),
                ..ev
            });
            return;
        }
    };

    let idle = Duration::from_secs(u64::from(or_default(
        svc.limits.idle_timeout_seconds,
        ctx.tuning.default_idle_timeout_seconds,
    )));
    let gate = modbus::Gate {
        rule: svc.modbus.clone().unwrap_or_default(),
        service: svc.name.clone(),
        pace: ctx.pace.clone(),
    };
    // What a flow tried and was not allowed goes on the record too.
    let refused = |reason: &'static str| {
        info!(
            "request refused",
            flow = ev.flow,
            service = ev.service,
            reason = reason
        );
        node.emit(Event {
            kind: event::FLOW_DENY.into(),
            reason: reason.to_owned(),
            ..ev.clone()
        });
    };
    let (reason, bytes_in, bytes_out) = relay(recv, send, way, &gate, refused, cancel, idle).await;

    info!(
        "flow close",
        flow = ev.flow,
        service = ev.service,
        reason = reason,
        bytes_in = bytes_in,
        bytes_out = bytes_out
    );
    node.emit(Event {
        kind: event::FLOW_CLOSE.into(),
        reason: reason.to_owned(),
        bytes_in,
        bytes_out,
        ..ev
    });
    // Released only now: once the registry is empty (which shutdown waits
    // for) every close event is already queued for delivery.
    drop(slot);
}

/// Why a flow ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// Both directions finished with END_STREAM / FIN.
    Closed,
    /// The registry revoked the flow.
    Forced(&'static str),
    Idle,
    /// The relay reset the stream or the tunnel went away.
    RelayReset,
    /// The destination connection failed.
    Destination,
    /// The client does not speak the protocol of the service.
    Protocol,
}

#[derive(Default)]
pub(crate) struct Counters {
    /// Client → destination.
    pub(crate) bytes_in: AtomicU64,
    /// Destination → client.
    pub(crate) bytes_out: AtomicU64,
    /// Milliseconds since the flow started.
    last_activity: AtomicU64,
}

impl Counters {
    pub(crate) fn touch(&self, start: Instant) {
        let ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.last_activity.store(ms, Ordering::Relaxed);
    }
}

/// Runs both directions until they are finished or the flow has to be closed.
async fn supervise(
    up: impl Future<Output = Result<(), End>>,
    down: impl Future<Output = Result<(), End>>,
    cancel: &mut watch::Receiver<Option<&'static str>>,
    counters: &Counters,
    start: Instant,
    idle: Duration,
) -> End {
    let idle_timer = tokio::time::sleep(idle);
    tokio::pin!(up, down, idle_timer);
    let (mut up_done, mut down_done) = (false, false);
    loop {
        tokio::select! {
            r = &mut up, if !up_done => match r {
                Ok(()) => up_done = true,
                Err(end) => return end,
            },
            r = &mut down, if !down_done => match r {
                Ok(()) => down_done = true,
                Err(end) => return end,
            },
            changed = cancel.changed() => {
                if changed.is_err() {
                    return End::Forced("shutdown");
                }
                let reason = *cancel.borrow_and_update();
                if let Some(reason) = reason {
                    return End::Forced(reason);
                }
            }
            () = &mut idle_timer => {
                let last = Duration::from_millis(counters.last_activity.load(Ordering::Relaxed));
                let quiet = start.elapsed().saturating_sub(last);
                if quiet >= idle {
                    return End::Idle;
                }
                idle_timer.as_mut().reset(Instant::now() + (idle - quiet));
            }
        }
        if up_done && down_done {
            return End::Closed;
        }
    }
}

/// Relays bytes both ways until both directions are finished or the flow has
/// to be closed. Returns the reason and the byte counts.
async fn relay(
    mut recv: RecvStream,
    mut send: SendStream<Bytes>,
    way: Way,
    gate: &modbus::Gate,
    refused: impl FnMut(&'static str),
    mut cancel: watch::Receiver<Option<&'static str>>,
    idle: Duration,
) -> (&'static str, u64, u64) {
    let start = Instant::now();
    let counters = Counters::default();
    let end = match way {
        Way::Stream(tcp) => {
            let (mut read, mut write) = tcp.into_split();
            let up = pump_up(&mut recv, &mut write, &counters, start);
            let down = pump_down(&mut read, &mut send, &counters, start);
            supervise(up, down, &mut cancel, &counters, start, idle).await
        }
        Way::Modbus(tcp) => {
            let both = modbus::pump(gate, &mut recv, &mut send, tcp, refused, &counters, start);
            let nothing = std::future::ready(Ok(()));
            supervise(both, nothing, &mut cancel, &counters, start, idle).await
        }
        Way::Datagrams(socket) => {
            // Datagrams have no end of their own: the flow ends when the
            // client ends its direction.
            let done = Notify::new();
            let up = async {
                let r = datagram::pump_up(&mut recv, &socket, &counters, start).await;
                done.notify_one();
                r
            };
            let down = datagram::pump_down(&socket, &mut send, &done, &counters, start);
            supervise(up, down, &mut cancel, &counters, start, idle).await
        }
    };

    let reason = match end {
        End::Closed => "closed",
        End::Forced(reason) => {
            send.send_reset(Reason::CANCEL);
            reason
        }
        End::Idle => {
            send.send_reset(Reason::CANCEL);
            "idle_timeout"
        }
        End::RelayReset => {
            send.send_reset(Reason::CANCEL);
            "relay_reset"
        }
        End::Destination => {
            send.send_reset(Reason::CONNECT_ERROR);
            "destination_error"
        }
        End::Protocol => {
            send.send_reset(Reason::CANCEL);
            "protocol_error"
        }
    };
    debug!("flow relay ended", reason = reason);
    // Dropping the halves closes the destination connection.
    (
        reason,
        counters.bytes_in.load(Ordering::Relaxed),
        counters.bytes_out.load(Ordering::Relaxed),
    )
}

/// Client → destination. HTTP/2 flow control credit is returned only after
/// the bytes were written to the socket, so a slow destination slows the
/// client instead of filling memory. END_STREAM becomes a TCP FIN.
async fn pump_up(
    recv: &mut RecvStream,
    tcp: &mut OwnedWriteHalf,
    counters: &Counters,
    start: Instant,
) -> Result<(), End> {
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(|_| End::RelayReset)?;
        if chunk.is_empty() {
            continue;
        }
        tcp.write_all(&chunk).await.map_err(|_| End::Destination)?;
        recv.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| End::RelayReset)?;
        counters
            .bytes_in
            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        counters.touch(start);
    }
    // The destination may already have closed its side completely; the
    // other direction notices that.
    let _ = tcp.shutdown().await;
    Ok(())
}

/// Destination → client. Data is only read from the socket when the stream
/// has send capacity for it. A TCP FIN becomes END_STREAM.
async fn pump_down(
    tcp: &mut OwnedReadHalf,
    send: &mut SendStream<Bytes>,
    counters: &Counters,
    start: Instant,
) -> Result<(), End> {
    let mut buf = vec![0u8; READ_BUFFER];
    loop {
        let n = tokio::select! {
            r = tcp.read(&mut buf) => r.map_err(|_| End::Destination)?,
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Err(End::RelayReset),
        };
        if n == 0 {
            send.send_data(Bytes::new(), true)
                .map_err(|_| End::RelayReset)?;
            return Ok(());
        }
        send_all(send, Bytes::copy_from_slice(&buf[..n]), |len| {
            counters.bytes_out.fetch_add(len, Ordering::Relaxed);
            counters.touch(start);
        })
        .await?;
    }
}

/// Sends `chunk` as the client takes it.
pub(crate) async fn send_all(
    send: &mut SendStream<Bytes>,
    mut chunk: Bytes,
    mut sent: impl FnMut(u64),
) -> Result<(), End> {
    while !chunk.is_empty() {
        send.reserve_capacity(chunk.len());
        let capacity = match poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(capacity)) => capacity,
            _ => return Err(End::RelayReset),
        };
        if capacity == 0 {
            continue;
        }
        let part = chunk.split_to(capacity.min(chunk.len()));
        let len = part.len() as u64;
        send.send_data(part, false).map_err(|_| End::RelayReset)?;
        sent(len);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_supplied_identifiers() {
        assert_eq!(printable("flow-123_ab.c", 128), "flow-123_ab.c");
        assert_eq!(printable("", 128), "");
        assert_eq!(printable("has space", 128), "");
        assert_eq!(printable("line\nbreak", 128), "");
        assert_eq!(printable("é", 128), "");
        assert_eq!(printable(&"x".repeat(129), 128), "");
    }

    #[test]
    fn late_denial_statuses() {
        assert_eq!(status_for("lease_expired"), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            status_for("bundle_expired"),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(status_for("grant_revoked"), StatusCode::FORBIDDEN);
        assert_eq!(status_for("grant_expired"), StatusCode::FORBIDDEN);
        assert_eq!(status_for("service_unknown"), StatusCode::FORBIDDEN);
    }
}
