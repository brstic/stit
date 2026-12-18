//! The reverse tunnel (contracts §6.2): dial a relay, TLS 1.3 with ALPN
//! `stit-tunnel/1`, then serve HTTP/2 on the connection this side opened.
//! Nothing listens on the connector's side of the network.

use std::fmt;
use std::future::poll_fn;
use std::sync::Arc;
use std::time::Duration;

use h2::Ping;
use tokio::net::TcpStream;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::TlsConnector;

use stit_runtime::backoff::Backoff;
use stit_runtime::shutdown::Shutdown;
use stit_runtime::tls::ALPN_TUNNEL;
use stit_runtime::{info, warn};

use crate::config::RelayConfig;
use crate::handler::{self, Ctx};

/// HTTP/2 header list limit: a grant and a proof are at most 8 KiB each.
const MAX_HEADER_LIST: u32 = 32 * 1024;
/// A connection that lived this long was healthy; the next redial starts
/// from the short end of the backoff again.
const HEALTHY_AFTER: Duration = Duration::from_secs(10);

#[derive(Debug)]
pub enum TunnelError {
    Dial(std::io::Error),
    Timeout(&'static str),
    Tls(std::io::Error),
    /// The relay did not select `stit-tunnel/1`.
    Alpn,
    Http2(h2::Error),
    KeepaliveTimeout,
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelError::Dial(e) => write!(f, "dial: {e}"),
            TunnelError::Timeout(what) => write!(f, "{what} timed out"),
            TunnelError::Tls(e) => write!(f, "tls: {e}"),
            TunnelError::Alpn => f.write_str("relay did not negotiate stit-tunnel/1"),
            TunnelError::Http2(e) => write!(f, "http2: {e}"),
            TunnelError::KeepaliveTimeout => f.write_str("keepalive ping unanswered"),
        }
    }
}

impl std::error::Error for TunnelError {}

/// Keeps one connection to `relay` until shutdown, redialling with jittered
/// exponential backoff.
pub async fn run(
    ctx: Arc<Ctx>,
    relay: RelayConfig,
    server_name: ServerName<'static>,
    tls: Arc<ClientConfig>,
    mut shutdown: Shutdown,
) {
    let mut backoff = Backoff::new(
        Duration::from_millis(ctx.tuning.redial_min_millis),
        Duration::from_millis(ctx.tuning.redial_max_millis),
    );
    while !shutdown.is_triggered() {
        let started = Instant::now();
        match serve(&ctx, &relay, &server_name, &tls, &mut shutdown).await {
            Ok(()) => info!("relay connection closed", relay = relay.address),
            Err(e) => warn!(
                "relay connection failed",
                relay = relay.address,
                error = e.to_string()
            ),
        }
        if shutdown.is_triggered() {
            return;
        }
        if started.elapsed() >= HEALTHY_AFTER {
            backoff.reset();
        }
        let delay = backoff.next_delay();
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            () = shutdown.wait() => return,
        }
    }
}

async fn within<T>(
    limit: Duration,
    what: &'static str,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, TunnelError> {
    tokio::time::timeout(limit, fut)
        .await
        .map_err(|_| TunnelError::Timeout(what))
}

/// One connection: dial, handshake, serve until it ends.
async fn serve(
    ctx: &Arc<Ctx>,
    relay: &RelayConfig,
    server_name: &ServerName<'static>,
    tls: &Arc<ClientConfig>,
    shutdown: &mut Shutdown,
) -> Result<(), TunnelError> {
    let limit = ctx.tuning.dial_timeout();
    let tcp = within(limit, "dial", TcpStream::connect(relay.address.as_str()))
        .await?
        .map_err(TunnelError::Dial)?;
    let _ = tcp.set_nodelay(true);
    // The verifier in `tls` checks the chain, the configured name and the
    // `spiffe://<trust-domain>/relay/<zone>` identity.
    let stream = within(
        limit,
        "tls handshake",
        TlsConnector::from(tls.clone()).connect(server_name.clone(), tcp),
    )
    .await?
    .map_err(TunnelError::Tls)?;
    // rustls does not insist that the server picks a protocol; this side does.
    if stream.get_ref().1.alpn_protocol() != Some(ALPN_TUNNEL) {
        return Err(TunnelError::Alpn);
    }
    // Roles invert here: this side is the HTTP/2 server.
    let mut builder = h2::server::Builder::new();
    let streams = ctx.tuning.max_streams_per_relay.max(1);
    builder
        .max_concurrent_streams(streams)
        .max_header_list_size(MAX_HEADER_LIST)
        // h2 counts, over the whole life of a connection, the streams this
        // side had to reset because of something the peer did, and tears the
        // connection down with ENHANCE_YOUR_CALM after 1024 of them - a guard
        // against reset floods from unknown clients. The peer here is a relay
        // that proved its identity with a certificate, and on a long-lived
        // relay connection flows ending abruptly (clients going away, mass
        // revocation) add up to that number in ordinary operation; reaching
        // it cut every flow on the relay.
        .max_local_error_reset_streams(None)
        // The other two guards are sized by the number of flows this
        // connection may carry instead of h2's defaults, which assume one
        // client with a handful of requests: 20 streams reset by the peer
        // before they were accepted (a relay cancels a flow whose client
        // went away during setup), and about 25 KB of framing overhead for
        // small DATA frames not yet read (with thousands of interactive
        // flows - SSH keystrokes, short echoes - that is used up at once).
        // Either one closed the connection with ENHANCE_YOUR_CALM and cut
        // every flow on the relay under the reference load.
        .max_pending_accept_reset_streams(streams as usize)
        .data_frame_budget((streams as usize).saturating_mul(1024).max(1 << 20));
    let mut conn = within(
        limit,
        "http2 handshake",
        builder.handshake::<_, bytes::Bytes>(stream),
    )
    .await?
    .map_err(TunnelError::Http2)?;
    info!("relay connected", relay = relay.address);

    let mut ping_pong = conn.ping_pong();
    let mut keepalive = tokio::time::interval_at(
        Instant::now() + ctx.tuning.keepalive(),
        ctx.tuning.keepalive(),
    );
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut awaiting_pong = false;
    let mut draining = false;
    let drain_deadline = tokio::time::sleep(Duration::MAX);
    tokio::pin!(drain_deadline);

    loop {
        tokio::select! {
            accepted = conn.accept() => match accepted {
                Some(Ok((request, respond))) => {
                    tokio::spawn(handler::handle(ctx.clone(), request, respond));
                }
                Some(Err(e)) => return Err(TunnelError::Http2(e)),
                None => return Ok(()),
            },
            () = shutdown.wait(), if !draining => {
                // GOAWAY: no new streams; live flows get the grace period.
                draining = true;
                conn.graceful_shutdown();
                let grace = Duration::from_secs(ctx.tuning.shutdown_grace_seconds) + Duration::from_secs(2);
                drain_deadline.as_mut().reset(Instant::now() + grace);
            }
            () = &mut drain_deadline, if draining => return Ok(()),
            _ = keepalive.tick(), if ping_pong.is_some() && !draining => {
                if awaiting_pong {
                    return Err(TunnelError::KeepaliveTimeout);
                }
                if let Some(pp) = ping_pong.as_mut() {
                    // A ping still in flight is reported as an error here;
                    // the next tick then sees `awaiting_pong`.
                    if pp.send_ping(Ping::opaque()).is_ok() {
                        awaiting_pong = true;
                    }
                }
            }
            pong = poll_fn(|cx| match ping_pong.as_mut() {
                Some(pp) => pp.poll_pong(cx),
                None => std::task::Poll::Pending,
            }), if awaiting_pong => {
                pong.map_err(TunnelError::Http2)?;
                awaiting_pong = false;
            }
        }
    }
}
