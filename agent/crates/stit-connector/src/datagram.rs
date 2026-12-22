//! Services over UDP (contracts §6.2.1). In a flow every datagram is preceded
//! by its length in two bytes, most significant first, in both directions.
//!
//! The socket is connected to the destination: the kernel takes datagrams from
//! nobody else. What does not fit through the flow is lost at the socket, as
//! it would be on a network; nothing is queued here and nothing sent twice.

use std::future::poll_fn;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::Ordering;

use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::net::UdpSocket;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::handler::{send_all, Counters, End};

/// The label of such a service in the bundle.
pub const PROTOCOL: &str = "udp";

const HEAD: usize = 2;
const MAX: usize = u16::MAX as usize;

/// A socket that only knows `destination`.
pub async fn open(destination: &str) -> io::Result<UdpSocket> {
    let to = tokio::net::lookup_host(destination)
        .await?
        .next()
        .ok_or(io::ErrorKind::AddrNotAvailable)?;
    // One datagram goes to one receiver. Policy validation refuses such an
    // address; a name may lead to one all the same.
    let ip = to.ip().to_canonical();
    if ip.is_multicast() || ip.is_unspecified() || ip == Ipv4Addr::BROADCAST {
        return Err(io::ErrorKind::AddrNotAvailable.into());
    }
    let from: SocketAddr = match to {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(from).await?;
    socket.connect(to).await?;
    Ok(socket)
}

/// Takes the next whole datagram off the front of `buf`.
fn next(buf: &mut BytesMut) -> Option<BytesMut> {
    let head: [u8; HEAD] = buf.get(..HEAD)?.try_into().ok()?;
    let len = usize::from(u16::from_be_bytes(head));
    if buf.len() < HEAD + len {
        return None;
    }
    buf.advance(HEAD);
    Some(buf.split_to(len))
}

/// Client → destination, until the client ends its direction. A datagram cut
/// off by that end is not sent.
pub(crate) async fn pump_up(
    recv: &mut RecvStream,
    socket: &UdpSocket,
    counters: &Counters,
    start: Instant,
) -> Result<(), End> {
    let mut buf = BytesMut::new();
    while let Some(chunk) = recv.data().await {
        let chunk = chunk.map_err(|_| End::RelayReset)?;
        buf.extend_from_slice(&chunk);
        while let Some(datagram) = next(&mut buf) {
            // An error may be the answer to an earlier datagram (nobody
            // listened) and is reported once; this one still has to go.
            if socket.send(&datagram).await.is_err() {
                let _ = socket.send(&datagram).await;
            }
            counters
                .bytes_in
                .fetch_add(datagram.len() as u64, Ordering::Relaxed);
            counters.touch(start);
        }
        // Less than one datagram is held here, so the credit can go back.
        recv.flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| End::RelayReset)?;
    }
    Ok(())
}

/// Destination → client, until `done`.
pub(crate) async fn pump_down(
    socket: &UdpSocket,
    send: &mut SendStream<Bytes>,
    done: &Notify,
    counters: &Counters,
    start: Instant,
) -> Result<(), End> {
    let mut buf = vec![0u8; HEAD + MAX];
    loop {
        let n = tokio::select! {
            r = socket.recv(&mut buf[HEAD..]) => match r {
                Ok(n) => n,
                // Nobody listened, for now. The service may come back.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => continue,
                Err(_) => return Err(End::Destination),
            },
            () = done.notified() => {
                return send.send_data(Bytes::new(), true).map_err(|_| End::RelayReset);
            }
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Err(End::RelayReset),
        };
        let Ok(len) = u16::try_from(n) else {
            continue;
        };
        buf[..HEAD].copy_from_slice(&len.to_be_bytes());
        send_all(send, Bytes::copy_from_slice(&buf[..HEAD + n]), |_| {}).await?;
        counters.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
        counters.touch(start);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datagrams_are_taken_out_whole() {
        let mut buf = BytesMut::new();
        let mut out = Vec::new();
        // Three datagrams, one of them empty, arriving byte by byte.
        for b in [0, 2, b'a', b'b', 0, 0, 0, 1, b'c', 0] {
            buf.extend_from_slice(&[b]);
            while let Some(d) = next(&mut buf) {
                out.push(d.to_vec());
            }
        }
        assert_eq!(out, [b"ab".to_vec(), vec![], b"c".to_vec()]);
        assert_eq!(buf.len(), 1);
        let mut buf = BytesMut::from(&[0xff, 0xff][..]);
        buf.extend_from_slice(&[7; MAX]);
        assert_eq!(next(&mut buf).unwrap().len(), MAX);
    }

    #[tokio::test]
    async fn only_one_receiver_is_ever_addressed() {
        for to in [
            "224.0.0.251:5353",
            "255.255.255.255:9",
            "0.0.0.0:9",
            "[ff02::fb]:5353",
        ] {
            assert!(open(to).await.is_err(), "{to}");
        }
        assert!(open("127.0.0.1:9").await.is_ok());
    }
}
