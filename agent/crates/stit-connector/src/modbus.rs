//! Reading from industrial devices over Modbus TCP (contracts §6.2.2).
//!
//! The connector takes the requests of a flow apart and passes on the four
//! functions that read, for the units and addresses the policy lists, at the
//! rate the policy sets. There is no way to allow a write. Everything else is
//! answered here, with a Modbus exception, and never reaches the device. What
//! the device says is passed on only as the answer to a request that is open.

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use h2::{RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use stit_core::bundle::ModbusRule;

use crate::handler::{send_all, Counters, End};

/// The label of such a service in the bundle.
pub const PROTOCOL: &str = "modbus";

/// Transaction, protocol, length, unit.
const HEAD: usize = 7;
/// Unit and the longest PDU, as counted by the length field.
const MAX_LENGTH: usize = 254;
/// Requests of one flow that may be open at a time.
const MAX_OPEN: usize = 16;

const ILLEGAL_FUNCTION: u8 = 1;
const ILLEGAL_ADDRESS: u8 = 2;
const ILLEGAL_VALUE: u8 = 3;
const NO_PATH: u8 = 10;

/// When each service may be asked next, over all flows of this connector: a
/// controller does not get faster because more people look at it.
#[derive(Default)]
pub struct Pace {
    next: Mutex<HashMap<String, Instant>>,
}

impl Pace {
    /// Takes the next free moment for `service`.
    fn take(&self, service: &str, per_second: u32) -> Instant {
        let step = Duration::from_secs(1) / per_second.max(1);
        let now = Instant::now();
        let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
        let at = next.get(service).copied().unwrap_or(now).max(now);
        next.insert(service.to_owned(), at + step);
        at
    }
}

/// One frame: header and PDU.
struct Frame {
    raw: Bytes,
}

impl Frame {
    fn transaction(&self) -> u16 {
        u16::from_be_bytes([self.raw[0], self.raw[1]])
    }
    fn unit(&self) -> u8 {
        self.raw[6]
    }
    fn function(&self) -> u8 {
        self.raw[HEAD]
    }
    fn data(&self) -> &[u8] {
        &self.raw[HEAD + 1..]
    }

    fn exception(&self, code: u8) -> Bytes {
        let mut out = BytesMut::with_capacity(HEAD + 2);
        out.extend_from_slice(&self.raw[..4]);
        out.extend_from_slice(&[0, 3, self.unit(), self.function() | 0x80, code]);
        out.freeze()
    }
}

/// Takes the next whole frame off the front of `buf`; an error is a stream
/// that is not Modbus TCP and cannot be followed any further.
fn next(buf: &mut BytesMut) -> Result<Option<Frame>, ()> {
    if buf.len() < 6 {
        return Ok(None);
    }
    let protocol = u16::from_be_bytes([buf[2], buf[3]]);
    let length = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    if protocol != 0 || !(2..=MAX_LENGTH).contains(&length) {
        return Err(());
    }
    if buf.len() < 6 + length {
        return Ok(None);
    }
    Ok(Some(Frame {
        raw: buf.split_to(6 + length).freeze(),
    }))
}

/// The table a function reads and how many bytes hold `count` of its values.
fn table(function: u8) -> Option<(&'static str, u16)> {
    // The second number is the most values one request may ask for.
    match function {
        1 => Some(("coils", 2000)),
        2 => Some(("discrete-inputs", 2000)),
        3 => Some(("holding-registers", 125)),
        4 => Some(("input-registers", 125)),
        _ => None,
    }
}

fn answer_bytes(function: u8, count: u16) -> usize {
    match function {
        1 | 2 => usize::from(count).div_ceil(8),
        _ => usize::from(count) * 2,
    }
}

/// A request that was passed on.
#[derive(Debug, PartialEq, Eq)]
struct Open {
    transaction: u16,
    unit: u8,
    function: u8,
    bytes: usize,
}

/// Whether `f` may go to the device; otherwise the exception and the reason
/// for the record.
fn judge(rule: &ModbusRule, f: &Frame) -> Result<Open, (u8, &'static str)> {
    let Some((name, most)) = table(f.function()) else {
        return Err((ILLEGAL_FUNCTION, "modbus_not_a_read"));
    };
    if !rule.units.contains(&f.unit()) {
        return Err((NO_PATH, "modbus_unit"));
    }
    let &[a, b, c, d] = f.data() else {
        return Err((ILLEGAL_VALUE, "modbus_malformed"));
    };
    let from = u32::from(u16::from_be_bytes([a, b]));
    let count = u16::from_be_bytes([c, d]);
    if count == 0 || count > most {
        return Err((ILLEGAL_VALUE, "modbus_malformed"));
    }
    let end = from + u32::from(count);
    let listed = rule
        .read
        .iter()
        .any(|r| r.table == name && from >= r.from && end <= r.from.saturating_add(r.count));
    if !listed {
        return Err((ILLEGAL_ADDRESS, "modbus_address"));
    }
    Ok(Open {
        transaction: f.transaction(),
        unit: f.unit(),
        function: f.function(),
        bytes: answer_bytes(f.function(), count),
    })
}

/// Whether `f` answers `o`.
fn answers(o: &Open, f: &Frame) -> bool {
    if f.transaction() != o.transaction || f.unit() != o.unit {
        return false;
    }
    let data = f.data();
    if f.function() == o.function | 0x80 {
        return data.len() == 1;
    }
    f.function() == o.function
        && data.first().map(|n| usize::from(*n)) == Some(o.bytes)
        && data.len() == 1 + o.bytes
}

/// What a flow needs besides its two ends.
pub(crate) struct Gate {
    pub rule: ModbusRule,
    pub service: String,
    pub pace: Arc<Pace>,
}

/// Carries requests and answers until the client is done. `refused` is told
/// each kind of refusal once.
pub(crate) async fn pump(
    gate: &Gate,
    recv: &mut RecvStream,
    send: &mut SendStream<Bytes>,
    mut tcp: TcpStream,
    mut refused: impl FnMut(&'static str),
    counters: &Counters,
    start: Instant,
) -> Result<(), End> {
    let (mut from_client, mut from_device) = (BytesMut::new(), BytesMut::new());
    let mut waiting: VecDeque<(Instant, Open, Bytes)> = VecDeque::new();
    let mut open: Vec<Open> = Vec::new();
    let mut told: Vec<&'static str> = Vec::new();
    let mut client_done = false;
    loop {
        if client_done && waiting.is_empty() && open.is_empty() {
            return send
                .send_data(Bytes::new(), true)
                .map_err(|_| End::RelayReset);
        }
        // Whole requests first, as many as there are places for.
        while waiting.len() + open.len() < MAX_OPEN {
            let Some(f) = next(&mut from_client).map_err(|()| End::Protocol)? else {
                break;
            };
            match judge(&gate.rule, &f) {
                Ok(o) => {
                    // Two open requests with one number: the answers could
                    // not be told apart.
                    if open
                        .iter()
                        .chain(waiting.iter().map(|w| &w.1))
                        .any(|x| x.transaction == o.transaction)
                    {
                        return Err(End::Protocol);
                    }
                    let at = gate
                        .pace
                        .take(&gate.service, gate.rule.max_requests_per_second);
                    waiting.push_back((at, o, f.raw));
                }
                Err((code, reason)) => {
                    if !told.contains(&reason) {
                        told.push(reason);
                        refused(reason);
                    }
                    send_all(send, f.exception(code), |_| {}).await?;
                }
            }
        }
        let room = waiting.len() + open.len() < MAX_OPEN;
        let due = waiting.front().map(|w| w.0);
        tokio::select! {
            chunk = recv.data(), if room && !client_done => match chunk {
                None => client_done = true,
                Some(chunk) => {
                    let chunk = chunk.map_err(|_| End::RelayReset)?;
                    from_client.extend_from_slice(&chunk);
                    recv.flow_control()
                        .release_capacity(chunk.len())
                        .map_err(|_| End::RelayReset)?;
                    counters.bytes_in.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    counters.touch(start);
                }
            },
            () = tokio::time::sleep_until(due.unwrap_or(start)), if due.is_some() => {
                if let Some((_, o, raw)) = waiting.pop_front() {
                    tcp.write_all(&raw).await.map_err(|_| End::Destination)?;
                    open.push(o);
                }
            }
            r = tcp.read_buf(&mut from_device) => {
                if r.map_err(|_| End::Destination)? == 0 {
                    return Err(End::Destination);
                }
                while let Some(f) = next(&mut from_device).map_err(|()| End::Destination)? {
                    let Some(i) = open.iter().position(|o| answers(o, &f)) else {
                        return Err(End::Destination);
                    };
                    open.remove(i);
                    let len = f.raw.remaining() as u64;
                    send_all(send, f.raw, |_| {}).await?;
                    counters.bytes_out.fetch_add(len, Ordering::Relaxed);
                    counters.touch(start);
                }
            }
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Err(End::RelayReset),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stit_core::bundle::ModbusRange;

    fn rule() -> ModbusRule {
        ModbusRule {
            units: vec![1, 7],
            read: vec![
                ModbusRange {
                    table: "holding-registers".into(),
                    from: 100,
                    count: 20,
                },
                ModbusRange {
                    table: "coils".into(),
                    from: 0,
                    count: 65_536,
                },
            ],
            max_requests_per_second: 10,
        }
    }

    fn frame(unit: u8, pdu: &[u8]) -> Frame {
        let mut raw = vec![0, 5, 0, 0, 0, u8::try_from(pdu.len() + 1).unwrap(), unit];
        raw.extend_from_slice(pdu);
        let mut buf = BytesMut::from(&raw[..]);
        let f = next(&mut buf).unwrap().unwrap();
        assert!(buf.is_empty());
        f
    }

    fn verdict(unit: u8, pdu: &[u8]) -> &'static str {
        match judge(&rule(), &frame(unit, pdu)) {
            Ok(_) => "ok",
            Err((_, reason)) => reason,
        }
    }

    #[test]
    fn only_listed_reads_pass() {
        assert_eq!(verdict(1, &[3, 0, 100, 0, 20]), "ok");
        assert_eq!(verdict(7, &[3, 0, 119, 0, 1]), "ok");
        assert_eq!(verdict(1, &[1, 0xff, 0xff, 0, 1]), "ok");
        // One value beside the range, on either side, and another table.
        assert_eq!(verdict(1, &[3, 0, 100, 0, 21]), "modbus_address");
        assert_eq!(verdict(1, &[3, 0, 99, 0, 2]), "modbus_address");
        assert_eq!(verdict(1, &[4, 0, 100, 0, 1]), "modbus_address");
        // Past the end of the table.
        assert_eq!(verdict(1, &[1, 0xff, 0xff, 0, 2]), "modbus_address");
        assert_eq!(verdict(2, &[3, 0, 100, 0, 1]), "modbus_unit");
        assert_eq!(verdict(0, &[3, 0, 100, 0, 1]), "modbus_unit");
        assert_eq!(verdict(1, &[3, 0, 100, 0, 0]), "modbus_malformed");
        assert_eq!(verdict(1, &[1, 0, 0, 0xff, 0xff]), "modbus_malformed");
        assert_eq!(verdict(1, &[3, 0, 100, 0, 1, 0]), "modbus_malformed");
        assert_eq!(verdict(1, &[3]), "modbus_malformed");
    }

    #[test]
    fn no_other_function_passes() {
        for f in (0..=255u8).filter(|f| !(1..=4).contains(f)) {
            // 23 writes and reads at once, 22 changes bits, 8 can restart a
            // device, 43 carries other protocols: none is a mere read.
            assert_eq!(
                verdict(1, &[f, 0, 100, 0, 1]),
                "modbus_not_a_read",
                "function {f}"
            );
        }
        let answer = frame(1, &[6, 0, 100, 0, 1]).exception(ILLEGAL_FUNCTION);
        assert_eq!(&answer[..], [0, 5, 0, 0, 0, 3, 1, 0x86, 1]);
    }

    #[test]
    fn an_answer_has_to_fit_its_request() {
        let o = judge(&rule(), &frame(1, &[3, 0, 100, 0, 2])).unwrap();
        assert!(answers(&o, &frame(1, &[3, 4, 1, 2, 3, 4])));
        assert!(answers(&o, &frame(1, &[0x83, 2])));
        assert!(!answers(&o, &frame(1, &[3, 2, 1, 2])));
        assert!(!answers(&o, &frame(1, &[3, 4, 1, 2, 3])));
        assert!(!answers(&o, &frame(7, &[3, 4, 1, 2, 3, 4])));
        assert!(!answers(&o, &frame(1, &[4, 4, 1, 2, 3, 4])));
        assert_eq!(answer_bytes(1, 9), 2);
    }

    #[test]
    fn what_is_not_modbus_is_not_followed() {
        for bad in [
            [0, 1, 0, 1, 0, 6],   // another protocol
            [0, 1, 0, 0, 0, 1],   // no function
            [0, 1, 0, 0, 0, 255], // longer than allowed
            [0, 1, 0, 0, 0xff, 0xff],
        ] {
            assert!(next(&mut BytesMut::from(&bad[..])).is_err(), "{bad:?}");
        }
        assert!(next(&mut BytesMut::from(&[0, 1, 0, 0, 0][..]))
            .unwrap()
            .is_none());
    }

    #[test]
    fn the_rate_is_the_services() {
        let p = Pace::default();
        let (a, b, c) = (p.take("plc", 10), p.take("plc", 10), p.take("other", 10));
        assert!(b - a >= Duration::from_millis(100));
        assert!(c < b);
    }
}
