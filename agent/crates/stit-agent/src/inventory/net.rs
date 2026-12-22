//! Listening sockets and outbound connections from `/proc/net/{tcp,tcp6,udp,udp6}`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::Serialize;

use super::{at, procfs, read_capped, Connection, Listener};

/// Upper bound on the bytes read from one `/proc/net` table.
const MAX_TABLE_BYTES: u64 = 32 << 20;
/// Upper bound on the listeners reported.
const MAX_LISTENERS: usize = 16_384;

/// Upper bound on the distinct destinations reported.
const MAX_CONNECTIONS: usize = 4096;

/// `TCP_ESTABLISHED`.
const TCP_ESTABLISHED: u8 = 0x01;
/// `TCP_SYN_SENT`: a connection that is being attempted, perhaps in vain.
const TCP_SYN_SENT: u8 = 0x02;
/// `TCP_LISTEN` in the kernel's socket state enumeration.
const TCP_LISTEN: u8 = 0x0A;
/// `TCP_CLOSE`: what an unconnected (bound) UDP socket reports.
const UDP_UNCONNECTED: u8 = 0x07;

/// Transport protocol of a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

/// Socket family (the table the socket was found in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Ipv4,
    Ipv6,
}

/// How far a bound address reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// Wildcard address: reachable on every interface.
    Any,
    Loopback,
    LinkLocal,
    /// RFC 1918, RFC 6598 (carrier grade NAT) and IPv6 unique local.
    Private,
    Public,
}

/// Classifies a bound address. IPv4-mapped IPv6 addresses are classified by
/// the embedded IPv4 address.
pub fn classify(addr: IpAddr) -> Scope {
    match addr {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_v4(v4);
            }
            let seg = v6.segments();
            if v6.is_unspecified() {
                Scope::Any
            } else if v6.is_loopback() || seg[0] == 0xff01 {
                Scope::Loopback
            } else if (seg[0] & 0xffc0) == 0xfe80 || seg[0] == 0xff02 {
                Scope::LinkLocal
            } else if (seg[0] & 0xfe00) == 0xfc00 {
                Scope::Private
            } else {
                Scope::Public
            }
        }
    }
}

fn classify_v4(v4: Ipv4Addr) -> Scope {
    let o = v4.octets();
    if v4.is_unspecified() {
        Scope::Any
    } else if o[0] == 127 {
        Scope::Loopback
    } else if (o[0] == 169 && o[1] == 254)
        || (o[0] == 224 && o[1] == 0 && o[2] == 0)
        || v4.is_broadcast()
    {
        Scope::LinkLocal
    } else if o[0] == 10
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
    {
        Scope::Private
    } else {
        Scope::Public
    }
}

/// One parsed line of a `/proc/net/{tcp,udp}{,6}` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SocketRow {
    pub addr: IpAddr,
    pub port: u16,
    pub remote: (IpAddr, u16),
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Decodes `ADDR:PORT` as printed by the kernel. The address is a sequence of
/// 32-bit words, each printed with `%08X` from the in-memory (network order)
/// representation, so on little-endian machines the bytes of every word
/// appear reversed. STIT supports little-endian hosts only (x86-64, arm64).
fn parse_endpoint(s: &str, v6: bool) -> Option<(IpAddr, u16)> {
    let (addr, port) = s.rsplit_once(':')?;
    if !is_hex(addr) || !is_hex(port) || port.len() > 4 {
        return None;
    }
    let port = u16::from_str_radix(port, 16).ok()?;
    let ip = if v6 {
        if addr.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for word_index in 0..4 {
            let hex = addr.get(word_index * 8..word_index * 8 + 8)?;
            let word = u32::from_str_radix(hex, 16).ok()?;
            bytes[word_index * 4..word_index * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        IpAddr::V6(Ipv6Addr::from(bytes))
    } else {
        if addr.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(addr, 16).ok()?;
        IpAddr::V4(Ipv4Addr::from(word.to_le_bytes()))
    };
    Some((ip, port))
}

/// Parses one table line; the header and anything malformed yield `None`.
///
/// Columns: `sl local rem st tx:rx tr:tm->when retrnsmt uid timeout inode …`.
pub(crate) fn parse_row(line: &str, v6: bool) -> Option<SocketRow> {
    let mut f = line.split_ascii_whitespace();
    let slot = f.next()?;
    let slot = slot.strip_suffix(':')?;
    if slot.is_empty() || !slot.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (addr, port) = parse_endpoint(f.next()?, v6)?;
    let remote = parse_endpoint(f.next()?, v6)?;
    let state = f.next()?;
    if !is_hex(state) || state.len() > 2 {
        return None;
    }
    let state = u8::from_str_radix(state, 16).ok()?;
    let _queues = f.next()?;
    let _timer = f.next()?;
    let _retransmits = f.next()?;
    let uid = f.next()?;
    let _timeout = f.next()?;
    let inode = f.next()?;
    if !uid.bytes().all(|b| b.is_ascii_digit()) || !inode.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(SocketRow {
        addr,
        port,
        remote,
        state,
        uid: uid.parse().ok()?,
        inode: inode.parse().ok()?,
    })
}

/// Rows of one table that count as listeners for `proto`.
pub(crate) fn listening_rows(table: &str, proto: Proto, v6: bool) -> Vec<SocketRow> {
    table
        .lines()
        .filter_map(|l| parse_row(l, v6))
        .filter(|r| match proto {
            Proto::Tcp => r.state == TCP_LISTEN,
            Proto::Udp => r.state == UDP_UNCONNECTED && r.port != 0,
        })
        .collect()
}

/// Destinations of outbound connections with the account that opened them. A
/// connection whose local port has a listener came in from outside.
pub(crate) fn outbound(rows: &[SocketRow]) -> Vec<Connection> {
    let served: BTreeSet<u16> = rows
        .iter()
        .filter(|r| r.state == TCP_LISTEN)
        .map(|r| r.port)
        .collect();
    let mut found: BTreeMap<(IpAddr, u16, u32), u32> = BTreeMap::new();
    for r in rows {
        if !matches!(r.state, TCP_ESTABLISHED | TCP_SYN_SENT) || served.contains(&r.port) {
            continue;
        }
        let address = r.remote.0.to_canonical();
        if matches!(classify(address), Scope::Loopback | Scope::Any) {
            continue;
        }
        let key = (address, r.remote.1, r.uid);
        if found.len() >= MAX_CONNECTIONS && !found.contains_key(&key) {
            continue;
        }
        *found.entry(key).or_default() += 1;
    }
    found
        .into_iter()
        .map(|((address, port, uid), count)| Connection {
            address: address.to_string(),
            port,
            uid,
            count,
            proto: None,
        })
        .collect()
}

pub(crate) fn collect_connections(root: &Path) -> Vec<Connection> {
    let mut rows = Vec::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        let text = at(root, file).and_then(|p| read_capped(&p, MAX_TABLE_BYTES));
        rows.extend(
            text.iter()
                .flat_map(|t| t.lines())
                .filter_map(|l| parse_row(l, v6)),
        );
    }
    outbound(&rows)
}

pub(crate) fn collect_listeners(root: &Path) -> Vec<Listener> {
    const TABLES: [(&str, Proto, bool); 4] = [
        ("/proc/net/tcp", Proto::Tcp, false),
        ("/proc/net/tcp6", Proto::Tcp, true),
        ("/proc/net/udp", Proto::Udp, false),
        ("/proc/net/udp6", Proto::Udp, true),
    ];
    let mut rows: Vec<(Proto, bool, SocketRow)> = Vec::new();
    for (file, proto, v6) in TABLES {
        let Some(path) = at(root, file) else { continue };
        let Some(text) = read_capped(&path, MAX_TABLE_BYTES) else {
            continue;
        };
        for row in listening_rows(&text, proto, v6) {
            if rows.len() >= MAX_LISTENERS {
                break;
            }
            rows.push((proto, v6, row));
        }
    }

    let wanted: BTreeSet<u64> = rows
        .iter()
        .map(|(_, _, r)| r.inode)
        .filter(|i| *i != 0)
        .collect();
    let owners = procfs::socket_owners(root, &wanted);

    let mut out: Vec<Listener> = rows
        .into_iter()
        .map(|(proto, v6, row)| {
            let owner = owners.get(&row.inode);
            Listener {
                proto,
                family: if v6 { Family::Ipv6 } else { Family::Ipv4 },
                address: row.addr.to_string(),
                port: row.port,
                scope: classify(row.addr),
                pid: owner.map(|o| o.pid),
                process: owner.and_then(|o| o.process.clone()),
                uid: row.uid,
            }
        })
        .collect();
    out.sort_by(|a, b| {
        (a.proto, a.port, a.family, &a.address, a.pid, a.uid)
            .cmp(&(b.proto, b.port, b.family, &b.address, b.pid, b.uid))
    });
    out.dedup();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }
    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn decodes_little_endian_ipv4() {
        assert_eq!(
            parse_endpoint("0100007F:0CEA", false),
            Some((v4("127.0.0.1"), 3306))
        );
        assert_eq!(
            parse_endpoint("0C04000A:1538", false),
            Some((v4("10.0.4.12"), 5432))
        );
        assert_eq!(
            parse_endpoint("00000000:0016", false),
            Some((v4("0.0.0.0"), 22))
        );
        assert_eq!(
            parse_endpoint("3500007F:0035", false),
            Some((v4("127.0.0.53"), 53))
        );
    }

    #[test]
    fn decodes_little_endian_ipv6_words() {
        assert_eq!(
            parse_endpoint("00000000000000000000000000000000:0016", true),
            Some((v6("::"), 22))
        );
        assert_eq!(
            parse_endpoint("00000000000000000000000001000000:1F90", true),
            Some((v6("::1"), 8080))
        );
        assert_eq!(
            parse_endpoint("000080FE00000000FF0400020C0004FE:238C", true),
            Some((v6("fe80::200:4ff:fe04:c"), 9100))
        );
        assert_eq!(
            parse_endpoint("B80D0120000004000000000012000000:01BB", true),
            Some((v6("2001:db8:4::12"), 443))
        );
        assert_eq!(
            parse_endpoint("0000000000000000FFFF00000C04000A:01BB", true),
            Some((v6("::ffff:10.0.4.12"), 443))
        );
    }

    #[test]
    fn rejects_malformed_endpoints() {
        for bad in [
            "",
            ":",
            "0100007F",
            "0100007F:",
            ":0016",
            "0100007:0016",
            "0100007F0:0016",
            "+100007F:0016",
            "0100007G:0016",
            "0100007F:00016",
            "0100007F:-016",
            "0100007F:0x16",
        ] {
            assert_eq!(parse_endpoint(bad, false), None, "{bad:?}");
        }
        assert_eq!(parse_endpoint("0100007F:0016", true), None);
        assert_eq!(
            parse_endpoint("00000000000000000000000000000000:0016", false),
            None
        );
    }

    const TCP_LINE: &str = "   2: 0C04000A:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000    70        0 9120 1 0000000000000000 100 0 0 10 0";

    #[test]
    fn parses_a_tcp_row() {
        assert_eq!(
            parse_row(TCP_LINE, false),
            Some(SocketRow {
                addr: v4("10.0.4.12"),
                port: 5432,
                remote: (v4("0.0.0.0"), 0),
                state: 0x0A,
                uid: 70,
                inode: 9120
            })
        );
    }

    #[test]
    fn outbound_connections_are_counted_per_destination_and_account() {
        let row = |port, remote: (&str, u16), state, uid| SocketRow {
            addr: v4("10.0.3.10"),
            port,
            remote: (remote.0.parse().unwrap(), remote.1),
            state,
            uid,
            inode: 1,
        };
        let got = outbound(&[
            row(9000, ("0.0.0.0", 0), 0x0A, 2001),
            row(9000, ("10.0.3.2", 51000), 0x01, 2001), // came in
            row(40001, ("10.0.5.10", 8443), 0x01, 2001),
            row(40002, ("::ffff:10.0.5.10", 8443), 0x01, 2001),
            row(40003, ("10.0.5.10", 8443), 0x01, 2002),
            row(40004, ("10.0.4.12", 5432), 0x02, 2001), // attempted
            row(40005, ("10.0.4.13", 5432), 0x06, 0),    // over
            row(40006, ("127.0.0.1", 6379), 0x01, 2001),
        ]);
        let got: Vec<_> = got
            .iter()
            .map(|c| (c.address.as_str(), c.port, c.uid, c.count))
            .collect();
        assert_eq!(
            got,
            [
                ("10.0.4.12", 5432, 2001, 1),
                ("10.0.5.10", 8443, 2001, 2),
                ("10.0.5.10", 8443, 2002, 1)
            ]
        );
    }

    #[test]
    fn skips_header_and_garbage_without_panicking() {
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
        assert_eq!(parse_row(header, false), None);
        for bad in [
            "",
            "   ",
            "0:",
            "0: 0100007F:0CEA",
            "x: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1",
            "0: 0100007F:0CEA 00000000:0000 ZZ 00000000:00000000 00:00000000 00000000 0 0 1",
            "0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 -1 0 1",
            "0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 +1",
            "0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0",
            "0: 0100007F:0CEA garbage 0A 00000000:00000000 00:00000000 00000000 0 0 1",
            "0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 99999999999 0 1",
            "\u{0}\u{1}\u{2} é ü 🙂",
        ] {
            assert_eq!(parse_row(bad, false), None, "{bad:?}");
        }
        // An IPv6 line in the IPv4 table (and the reverse) is ignored.
        assert_eq!(parse_row(TCP_LINE, true), None);
    }

    #[test]
    fn only_listening_tcp_and_unconnected_udp_count() {
        let tcp = format!(
            "{TCP_LINE}\n   3: 0C04000A:0016 0A04000A:D2F0 01 00000000:00000000 02:000AB3C4 00000000     0        0 11850 4 0000000000000000 20 4 30 10 -1\ngarbage\n"
        );
        let rows = listening_rows(&tcp, Proto::Tcp, false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].port, 5432);

        let udp = "  530: 3500007F:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000   991        0 5629 2 0000000000000000 0\n  600: 0C04000A:C350 0104000A:0035 01 00000000:00000000 00:00000000 00000000   991        0 6200 2 0000000000000000 0\n  601: 00000000:0000 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 6300 2 0000000000000000 0\n";
        let rows = listening_rows(udp, Proto::Udp, false);
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].addr, rows[0].port), (v4("127.0.0.53"), 53));
    }

    #[test]
    fn classifies_ipv4_scopes() {
        for (addr, want) in [
            ("0.0.0.0", Scope::Any),
            ("127.0.0.1", Scope::Loopback),
            ("127.0.0.53", Scope::Loopback),
            ("169.254.169.254", Scope::LinkLocal),
            ("224.0.0.251", Scope::LinkLocal),
            ("255.255.255.255", Scope::LinkLocal),
            ("10.0.4.12", Scope::Private),
            ("172.16.0.1", Scope::Private),
            ("172.31.255.255", Scope::Private),
            ("192.168.1.1", Scope::Private),
            ("100.64.0.1", Scope::Private),
            ("100.127.255.255", Scope::Private),
            ("172.15.0.1", Scope::Public),
            ("172.32.0.1", Scope::Public),
            ("100.128.0.1", Scope::Public),
            ("192.169.0.1", Scope::Public),
            ("203.0.113.10", Scope::Public),
            ("8.8.8.8", Scope::Public),
        ] {
            assert_eq!(classify(v4(addr)), want, "{addr}");
        }
    }

    #[test]
    fn classifies_ipv6_scopes() {
        for (addr, want) in [
            ("::", Scope::Any),
            ("::1", Scope::Loopback),
            ("fe80::1", Scope::LinkLocal),
            ("febf::1", Scope::LinkLocal),
            ("ff02::fb", Scope::LinkLocal),
            ("fc00::1", Scope::Private),
            ("fd12:3456::1", Scope::Private),
            ("fec0::1", Scope::Public),
            ("2001:db8::1", Scope::Public),
            ("::ffff:0.0.0.0", Scope::Any),
            ("::ffff:127.0.0.1", Scope::Loopback),
            ("::ffff:10.0.4.12", Scope::Private),
            ("::ffff:169.254.1.1", Scope::LinkLocal),
            ("::ffff:8.8.8.8", Scope::Public),
        ] {
            assert_eq!(classify(v6(addr)), want, "{addr}");
        }
    }

    #[test]
    fn scope_names_match_the_contract() {
        let names: Vec<String> = [
            Scope::Any,
            Scope::Loopback,
            Scope::LinkLocal,
            Scope::Private,
            Scope::Public,
        ]
        .iter()
        .map(|s| {
            serde_json::to_value(s)
                .unwrap()
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
        assert_eq!(
            names,
            ["any", "loopback", "link-local", "private", "public"]
        );
    }
}
