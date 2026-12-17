//! Network interfaces and their addresses.
//!
//! Names come from `/sys/class/net`, IPv6 addresses from `/proc/net/if_inet6`
//! and, on the live host only, everything `getifaddrs(3)` reports (the kernel
//! exposes no simple procfs table of IPv4 addresses).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::path::Path;

use super::{at, read_capped, Interface};
use crate::sys;

const MAX_TABLE_BYTES: u64 = 4 << 20;
const MAX_INTERFACES: usize = 4096;
/// `IFNAMSIZ` minus the terminating NUL.
const MAX_NAME_BYTES: usize = 15;

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control())
}

/// Parses one `/proc/net/if_inet6` line:
/// `<32 hex address> <ifindex> <prefix len> <scope> <flags> <name>` (all
/// numbers hexadecimal, the address in network byte order).
pub(crate) fn parse_if_inet6_line(line: &str) -> Option<(String, Ipv6Addr, u8)> {
    let mut f = line.split_ascii_whitespace();
    let addr = f.next()?;
    let _index = f.next()?;
    let prefix = f.next()?;
    let _scope = f.next()?;
    let _flags = f.next()?;
    let name = f.next()?;
    if f.next().is_some() || addr.len() != 32 || !addr.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if prefix.is_empty() || prefix.len() > 2 || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let prefix = u8::from_str_radix(prefix, 16).ok()?;
    if prefix > 128 || !valid_name(name) {
        return None;
    }
    let bits = u128::from_str_radix(addr, 16).ok()?;
    Some((name.to_owned(), Ipv6Addr::from(bits), prefix))
}

/// Sort key that puts IPv4 before IPv6 and orders numerically.
type AddrKey = (bool, u128, u8);

fn key(addr: IpAddr, prefix: u8) -> AddrKey {
    match addr {
        IpAddr::V4(v4) => (false, u128::from(u32::from(v4)), prefix),
        IpAddr::V6(v6) => (true, u128::from(v6), prefix),
    }
}

fn render(k: &AddrKey) -> String {
    if k.0 {
        format!("{}/{}", Ipv6Addr::from(k.1), k.2)
    } else {
        format!("{}/{}", std::net::Ipv4Addr::from(k.1 as u32), k.2)
    }
}

pub(crate) fn collect(root: &Path, live: bool) -> Vec<Interface> {
    let mut map: BTreeMap<String, BTreeSet<AddrKey>> = BTreeMap::new();

    if let Some(entries) = at(root, "/sys/class/net").and_then(|p| std::fs::read_dir(p).ok()) {
        for entry in entries.filter_map(Result::ok).take(MAX_INTERFACES) {
            // Entries are links to device directories; plain files such as
            // `bonding_masters` are not interfaces.
            if !entry.path().is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str().filter(|n| valid_name(n)) {
                map.entry(name.to_owned()).or_default();
            }
        }
    }

    if let Some(text) =
        at(root, "/proc/net/if_inet6").and_then(|p| read_capped(&p, MAX_TABLE_BYTES))
    {
        for (name, addr, prefix) in text.lines().filter_map(parse_if_inet6_line) {
            map.entry(name)
                .or_default()
                .insert(key(IpAddr::V6(addr), prefix));
        }
    }

    if live {
        for a in sys::interface_addresses() {
            if valid_name(&a.name) {
                map.entry(a.name).or_default().insert(key(a.addr, a.prefix));
            }
        }
    }

    map.into_iter()
        .take(MAX_INTERFACES)
        .map(|(name, addrs)| Interface {
            name,
            addresses: addrs.iter().map(render).collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_if_inet6_lines() {
        assert_eq!(
            parse_if_inet6_line("00000000000000000000000000000001 01 80 10 80       lo"),
            Some(("lo".to_owned(), "::1".parse().unwrap(), 128))
        );
        assert_eq!(
            parse_if_inet6_line("fe80000000000000020004fffe04000c 02 40 20 80     eth0"),
            Some((
                "eth0".to_owned(),
                "fe80::200:4ff:fe04:c".parse().unwrap(),
                64
            ))
        );
    }

    #[test]
    fn skips_malformed_if_inet6_lines() {
        for bad in [
            "",
            "fe80000000000000020004fffe04000c",
            "fe80000000000000020004fffe04000c 02 40 20 80",
            "fe80000000000000020004fffe04000 02 40 20 80 eth0",
            "ge80000000000000020004fffe04000c 02 40 20 80 eth0",
            "fe80000000000000020004fffe04000c 02 81 20 80 eth0",
            "fe80000000000000020004fffe04000c 02 +4 20 80 eth0",
            "fe80000000000000020004fffe04000c 02 40 20 80 eth0 extra",
            "fe80000000000000020004fffe04000c 02 40 20 80 a-very-long-interface-name",
            "fe80000000000000020004fffe04000c 02 40 20 80 ../x",
        ] {
            assert_eq!(parse_if_inet6_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn addresses_sort_ipv4_first_then_numerically() {
        let mut set = BTreeSet::new();
        set.insert(key("fe80::1".parse().unwrap(), 64));
        set.insert(key("10.0.4.12".parse().unwrap(), 24));
        set.insert(key("2001:db8::2".parse().unwrap(), 64));
        set.insert(key("10.0.4.2".parse().unwrap(), 24));
        let got: Vec<String> = set.iter().map(render).collect();
        assert_eq!(
            got,
            [
                "10.0.4.2/24",
                "10.0.4.12/24",
                "2001:db8::2/64",
                "fe80::1/64"
            ]
        );
    }

    #[test]
    fn fixture_roots_never_use_live_addresses() {
        // A root without any of the files yields nothing at all.
        assert!(collect(Path::new("/nonexistent-stit-root"), false).is_empty());
    }
}
