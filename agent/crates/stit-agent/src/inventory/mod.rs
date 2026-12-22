//! Read-only host inventory (contracts §9).
//!
//! Every parser takes a *root* directory. In production that is `/`; tests
//! point it at a fixture tree so the same code runs on any operating system.
//! Discovery only reads `/proc`, `/sys`, `/etc/os-release` and `/dev`; it
//! never opens a socket, never connects anywhere and never writes.
//!
//! Malformed or unreadable input is skipped, not fatal: an inventory with a
//! missing entry is more useful than no inventory, and nothing here is a
//! security decision.

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

mod caps;
mod host;
mod ifaces;
mod net;
mod procfs;
mod unixsock;

pub use net::{classify, Family, Proto, Scope};

/// The complete §9 document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Inventory {
    pub collected_at: i64,
    pub host: Host,
    pub capabilities: Capabilities,
    pub listeners: Vec<Listener>,
    pub unix_sockets: Vec<UnixSocket>,
    pub interfaces: Vec<Interface>,
    pub connections: Vec<Connection>,
    /// Programs that workloads started since the last inventory and that are
    /// not on their list; only with `stit-watcher`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<Program>,
}

/// Identity of the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Host {
    pub hostname: String,
    /// Kernel release exactly as the kernel reports it (`osrelease`).
    pub kernel: String,
    /// `NAME VERSION_ID` from os-release, e.g. `Ubuntu 24.04`.
    pub os: String,
}

/// Isolation mechanisms the kernel and host offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capabilities {
    pub cgroup_v2: bool,
    pub seccomp: bool,
    /// Landlock ABI version, 0 when unavailable.
    pub landlock_abi: u32,
    /// Unprivileged user namespaces are usable.
    pub user_namespaces: bool,
    pub systemd: bool,
    pub bpf_lsm: bool,
    pub nftables: bool,
    pub kvm: bool,
}

/// A listening TCP socket or a bound, unconnected UDP socket.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Listener {
    pub proto: Proto,
    pub family: Family,
    pub address: String,
    pub port: u16,
    pub scope: Scope,
    /// Owning process; absent when `/proc/<pid>/fd` could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    /// Owner of the socket as recorded by the kernel.
    pub uid: u32,
}

/// A UNIX domain socket bound to a path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct UnixSocket {
    pub path: String,
    /// Permission bits as four octal digits; absent when the path could not
    /// be inspected (other mount namespace, already removed, no permission).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

/// A network interface and its addresses in CIDR notation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Interface {
    pub name: String,
    pub addresses: Vec<String>,
}

/// Outbound connections to one destination by one account: those open at the
/// moment, or with `stit-watcher` all since the last inventory.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Connection {
    pub address: String,
    pub port: u16,
    pub uid: u32,
    pub count: u32,
    /// `udp` for datagrams sent; `udp-connect` for a UDP socket given an
    /// address, with or without a datagram after it; absent for TCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proto: Option<String>,
}

/// A program started by one account.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Program {
    /// Name of the file, cut to fifteen bytes.
    pub name: String,
    pub uid: u32,
    pub count: u32,
}

/// Collects the inventory of the host whose file system is mounted at `root`.
///
/// System calls that describe the *running* machine (`getifaddrs`, the
/// Landlock ABI query, `gethostname`, `uname`) are only used when `root` is
/// `/`; with any other root the result depends on the files alone.
pub fn collect(root: &Path, now_unix: i64) -> Inventory {
    let live = is_live_root(root);
    Inventory {
        collected_at: now_unix,
        host: host::collect(root, live),
        capabilities: caps::collect(root, live),
        listeners: net::collect_listeners(root),
        unix_sockets: unixsock::collect(root),
        interfaces: ifaces::collect(root, live),
        connections: net::collect_connections(root),
        programs: Vec::new(),
    }
}

/// Host name of the running machine (file based, then `gethostname`).
pub fn hostname() -> String {
    host::hostname(Path::new("/"), true)
}

fn is_live_root(root: &Path) -> bool {
    root == Path::new("/")
}

/// Maps an absolute path of the inspected host into the root directory.
/// Returns `None` for paths that are not absolute or contain `..`, so a
/// hostile path read from `/proc` cannot make a fixture run wander outside
/// its root.
pub(crate) fn at(root: &Path, absolute: &str) -> Option<PathBuf> {
    let p = Path::new(absolute);
    let mut out = root.to_path_buf();
    let mut saw_root = false;
    for c in p.components() {
        match c {
            Component::RootDir => saw_root = true,
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    if saw_root {
        Some(out)
    } else {
        None
    }
}

/// Reads at most `max` bytes of a text file. When the limit cuts the file
/// short, the trailing partial line is dropped so a parser never sees half a
/// record.
pub(crate) fn read_capped(path: &Path, max: u64) -> Option<String> {
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(max).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 >= max {
        match buf.iter().rposition(|b| *b == b'\n') {
            Some(i) => buf.truncate(i + 1),
            None => buf.clear(),
        }
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// First line of a small file, trimmed, with control characters removed.
pub(crate) fn read_line(path: &Path, max_chars: usize) -> Option<String> {
    let text = read_capped(path, 4096)?;
    let line = text.lines().next().unwrap_or("").trim();
    Some(clean(line, max_chars))
}

/// Strips control characters and bounds the length of a string taken from
/// the host before it is reported.
pub(crate) fn clean(s: &str, max_chars: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn at_maps_absolute_paths_into_the_root() {
        let root = Path::new("/fixtures/x");
        assert_eq!(
            at(root, "/proc/net/tcp"),
            Some(PathBuf::from("/fixtures/x/proc/net/tcp"))
        );
        assert_eq!(
            at(Path::new("/"), "/dev/kvm"),
            Some(PathBuf::from("/dev/kvm"))
        );
        assert_eq!(
            at(root, "/run/./a.sock"),
            Some(PathBuf::from("/fixtures/x/run/a.sock"))
        );
    }

    #[test]
    fn at_refuses_relative_and_parent_paths() {
        let root = Path::new("/fixtures/x");
        assert_eq!(at(root, "run/a.sock"), None);
        assert_eq!(at(root, "/run/../../etc/shadow"), None);
        assert_eq!(at(root, ""), None);
    }

    #[test]
    fn clean_removes_control_characters_and_bounds_length() {
        assert_eq!(clean("ab\u{0}c\n\u{1b}[31m", 64), "abc[31m");
        assert_eq!(clean("abcdef", 3), "abc");
    }

    #[test]
    fn json_field_names_match_the_contract() {
        let inv = Inventory {
            collected_at: 7,
            host: Host {
                hostname: "h".into(),
                kernel: "6.8.0".into(),
                os: "Ubuntu 24.04".into(),
            },
            capabilities: Capabilities {
                cgroup_v2: true,
                seccomp: true,
                landlock_abi: 4,
                user_namespaces: false,
                systemd: true,
                bpf_lsm: false,
                nftables: true,
                kvm: false,
            },
            listeners: vec![Listener {
                proto: Proto::Tcp,
                family: Family::Ipv4,
                address: "0.0.0.0".into(),
                port: 5432,
                scope: Scope::Any,
                pid: Some(123),
                process: Some("postgres".into()),
                uid: 70,
            }],
            unix_sockets: vec![UnixSocket {
                path: "/run/php/app.sock".into(),
                mode: Some("0660".into()),
                uid: Some(33),
                gid: Some(33),
            }],
            interfaces: vec![Interface {
                name: "eth0".into(),
                addresses: vec!["10.0.4.12/24".into(), "fe80::1/64".into()],
            }],
            connections: vec![Connection {
                address: "10.0.5.10".into(),
                port: 8443,
                uid: 2001,
                count: 3,
                proto: None,
            }],
            programs: vec![],
        };
        let got = serde_json::to_value(&inv).unwrap();
        let want = serde_json::json!({
            "collectedAt": 7,
            "host": {"hostname": "h", "kernel": "6.8.0", "os": "Ubuntu 24.04"},
            "capabilities": {"cgroupV2": true, "seccomp": true, "landlockAbi": 4, "userNamespaces": false,
                             "systemd": true, "bpfLsm": false, "nftables": true, "kvm": false},
            "listeners": [{"proto": "tcp", "family": "ipv4", "address": "0.0.0.0", "port": 5432, "scope": "any",
                           "pid": 123, "process": "postgres", "uid": 70}],
            "unixSockets": [{"path": "/run/php/app.sock", "mode": "0660", "uid": 33, "gid": 33}],
            "interfaces": [{"name": "eth0", "addresses": ["10.0.4.12/24", "fe80::1/64"]}],
            "connections": [{"address": "10.0.5.10", "port": 8443, "uid": 2001, "count": 3}]
        });
        assert_eq!(got, want);
    }

    #[test]
    fn unresolved_owner_and_unstatable_socket_omit_fields() {
        let l = Listener {
            proto: Proto::Udp,
            family: Family::Ipv6,
            address: "fe80::1".into(),
            port: 546,
            scope: Scope::LinkLocal,
            pid: None,
            process: None,
            uid: 0,
        };
        assert_eq!(
            serde_json::to_value(&l).unwrap(),
            serde_json::json!({"proto": "udp", "family": "ipv6", "address": "fe80::1", "port": 546, "scope": "link-local", "uid": 0})
        );
        let s = UnixSocket {
            path: "/run/x.sock".into(),
            mode: None,
            uid: None,
            gid: None,
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            serde_json::json!({"path": "/run/x.sock"})
        );
    }
}
