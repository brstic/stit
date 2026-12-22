//! What the processes of a host do between two inventories.
//!
//! The inventory is a look at one moment: a connection that lasted a second,
//! a datagram, a program that ran and ended are not in it. `stit-watcher`
//! keeps four counters in the kernel (see [`prog`]) that miss none of them and
//! gives the numbers to the agent, which puts them into the next inventory.
//!
//! Loading such programs takes `CAP_BPF`, `CAP_PERFMON` and `CAP_NET_ADMIN`.
//! As with the network helper, the process that holds them is not the one that
//! talks to the control plane: on its socket there is nothing to ask for but
//! the numbers, and only one account gets them.
//!
//! It observes. What is not allowed is stopped by the sandbox and the network
//! layer; a name or destination here that should not be there says that one of
//! them does not hold, or was never put in place.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use stit_core::bundle::Workload;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::inventory::{at, classify, clean, Connection, Inventory, Program, Scope};

#[cfg(target_os = "linux")]
mod kernel;
pub mod prog;

#[cfg(target_os = "linux")]
pub use kernel::Monitor;

/// Entries reported at once, of each kind.
const MAX_ENTRIES: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

const TCP: u32 = 6;
const UDP: u32 = 17;
const MPTCP: u32 = 262;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub socket: PathBuf,
    /// The account the agent runs as; nobody else is answered.
    #[serde(rename = "allowUid")]
    pub allow_uid: u32,
    /// Root of the cgroup v2 tree.
    #[serde(default = "default_cgroup")]
    pub cgroup: PathBuf,
    /// How many different destinations, and programs, are counted between two
    /// questions of the agent.
    #[serde(default = "default_room")]
    pub room: u32,
}

fn default_cgroup() -> PathBuf {
    "/sys/fs/cgroup".into()
}
fn default_room() -> u32 {
    16_384
}

/// What was counted since the last question.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seen {
    pub connections: Vec<Connection>,
    pub programs: Vec<Program>,
    /// Calls that were not counted because there was no room.
    pub lost: u64,
}

fn number(n: u64) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

impl Seen {
    /// Reads one destination as the kernel program wrote it.
    pub fn destination(&mut self, key: &[u8; prog::DESTINATION_KEY], count: u64) {
        let word = |at: usize| u32::from_ne_bytes([key[at], key[at + 1], key[at + 2], key[at + 3]]);
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&key[12..28]);
        let address = IpAddr::V6(Ipv6Addr::from(raw)).to_canonical();
        let port = u16::from_be_bytes([key[8], key[9]]);
        let proto = match (word(4) % prog::CONNECT, word(4) >= prog::CONNECT) {
            (TCP | MPTCP, _) => None,
            (UDP, false) => Some("udp".to_owned()),
            (UDP, true) => Some("udp-connect".to_owned()),
            _ => return,
        };
        if port == 0 || matches!(classify(address), Scope::Loopback | Scope::Any) {
            return;
        }
        self.connections.push(Connection {
            address: address.to_string(),
            port,
            uid: word(0),
            count: number(count),
            proto,
        });
    }

    pub fn program(&mut self, key: &[u8; prog::PROGRAM_KEY], count: u64) {
        let name = key[4..].split(|b| *b == 0).next().unwrap_or_default();
        let name = comm(name);
        self.programs.push(Program {
            name,
            uid: u32::from_ne_bytes([key[0], key[1], key[2], key[3]]),
            count: number(count),
        });
    }

    /// Adds what was seen to an inventory. A TCP connection that is still
    /// open is in both; it is reported once.
    pub fn join(self, inv: &mut Inventory) {
        let mut all: BTreeMap<_, u32> = BTreeMap::new();
        for c in std::mem::take(&mut inv.connections)
            .into_iter()
            .chain(self.connections)
        {
            let n = all.entry((c.uid, c.proto, c.address, c.port)).or_default();
            *n = c.count.max(*n);
        }
        inv.connections = all
            .into_iter()
            .take(MAX_ENTRIES)
            .map(|((uid, proto, address, port), count)| Connection {
                address,
                port,
                uid,
                count,
                proto,
            })
            .collect();
        inv.programs = self.programs;
        inv.programs.sort();
        inv.programs.dedup();
        inv.programs.truncate(MAX_ENTRIES);
    }
}

/// The connections the agent's own probes tried under the accounts of the
/// workloads. They are not the workloads' doing. Whoever probes or asks the
/// watcher holds the lock meanwhile, so a probe is never counted in one
/// inventory and known in the next.
#[derive(Debug, Default)]
pub struct Probed(HashMap<(u32, IpAddr, u16), u32>);

impl Probed {
    /// Remembers that the probes of `w` ran up to `times` times.
    pub fn add(&mut self, w: &Workload, times: u32) {
        let Some(uid) = uid(w) else { return };
        for p in w.probes.iter().filter_map(|p| p.as_array()).flatten() {
            let text = |k| p.get(k).and_then(|v| v.as_str());
            let address = text("address").and_then(|a| a.parse::<SocketAddr>().ok());
            if let (Some("connect_tcp"), Some(a)) = (text("kind"), address) {
                let n = self
                    .0
                    .entry((uid, a.ip().to_canonical(), a.port()))
                    .or_default();
                *n = n.saturating_add(times);
            }
        }
    }

    /// Takes the probes since the last call out of what was seen. A probe the
    /// sandbox stopped was not seen at all, hence "at most".
    pub fn remove_from(&mut self, seen: &mut Seen) {
        let probes = std::mem::take(&mut self.0);
        seen.connections.retain_mut(|c| {
            let ours = c
                .address
                .parse()
                .ok()
                .filter(|_| c.proto.is_none())
                .and_then(|a| probes.get(&(c.uid, a, c.port)));
            c.count = c.count.saturating_sub(ours.copied().unwrap_or(0));
            c.count > 0
        });
    }
}

fn uid(w: &Workload) -> Option<u32> {
    let uid = w.sandbox.as_ref()?.get("user")?.get("uid")?.as_i64()?;
    u32::try_from(uid).ok()
}

/// Names of the programs each account may start, for the accounts whose
/// policy says so (`sandbox.execute`).
#[derive(Debug, Default)]
pub struct Listed(HashMap<u32, Names>);

#[derive(Debug, Default)]
struct Names {
    names: HashSet<String>,
    /// A directory was too large to read: nothing can be said.
    open: bool,
}

impl Names {
    fn add(&mut self, p: &Path) {
        if let Some(n) = p.file_name() {
            self.names.insert(comm(n.as_encoded_bytes()));
        }
    }

    /// Everything below a listed directory may be started.
    fn walk(&mut self, dir: &Path, depth: usize) {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if self.names.len() >= MAX_NAMES || depth == MAX_DEPTH {
                self.open = true;
                return;
            }
            self.add(&e.path());
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                self.walk(&e.path(), depth + 1);
            }
        }
    }
}

const MAX_NAMES: usize = 50_000;
const MAX_DEPTH: usize = 16;

/// A name as the kernel program reports it.
fn comm(name: &[u8]) -> String {
    let end = name.len().min(prog::COMM - 1);
    clean(&String::from_utf8_lossy(&name[..end]), prog::COMM)
}

impl Listed {
    /// `root` is the file system in which the paths are looked up. One that
    /// is not there (the workload runs from an image) counts by its name.
    pub fn new<'a>(workloads: impl Iterator<Item = &'a Workload>, root: &Path) -> Self {
        let mut all: HashMap<u32, Names> = HashMap::new();
        for w in workloads {
            let Some(uid) = uid(w) else { continue };
            let paths = w
                .sandbox
                .iter()
                .filter_map(|s| s.get("fs")?.get("execute")?.as_array());
            for p in paths.flatten().filter_map(|p| p.as_str()) {
                let names = all.entry(uid).or_default();
                names.add(Path::new(p));
                let Some(here) = at(root, p) else { continue };
                // `php` is often a link to `php8.3`, and either may be typed.
                if let Ok(real) = here.canonicalize() {
                    names.add(&real);
                    if real.is_dir() {
                        names.walk(&real, 0);
                    }
                }
            }
        }
        Self(all)
    }

    /// Leaves only the programs that are not on their account's list.
    pub fn remove_from(&self, seen: &mut Seen) {
        seen.programs.retain(|p| {
            self.0
                .get(&p.uid)
                .is_some_and(|l| !l.open && !l.names.contains(&p.name))
        });
    }
}

/// Answers the agent, one question after the other, for ever.
pub async fn serve(l: UnixListener, allow_uid: u32, mut take: impl FnMut() -> Seen) {
    loop {
        let Ok((mut s, _)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if s.peer_cred().map(|c| c.uid()).ok() != Some(allow_uid) {
            continue;
        }
        let raw = serde_json::to_vec(&take()).unwrap_or_default();
        let _ = tokio::time::timeout(TIMEOUT, s.write_all(&raw)).await;
    }
}

/// The agent's side.
pub async fn ask(socket: &Path) -> io::Result<Seen> {
    let call = async {
        let mut s = UnixStream::connect(socket).await?;
        let mut raw = Vec::new();
        (&mut s).take(16 << 20).read_to_end(&mut raw).await?;
        serde_json::from_slice(&raw).map_err(io::Error::from)
    };
    tokio::time::timeout(TIMEOUT, call)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer in time"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(uid: u32, proto: u32, port: u16, addr: [u8; 16]) -> [u8; prog::DESTINATION_KEY] {
        let mut k = [0u8; prog::DESTINATION_KEY];
        k[..4].copy_from_slice(&uid.to_ne_bytes());
        k[4..8].copy_from_slice(&proto.to_ne_bytes());
        k[8..10].copy_from_slice(&port.to_be_bytes());
        k[12..].copy_from_slice(&addr);
        k
    }

    #[test]
    fn keys_are_read_as_they_were_written() {
        let v4 = |a, b, c, d| [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, a, b, c, d];
        let mut s = Seen::default();
        s.destination(&key(2001, 6 | prog::CONNECT, 5432, v4(10, 0, 4, 12)), 3);
        s.destination(&key(2001, 17, 53, v4(10, 0, 0, 2)), u64::MAX);
        s.destination(&key(2001, 6 | prog::CONNECT, 80, v4(127, 0, 0, 1)), 1); // loopback
        s.destination(&key(2001, 1, 9, v4(10, 0, 0, 2)), 1); // no port to speak of
        let mut p = [0u8; prog::PROGRAM_KEY];
        p[..4].copy_from_slice(&2001u32.to_ne_bytes());
        p[4..11].copy_from_slice(b"php\x1bfpm");
        s.program(&p, 2);
        let want = |address: &str, port, count, proto: Option<&str>| Connection {
            address: address.into(),
            port,
            uid: 2001,
            count,
            proto: proto.map(Into::into),
        };
        assert_eq!(
            s.connections,
            [
                want("10.0.4.12", 5432, 3, None),
                want("10.0.0.2", 53, u32::MAX, Some("udp"))
            ]
        );
        assert_eq!(s.programs[0].name, "phpfpm");
    }

    fn strict(v: serde_json::Value) -> stit_core::strictjson::Value {
        stit_core::strictjson::parse(v.to_string().as_bytes()).unwrap()
    }

    fn workload(probes: serde_json::Value, execute: serde_json::Value) -> Workload {
        Workload {
            name: "shop-web".into(),
            site: String::new(),
            image_digest: String::new(),
            profile: String::new(),
            sandbox: Some(strict(
                serde_json::json!({"user": {"uid": 2001}, "fs": {"execute": execute}}),
            )),
            probes: Some(strict(probes)),
            nftables: None,
        }
    }

    #[test]
    fn the_agents_own_probes_are_not_the_workloads_doing() {
        let probe = serde_json::json!({"id": "p", "kind": "connect_tcp", "address": "10.0.4.12:5432", "expect": "denied"});
        let w = workload(serde_json::json!([probe]), serde_json::json!([]));
        let mut probed = Probed::default();
        probed.add(&w, 1);
        probed.add(&w, 1);
        let seen = |count| Seen {
            connections: vec![Connection {
                address: "10.0.4.12".into(),
                port: 5432,
                uid: 2001,
                count,
                proto: None,
            }],
            ..Seen::default()
        };
        let mut s = seen(3);
        probed.remove_from(&mut s);
        assert_eq!(s, seen(1), "two of the three were probes");
        // They excuse nothing later, also when they were never seen.
        probed.add(&w, 1);
        probed.remove_from(&mut Seen::default());
        let mut s = seen(1);
        probed.remove_from(&mut s);
        assert_eq!(s, seen(1));
    }

    #[test]
    fn a_listed_program_is_known_by_every_name_of_its_file() {
        let root = std::env::temp_dir().join(format!("stit-listed-{}", std::process::id()));
        std::fs::create_dir_all(root.join("usr/lib/tools/deep")).unwrap();
        std::fs::write(root.join("usr/php8.3"), "").unwrap();
        std::fs::write(root.join("usr/lib/tools/deep/convert-many-pictures"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("php8.3", root.join("usr/php")).unwrap();
        let w = workload(
            serde_json::json!([]),
            serde_json::json!(["/usr/php", "/usr/lib/tools", "/not/here/node"]),
        );
        let listed = Listed::new([&w].into_iter(), &root);
        let mut s = Seen::default();
        for (uid, name) in [
            (2001, "php"),
            (2001, "php8.3"),
            (2001, "convert-many-pi"),
            (2001, "node"),
            (2001, "sh"),
            (0, "sh"),
        ] {
            s.programs.push(Program {
                name: name.into(),
                uid,
                count: 1,
            });
        }
        listed.remove_from(&mut s);
        let left: Vec<_> = s
            .programs
            .iter()
            .map(|p| (p.uid, p.name.as_str()))
            .collect();
        assert_eq!(left, [(2001, "sh")]);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
