//! Maps socket inodes to the process that holds them by reading
//! `/proc/<pid>/fd`. Without privileges only the agent's own user's processes
//! are visible; everything else is simply left unresolved.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use super::read_line;

/// Upper bound on the processes inspected.
const MAX_PIDS: usize = 65_536;
/// Upper bound on the descriptors inspected per process.
const MAX_FDS_PER_PID: usize = 65_536;
/// Upper bound on the descriptors inspected in one collection.
const MAX_TOTAL_FDS: usize = 2_000_000;

/// Process owning a socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub pid: u32,
    pub process: Option<String>,
}

/// Parses the target of a `/proc/<pid>/fd/<n>` link: `socket:[12345]`.
pub(crate) fn parse_socket_link(target: &str) -> Option<u64> {
    let inode = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    if inode.is_empty() || !inode.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inode.parse().ok()
}

/// Finds, for every wanted inode, the lowest pid holding it (the master
/// process when workers inherited the socket).
pub(crate) fn socket_owners(root: &Path, wanted: &BTreeSet<u64>) -> BTreeMap<u64, Owner> {
    let mut found = BTreeMap::new();
    if wanted.is_empty() {
        return found;
    }
    let proc_dir = root.join("proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return found;
    };
    let mut pids: Vec<u32> = entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name();
            let name = name.to_str()?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            name.parse().ok()
        })
        .take(MAX_PIDS)
        .collect();
    pids.sort_unstable();

    let mut budget = MAX_TOTAL_FDS;
    for pid in pids {
        if found.len() == wanted.len() || budget == 0 {
            break;
        }
        let pid_dir = proc_dir.join(pid.to_string());
        let Ok(fds) = fs::read_dir(pid_dir.join("fd")) else {
            continue;
        };
        let mut process: Option<Option<String>> = None;
        for entry in fds.take(MAX_FDS_PER_PID) {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let Ok(entry) = entry else { continue };
            let Ok(target) = fs::read_link(entry.path()) else {
                continue;
            };
            let Some(inode) = target.to_str().and_then(parse_socket_link) else {
                continue;
            };
            if !wanted.contains(&inode) || found.contains_key(&inode) {
                continue;
            }
            let name = process
                .get_or_insert_with(|| {
                    read_line(&pid_dir.join("comm"), 64).filter(|s| !s.is_empty())
                })
                .clone();
            found.insert(inode, Owner { pid, process: name });
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_socket_links() {
        assert_eq!(parse_socket_link("socket:[20755]"), Some(20755));
        assert_eq!(parse_socket_link("socket:[0]"), Some(0));
        for bad in [
            "",
            "socket:[]",
            "socket:[12",
            "socket:12]",
            "pipe:[12]",
            "socket:[-1]",
            "socket:[+1]",
            "socket:[1 ]",
            "/dev/null",
            "anon_inode:[eventpoll]",
            "socket:[99999999999999999999999]",
        ] {
            assert_eq!(parse_socket_link(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn missing_proc_yields_no_owners() {
        let wanted: BTreeSet<u64> = [1, 2].into_iter().collect();
        assert!(socket_owners(Path::new("/nonexistent-stit-root"), &wanted).is_empty());
        assert!(socket_owners(Path::new("/"), &BTreeSet::new()).is_empty());
    }
}
