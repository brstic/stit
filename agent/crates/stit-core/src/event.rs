//! Events (contracts §8). Every instance numbers its events with a gap free,
//! monotonically increasing `seq` starting at 1 and persists the counter, so
//! the control plane can tell a lost event from a quiet period.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::fsutil;

pub const FLOW_OPEN: &str = "flow.open";
pub const FLOW_DENY: &str = "flow.deny";
pub const FLOW_CLOSE: &str = "flow.close";
pub const BUNDLE_ACK: &str = "bundle.ack";
pub const LEASE_LOST: &str = "lease.lost";
pub const SANDBOX_INACTIVE: &str = "sandbox.inactive";

/// File name of the persisted counter inside the state directory.
pub const SEQ_NAME: &str = "events.seq";

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// One event. Events never contain payload bytes, tokens or credentials:
/// `grant` is the grant id (`jti`), never the token.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub seq: u64,
    pub id: String,
    pub time: i64,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tenant: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub service: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub grant: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub flow: String,
    #[serde(rename = "bytesIn", default, skip_serializing_if = "is_zero")]
    pub bytes_in: u64,
    #[serde(rename = "bytesOut", default, skip_serializing_if = "is_zero")]
    pub bytes_out: u64,
    /// Free form additions. The one member instances set themselves is
    /// `eventsLostBefore`: how many routine events were dropped (without
    /// consuming a `seq`) because the local queue was full.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub detail: BTreeMap<String, serde_json::Value>,
}

/// Key of [`Event::detail`] that carries the number of dropped events.
pub const DETAIL_EVENTS_LOST: &str = "eventsLostBefore";

/// Hands out gap free sequence numbers and persists the counter before a
/// number is used, so a number is never issued twice — not even across a
/// crash.
#[derive(Debug)]
pub struct Sequencer {
    dir: PathBuf,
    last: Mutex<u64>,
}

impl Sequencer {
    /// Opens (or creates) the counter in `dir`. A counter file that exists
    /// but cannot be parsed is an error: silently restarting at 1 would
    /// re-use numbers the control plane has already seen.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let last = match std::fs::read_to_string(dir.join(SEQ_NAME)) {
            Ok(s) => s.trim().parse::<u64>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "event counter is corrupt")
            })?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => return Err(e),
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            last: Mutex::new(last),
        })
    }

    /// The last number handed out (0 before the first event).
    pub fn last(&self) -> u64 {
        *self.last.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Persists and returns the next number. If the counter cannot be
    /// written no number is consumed.
    pub fn next(&self) -> io::Result<u64> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let next = last
            .checked_add(1)
            .ok_or_else(|| io::Error::other("event counter overflow"))?;
        fsutil::atomic_write(&self.dir, SEQ_NAME, next.to_string().as_bytes())?;
        *last = next;
        Ok(next)
    }

    /// Moves the counter forward to `n` if it is behind (never backwards).
    /// Used when the control plane has already seen higher numbers from this
    /// instance than its state directory remembers.
    pub fn advance_to(&self, n: u64) -> io::Result<()> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if n > *last {
            fsutil::atomic_write(&self.dir, SEQ_NAME, n.to_string().as_bytes())?;
            *last = n;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("stit-core-seq-{}", crate::id::new_id().unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn gap_free_and_persistent() {
        let dir = tmp();
        let s = Sequencer::open(&dir).unwrap();
        assert_eq!(s.last(), 0);
        assert_eq!(
            (1..=5).map(|_| s.next().unwrap()).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5]
        );
        drop(s);
        // A restart continues where the previous process stopped.
        let s = Sequencer::open(&dir).unwrap();
        assert_eq!(s.last(), 5);
        assert_eq!(s.next().unwrap(), 6);
        assert_eq!(std::fs::read_to_string(dir.join(SEQ_NAME)).unwrap(), "6");
        s.advance_to(3).unwrap();
        assert_eq!(s.last(), 6, "never backwards");
        s.advance_to(40).unwrap();
        assert_eq!(s.next().unwrap(), 41);
        assert_eq!(Sequencer::open(&dir).unwrap().last(), 41);
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary files left"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn concurrent_use_stays_gap_free() {
        let dir = tmp();
        let s = std::sync::Arc::new(Sequencer::open(&dir).unwrap());
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || (0..25).map(|_| s.next().unwrap()).collect::<Vec<_>>())
            })
            .collect();
        let mut all: Vec<u64> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        all.sort_unstable();
        assert_eq!(all, (1..=100).collect::<Vec<_>>());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn corrupt_counter_is_an_error_and_failed_writes_consume_nothing() {
        let dir = tmp();
        std::fs::write(dir.join(SEQ_NAME), "seven").unwrap();
        assert_eq!(
            Sequencer::open(&dir).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        std::fs::write(dir.join(SEQ_NAME), "7\n").unwrap();
        let s = Sequencer::open(&dir).unwrap();
        assert_eq!(s.next().unwrap(), 8);
        // Make the directory unusable: the number is not consumed.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::write(&dir, b"now a file").unwrap();
        assert!(s.next().is_err());
        assert_eq!(s.last(), 8);
        std::fs::remove_file(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(s.next().unwrap(), 9);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn serialisation_omits_empty_members() {
        let e = Event {
            seq: 17,
            id: "ab".into(),
            time: 5,
            kind: FLOW_OPEN.into(),
            tenant: "t".into(),
            flow: "f1".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"seq":17,"id":"ab","time":5,"type":"flow.open","tenant":"t","flow":"f1"}"#
        );
        let e = Event {
            seq: 1,
            kind: FLOW_CLOSE.into(),
            bytes_in: 3,
            bytes_out: 4,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"seq":1,"id":"","time":0,"type":"flow.close","bytesIn":3,"bytesOut":4}"#
        );
    }
}
