//! Events (contracts §8). Every instance numbers its events with a gap free,
//! monotonically increasing `seq` starting at 1 and persists the counter, so
//! the control plane can tell a lost event from a quiet period.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};

use crate::fsutil;

pub const FLOW_OPEN: &str = "flow.open";
pub const FLOW_DENY: &str = "flow.deny";
pub const FLOW_CLOSE: &str = "flow.close";
pub const BUNDLE_ACK: &str = "bundle.ack";
pub const LEASE_LOST: &str = "lease.lost";
pub const SANDBOX_INACTIVE: &str = "sandbox.inactive";
/// An event whose action did not happen because its number could not be
/// made durable; `detail.intended` names what it was going to say.
pub const EVENT_VOID: &str = "event.void";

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
///
/// Persisting is a group commit: callers that arrive while the counter is
/// being written wait, and the next write covers all of them with one
/// fsync. A number is returned only after a write that covers it has
/// completed, so the guarantee is the same as writing once per number; the
/// cost under concurrency is one fsync per batch instead of one per event
/// (an fsync on macOS is a full device flush, several milliseconds).
#[derive(Debug)]
pub struct Sequencer {
    dir: PathBuf,
    state: Mutex<SeqState>,
    written: Condvar,
}

#[derive(Debug)]
struct SeqState {
    /// Highest number reserved by a caller (persisted or not).
    issued: u64,
    /// Highest number known to be on disk.
    persisted: u64,
    /// A writer is between deciding a target and recording the outcome.
    writing: bool,
    /// Incremented when a write fails; waiters of that round give up.
    failures: u64,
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
            state: Mutex::new(SeqState {
                issued: last,
                persisted: last,
                writing: false,
                failures: 0,
            }),
            written: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, SeqState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The last number handed out (0 before the first event).
    pub fn last(&self) -> u64 {
        self.lock().persisted
    }

    /// Persists and returns the next number. If the counter cannot be
    /// written no number is consumed.
    pub fn next(&self) -> io::Result<u64> {
        let mine = self.reserve()?;
        if let Err(e) = self.persist_through(mine) {
            let mut st = self.lock();
            if st.issued == mine {
                st.issued = mine - 1;
            }
            return Err(e);
        }
        Ok(mine)
    }

    /// Reserves the next number without writing it. The caller must not let
    /// the number leave the instance before [`Sequencer::persist_through`]
    /// has succeeded for it. Reserving is cheap, so it can happen under a
    /// lock that keeps numbering and queue order together.
    pub fn reserve(&self) -> io::Result<u64> {
        let mut st = self.lock();
        let mine = st
            .issued
            .checked_add(1)
            .ok_or_else(|| io::Error::other("event counter overflow"))?;
        st.issued = mine;
        Ok(mine)
    }

    /// The highest number reserved so far.
    pub fn issued(&self) -> u64 {
        self.lock().issued
    }

    /// The highest number known to be on disk.
    pub fn persisted(&self) -> u64 {
        self.lock().persisted
    }

    /// Returns once the counter on disk covers `n`. Concurrent callers share
    /// one write. A failed write consumes nothing that was not already on
    /// disk; the reserved numbers stay reserved and the next write covers
    /// them.
    pub fn persist_through(&self, n: u64) -> io::Result<()> {
        let mut st = self.lock();
        let round = st.failures;
        loop {
            if st.persisted >= n {
                return Ok(());
            }
            if st.failures != round {
                return Err(io::Error::other("event counter could not be written"));
            }
            if st.writing {
                st = self.written.wait(st).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            st.writing = true;
            let target = st.issued.max(n);
            drop(st);
            let res = fsutil::atomic_write(&self.dir, SEQ_NAME, target.to_string().as_bytes());
            st = self.lock();
            st.writing = false;
            match res {
                Ok(()) => st.persisted = st.persisted.max(target),
                Err(e) => {
                    st.failures += 1;
                    self.written.notify_all();
                    return Err(e);
                }
            }
            self.written.notify_all();
        }
    }

    /// Moves the counter forward to `n` if it is behind (never backwards).
    /// Used when the control plane has already seen higher numbers from this
    /// instance than its state directory remembers.
    pub fn advance_to(&self, n: u64) -> io::Result<()> {
        let mut st = self.lock();
        while st.writing {
            st = self.written.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if n > st.issued {
            fsutil::atomic_write(&self.dir, SEQ_NAME, n.to_string().as_bytes())?;
            st.issued = n;
            st.persisted = n;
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

    #[test]
    fn concurrent_callers_get_every_number_once() {
        let dir = tmp();
        let s = std::sync::Arc::new(Sequencer::open(&dir).unwrap());
        let mut handles = Vec::new();
        for _ in 0..16 {
            let s = s.clone();
            handles.push(std::thread::spawn(move || {
                (0..50).map(|_| s.next().unwrap()).collect::<Vec<_>>()
            }));
        }
        let mut all: Vec<u64> = handles
            .into_iter()
            .flat_map(|h| h.join().unwrap())
            .collect();
        all.sort_unstable();
        assert_eq!(all, (1..=800).collect::<Vec<_>>());
        // What is on disk covers every number handed out.
        let on_disk: u64 = std::fs::read_to_string(dir.join(SEQ_NAME))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(on_disk, 800);
        assert_eq!(Sequencer::open(&dir).unwrap().next().unwrap(), 801);
    }
}
