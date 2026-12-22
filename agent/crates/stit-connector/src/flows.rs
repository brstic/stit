//! Registry of live flows.
//!
//! A flow is admitted against a per-session limit and stays registered until
//! its task ends. Whenever the revocation list, the bundle or the lease
//! changes — and periodically for conditions that depend on time — every
//! live flow is re-evaluated and told to close with a reason if it is no
//! longer authorised.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::watch;

use stit_core::bundle::ModbusRule;
use stit_core::revocation;
use stit_runtime::node::Node;

/// What the registry needs to know to re-evaluate a flow.
#[derive(Debug, Clone)]
pub struct FlowMeta {
    pub service: String,
    /// The destination the flow was connected to (from the bundle).
    pub destination: String,
    /// Reached with datagrams rather than a TCP connection.
    pub datagrams: bool,
    /// What may be read, for a service with protocol `modbus`.
    pub modbus: Option<ModbusRule>,
    /// The service was critical at admission or the grant says so.
    pub critical: bool,
    pub subject: revocation::Subject,
    pub grant_expires: i64,
    /// The access rule the grant was issued under.
    pub policy: String,
}

struct Entry {
    meta: FlowMeta,
    cancel: watch::Sender<Option<&'static str>>,
}

#[derive(Default)]
struct Inner {
    next: u64,
    live: HashMap<u64, Entry>,
    per_session: HashMap<String, u32>,
    reserved: usize,
}

#[derive(Default)]
pub struct Flows {
    inner: Mutex<Inner>,
}

/// A place in the per-session budget. Dropping it releases the place and
/// removes the flow from the registry.
pub struct Slot {
    flows: Arc<Flows>,
    session_key: String,
    id: Option<u64>,
}

impl Flows {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Takes a place for `session_key` if fewer than `max` are in use.
    pub fn reserve(self: &Arc<Self>, session_key: &str, max: u32) -> Option<Slot> {
        let mut inner = self.lock();
        let used = inner.per_session.get(session_key).copied().unwrap_or(0);
        if used >= max {
            return None;
        }
        inner.per_session.insert(session_key.to_owned(), used + 1);
        inner.reserved += 1;
        Some(Slot {
            flows: self.clone(),
            session_key: session_key.to_owned(),
            id: None,
        })
    }

    /// Registers an admitted flow for re-evaluation. The receiver yields the
    /// reason once the flow must close.
    pub fn activate(
        &self,
        slot: &mut Slot,
        meta: FlowMeta,
    ) -> watch::Receiver<Option<&'static str>> {
        let (tx, rx) = watch::channel(None);
        let mut inner = self.lock();
        inner.next += 1;
        let id = inner.next;
        inner.live.insert(id, Entry { meta, cancel: tx });
        slot.id = Some(id);
        rx
    }

    /// Places in use (admitted flows plus those still connecting).
    pub fn len(&self) -> usize {
        self.lock().reserved
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Re-evaluates every live flow against the current state of `node`.
    /// Returns how many were told to close.
    pub fn evaluate(&self, node: &Node) -> usize {
        self.evaluate_where(node, None)
    }

    /// Re-evaluates the flow that `slot` holds, and only it. A new flow
    /// calls this after it was registered: the world may have moved while
    /// the destination was being dialled. Checking every live flow here
    /// would make each admission cost as much as all flows together.
    pub fn evaluate_slot(&self, node: &Node, slot: &Slot) -> usize {
        match slot.id {
            Some(id) => self.evaluate_where(node, Some(id)),
            None => 0,
        }
    }

    fn evaluate_where(&self, node: &Node, only: Option<u64>) -> usize {
        // Snapshot the node state first; the registry lock is never held
        // while the node is asked.
        let policy = node.policy();
        let critical = node.critical_ok();
        let now = node.now();
        let site = node.config().site.as_str();
        let revocations = node.revocations();
        let inner = self.lock();
        let verdict = |m: &FlowMeta| -> Option<&'static str> {
            match &policy {
                Err(r) => Some(*r),
                Ok(bundle) => match bundle.content.service(&m.service, site) {
                    None => Some("service_unknown"),
                    Some(s)
                        if s.destination != m.destination
                            || (s.protocol == crate::datagram::PROTOCOL) != m.datagrams
                            || s.modbus != m.modbus =>
                    {
                        Some("service_changed")
                    }
                    Some(s) if !s.admits(&m.policy) => Some("policy_withdrawn"),
                    Some(s) => {
                        if now >= m.grant_expires {
                            Some("grant_expired")
                        } else if revocations.revoked(&m.subject) {
                            Some("grant_revoked")
                        } else if m.critical || s.critical {
                            critical.err()
                        } else {
                            None
                        }
                    }
                },
            }
        };
        let mut closed = 0;
        let mut judge = |entry: &Entry| {
            if entry.cancel.borrow().is_some() {
                return;
            }
            if let Some(reason) = verdict(&entry.meta) {
                let _ = entry.cancel.send(Some(reason));
                closed += 1;
            }
        };
        match only {
            Some(id) => {
                if let Some(entry) = inner.live.get(&id) {
                    judge(entry);
                }
            }
            None => inner.live.values().for_each(&mut judge),
        }
        closed
    }

    /// Tells every live flow to close.
    pub fn close_all(&self, reason: &'static str) {
        for entry in self.lock().live.values() {
            if entry.cancel.borrow().is_none() {
                let _ = entry.cancel.send(Some(reason));
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut inner = self.flows.lock();
        if let Some(id) = self.id {
            inner.live.remove(&id);
        }
        inner.reserved = inner.reserved.saturating_sub(1);
        if let Some(used) = inner.per_session.get_mut(&self.session_key) {
            *used = used.saturating_sub(1);
            if *used == 0 {
                inner.per_session.remove(&self.session_key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_session_budget() {
        let flows = Flows::new();
        let a1 = flows.reserve("s1", 2).unwrap();
        let _a2 = flows.reserve("s1", 2).unwrap();
        assert!(flows.reserve("s1", 2).is_none());
        // Another session has its own budget.
        let _b1 = flows.reserve("s2", 1).unwrap();
        assert!(flows.reserve("s2", 1).is_none());
        assert_eq!(flows.len(), 3);
        drop(a1);
        assert_eq!(flows.len(), 2);
        let _a3 = flows.reserve("s1", 2).unwrap();
        assert!(flows.reserve("s1", 2).is_none());
        // A limit of zero admits nothing and leaves no residue.
        assert!(flows.reserve("s3", 0).is_none());
        assert!(!flows.lock().per_session.contains_key("s3"));
    }

    #[test]
    fn slots_release_everything() {
        let flows = Flows::new();
        let mut slot = flows.reserve("s1", 1).unwrap();
        let rx = flows.activate(
            &mut slot,
            FlowMeta {
                service: "db".into(),
                destination: "x:1".into(),
                datagrams: false,
                modbus: None,
                critical: false,
                subject: Default::default(),
                grant_expires: 0,
                policy: "ops".into(),
            },
        );
        assert_eq!(flows.lock().live.len(), 1);
        flows.close_all("shutdown");
        assert_eq!(*rx.borrow(), Some("shutdown"));
        // A second reason does not overwrite the first.
        flows.close_all("other");
        assert_eq!(*rx.borrow(), Some("shutdown"));
        drop(slot);
        assert!(flows.is_empty());
        assert!(flows.lock().live.is_empty() && flows.lock().per_session.is_empty());
    }
}
