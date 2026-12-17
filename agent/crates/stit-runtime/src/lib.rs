//! Shared runtime of the STIT connector and host agent.
//!
//! * [`config`] — the configuration members both binaries share
//! * [`tls`] — TLS 1.3 client configuration that pins the organisation CA and
//!   the peer's SPIFFE identity (URI SAN)
//! * [`node`] — the instance state: active bundle, revocation list, lease,
//!   acknowledgements and the gap free event queue
//! * [`control`] / [`sync`] — the `/agent/v1/sync` long poll loop
//! * [`log`] — structured JSON logs on stderr
#![forbid(unsafe_code)]

pub mod backoff;
pub mod config;
pub mod control;
pub mod log;
pub mod node;
pub mod shutdown;
pub mod sync;
pub mod tls;

#[cfg(any(test, feature = "testkit"))]
pub mod testkit;
