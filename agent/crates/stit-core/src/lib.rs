//! STIT wire contracts for the Rust agents.
//!
//! Everything in this crate is written against `docs/contracts.md` and pinned
//! by the golden vectors in `testdata/vectors/`. The crate is deliberately
//! synchronous and free of I/O except for the two places where the contract
//! demands durable state: atomic bundle activation and the event sequence
//! counter.
#![forbid(unsafe_code)]

pub mod bundle;
pub mod canon;
pub mod clock;
pub mod dsse;
pub mod event;
pub mod fsutil;
pub mod grant;
pub mod id;
pub mod jose;
pub mod lease;
pub mod revocation;
pub mod strictjson;

/// Version reported to the control plane and compared against a bundle's
/// `minAgentVersion`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
