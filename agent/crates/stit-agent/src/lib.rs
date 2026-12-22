//! STIT host agent library.
//!
//! * [`inventory`] — read-only discovery of what a host exposes (contracts §9).
//! * [`evidence`] — runs `stit-sandbox probe` and wraps its verdict into the
//!   evidence record reported through sync (contracts §7.2).
//! * [`netlayer`] — applies the nftables output chains of the bundle
//!   (the independent network layer, contracts §7.3).
//! * [`nethelper`] — the separate privileged process that does so for an
//!   agent without `CAP_NET_ADMIN`.
//! * [`run`] — the long-running control sync loop (`stit-agent run`).
//! * [`watch`] — connections and programs between two inventories, counted in
//!   the kernel by a separate process.
//!
//! The agent never opens a connection to another host for discovery: every
//! fact comes from `/proc`, `/sys` and a handful of local system calls.
#![deny(unsafe_code)]

pub mod evidence;
pub mod inventory;
pub mod nethelper;
pub mod netlayer;
pub mod run;

mod sys;
pub mod watch;
