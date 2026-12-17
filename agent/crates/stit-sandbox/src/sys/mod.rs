//! The only place in this crate that contains `unsafe`: thin, documented
//! wrappers around the handful of system calls std does not expose.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(unix)]
pub mod unix;
