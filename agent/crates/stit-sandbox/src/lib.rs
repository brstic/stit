//! `stit-sandbox`: applies a STIT sandbox profile (contracts §7.1) to a
//! process and either runs the workload in it or probes the resulting
//! isolation from the inside (§7.2).
//!
//! The crate is a library plus a thin binary so that everything that does not
//! need a Linux kernel — profile parsing, requirement resolution, the seccomp
//! program generator, ELF inspection, verdict classification — is ordinary,
//! portable, unit-tested Rust. `unsafe` is confined to [`sys`].
#![deny(unsafe_code)]

pub mod apply;
pub mod bpf;
pub mod ceilings;
pub mod cli;
pub mod elf;
pub mod errno;
#[cfg(target_os = "linux")]
pub mod jobs;
#[cfg(target_os = "linux")]
pub mod landlock;
pub mod logfile;
pub mod microvm;
pub mod plan;
pub mod probe;
pub mod profile;
pub mod strict;
pub mod sys;
mod syscall_tables;
pub mod syscalls;
#[cfg(target_os = "linux")]
pub mod vm;

#[cfg(test)]
pub(crate) mod testdata;
