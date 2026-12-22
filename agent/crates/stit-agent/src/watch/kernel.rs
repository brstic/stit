//! Loading the programs and reading what they counted (`bpf(2)`).
#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use super::prog::{self, Insn};

const MAP_CREATE: libc::c_int = 0;
const MAP_LOOKUP: libc::c_int = 1;
const MAP_DELETE: libc::c_int = 3;
const MAP_NEXT_KEY: libc::c_int = 4;
const PROG_LOAD: libc::c_int = 5;
const RAW_TRACEPOINT_OPEN: libc::c_int = 17;
const LINK_CREATE: libc::c_int = 28;

const MAP_HASH: u32 = 1;
const MAP_ARRAY: u32 = 2;
const PROG_RAW_TRACEPOINT: u32 = 17;
const PROG_SOCK_ADDR: u32 = 18;

/// The hook, whether it is IPv6 and whether it is `connect` or `sendto`.
const HOOKS: [(u32, bool, bool); 4] = [
    (10, false, true),
    (11, true, true),
    (14, false, false),
    (15, true, false),
];

/// `union bpf_attr`, filled in by offset.
#[repr(C, align(8))]
struct Attr([u8; 128]);

impl Attr {
    fn new() -> Self {
        Self([0; 128])
    }
    fn u32(mut self, at: usize, v: u32) -> Self {
        self.0[at..at + 4].copy_from_slice(&v.to_ne_bytes());
        self
    }
    fn ptr<T>(mut self, at: usize, v: *const T) -> Self {
        self.0[at..at + 8].copy_from_slice(&(v as u64).to_ne_bytes());
        self
    }
    /// # Safety
    /// Every pointer in the attributes is valid for what `cmd` does with it.
    unsafe fn call(&self, cmd: libc::c_int) -> io::Result<libc::c_int> {
        // SAFETY: the attributes are 128 bytes, zero where not set, as the
        // kernel requires; the pointers are the caller's promise.
        let r = unsafe { libc::syscall(libc::SYS_bpf, cmd, self.0.as_ptr(), self.0.len()) };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(r as libc::c_int)
    }
    /// # Safety
    /// As [`Attr::call`]; `cmd` returns a new descriptor.
    unsafe fn open(&self, cmd: libc::c_int) -> io::Result<OwnedFd> {
        // SAFETY: passed on to the caller; the descriptor is new and ours.
        unsafe { Ok(OwnedFd::from_raw_fd(self.call(cmd)?)) }
    }
}

/// A map from `K` bytes to a counter.
#[derive(Debug)]
pub struct Counter<const K: usize> {
    fd: OwnedFd,
    room: u32,
}

impl<const K: usize> Counter<K> {
    fn create(kind: u32, room: u32) -> io::Result<Self> {
        let a = Attr::new()
            .u32(0, kind)
            .u32(4, K as u32)
            .u32(8, 8)
            .u32(12, room);
        // SAFETY: no pointers.
        let fd = unsafe { a.open(MAP_CREATE)? };
        Ok(Self { fd, room })
    }

    fn raw(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    fn get(&self, key: &[u8; K]) -> Option<u64> {
        let mut v = 0u64;
        let a = Attr::new()
            .u32(0, self.raw() as u32)
            .ptr(8, key.as_ptr())
            .ptr(16, &raw mut v);
        // SAFETY: the key has the size of the map's keys, `v` that of its
        // values, and both outlive the call.
        unsafe { a.call(MAP_LOOKUP) }.ok().map(|_| v)
    }

    /// Takes everything counted since the last time. What is counted between
    /// reading a counter and removing it is missing from its number.
    fn drain(&self) -> Vec<([u8; K], u64)> {
        let mut keys: Vec<[u8; K]> = Vec::new();
        let mut next = [0u8; K];
        while keys.len() < self.room as usize {
            let prev = keys.last().map_or(std::ptr::null(), |k| k.as_ptr());
            let a = Attr::new()
                .u32(0, self.raw() as u32)
                .ptr(8, prev)
                .ptr(16, next.as_mut_ptr());
            // SAFETY: both keys have the map's key size; null asks for the
            // first one.
            if unsafe { a.call(MAP_NEXT_KEY) }.is_err() {
                break;
            }
            keys.push(next);
        }
        keys.sort_unstable();
        keys.dedup();
        keys.into_iter()
            .filter_map(|k| {
                let n = self.get(&k)?;
                let a = Attr::new().u32(0, self.raw() as u32).ptr(8, k.as_ptr());
                // SAFETY: as in `get`.
                let _ = unsafe { a.call(MAP_DELETE) };
                Some((k, n))
            })
            .collect()
    }
}

fn load(kind: u32, attach: u32, insns: &[Insn]) -> io::Result<OwnedFd> {
    let attempt = |log: &mut [u8]| {
        let mut a = Attr::new()
            .u32(0, kind)
            .u32(4, insns.len() as u32)
            .ptr(8, insns.as_ptr())
            .ptr(16, c"Proprietary".as_ptr())
            .u32(68, attach);
        if !log.is_empty() {
            a = a.u32(24, 1).u32(28, log.len() as u32).ptr(32, log.as_ptr());
        }
        // SAFETY: the instructions, the licence and the log outlive the call;
        // the kernel writes at most `log.len()` bytes into the log.
        unsafe { a.open(PROG_LOAD) }
    };
    attempt(&mut []).or_else(|e| {
        // Once more, to hear why.
        let mut log = vec![0u8; 64 << 10];
        attempt(&mut log).map_err(|_| {
            let end = log.iter().position(|b| *b == 0).unwrap_or(0);
            let text = String::from_utf8_lossy(&log[..end]);
            let tail: Vec<&str> = text.lines().rev().take(4).collect();
            io::Error::new(e.kind(), format!("{e}: {}", tail.join(" | ")))
        })
    })
}

/// The programs in place. They are taken out when this is dropped, or when
/// the process ends in any other way.
#[derive(Debug)]
pub struct Monitor {
    destinations: Counter<{ prog::DESTINATION_KEY }>,
    programs: Counter<{ prog::PROGRAM_KEY }>,
    lost: Counter<4>,
    told: u64,
    _links: Vec<OwnedFd>,
}

impl Monitor {
    /// `cgroup` is the root of the cgroup v2 tree: what is below it is seen,
    /// containers included.
    pub fn open(cgroup: &Path, room: u32) -> io::Result<Self> {
        let named = |what: &str, e: io::Error| io::Error::new(e.kind(), format!("{what}: {e}"));
        let destinations =
            Counter::create(MAP_HASH, room).map_err(|e| named("map of destinations", e))?;
        let programs = Counter::create(MAP_HASH, room).map_err(|e| named("map of programs", e))?;
        let lost = Counter::<4>::create(MAP_ARRAY, 1).map_err(|e| named("map", e))?;
        let tree = File::open(cgroup).map_err(|e| named(&cgroup.display().to_string(), e))?;
        let mut links = Vec::new();
        for (hook, v6, connect) in HOOKS {
            let p = prog::destination(v6, connect, destinations.raw(), lost.raw());
            let fd = load(PROG_SOCK_ADDR, hook, &p)
                .map_err(|e| named(&format!("program for hook {hook}"), e))?;
            let a = Attr::new()
                .u32(0, fd.as_raw_fd() as u32)
                .u32(4, tree.as_raw_fd() as u32)
                .u32(8, hook);
            // SAFETY: no pointers.
            links.push(
                unsafe { a.open(LINK_CREATE) }.map_err(|e| named(&format!("hook {hook}"), e))?,
            );
        }
        let fd = load(
            PROG_RAW_TRACEPOINT,
            0,
            &prog::program(programs.raw(), lost.raw()),
        )
        .map_err(|e| named("program for execve", e))?;
        let a = Attr::new()
            .ptr(0, c"sched_process_exec".as_ptr())
            .u32(8, fd.as_raw_fd() as u32);
        // SAFETY: the name is a constant with a final zero.
        links.push(unsafe { a.open(RAW_TRACEPOINT_OPEN) }.map_err(|e| named("execve", e))?);
        Ok(Self {
            destinations,
            programs,
            lost,
            told: 0,
            _links: links,
        })
    }

    /// Everything counted since the last call.
    pub fn take(&mut self) -> super::Seen {
        let mut seen = super::Seen::default();
        for (k, n) in self.destinations.drain() {
            seen.destination(&k, n);
        }
        for (k, n) in self.programs.drain() {
            seen.program(&k, n);
        }
        let lost = self.lost.get(&[0; 4]).unwrap_or(self.told);
        seen.lost = lost - self.told.min(lost);
        self.told = lost;
        seen
    }
}
