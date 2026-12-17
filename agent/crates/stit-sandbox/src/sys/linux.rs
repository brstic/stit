//! Linux-only system calls: capability detection and the enforcement
//! primitives that are not covered by the `landlock` crate.
#![allow(unsafe_code)]

use std::io;

use libc::{c_uint, c_ulong};

use crate::bpf::{Insn, RET_ERRNO};

const LANDLOCK_CREATE_RULESET_VERSION: c_uint = 1;
const ZERO: c_ulong = 0;

/// Landlock ABI version of the running kernel; 0 when Landlock is not built
/// in or not enabled.
pub fn landlock_abi() -> u32 {
    // SAFETY: with a NULL attribute pointer, size 0 and the VERSION flag the
    // kernel reads no user memory and only returns a number (or an error).
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0 as libc::size_t,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(v).unwrap_or(0)
}

/// True when `PR_SET_NO_NEW_PRIVS` exists (Linux ≥ 3.5).
pub fn no_new_privs_supported() -> bool {
    // SAFETY: PR_GET_NO_NEW_PRIVS takes no pointers.
    let rc = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, ZERO, ZERO, ZERO, ZERO) };
    rc == 0 || rc == 1
}

/// Sets `no_new_privs` and verifies that it took effect.
pub fn set_no_new_privs() -> io::Result<()> {
    let one: c_ulong = 1;
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, one, ZERO, ZERO, ZERO) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, ZERO, ZERO, ZERO, ZERO) } != 1 {
        return Err(io::Error::other("no_new_privs did not stick"));
    }
    Ok(())
}

/// True when seccomp filter mode with `SECCOMP_RET_ERRNO` is available.
pub fn seccomp_supported() -> bool {
    let action: u32 = RET_ERRNO;
    // SAFETY: SECCOMP_GET_ACTION_AVAIL reads one u32 through the pointer,
    // which refers to a live local.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL as c_ulong,
            ZERO,
            &action as *const u32,
        )
    };
    if rc == 0 {
        return true;
    }
    // Kernels before 4.14 lack the query; fall back to "seccomp exists".
    // SAFETY: PR_GET_SECCOMP takes no pointers.
    let mode = unsafe { libc::prctl(libc::PR_GET_SECCOMP, ZERO, ZERO, ZERO, ZERO) };
    mode >= 0
}

/// Installs a classic BPF seccomp filter on the calling thread. Requires
/// `no_new_privs` (or CAP_SYS_ADMIN).
pub fn install_seccomp(prog: &[Insn]) -> io::Result<()> {
    let mut filter: Vec<libc::sock_filter> = prog
        .iter()
        .map(|i| libc::sock_filter {
            code: i.code,
            jt: i.jt,
            jf: i.jf,
            k: i.k,
        })
        .collect();
    let len = libc::c_ushort::try_from(filter.len())
        .map_err(|_| io::Error::other("seccomp program too long"))?;
    let fprog = libc::sock_fprog {
        len,
        filter: filter.as_mut_ptr(),
    };
    // SAFETY: `fprog` points at `filter`, a live Vec of exactly `len`
    // initialised sock_filter entries; the kernel copies the program during
    // the call and keeps no reference to our memory.
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER as c_ulong,
            &fprog as *const libc::sock_fprog,
            ZERO,
            ZERO,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The resource limits a profile can set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource {
    AddressSpace,
    Processes,
    OpenFiles,
    FileSize,
}

// glibc and musl type the resource argument differently; passing the libc
// constants straight through keeps both happy.
macro_rules! rlimit_call {
    ($func:ident, $res:expr, $ptr:expr) => {
        match $res {
            Resource::AddressSpace => libc::$func(libc::RLIMIT_AS, $ptr),
            Resource::Processes => libc::$func(libc::RLIMIT_NPROC, $ptr),
            Resource::OpenFiles => libc::$func(libc::RLIMIT_NOFILE, $ptr),
            Resource::FileSize => libc::$func(libc::RLIMIT_FSIZE, $ptr),
        }
    };
}

/// Sets both the soft and the hard limit to `value`, or to the current hard
/// limit if that is already lower (a limit is never raised). Returns the
/// value in force.
#[allow(clippy::useless_conversion)] // rlim_t is u64 on the targets we build for, but not by contract
pub fn lower_rlimit(res: Resource, value: u64) -> io::Result<u64> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `cur` is a valid, writable rlimit.
    if unsafe { rlimit_call!(getrlimit, res, &mut cur) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut target = libc::rlim_t::try_from(value).unwrap_or(libc::RLIM_INFINITY);
    if cur.rlim_max != libc::RLIM_INFINITY && cur.rlim_max < target {
        target = cur.rlim_max;
    }
    let new = libc::rlimit {
        rlim_cur: target,
        rlim_max: target,
    };
    // SAFETY: `new` is a valid rlimit that lives across the call.
    if unsafe { rlimit_call!(setrlimit, res, &new) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut check = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `check` is a valid, writable rlimit.
    if unsafe { rlimit_call!(getrlimit, res, &mut check) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if check.rlim_max != target || check.rlim_cur != target {
        return Err(io::Error::other("resource limit did not stick"));
    }
    Ok(u64::from(target))
}

/// Drops to `uid`/`gid` for good: supplementary groups are cleared and the
/// real, effective and saved ids are all replaced, then the result is
/// verified (including that root cannot be regained).
pub fn switch_user(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: setgroups with a zero count reads nothing through the pointer.
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain integer arguments.
    if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: plain integer arguments.
    if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let (mut r, mut e, mut s): (libc::uid_t, libc::uid_t, libc::uid_t) = (0, 0, 0);
    // SAFETY: three valid out pointers to locals.
    if unsafe { libc::getresuid(&mut r, &mut e, &mut s) } != 0 || (r, e, s) != (uid, uid, uid) {
        return Err(io::Error::other("uid switch did not stick"));
    }
    let (mut r, mut e, mut s): (libc::gid_t, libc::gid_t, libc::gid_t) = (0, 0, 0);
    // SAFETY: three valid out pointers to locals.
    if unsafe { libc::getresgid(&mut r, &mut e, &mut s) } != 0 || (r, e, s) != (gid, gid, gid) {
        return Err(io::Error::other("gid switch did not stick"));
    }
    // SAFETY: plain integer argument; expected to fail.
    if uid != 0 && unsafe { libc::setuid(0) } == 0 {
        return Err(io::Error::other(
            "root could be regained after the uid switch",
        ));
    }
    Ok(())
}
