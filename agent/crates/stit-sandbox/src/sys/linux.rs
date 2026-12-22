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

// linux/prctl.h; since Linux 6.3.
const PR_SET_MDWE: libc::c_int = 65;
const PR_GET_MDWE: libc::c_int = 66;
const PR_MDWE_REFUSE_EXEC_GAIN: c_ulong = 1;

/// True when the kernel can refuse executable memory (`PR_SET_MDWE`).
pub fn exec_memory_denial_supported() -> bool {
    // SAFETY: PR_GET_MDWE takes no pointers.
    unsafe { libc::prctl(PR_GET_MDWE, ZERO, ZERO, ZERO, ZERO) >= 0 }
}

/// From here on no mapping of this process, its children and the programs
/// they execute can be writable and executable at once, or become executable
/// after it was made. Cannot be taken back.
pub fn deny_exec_memory() -> io::Result<()> {
    // SAFETY: PR_SET_MDWE takes integer arguments only.
    if unsafe { libc::prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, ZERO, ZERO, ZERO) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::prctl(PR_GET_MDWE, ZERO, ZERO, ZERO, ZERO) } & 1 != 1 {
        return Err(io::Error::other(
            "the ban on executable memory did not stick",
        ));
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

/// Makes the kernel kill the command's process when this thread ends, so a
/// machine never outlives the launcher.
pub fn die_with_parent(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    let parent = std::process::id();
    // SAFETY: the closure runs between fork and exec and only makes
    // async-signal-safe system calls with integer arguments.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(
                libc::PR_SET_PDEATHSIG,
                libc::SIGKILL as c_ulong,
                ZERO,
                ZERO,
                ZERO,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            // The parent may have ended before the line above.
            if libc::getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(libc::ESRCH));
            }
            Ok(())
        });
    }
}

/// Makes processes whose parent ended children of this one, so that nothing
/// a job starts gets out of reach.
pub fn adopt_orphans() -> io::Result<()> {
    let one: c_ulong = 1;
    // SAFETY: integer arguments only.
    if unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, one, ZERO, ZERO, ZERO) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Starts the command in a session of its own and, when started as root,
/// with System V and POSIX message queues, semaphores and shared memory of
/// its own: they outlive their process and no file rule covers them.
pub fn on_its_own(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure runs between fork and exec and only makes
    // async-signal-safe system calls with integer arguments.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0
                || (libc::geteuid() == 0 && libc::unshare(libc::CLONE_NEWIPC) != 0)
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

/// Kills every child and collects the ones that ended; true when none is
/// left. The children of a killed one become this process's own (see
/// [`adopt_orphans`]) and are the next call's.
pub fn kill_children() -> io::Result<bool> {
    let own = std::process::id().to_string();
    for entry in std::fs::read_dir("/proc")? {
        let name = entry?.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<libc::pid_t>().ok()) else {
            continue;
        };
        // "pid (name) state ppid ...", and the name may contain anything.
        let Ok(stat) = std::fs::read(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let stat = String::from_utf8_lossy(&stat);
        let parent = stat
            .rsplit_once(')')
            .and_then(|(_, rest)| rest.split_whitespace().nth(1));
        if parent == Some(own.as_str()) {
            // SAFETY: integer arguments. The process is an uncollected
            // child of this one, so its number cannot have been reused.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }
    loop {
        let mut status = 0;
        // SAFETY: `status` is a valid integer for the duration of the call.
        match unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) } {
            0 => return Ok(false),
            pid if pid > 0 => {}
            _ => {
                let e = io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::ECHILD) => return Ok(true),
                    Some(libc::EINTR) => {}
                    _ => return Err(e),
                }
            }
        }
    }
}

/// Mounts one of the guest's own file systems; one that the kernel already
/// mounted is fine.
pub fn mount_guest(kind: &str, at: &str) -> io::Result<()> {
    let kind = std::ffi::CString::new(kind)?;
    let at = std::ffi::CString::new(at)?;
    // SAFETY: valid C strings that live across the call; no mount data.
    let rc = unsafe {
        libc::mount(
            kind.as_ptr(),
            at.as_ptr(),
            kind.as_ptr(),
            libc::MS_NOSUID | libc::MS_NOEXEC,
            std::ptr::null(),
        )
    };
    match io::Error::last_os_error() {
        _ if rc == 0 => Ok(()),
        e if e.raw_os_error() == Some(libc::EBUSY) => Ok(()),
        e => Err(e),
    }
}

/// Connects a vsock stream.
pub fn vsock_connect(cid: u32, port: u32) -> io::Result<std::fs::File> {
    use std::os::fd::{AsRawFd, FromRawFd};
    // SAFETY: integer arguments only.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh descriptor that nothing else owns.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    // SAFETY: sockaddr_vm is plain data for which all zeroes is valid.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_cid = cid;
    addr.svm_port = port;
    // SAFETY: `addr` is a valid sockaddr_vm and the length is its size.
    let rc = unsafe {
        libc::connect(
            file.as_raw_fd(),
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Kills every other process. Only for the init of a guest.
pub fn kill_all() {
    if std::process::id() == 1 {
        // SAFETY: integer arguments; pid 1 itself is not signalled.
        unsafe { libc::kill(-1, libc::SIGKILL) };
    }
}

/// Ends the machine. Only for the init of a guest.
pub fn restart() -> ! {
    if std::process::id() == 1 {
        // SAFETY: integer argument.
        unsafe { libc::reboot(libc::RB_AUTOBOOT) };
    }
    std::process::exit(1)
}

/// Moves this process into a network of its own, in which only a loopback
/// interface exists. Root needs nothing else for it; anybody else gets a user
/// namespace that maps their own account to itself, whose powers end with the
/// next `execve`. Unix sockets with a path still lead out, abstract ones do
/// not.
pub fn own_network() -> io::Result<()> {
    // SAFETY: no arguments, cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    // Made before anything else: own_network_supported runs this after fork.
    enter_network(
        uid == 0,
        format!("{uid} {uid} 1").as_bytes(),
        format!("{gid} {gid} 1").as_bytes(),
    )
}

/// Tries [`own_network`] in a child: whether it works depends on the
/// capabilities of root and on the distribution's rules for user namespaces.
pub fn own_network_supported() -> bool {
    // SAFETY: no arguments, cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let (uids, gids) = (format!("{uid} {uid} 1"), format!("{gid} {gid} 1"));
    // SAFETY: the child only makes system calls and leaves with _exit, so
    // locks held by other threads at the fork do not matter.
    unsafe {
        let pid = libc::fork();
        if pid == 0 {
            let ok = enter_network(uid == 0, uids.as_bytes(), gids.as_bytes()).is_ok();
            libc::_exit(i32::from(!ok));
        }
        if pid < 0 {
            return false;
        }
        let mut status = 0;
        loop {
            match libc::waitpid(pid, &mut status, 0) {
                -1 if *libc::__errno_location() == libc::EINTR => {}
                got => return got == pid && status == 0,
            }
        }
    }
}

/// Allocates nothing, so that it may run between fork and exit.
fn enter_network(root: bool, uids: &[u8], gids: &[u8]) -> io::Result<()> {
    let spaces = if root {
        libc::CLONE_NEWNET
    } else {
        libc::CLONE_NEWNET | libc::CLONE_NEWUSER
    };
    // SAFETY: integer argument.
    if unsafe { libc::unshare(spaces) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !root {
        put(c"/proc/self/setgroups", b"deny")?;
        put(c"/proc/self/uid_map", uids)?;
        put(c"/proc/self/gid_map", gids)?;
    }
    // SAFETY: ifreq is plain data for which all zeroes is valid; the kernel
    // reads and writes it for the duration of the calls. The descriptor is
    // closed on every path.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut lo: libc::ifreq = std::mem::zeroed();
        lo.ifr_name[0] = b'l' as libc::c_char;
        lo.ifr_name[1] = b'o' as libc::c_char;
        lo.ifr_ifru.ifru_flags = libc::IFF_UP as libc::c_short;
        let rc = libc::ioctl(fd, libc::SIOCSIFFLAGS as _, &raw mut lo);
        let e = io::Error::last_os_error();
        libc::close(fd);
        if rc != 0 {
            return Err(e);
        }
    }
    Ok(())
}

fn put(path: &std::ffi::CStr, data: &[u8]) -> io::Result<()> {
    // SAFETY: a valid C string and a buffer of the given length; the
    // descriptor is closed on every path.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = libc::write(fd, data.as_ptr().cast(), data.len());
        let e = io::Error::last_os_error();
        libc::close(fd);
        if n != data.len() as isize {
            return Err(e);
        }
    }
    Ok(())
}

/// systemd has handed this control group over to the service in it.
pub fn delegated(group: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(group.as_os_str().as_bytes()) else {
        return false;
    };
    // The first is readable by everybody (systemd 251), the second by root.
    [c"user.delegate", c"trusted.delegate"].iter().any(|name| {
        let mut v = [0u8; 4];
        // SAFETY: both strings end with a zero byte and `v` has the given size.
        let n = unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), v.as_mut_ptr().cast(), 4) };
        n == 1 && v[0] == b'1'
    })
}

const USRQUOTA: libc::c_int = 0;
const Q_XGETQSTAT: libc::c_int = 0x5805;
const Q_SETQUOTA: libc::c_int = 0x80_0008;
/// `FS_QUOTA_UDQ_ENFD`: limits of accounts are enforced.
const USER_ENFORCED: u16 = 1 << 1;
/// `QIF_BLIMITS`: only the limits of space are valid.
const SPACE_LIMITS: u32 = 1;

/// `quotactl_fd(2)` on the file system that holds `path`.
fn quota(path: &std::path::Path, cmd: libc::c_int, id: u32, arg: &mut [u64; 16]) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::open(path)?;
    let cmd = (cmd << 8) | USRQUOTA;
    // SAFETY: `f` is open; the kernel reads or writes at most the 80 bytes of
    // the structure of either command, and `arg` has 128, aligned for them.
    let r = unsafe {
        libc::syscall(
            libc::SYS_quotactl_fd,
            f.as_raw_fd(),
            cmd,
            id,
            arg.as_mut_ptr(),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn user_quota_enforced(path: &std::path::Path) -> io::Result<bool> {
    let mut stat = [0u64; 16]; // struct fs_quota_stat
    match quota(path, Q_XGETQSTAT, 0, &mut stat) {
        Ok(()) => {}
        // No quotas in this kernel, on this file system or on this mount.
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::ENOSYS | libc::ESRCH | libc::ENOTSUP | libc::ENODEV | libc::ENOTBLK)
            ) =>
        {
            return Ok(false)
        }
        Err(e) => return Err(e),
    }
    let b = stat[0].to_ne_bytes();
    Ok(u16::from_ne_bytes([b[2], b[3]]) & USER_ENFORCED != 0)
}

/// Limits the space of `uid` on the file system of `path`.
pub fn set_user_quota(path: &std::path::Path, uid: u32, bytes: u64) -> io::Result<()> {
    let mut q = [0u64; 16]; // struct if_dqblk
    q[0] = bytes.div_ceil(1024); // dqb_bhardlimit, in KiB
                                 // dqb_valid has four bytes, followed by four of padding.
    let half = SPACE_LIMITS.to_ne_bytes();
    q[8] = u64::from_ne_bytes([half[0], half[1], half[2], half[3], 0, 0, 0, 0]);
    quota(path, Q_SETQUOTA, uid, &mut q)
}

/// Makes `to` the standard output and standard error of this process.
pub fn output_to(to: &impl std::os::fd::AsRawFd) -> io::Result<()> {
    for fd in [1, 2] {
        // SAFETY: plain descriptor numbers; both stay open.
        if unsafe { libc::dup2(to.as_raw_fd(), fd) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// A service that is stopped signals all its processes; the one that writes
/// the log ends when the others have.
pub fn ignore_termination() {
    for s in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: ignoring a signal installs no handler.
        unsafe { libc::signal(s, libc::SIG_IGN) };
    }
}
