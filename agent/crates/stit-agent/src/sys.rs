//! The only place in this crate that talks to the operating system through
//! `libc` directly. Everything here is read-only except [`kill_group`], which
//! signals a process group this agent created itself.
#![allow(unsafe_code)]

use std::net::IpAddr;

/// One address assigned to a local interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IfAddr {
    pub name: String,
    pub addr: IpAddr,
    pub prefix: u8,
}

/// Upper bound on the entries read from `getifaddrs`.
#[cfg(unix)]
const MAX_IFADDRS: usize = 8192;

/// Addresses of local interfaces as reported by `getifaddrs(3)`.
#[cfg(unix)]
pub(crate) fn interface_addresses() -> Vec<IfAddr> {
    use std::ffi::CStr;
    use std::net::{Ipv4Addr, Ipv6Addr};

    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs stores the head of a heap allocated list in `head`;
    // it is released with freeifaddrs below and not used afterwards.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cur = head;
    let mut seen = 0usize;
    while !cur.is_null() && seen < MAX_IFADDRS {
        seen += 1;
        // SAFETY: `cur` is a non-null node of the list returned by
        // getifaddrs, which stays valid until freeifaddrs.
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
            continue;
        }
        // SAFETY: ifa_name is a NUL terminated string owned by the list.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: ifa_addr is non-null and points to at least a sockaddr header.
        let family = i32::from(unsafe { std::ptr::read_unaligned(ifa.ifa_addr) }.sa_family);
        match family {
            libc::AF_INET => {
                // SAFETY: for AF_INET the kernel/libc stores a sockaddr_in here.
                let sin =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                let addr = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let prefix = if ifa.ifa_netmask.is_null() {
                    32
                } else {
                    // SAFETY: the netmask of an AF_INET address is a sockaddr_in.
                    let mask = unsafe {
                        std::ptr::read_unaligned(ifa.ifa_netmask.cast::<libc::sockaddr_in>())
                    };
                    u32::from_be(mask.sin_addr.s_addr).leading_ones() as u8
                };
                out.push(IfAddr {
                    name,
                    addr: IpAddr::V4(addr),
                    prefix,
                });
            }
            libc::AF_INET6 => {
                // SAFETY: for AF_INET6 the kernel/libc stores a sockaddr_in6 here.
                let sin6 =
                    unsafe { std::ptr::read_unaligned(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                #[allow(unused_mut)]
                let mut bytes = sin6.sin6_addr.s6_addr;
                // BSD derived stacks embed the scope id in link-local addresses.
                #[cfg(not(target_os = "linux"))]
                if bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80 {
                    bytes[2] = 0;
                    bytes[3] = 0;
                }
                let prefix = if ifa.ifa_netmask.is_null() {
                    128
                } else {
                    // SAFETY: the netmask of an AF_INET6 address is a sockaddr_in6.
                    let mask = unsafe {
                        std::ptr::read_unaligned(ifa.ifa_netmask.cast::<libc::sockaddr_in6>())
                    };
                    u128::from_be_bytes(mask.sin6_addr.s6_addr).leading_ones() as u8
                };
                out.push(IfAddr {
                    name,
                    addr: IpAddr::V6(Ipv6Addr::from(bytes)),
                    prefix,
                });
            }
            _ => {}
        }
    }
    // SAFETY: `head` came from getifaddrs and is not used after this call.
    unsafe { libc::freeifaddrs(head) };
    out
}

#[cfg(not(unix))]
pub(crate) fn interface_addresses() -> Vec<IfAddr> {
    Vec::new()
}

/// Host name from `gethostname(2)`.
#[cfg(unix)]
pub(crate) fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for `buf.len()` bytes; one byte is kept
    // back so the result is always NUL terminated.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast::<libc::c_char>(), buf.len() - 1) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    let name = String::from_utf8_lossy(&buf[..end]).into_owned();
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

#[cfg(not(unix))]
pub(crate) fn hostname() -> Option<String> {
    None
}

/// Kernel release from `uname(2)`.
#[cfg(unix)]
pub(crate) fn kernel_release() -> Option<String> {
    use std::ffi::CStr;
    let mut uts = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: uname fills the provided utsname structure.
    if unsafe { libc::uname(uts.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: uname succeeded, so the structure is initialised (and it was
    // zeroed before, so every field is NUL terminated).
    let uts = unsafe { uts.assume_init() };
    // SAFETY: `release` is a NUL terminated array inside `uts`.
    let release = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    if release.is_empty() {
        None
    } else {
        Some(release)
    }
}

#[cfg(not(unix))]
pub(crate) fn kernel_release() -> Option<String> {
    None
}

/// Highest Landlock ABI supported by the running kernel, 0 when Landlock is
/// not available. Asking for the version creates nothing.
#[cfg(target_os = "linux")]
pub(crate) fn landlock_abi() -> u32 {
    const LANDLOCK_CREATE_RULESET_VERSION: libc::c_uint = 1;
    // SAFETY: landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    // dereferences no pointer and allocates no kernel object; it returns the
    // ABI version or -1.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    u32::try_from(rc).unwrap_or(0)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn landlock_abi() -> u32 {
    0
}

/// Sends SIGKILL to the process group led by `pid`. The caller must have
/// started that process as a group leader itself.
#[cfg(unix)]
pub(crate) fn kill_group(pid: u32) {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return;
    };
    if pid <= 1 {
        return;
    }
    // SAFETY: kill takes plain integers; a negative pid addresses the group.
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
pub(crate) fn kill_group(_pid: u32) {}
