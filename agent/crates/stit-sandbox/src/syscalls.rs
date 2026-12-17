//! Linux system call numbers by name, for the two architectures STIT ships
//! agents for.
//!
//! The tables are generated from the `libc` crate's `SYS_*` constants (glibc
//! and musl agree on every entry) and are plain data, so name resolution can
//! be unit-tested on any host. On Linux a set of compile-time assertions pins
//! the security relevant entries to the `libc` constants of the build target.

/// One architecture's seccomp view.
#[derive(Debug)]
pub struct Arch {
    pub name: &'static str,
    /// `AUDIT_ARCH_*` value reported in `seccomp_data.arch`.
    pub audit_arch: u32,
    /// x86_64 only: system call numbers with this bit set select the x32 ABI,
    /// which shares `AUDIT_ARCH_X86_64` and would bypass a list of native
    /// numbers. The filter denies the whole range.
    pub x32_bit: Option<u32>,
    table: &'static [(&'static str, u32)],
}

use crate::syscall_tables::{AARCH64_TABLE, X86_64_TABLE};

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

pub static X86_64: Arch = Arch {
    name: "x86_64",
    audit_arch: AUDIT_ARCH_X86_64,
    x32_bit: Some(X32_SYSCALL_BIT),
    table: X86_64_TABLE,
};

pub static AARCH64: Arch = Arch {
    name: "aarch64",
    audit_arch: AUDIT_ARCH_AARCH64,
    x32_bit: None,
    table: AARCH64_TABLE,
};

/// How a system call name resolves on one architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// The call exists and has this number.
    Number(u32),
    /// A real system call name that this architecture does not implement
    /// (for example `mknod` on aarch64). Denying it is trivially satisfied.
    NotOnThisArch,
    /// Not a system call name we know on any supported architecture.
    Unknown,
}

impl Arch {
    /// Resolves `name` on this architecture.
    pub fn lookup(&self, name: &str) -> Lookup {
        if let Some(n) = find(self.table, name) {
            return Lookup::Number(n);
        }
        if find(X86_64_TABLE, name).is_some() || find(AARCH64_TABLE, name).is_some() {
            return Lookup::NotOnThisArch;
        }
        Lookup::Unknown
    }
}

fn find(table: &[(&str, u32)], name: &str) -> Option<u32> {
    table
        .binary_search_by(|(n, _)| (*n).cmp(name))
        .ok()
        .map(|i| table[i].1)
}

/// The architecture this binary was built for, if seccomp filters are
/// supported for it.
pub fn native() -> Option<&'static Arch> {
    if cfg!(target_arch = "x86_64") {
        Some(&X86_64)
    } else if cfg!(target_arch = "aarch64") {
        Some(&AARCH64)
    } else {
        None
    }
}

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod pinned {
    //! Compile-time cross-check of the generated table against `libc` for the
    //! build target. A mismatch is a build error, never a silent wrong filter.
    #[cfg(target_arch = "aarch64")]
    use crate::syscall_tables::AARCH64_TABLE as NATIVE;
    #[cfg(target_arch = "x86_64")]
    use crate::syscall_tables::X86_64_TABLE as NATIVE;

    const fn eq(a: &str, b: &str) -> bool {
        let (a, b) = (a.as_bytes(), b.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut i = 0;
        while i < a.len() {
            if a[i] != b[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    const fn number(name: &str) -> i64 {
        let mut i = 0;
        while i < NATIVE.len() {
            if eq(NATIVE[i].0, name) {
                return NATIVE[i].1 as i64;
            }
            i += 1;
        }
        -1
    }

    macro_rules! pin {
        ($($name:ident),* $(,)?) => {
            $( const _: () = assert!(number(stringify!($name)) == paste_sys!($name) as i64); )*
        };
    }
    macro_rules! paste_sys {
        (ptrace) => {
            libc::SYS_ptrace
        };
        (mount) => {
            libc::SYS_mount
        };
        (umount2) => {
            libc::SYS_umount2
        };
        (bpf) => {
            libc::SYS_bpf
        };
        (kexec_load) => {
            libc::SYS_kexec_load
        };
        (init_module) => {
            libc::SYS_init_module
        };
        (finit_module) => {
            libc::SYS_finit_module
        };
        (delete_module) => {
            libc::SYS_delete_module
        };
        (setns) => {
            libc::SYS_setns
        };
        (unshare) => {
            libc::SYS_unshare
        };
        (pivot_root) => {
            libc::SYS_pivot_root
        };
        (chroot) => {
            libc::SYS_chroot
        };
        (reboot) => {
            libc::SYS_reboot
        };
        (execve) => {
            libc::SYS_execve
        };
        (execveat) => {
            libc::SYS_execveat
        };
        (perf_event_open) => {
            libc::SYS_perf_event_open
        };
        (process_vm_readv) => {
            libc::SYS_process_vm_readv
        };
        (process_vm_writev) => {
            libc::SYS_process_vm_writev
        };
        (keyctl) => {
            libc::SYS_keyctl
        };
        (userfaultfd) => {
            libc::SYS_userfaultfd
        };
        (open_by_handle_at) => {
            libc::SYS_open_by_handle_at
        };
        (socket) => {
            libc::SYS_socket
        };
        (connect) => {
            libc::SYS_connect
        };
        (getpid) => {
            libc::SYS_getpid
        };
    }
    pin!(
        ptrace,
        mount,
        umount2,
        bpf,
        kexec_load,
        init_module,
        finit_module,
        delete_module,
        setns,
        unshare,
        pivot_root,
        chroot,
        reboot,
        execve,
        execveat,
        perf_event_open,
        process_vm_readv,
        process_vm_writev,
        keyctl,
        userfaultfd,
        open_by_handle_at,
        socket,
        connect,
        getpid,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted_and_unique() {
        for arch in [&X86_64, &AARCH64] {
            for w in arch.table.windows(2) {
                assert!(w[0].0 < w[1].0, "{}: {} !< {}", arch.name, w[0].0, w[1].0);
            }
        }
    }

    #[test]
    fn well_known_numbers() {
        assert_eq!(X86_64.lookup("ptrace"), Lookup::Number(101));
        assert_eq!(X86_64.lookup("mount"), Lookup::Number(165));
        assert_eq!(X86_64.lookup("bpf"), Lookup::Number(321));
        assert_eq!(X86_64.lookup("kexec_load"), Lookup::Number(246));
        assert_eq!(X86_64.lookup("init_module"), Lookup::Number(175));
        assert_eq!(X86_64.lookup("finit_module"), Lookup::Number(313));
        assert_eq!(X86_64.lookup("setns"), Lookup::Number(308));
        assert_eq!(X86_64.lookup("unshare"), Lookup::Number(272));
        assert_eq!(X86_64.lookup("execve"), Lookup::Number(59));
        assert_eq!(AARCH64.lookup("ptrace"), Lookup::Number(117));
        assert_eq!(AARCH64.lookup("mount"), Lookup::Number(40));
        assert_eq!(AARCH64.lookup("bpf"), Lookup::Number(280));
        assert_eq!(AARCH64.lookup("setns"), Lookup::Number(268));
        assert_eq!(AARCH64.lookup("unshare"), Lookup::Number(97));
        assert_eq!(AARCH64.lookup("execve"), Lookup::Number(221));
    }

    #[test]
    fn legacy_calls_are_vacuous_on_aarch64_and_typos_are_unknown() {
        assert_eq!(AARCH64.lookup("mknod"), Lookup::NotOnThisArch);
        assert_eq!(AARCH64.lookup("iopl"), Lookup::NotOnThisArch);
        assert_eq!(X86_64.lookup("mknod"), Lookup::Number(133));
        assert_eq!(X86_64.lookup("ptrace2"), Lookup::Unknown);
        assert_eq!(X86_64.lookup(""), Lookup::Unknown);
        assert_eq!(AARCH64.lookup("PTRACE"), Lookup::Unknown);
    }
}
