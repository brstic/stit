//! Kernel and host capability probes. All of them are file existence or
//! small file reads, except the Landlock ABI query on the live host.

use std::path::Path;

use super::{at, read_capped, Capabilities};
use crate::sys;

fn exists(root: &Path, file: &str) -> bool {
    at(root, file).is_some_and(|p| p.exists())
}

fn is_dir(root: &Path, file: &str) -> bool {
    at(root, file).is_some_and(|p| p.is_dir())
}

/// A numeric sysctl: `None` when the file does not exist, `Some(Err)` when it
/// exists but cannot be understood.
fn sysctl(root: &Path, file: &str) -> Option<Result<u64, ()>> {
    let path = at(root, file)?;
    if !path.exists() {
        return None;
    }
    Some(
        read_capped(&path, 64)
            .and_then(|s| s.trim().parse::<u64>().ok())
            .ok_or(()),
    )
}

/// Whether an unprivileged process may create a user namespace. Anything
/// that cannot be read counts as "no".
pub(crate) fn user_namespaces(root: &Path) -> bool {
    if !matches!(sysctl(root, "/proc/sys/user/max_user_namespaces"), Some(Ok(n)) if n > 0) {
        return false;
    }
    // Debian and older Ubuntu kernels.
    if !matches!(
        sysctl(root, "/proc/sys/kernel/unprivileged_userns_clone"),
        None | Some(Ok(1))
    ) {
        return false;
    }
    // Ubuntu 23.10+: AppArmor confines unprivileged user namespaces.
    if !matches!(
        sysctl(
            root,
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"
        ),
        None | Some(Ok(0))
    ) {
        return false;
    }
    true
}

/// `bpf` listed among the active LSMs.
pub(crate) fn lsm_has_bpf(lsm: &str) -> bool {
    lsm.trim().split(',').any(|m| m.trim() == "bpf")
}

/// `nf_tables` loaded according to a `/proc/modules` listing.
pub(crate) fn modules_have_nftables(modules: &str) -> bool {
    modules
        .lines()
        .any(|l| l.split_ascii_whitespace().next() == Some("nf_tables"))
}

fn nftables(root: &Path) -> bool {
    if at(root, "/proc/modules")
        .and_then(|p| read_capped(&p, 4 << 20))
        .is_some_and(|m| modules_have_nftables(&m))
    {
        return true;
    }
    // Built into the kernel, or the userspace tool is installed (the module
    // is then loaded on first use).
    is_dir(root, "/sys/module/nf_tables")
        || ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"]
            .iter()
            .any(|b| exists(root, b))
}

pub(crate) fn collect(root: &Path, live: bool) -> Capabilities {
    Capabilities {
        cgroup_v2: exists(root, "/sys/fs/cgroup/cgroup.controllers"),
        seccomp: at(root, "/proc/sys/kernel/seccomp/actions_avail")
            .and_then(|p| read_capped(&p, 4096))
            .is_some_and(|s| !s.trim().is_empty()),
        landlock_abi: if live { sys::landlock_abi() } else { 0 },
        user_namespaces: user_namespaces(root),
        systemd: is_dir(root, "/run/systemd/system"),
        bpf_lsm: at(root, "/sys/kernel/security/lsm")
            .and_then(|p| read_capped(&p, 4096))
            .is_some_and(|s| lsm_has_bpf(&s)),
        nftables: nftables(root),
        kvm: exists(root, "/dev/kvm"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_bpf_lsm() {
        assert!(lsm_has_bpf(
            "lockdown,capability,landlock,yama,apparmor,bpf\n"
        ));
        assert!(lsm_has_bpf("bpf"));
        assert!(!lsm_has_bpf(
            "lockdown,capability,landlock,yama,apparmor,ima,evm\n"
        ));
        assert!(!lsm_has_bpf("ebpf,bpfilter"));
        assert!(!lsm_has_bpf(""));
    }

    #[test]
    fn detects_nf_tables_module() {
        assert!(modules_have_nftables(
            "nft_compat 20480 1 - Live 0x0\nnf_tables 372736 245 nft_compat, Live 0x0\n"
        ));
        assert!(!modules_have_nftables(
            "nf_tables_set 1 0 - Live 0x0\nx_tables 65536 3 nft_compat, Live 0x0\n"
        ));
        assert!(!modules_have_nftables(""));
    }

    #[test]
    fn an_empty_root_has_no_capabilities() {
        let caps = collect(Path::new("/nonexistent-stit-root"), false);
        assert_eq!(
            caps,
            Capabilities {
                cgroup_v2: false,
                seccomp: false,
                landlock_abi: 0,
                user_namespaces: false,
                systemd: false,
                bpf_lsm: false,
                nftables: false,
                kvm: false,
            }
        );
    }
}
