//! Requirement resolution: profile + host capabilities → what will be
//! applied, and what cannot be.
//!
//! This is a pure function so the fail-closed rules can be tested on any OS:
//!
//! * a mechanism the profile **requires** and the host lacks blocks the start
//!   (exit 78);
//! * a mechanism the profile configures but does not require is applied when
//!   available and reported as missing (never silently dropped) when not;
//! * a mechanism that is available is applied completely or the start is
//!   blocked — e.g. an unknown system call name in the deny list is not
//!   skipped.

use crate::profile::{
    Fs, Limits, Net, Profile, REQ_CPU, REQ_DISK, REQ_LANDLOCK, REQ_LANDLOCK_NET, REQ_LOG,
    REQ_NO_EXEC_MEMORY, REQ_NO_NEW_PRIVS, REQ_PRIVATE_NETWORK, REQ_RLIMITS, REQ_SECCOMP, REQ_USER,
    REQ_USER_ALIAS,
};
use crate::syscalls::{Arch, Lookup};

/// First Landlock ABI with TCP bind/connect rules.
pub const LANDLOCK_ABI_NET: u32 = 4;

/// What this host can enforce. `HostCaps::none()` is every non-Linux system.
#[derive(Debug, Clone, Copy)]
pub struct HostCaps {
    /// `PR_SET_NO_NEW_PRIVS` is supported.
    pub no_new_privs: bool,
    /// `PR_SET_MDWE` is supported (Linux 6.3).
    pub no_exec_memory: bool,
    /// Landlock ABI version, 0 when unavailable.
    pub landlock_abi: u32,
    /// seccomp filter mode is supported.
    pub seccomp: bool,
    /// Architecture for system call numbers; `None` if unsupported.
    pub arch: Option<&'static Arch>,
    /// `setrlimit` semantics are the Linux ones this profile was written for.
    pub rlimits: bool,
    /// Identity switching (`setresuid`/`setresgid`/`setgroups`) is available.
    pub user_switch: bool,
    /// This process can make a network namespace.
    pub private_network: bool,
    /// Effective ids of the launcher, when known.
    pub euid: Option<u32>,
    pub egid: Option<u32>,
}

impl HostCaps {
    /// A host with none of the Linux mechanisms.
    pub fn none() -> Self {
        HostCaps {
            no_new_privs: false,
            no_exec_memory: false,
            landlock_abi: 0,
            seccomp: false,
            arch: None,
            rlimits: false,
            user_switch: false,
            private_network: false,
            euid: None,
            egid: None,
        }
    }
}

/// Landlock part of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPlan {
    pub abi: u32,
    pub fs: Option<Fs>,
    pub net: Option<Net>,
}

/// The decision. `missing` blocks the start; `skipped` does not but is still
/// reported, so a weaker sandbox is never silent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Start in a network with nothing but its own loopback.
    pub private_network: bool,
    /// Switch to this uid/gid (launcher is root).
    pub switch_user: Option<(u32, u32)>,
    pub rlimits: Option<Limits>,
    pub no_new_privs: bool,
    pub no_exec_memory: bool,
    pub landlock: Option<LandlockPlan>,
    /// Denied system call numbers; `Some(vec![])` still installs the
    /// architecture and x32 guards.
    pub seccomp: Option<Vec<u32>>,
    /// Required (or not partially applicable) and unavailable.
    pub missing: Vec<String>,
    /// Configured, not required, unavailable on this host.
    pub skipped: Vec<String>,
}

impl Plan {
    /// The workload must not start.
    pub fn blocked(&self) -> bool {
        !self.missing.is_empty()
    }

    /// Everything the profile asks for will be enforced.
    pub fn active(&self) -> bool {
        self.missing.is_empty() && self.skipped.is_empty()
    }

    /// `missing` as printed: blocking entries first, then skipped ones.
    pub fn report(&self) -> Vec<String> {
        self.missing
            .iter()
            .chain(self.skipped.iter())
            .cloned()
            .collect()
    }

    /// Names of the mechanisms that will be applied, in application order.
    pub fn applied(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.private_network {
            out.push(REQ_PRIVATE_NETWORK);
        }
        if self.switch_user.is_some() {
            out.push(REQ_USER);
        }
        if self.rlimits.is_some() {
            out.push(REQ_RLIMITS);
        }
        if self.no_new_privs {
            out.push(REQ_NO_NEW_PRIVS);
        }
        if self.no_exec_memory {
            out.push(REQ_NO_EXEC_MEMORY);
        }
        if let Some(l) = &self.landlock {
            if l.fs.is_some() {
                out.push(REQ_LANDLOCK);
            }
            if l.net.is_some() {
                out.push(REQ_LANDLOCK_NET);
            }
        }
        if self.seccomp.is_some() {
            out.push(REQ_SECCOMP);
        }
        out
    }
}

/// The last three are settled in [`crate::ceilings`].
const KNOWN_TOKENS: [&str; 12] = [
    REQ_PRIVATE_NETWORK,
    REQ_USER,
    REQ_USER_ALIAS,
    REQ_RLIMITS,
    REQ_NO_NEW_PRIVS,
    REQ_NO_EXEC_MEMORY,
    REQ_LANDLOCK,
    REQ_LANDLOCK_NET,
    REQ_SECCOMP,
    REQ_CPU,
    REQ_DISK,
    REQ_LOG,
];

/// Resolves `profile` against `caps`. The profile is assumed validated.
pub fn resolve(profile: &Profile, caps: &HostCaps) -> Plan {
    fn unavailable(plan: &mut Plan, name: String, required: bool) {
        if required {
            plan.missing.push(name);
        } else {
            plan.skipped.push(name);
        }
    }
    let mut plan = Plan::default();

    // 0. the network, while the launcher may still make one. It is only ever
    // asked for by requiring it.
    if profile.requires(REQ_PRIVATE_NETWORK) {
        if caps.private_network {
            plan.private_network = true;
        } else {
            plan.missing.push(REQ_PRIVATE_NETWORK.into());
        }
    }

    // 1. identity
    if let Some(user) = profile.user {
        let already = caps.euid == Some(user.uid) && caps.egid == Some(user.gid);
        if caps.user_switch && caps.euid == Some(0) {
            plan.switch_user = Some((user.uid, user.gid));
        } else if !(caps.user_switch && already) {
            unavailable(&mut plan, REQ_USER.into(), profile.requires_user());
        }
    }

    // 2. resource limits
    if let Some(limits) = profile.limits.filter(Limits::any) {
        if caps.rlimits {
            plan.rlimits = Some(limits);
        } else {
            unavailable(&mut plan, REQ_RLIMITS.into(), profile.requires(REQ_RLIMITS));
        }
    }

    // 3. no_new_privs: part of every profile, there is nothing to configure.
    if caps.no_new_privs {
        plan.no_new_privs = true;
    } else {
        unavailable(
            &mut plan,
            REQ_NO_NEW_PRIVS.into(),
            profile.requires(REQ_NO_NEW_PRIVS),
        );
    }

    // 4. executable memory
    if profile.deny_executable_memory {
        if caps.no_exec_memory {
            plan.no_exec_memory = true;
        } else {
            unavailable(
                &mut plan,
                REQ_NO_EXEC_MEMORY.into(),
                profile.requires(REQ_NO_EXEC_MEMORY),
            );
        }
    }

    // 5. Landlock
    let want_fs = profile.fs.is_some();
    let want_net = profile.net.is_some();
    if want_fs || want_net {
        let fs_ok = caps.landlock_abi >= 1;
        let net_ok = caps.landlock_abi >= LANDLOCK_ABI_NET;
        if !fs_ok {
            unavailable(
                &mut plan,
                REQ_LANDLOCK.into(),
                profile.requires(REQ_LANDLOCK),
            );
        }
        if want_net && !net_ok {
            unavailable(&mut plan, REQ_LANDLOCK_NET.into(), profile.requires_net());
        }
        let fs = profile.fs.clone().filter(|_| fs_ok);
        let net = profile.net.clone().filter(|_| net_ok);
        if fs.is_some() || net.is_some() {
            plan.landlock = Some(LandlockPlan {
                abi: caps.landlock_abi,
                fs,
                net,
            });
        }
    }

    // 6. seccomp
    if let Some(sc) = &profile.seccomp {
        match caps.arch.filter(|_| caps.seccomp) {
            Some(arch) => {
                let mut numbers = Vec::new();
                for name in &sc.deny {
                    match arch.lookup(name) {
                        Lookup::Number(n) => numbers.push(n),
                        // The call does not exist here, so it cannot be made.
                        Lookup::NotOnThisArch => {}
                        // Cannot enforce what we cannot name: always blocking.
                        Lookup::Unknown => plan.missing.push(format!("{REQ_SECCOMP}:{name}")),
                    }
                }
                numbers.sort_unstable();
                numbers.dedup();
                plan.seccomp = Some(numbers);
            }
            None => unavailable(&mut plan, REQ_SECCOMP.into(), profile.requires(REQ_SECCOMP)),
        }
    }

    // 7. requirement tokens this build does not know cannot be satisfied.
    for token in &profile.require {
        if !KNOWN_TOKENS.contains(&token.as_str()) {
            plan.missing.push(token.clone());
        }
    }

    plan
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscalls::{AARCH64, X86_64};
    use crate::testdata::{CONTRACT_PROFILE, GENERATED_PROFILE};

    fn linux(abi: u32, euid: u32) -> HostCaps {
        HostCaps {
            no_new_privs: true,
            no_exec_memory: true,
            landlock_abi: abi,
            seccomp: true,
            arch: Some(&X86_64),
            rlimits: true,
            user_switch: true,
            private_network: true,
            euid: Some(euid),
            egid: Some(euid),
        }
    }

    fn profile(doc: &str) -> Profile {
        Profile::parse(doc.as_bytes()).unwrap()
    }

    #[test]
    fn contract_profile_on_a_capable_host_as_root() {
        let p = profile(CONTRACT_PROFILE);
        let plan = resolve(&p, &linux(4, 0));
        assert!(plan.active() && !plan.blocked(), "{plan:?}");
        assert_eq!(plan.switch_user, Some((2001, 2001)));
        assert_eq!(plan.rlimits, p.limits);
        assert!(plan.no_new_privs);
        let ll = plan.landlock.as_ref().unwrap();
        assert_eq!(ll.abi, 4);
        assert_eq!(ll.fs, p.fs);
        assert_eq!(ll.net, p.net);
        // ptrace mount bpf kexec_load init_module finit_module setns unshare on x86_64, sorted.
        assert_eq!(
            plan.seccomp,
            Some(vec![101, 165, 175, 246, 272, 308, 313, 321])
        );
        assert_eq!(
            plan.applied(),
            [
                "dedicated_user",
                "rlimits",
                "no_new_privs",
                "landlock",
                "landlock_net",
                "seccomp"
            ]
        );
        assert!(plan.report().is_empty());
    }

    #[test]
    fn a_private_network_is_made_or_nothing_starts() {
        let p = profile(r#"{"require":["private_network"]}"#);
        let mut caps = linux(4, 1000);
        assert_eq!(resolve(&p, &caps).applied()[0], "private_network");
        assert!(!resolve(&profile("{}"), &caps).private_network);
        caps.private_network = false;
        assert_eq!(resolve(&p, &caps).missing, ["private_network"]);
        assert!(resolve(&profile("{}"), &caps).active());
    }

    #[test]
    fn contract_profile_unprivileged_reports_user_but_does_not_block() {
        // `user` is configured but not required: the start is not blocked,
        // yet the profile is not reported as fully active.
        let plan = resolve(&profile(CONTRACT_PROFILE), &linux(4, 1000));
        assert!(!plan.blocked());
        assert!(!plan.active());
        assert_eq!(plan.switch_user, None);
        assert_eq!(plan.skipped, ["dedicated_user"]);
        assert_eq!(plan.report(), ["dedicated_user"]);
    }

    #[test]
    fn already_running_as_the_target_user_is_satisfied() {
        let plan = resolve(&profile(CONTRACT_PROFILE), &linux(4, 2001));
        assert!(plan.active(), "{plan:?}");
        assert_eq!(plan.switch_user, None);
        // uid matches but gid does not: not satisfied.
        let mut caps = linux(4, 2001);
        caps.egid = Some(100);
        assert_eq!(
            resolve(&profile(CONTRACT_PROFILE), &caps).skipped,
            ["dedicated_user"]
        );
    }

    #[test]
    fn required_user_without_root_blocks() {
        for token in ["user", "dedicated_user"] {
            let p = profile(&format!(
                r#"{{"require":["{token}"],"user":{{"uid":2001,"gid":2001}}}}"#
            ));
            let plan = resolve(&p, &linux(4, 1000));
            assert!(plan.blocked(), "{token}");
            assert_eq!(plan.missing, ["dedicated_user"], "{token}");
            assert!(resolve(&p, &linux(4, 0)).active(), "{token}");
        }
    }

    #[test]
    fn nothing_is_available_off_linux() {
        let plan = resolve(&profile(CONTRACT_PROFILE), &HostCaps::none());
        assert!(plan.blocked());
        assert_eq!(
            plan.missing,
            [
                "rlimits",
                "no_new_privs",
                "landlock",
                "landlock_net",
                "seccomp"
            ]
        );
        assert_eq!(plan.skipped, ["dedicated_user"]);
        assert_eq!(
            plan.report(),
            [
                "rlimits",
                "no_new_privs",
                "landlock",
                "landlock_net",
                "seccomp",
                "dedicated_user"
            ]
        );
        assert!(plan.applied().is_empty());
        assert_eq!(plan.landlock, None);
        assert_eq!(plan.seccomp, None);

        // Nothing required: not blocked, but every configured mechanism is reported.
        let p = profile(
            r#"{"fs":{"readOnly":["/usr"]},"seccomp":{"deny":["ptrace"]},"limits":{"maxOpenFiles":64}}"#,
        );
        let plan = resolve(&p, &HostCaps::none());
        assert!(!plan.blocked());
        assert!(!plan.active());
        assert_eq!(
            plan.report(),
            ["rlimits", "no_new_privs", "landlock", "seccomp"]
        );

        // Even an empty profile is not "active" where no_new_privs cannot be set.
        let plan = resolve(&Profile::default(), &HostCaps::none());
        assert!(!plan.blocked());
        assert_eq!(plan.report(), ["no_new_privs"]);
    }

    #[test]
    fn landlock_absent() {
        let plan = resolve(&profile(CONTRACT_PROFILE), &linux(0, 0));
        assert_eq!(plan.missing, ["landlock", "landlock_net"]);
        assert_eq!(plan.landlock, None);

        let p = profile(r#"{"fs":{"readOnly":["/usr"]}}"#);
        let plan = resolve(&p, &linux(0, 0));
        assert!(!plan.blocked());
        assert_eq!(plan.skipped, ["landlock"]);
    }

    #[test]
    fn network_rules_need_abi_4() {
        // `landlock` required + listed ports ⇒ the net rules are required.
        for abi in 1..=3 {
            let plan = resolve(&profile(CONTRACT_PROFILE), &linux(abi, 0));
            assert_eq!(plan.missing, ["landlock_net"], "abi {abi}");
            assert!(plan.blocked());
        }
        // Explicit token.
        let p = profile(r#"{"require":["landlock_net"],"net":{"connectTcpPorts":[443]}}"#);
        assert_eq!(resolve(&p, &linux(3, 0)).missing, ["landlock_net"]);
        assert!(resolve(&p, &linux(4, 0)).active());
        // `landlock` required with an empty net section (what the control
        // plane emits for a workload without declared ports): enforced on
        // ABI >= 4, reported but not blocking below.
        let p = profile(
            r#"{"require":["landlock"],"fs":{},"net":{"connectTcpPorts":[],"bindTcpPorts":[]}}"#,
        );
        let plan = resolve(&p, &linux(3, 0));
        assert!(!plan.blocked());
        assert_eq!(plan.skipped, ["landlock_net"]);
        assert_eq!(
            resolve(&p, &linux(4, 0)).landlock.unwrap().net,
            Some(Net::default())
        );
        // Not required: file system rules still apply, the gap is reported.
        let p = profile(r#"{"fs":{"readOnly":["/usr"]},"net":{"connectTcpPorts":[443]}}"#);
        let plan = resolve(&p, &linux(3, 0));
        assert!(!plan.blocked());
        assert_eq!(plan.skipped, ["landlock_net"]);
        let ll = plan.landlock.unwrap();
        assert!(ll.fs.is_some());
        assert_eq!(ll.net, None);
        assert_eq!(resolve(&p, &linux(6, 0)).landlock.unwrap().abi, 6);
    }

    #[test]
    fn control_plane_generated_profile_resolves_on_both_architectures() {
        let p = profile(GENERATED_PROFILE);
        for arch in [&X86_64, &AARCH64] {
            let mut caps = linux(4, 0);
            caps.arch = Some(arch);
            let plan = resolve(&p, &caps);
            assert!(plan.active(), "{}: {plan:?}", arch.name);
            assert_eq!(plan.switch_user, Some((2001, 2001)));
            // maxOpenFiles is the only limit that is set.
            assert_eq!(plan.rlimits.unwrap().max_open_files, 1024);
            // iopl/ioperm do not exist on aarch64; nothing is unknown anywhere.
            let denied = plan.seccomp.unwrap();
            assert_eq!(
                denied.len(),
                if arch.name == "x86_64" { 30 } else { 28 },
                "{}",
                arch.name
            );
        }
        // Kernel 5.15 (ABI 1), unprivileged: starts, but says what is not enforced.
        let mut caps = linux(1, 1000);
        caps.arch = Some(&X86_64);
        let plan = resolve(&p, &caps);
        assert_eq!(plan.missing, ["dedicated_user"]);
        assert_eq!(plan.skipped, ["landlock_net"]);
        // A microVM is not something a process can apply to itself: where no
        // machine can be started (see `vm`), it stays missing.
        let p = profile(r#"{"require":["no_new_privs","microvm"],"fs":{}}"#);
        assert_eq!(resolve(&p, &linux(4, 0)).missing, ["microvm"]);
    }

    #[test]
    fn sections_decide_what_landlock_handles() {
        let p = profile(r#"{"require":["landlock"],"fs":{}}"#);
        let ll = resolve(&p, &linux(4, 0)).landlock.unwrap();
        assert_eq!(ll.fs, Some(Fs::default())); // handled with no rules: deny all
        assert_eq!(ll.net, None); // absent: not restricted

        let p = profile(r#"{"require":["landlock"],"net":{}}"#);
        let ll = resolve(&p, &linux(4, 0)).landlock.unwrap();
        assert_eq!(ll.fs, None);
        assert_eq!(ll.net, Some(Net::default()));

        assert_eq!(resolve(&Profile::default(), &linux(4, 0)).landlock, None);
    }

    #[test]
    fn seccomp_names() {
        // Unknown names block even when seccomp is not required.
        let p = profile(r#"{"seccomp":{"deny":["ptrace","ptrace_everything","mount"]}}"#);
        let plan = resolve(&p, &linux(4, 0));
        assert!(plan.blocked());
        assert_eq!(plan.missing, ["seccomp:ptrace_everything"]);

        // A call that does not exist on this architecture is vacuously denied.
        let p = profile(
            r#"{"require":["seccomp"],"seccomp":{"deny":["mknod","iopl","ptrace","ptrace"]}}"#,
        );
        let mut caps = linux(4, 0);
        caps.arch = Some(&AARCH64);
        let plan = resolve(&p, &caps);
        assert!(plan.active(), "{plan:?}");
        assert_eq!(plan.seccomp, Some(vec![117]));
        assert_eq!(resolve(&p, &linux(4, 0)).seccomp, Some(vec![101, 133, 172]));

        // Empty deny list still installs the guards.
        let p = profile(r#"{"require":["seccomp"],"seccomp":{}}"#);
        assert_eq!(resolve(&p, &linux(4, 0)).seccomp, Some(vec![]));
    }

    #[test]
    fn seccomp_unavailable() {
        let p = profile(r#"{"require":["seccomp"],"seccomp":{"deny":["ptrace"]}}"#);
        let mut caps = linux(4, 0);
        caps.seccomp = false;
        assert_eq!(resolve(&p, &caps).missing, ["seccomp"]);
        let mut caps = linux(4, 0);
        caps.arch = None;
        assert_eq!(resolve(&p, &caps).missing, ["seccomp"]);

        let p = profile(r#"{"seccomp":{"deny":["ptrace","bogus"]}}"#);
        let mut caps = linux(4, 0);
        caps.seccomp = false;
        let plan = resolve(&p, &caps);
        assert!(!plan.blocked());
        assert_eq!(plan.skipped, ["seccomp"]);
    }

    #[test]
    fn executable_memory() {
        let wanted = profile(r#"{"denyExecutableMemory":true}"#);
        assert!(resolve(&wanted, &linux(4, 0)).no_exec_memory);
        assert!(!resolve(&profile("{}"), &linux(4, 0)).no_exec_memory);
        // An older kernel: said aloud, and blocking only when required.
        let mut old = linux(4, 0);
        old.no_exec_memory = false;
        let plan = resolve(&wanted, &old);
        assert!(!plan.blocked() && !plan.active());
        assert_eq!(plan.skipped, ["no_exec_memory"]);
        let required = profile(r#"{"require":["no_exec_memory"],"denyExecutableMemory":true}"#);
        assert_eq!(resolve(&required, &old).missing, ["no_exec_memory"]);
    }

    #[test]
    fn unknown_requirement_tokens_block() {
        let p = profile(r#"{"require":["no_new_privs","tpm_attestation","cgroup_v2"]}"#);
        let plan = resolve(&p, &linux(4, 0));
        assert!(plan.blocked());
        assert_eq!(plan.missing, ["tpm_attestation", "cgroup_v2"]);
        assert!(plan.no_new_privs);
    }

    #[test]
    fn limits_and_no_new_privs() {
        let p = profile(r#"{"require":["rlimits","no_new_privs"],"limits":{"maxOpenFiles":64}}"#);
        let mut caps = linux(4, 0);
        caps.rlimits = false;
        caps.no_new_privs = false;
        assert_eq!(resolve(&p, &caps).missing, ["rlimits", "no_new_privs"]);
        // All-zero limits configure nothing.
        let p = profile(r#"{"limits":{"maxOpenFiles":0}}"#);
        let plan = resolve(&p, &linux(4, 0));
        assert_eq!(plan.rlimits, None);
        assert!(plan.active());
    }

    #[test]
    fn empty_profile_on_linux_only_sets_no_new_privs() {
        let plan = resolve(&Profile::default(), &linux(4, 1000));
        assert!(plan.active());
        assert_eq!(plan.applied(), ["no_new_privs"]);
    }
}
