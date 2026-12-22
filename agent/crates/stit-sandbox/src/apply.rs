//! Applies a resolved [`Plan`] to the current process, in the order fixed by
//! contracts §7.1: network, identity, resource limits, `no_new_privs`, executable
//! memory, Landlock, seccomp. (Environment filtering happens at `execve`.)
//!
//! Every step either takes full effect or returns an error naming the
//! mechanism; the caller must then refuse to start the workload.

use std::path::PathBuf;

use crate::plan::Plan;

/// A mechanism that could not be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyError {
    pub mechanism: &'static str,
    pub detail: String,
}

/// Applies `plan`. `exec_targets` are programs that will be executed inside
/// the sandbox in addition to the profile's `fs.execute` entries (the command
/// of `run`); their ELF interpreters are kept executable. Returns notes worth
/// logging.
#[cfg(target_os = "linux")]
pub fn apply(plan: &Plan, exec_targets: &[PathBuf]) -> Result<Vec<String>, ApplyError> {
    use crate::bpf;
    use crate::elf;
    use crate::profile::{
        REQ_LANDLOCK, REQ_NO_EXEC_MEMORY, REQ_NO_NEW_PRIVS, REQ_PRIVATE_NETWORK, REQ_RLIMITS,
        REQ_SECCOMP, REQ_USER,
    };
    use crate::sys::linux::{self, Resource};
    use crate::syscalls;
    use std::path::Path;

    let fail = |mechanism: &'static str, detail: String| ApplyError { mechanism, detail };
    let mut notes = Vec::new();

    if plan.private_network {
        linux::own_network().map_err(|e| fail(REQ_PRIVATE_NETWORK, e.to_string()))?;
    }

    if let Some((uid, gid)) = plan.switch_user {
        linux::switch_user(uid, gid)
            .map_err(|e| fail(REQ_USER, format!("switch to {uid}:{gid}: {e}")))?;
    }

    if let Some(limits) = plan.rlimits {
        let wanted = [
            (Resource::AddressSpace, limits.memory_bytes, "memoryBytes"),
            (Resource::Processes, limits.max_processes, "maxProcesses"),
            (Resource::OpenFiles, limits.max_open_files, "maxOpenFiles"),
            (Resource::FileSize, limits.max_file_bytes, "maxFileBytes"),
        ];
        for (res, value, name) in wanted {
            if value == 0 {
                continue;
            }
            let got = linux::lower_rlimit(res, value)
                .map_err(|e| fail(REQ_RLIMITS, format!("{name}: {e}")))?;
            if got != value {
                notes.push(format!(
                    "{name}: existing hard limit {got} is lower than {value}, kept"
                ));
            }
        }
    }

    if plan.no_new_privs {
        linux::set_no_new_privs().map_err(|e| fail(REQ_NO_NEW_PRIVS, e.to_string()))?;
    }

    if plan.no_exec_memory {
        linux::deny_exec_memory().map_err(|e| fail(REQ_NO_EXEC_MEMORY, e.to_string()))?;
    }

    if let Some(ll) = &plan.landlock {
        let mut interpreters: Vec<PathBuf> = Vec::new();
        if let Some(fs) = &ll.fs {
            let programs = fs
                .execute
                .iter()
                .map(|p| Path::new(p).to_path_buf())
                .chain(exec_targets.iter().cloned());
            for program in programs {
                match elf::interp_of(&program) {
                    Ok(Some(interp)) => {
                        if !interpreters.contains(&interp) {
                            interpreters.push(interp);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => notes.push(format!(
                        "{}: interpreter not inspected: {e}",
                        program.display()
                    )),
                }
            }
        }
        let more = crate::landlock::apply(ll, &interpreters)
            .map_err(|detail| fail(REQ_LANDLOCK, detail))?;
        notes.extend(more);
    }

    if let Some(denied) = &plan.seccomp {
        let arch = syscalls::native()
            .ok_or_else(|| fail(REQ_SECCOMP, "unsupported architecture".into()))?;
        let prog = bpf::deny_program(arch, denied, libc::EPERM as u16).map_err(|e| {
            fail(
                REQ_SECCOMP,
                format!("filter too long ({} instructions)", e.0),
            )
        })?;
        linux::install_seccomp(&prog).map_err(|e| fail(REQ_SECCOMP, e.to_string()))?;
    }

    Ok(notes)
}

/// Off Linux a plan never contains anything to apply (see
/// `HostCaps::none`); a plan that does is a bug and is refused.
#[cfg(not(target_os = "linux"))]
pub fn apply(plan: &Plan, _exec_targets: &[PathBuf]) -> Result<Vec<String>, ApplyError> {
    match plan.applied().first().copied() {
        None => Ok(Vec::new()),
        Some(mechanism) => Err(ApplyError {
            mechanism,
            detail: "not supported on this operating system".into(),
        }),
    }
}

/// Detects what this host can enforce.
pub fn detect() -> crate::plan::HostCaps {
    #[cfg(target_os = "linux")]
    {
        use crate::sys::{linux, unix};
        let (euid, egid) = unix::effective_ids();
        crate::plan::HostCaps {
            no_new_privs: linux::no_new_privs_supported(),
            no_exec_memory: linux::exec_memory_denial_supported(),
            landlock_abi: linux::landlock_abi(),
            seccomp: linux::seccomp_supported(),
            arch: crate::syscalls::native(),
            rlimits: true,
            user_switch: true,
            private_network: linux::own_network_supported(),
            euid: Some(euid),
            egid: Some(egid),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::plan::HostCaps::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::resolve;
    use crate::profile::Profile;
    use crate::testdata::CONTRACT_PROFILE;

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn off_linux_nothing_is_detected_and_nothing_is_applied() {
        let caps = detect();
        assert!(!caps.no_new_privs && !caps.seccomp && !caps.rlimits && !caps.user_switch);
        assert_eq!(caps.landlock_abi, 0);
        let profile = Profile::parse(CONTRACT_PROFILE.as_bytes()).unwrap();
        let plan = resolve(&profile, &caps);
        assert!(plan.blocked());
        assert!(plan.applied().is_empty());
        // An empty plan applies trivially; a non-empty one is refused.
        assert_eq!(
            apply(&resolve(&Profile::default(), &caps), &[]),
            Ok(Vec::new())
        );
        let bogus = Plan {
            no_new_privs: true,
            ..Plan::default()
        };
        assert_eq!(apply(&bogus, &[]).unwrap_err().mechanism, "no_new_privs");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_detection_is_consistent() {
        let caps = detect();
        assert!(caps.rlimits && caps.user_switch);
        assert!(caps.euid.is_some() && caps.egid.is_some());
        assert_eq!(
            caps.arch.is_some(),
            cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
        );
        let profile = Profile::parse(CONTRACT_PROFILE.as_bytes()).unwrap();
        let plan = resolve(&profile, &caps);
        // Whatever the kernel offers, resolution never both applies and reports a mechanism.
        for name in plan.applied() {
            assert!(
                !plan.report().iter().any(|m| m == name),
                "{name} both applied and missing"
            );
        }
    }
}
