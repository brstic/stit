//! What the kernel's per-process limits cannot express: processor time, disk
//! space and the size of the log (contracts §7.1.2).
//!
//! * `cpuPercent`: a control group of the workload's own (`cpu.max`). Several
//!   copies of one workload share it, for the limit is the application's.
//! * `diskBytes`: the quota of the workload's account, on every file system it
//!   may write to, and only where the kernel enforces quotas.
//! * `logBytes`: with `run --log` a process outside the sandbox writes the
//!   workload's output to a file and starts it anew before it is too long.
//!
//! All three take root and hold only against an account that is not root: the
//! owner of a control group could lift its limit. As with the other
//! mechanisms, one that is configured and cannot be kept is reported, and one
//! that is in `require` keeps the workload from starting.

use std::path::{Path, PathBuf};

use crate::apply::ApplyError;
use crate::microvm::REQ_MICROVM;
use crate::profile::{Profile, REQ_CPU, REQ_DISK, REQ_LOG};

/// Where the workload's output goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    /// Keep it in this file.
    pub log: Option<PathBuf>,
    /// Whoever reads it says that it bounds it.
    pub bounded: bool,
}

/// What will be put in place, and what cannot be.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ceilings {
    /// The control group and its share of one processor, in percent.
    pub cpu: Option<(PathBuf, u64)>,
    /// The account, its space and where it writes.
    pub disk: Option<(u32, u64, Vec<PathBuf>)>,
    pub log: Option<(PathBuf, u64)>,
    pub kept: Vec<&'static str>,
    /// Required and unavailable: nothing may start.
    pub missing: Vec<String>,
    /// Configured and unavailable.
    pub skipped: Vec<String>,
    /// Why, for the log.
    pub notes: Vec<String>,
}

/// What this host offers for one profile.
#[derive(Debug, Clone)]
pub struct Offer {
    pub cpu: Result<PathBuf, String>,
    pub disk: Result<(), String>,
}

/// Paths of the profile that can take up disk space.
fn written(profile: &Profile) -> Vec<PathBuf> {
    let list = profile.fs.iter().flat_map(|f| &f.read_write);
    list.map(PathBuf::from).filter(|p| !is_device(p)).collect()
}

#[cfg(unix)]
fn is_device(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(p).is_ok_and(|m| m.file_type().is_char_device())
}

#[cfg(not(unix))]
fn is_device(_: &Path) -> bool {
    false
}

/// Decides, without changing anything.
pub fn resolve(profile: &Profile, out: &Output, offer: &Offer) -> Ceilings {
    let mut c = Ceilings::default();
    let limits = profile.limits.unwrap_or_default();
    let machine = profile.requires(REQ_MICROVM);
    let account = profile.user.map(|u| u.uid).filter(|uid| *uid != 0);
    let mut settle = |name: &'static str, r: Result<(), String>| match r {
        Ok(()) => c.kept.push(name),
        Err(why) => {
            c.notes.push(format!("{name}: {why}"));
            if profile.requires(name) {
                c.missing.push(name.into());
            } else {
                c.skipped.push(name.into());
            }
        }
    };
    let own = || {
        // In a machine the workload does not reach the host's files.
        if account.is_none() && !machine {
            return Err("the profile names no account other than root".to_string());
        }
        Ok(())
    };

    let mut cpu = None;
    if limits.cpu_percent != 0 {
        let r = own().and_then(|()| offer.cpu.clone()).map(|dir| {
            cpu = Some((dir, limits.cpu_percent));
        });
        settle(REQ_CPU, r);
    }
    let mut disk = None;
    // A machine has a disk of that size.
    if limits.disk_bytes != 0 && !machine {
        let r = own().and_then(|()| offer.disk.clone()).map(|()| {
            disk = account.map(|uid| (uid, limits.disk_bytes, written(profile)));
        });
        settle(REQ_DISK, r);
    }
    let mut log = None;
    if limits.log_bytes != 0 || out.log.is_some() {
        let r = match &out.log {
            Some(_) if limits.log_bytes == 0 => Err("--log needs limits.logBytes".into()),
            Some(f) if written(profile).iter().any(|w| f.starts_with(w)) => {
                Err("the workload may write where its log is kept".into())
            }
            Some(f) => {
                log = Some((f.clone(), limits.log_bytes));
                Ok(())
            }
            None if out.bounded => Ok(()),
            None => Err("the launcher does not see the output without --log".into()),
        };
        settle(REQ_LOG, r);
    }
    (c.cpu, c.disk, c.log) = (cpu, disk, log);
    c
}

/// Off Linux there is nothing to offer.
#[cfg(not(target_os = "linux"))]
pub fn offer(_: &Profile) -> Offer {
    let no = || "needs Linux".to_string();
    Offer {
        cpu: Err(no()),
        disk: Err(no()),
    }
}

#[cfg(not(target_os = "linux"))]
impl Ceilings {
    /// Nothing but the log can have been resolved here.
    pub fn apply(&self) -> Result<Option<std::io::PipeWriter>, ApplyError> {
        match self.kept.iter().find(|_| self.log.is_some()) {
            None => Ok(None),
            Some(mechanism) => Err(ApplyError {
                mechanism,
                detail: "needs Linux".into(),
            }),
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{leave_service_group, offer};

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::sys::{linux as sys, unix};
    use std::fs;
    use std::io;
    use std::process::{Command, Stdio};

    const TREE: &str = "/sys/fs/cgroup";
    /// Where the launcher itself waits: a group with groups below it that
    /// share out the processor may hold no process.
    const LAUNCHER: &str = "stit-launcher";

    pub fn offer(profile: &Profile) -> Offer {
        let limits = profile.limits.unwrap_or_default();
        if unix::effective_ids().0 != 0 {
            let no = || "the launcher was not started as root".to_string();
            return Offer {
                cpu: Err(no()),
                disk: Err(no()),
            };
        }
        Offer {
            cpu: if limits.cpu_percent == 0 {
                Err("not asked for".into())
            } else {
                group(&profile.workload)
            },
            disk: if limits.disk_bytes == 0 {
                Err("not asked for".into())
            } else {
                written(profile)
                    .iter()
                    .try_for_each(|p| match sys::user_quota_enforced(p) {
                        Ok(true) => Ok(()),
                        Ok(false) => Err(format!(
                            "no user quota on the file system of {}",
                            p.display()
                        )),
                        Err(e) => Err(format!("{}: {e}", p.display())),
                    })
            },
        }
    }

    /// The group below which this process may make others, and whether it was
    /// handed over by systemd.
    fn base() -> Result<(PathBuf, bool), String> {
        let own = fs::read_to_string("/proc/self/cgroup").map_err(|e| e.to_string())?;
        let own = own
            .lines()
            .find_map(|l| l.strip_prefix("0::/"))
            .ok_or("no cgroup v2")?;
        let tree = Path::new(TREE);
        let own = tree.join(own);
        for dir in own.ancestors().take_while(|d| *d != tree) {
            if sys::delegated(dir) {
                return Ok((dir.to_path_buf(), true));
            }
            // Leaving a service's group would put the workload out of reach
            // of whoever stops the service.
            if dir.extension().is_some_and(|x| x == "service") {
                return Err(format!(
                    "{} is not delegated (Delegate=cpu in the unit)",
                    dir.display()
                ));
            }
        }
        Ok((tree.to_path_buf(), false))
    }

    fn enter(dir: &Path) -> io::Result<()> {
        match fs::create_dir(dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        fs::write(dir.join("cgroup.procs"), "0")
    }

    fn has_cpu(file: &Path) -> io::Result<bool> {
        Ok(fs::read_to_string(file)?
            .split_whitespace()
            .any(|c| c == "cpu"))
    }

    /// Moves this process out of the group its service was given, so that
    /// groups can be made there.
    pub fn leave_service_group() -> Result<(), String> {
        let (base, delegated) = base()?;
        if delegated {
            enter(&base.join(LAUNCHER)).map_err(|e| format!("{}: {e}", base.display()))?;
        }
        Ok(())
    }

    /// Where the workload's group goes; processor time can be limited there.
    fn group(workload: &str) -> Result<PathBuf, String> {
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
        if workload.is_empty() || workload.len() > 128 || !workload.bytes().all(plain) {
            return Err("the workload's name cannot name a group".into());
        }
        let (base, _) = base()?;
        let at = |e: io::Error| format!("{}: {e}", base.display());
        if !has_cpu(&base.join("cgroup.controllers")).map_err(at)? {
            return Err(format!(
                "{} does not have the cpu controller",
                base.display()
            ));
        }
        let control = base.join("cgroup.subtree_control");
        if !has_cpu(&control).map_err(at)? {
            leave_service_group()?;
            fs::write(&control, "+cpu").map_err(at)?;
        }
        Ok(base.join(format!("stit-w-{workload}")))
    }

    impl Ceilings {
        /// Puts the limits in place for this process and what it starts. The
        /// returned pipe takes the workload's output, when it is kept here.
        pub fn apply(&self) -> Result<Option<io::PipeWriter>, ApplyError> {
            let fail = |mechanism: &'static str| {
                move |e: io::Error| ApplyError {
                    mechanism,
                    detail: e.to_string(),
                }
            };
            if let Some((uid, bytes, paths)) = &self.disk {
                for p in paths {
                    sys::set_user_quota(p, *uid, *bytes).map_err(fail(REQ_DISK))?;
                }
            }
            if let Some((dir, percent)) = &self.cpu {
                let max = format!("{} 100000", percent * 1000);
                let set = || {
                    match fs::create_dir(dir) {
                        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
                        _ => {}
                    }
                    let file = dir.join("cpu.max");
                    fs::write(&file, &max)?;
                    if fs::read_to_string(&file)?.trim() != max {
                        return Err(io::Error::other("the limit was not taken over"));
                    }
                    enter(dir)
                };
                set().map_err(fail(REQ_CPU))?;
            }
            let Some((file, bytes)) = &self.log else {
                return Ok(None);
            };
            let start = || {
                let (from, to) = io::pipe()?;
                let status = Command::new(std::env::current_exe()?)
                    .arg("log")
                    .arg("--file")
                    .arg(file)
                    .arg(format!("--max-bytes={bytes}"))
                    .env_clear()
                    .stdin(from)
                    .stdout(Stdio::null())
                    .status()?;
                if !status.success() {
                    return Err(io::Error::other("the log cannot be written"));
                }
                Ok(to)
            };
            start().map(Some).map_err(fail(REQ_LOG))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(ok: bool) -> Offer {
        let no = || Err("no".to_string());
        Offer {
            cpu: if ok { Ok("/g".into()) } else { no() },
            disk: if ok { Ok(()) } else { Err("no".into()) },
        }
    }

    fn profile(require: &str, user: &str) -> Profile {
        let doc = format!(
            r#"{{"workload":"w","require":[{require}]{user},"fs":{{"readWrite":["/srv/w","/dev/null"]}},
                "limits":{{"cpuPercent":50,"diskBytes":1048576,"logBytes":4096}}}}"#
        );
        Profile::parse(doc.as_bytes()).unwrap()
    }
    const USER: &str = r#","user":{"uid":2001,"gid":2001}"#;

    fn to(log: &str) -> Output {
        Output {
            log: Some(log.into()),
            bounded: false,
        }
    }

    #[test]
    fn what_the_host_offers_is_kept() {
        let c = resolve(&profile("", USER), &to("/var/log/w"), &offer(true));
        assert_eq!(c.kept, ["cpu_limit", "disk_limit", "log_limit"]);
        assert_eq!(c.cpu, Some(("/g".into(), 50)));
        assert_eq!(c.log, Some(("/var/log/w".into(), 4096)));
        if cfg!(unix) {
            assert_eq!(c.disk, Some((2001, 1 << 20, vec!["/srv/w".into()])));
        }
        let bounded = Output {
            log: None,
            bounded: true,
        };
        let c = resolve(&profile("", USER), &bounded, &offer(true));
        assert!(c.kept.contains(&"log_limit") && c.log.is_none());
    }

    #[test]
    fn what_cannot_be_kept_is_reported_and_blocks_when_required() {
        let c = resolve(&profile("", USER), &Output::default(), &offer(false));
        assert_eq!(c.skipped, ["cpu_limit", "disk_limit", "log_limit"]);
        assert!(c.kept.is_empty() && c.missing.is_empty() && c.cpu.is_none());
        let all = r#""cpu_limit","disk_limit","log_limit""#;
        let c = resolve(&profile(all, USER), &Output::default(), &offer(false));
        assert_eq!(c.missing, ["cpu_limit", "disk_limit", "log_limit"]);
        // Root could lift them again.
        for user in ["", r#","user":{"uid":0,"gid":0}"#] {
            let c = resolve(&profile("", user), &to("/var/log/w"), &offer(true));
            assert_eq!(c.skipped, ["cpu_limit", "disk_limit"], "{user}");
        }
        // The workload could replace the file.
        let c = resolve(&profile("", USER), &to("/srv/w/log"), &offer(true));
        assert_eq!(c.skipped, ["log_limit"]);
    }

    #[test]
    fn a_machine_has_its_own_disk() {
        let c = resolve(
            &profile(r#""microvm""#, ""),
            &to("/var/log/w"),
            &offer(true),
        );
        assert_eq!(c.kept, ["cpu_limit", "log_limit"]);
        assert!(c.disk.is_none() && c.skipped.is_empty());
    }
}
