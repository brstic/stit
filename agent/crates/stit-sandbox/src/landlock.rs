//! Landlock enforcement (Linux only), built on the `landlock` crate.
//!
//! The ruleset is created in hard-requirement mode: the plan already decided
//! what this kernel can enforce, so anything the crate would have to drop is
//! an error here, never a silent downgrade.

use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use landlock::{
    Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
    PathFdError, Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, ABI,
};

use crate::plan::LandlockPlan;

/// Applies the Landlock part of a plan to the calling thread.
///
/// `interpreters` are ELF loaders that must stay executable for the allowed
/// programs to start. Returns human readable notes (skipped paths).
pub fn apply(plan: &LandlockPlan, interpreters: &[PathBuf]) -> Result<Vec<String>, String> {
    let abi = ABI::from(i32::try_from(plan.abi).unwrap_or(i32::MAX));
    let mut notes = Vec::new();

    let mut ruleset = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
    if plan.fs.is_some() {
        ruleset = ruleset
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| format!("handle fs access: {e}"))?;
    }
    if plan.net.is_some() {
        ruleset = ruleset
            .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
            .map_err(|e| format!("handle net access: {e}"))?;
    }
    let mut created = ruleset
        .create()
        .map_err(|e| format!("create ruleset: {e}"))?
        .no_new_privs(true);

    if let Some(fs) = &plan.fs {
        let read = AccessFs::ReadFile | AccessFs::ReadDir;
        let write = read | AccessFs::from_write(abi);
        let exec = AccessFs::Execute | AccessFs::ReadFile;
        for path in &fs.read_only {
            created = add_path(created, Path::new(path), read, abi, &mut notes)?;
        }
        for path in &fs.read_write {
            created = add_path(created, Path::new(path), write, abi, &mut notes)?;
        }
        for path in &fs.execute {
            created = add_path(created, Path::new(path), exec, abi, &mut notes)?;
        }
        for path in interpreters {
            created = add_path(created, path, exec, abi, &mut notes)?;
        }
    }
    if let Some(net) = &plan.net {
        for port in &net.connect_tcp_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(|e| format!("allow connect to tcp/{port}: {e}"))?;
        }
        for port in &net.bind_tcp_ports {
            created = created
                .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                .map_err(|e| format!("allow bind to tcp/{port}: {e}"))?;
        }
    }

    let status = created
        .restrict_self()
        .map_err(|e| format!("restrict self: {e}"))?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(format!("ruleset not fully enforced: {:?}", status.ruleset));
    }
    if !status.no_new_privs {
        return Err("no_new_privs not set by restrict_self".to_string());
    }
    Ok(notes)
}

/// Adds one allow rule. A path that does not exist grants nothing, so it is
/// skipped with a note (strictly tighter); any other failure is fatal.
fn add_path(
    created: RulesetCreated,
    path: &Path,
    access: BitFlags<AccessFs>,
    abi: ABI,
    notes: &mut Vec<String>,
) -> Result<RulesetCreated, String> {
    let fd = match PathFd::new(path) {
        Ok(fd) => fd,
        Err(PathFdError::OpenCall { source, .. }) if source.kind() == ErrorKind::NotFound => {
            notes.push(format!("{} does not exist, no rule added", path.display()));
            return Ok(created);
        }
        Err(e) => return Err(format!("open {}: {e}", path.display())),
    };
    // Directory-only rights on a file are an error in hard-requirement mode;
    // decide by what the descriptor really refers to, not by the name.
    let is_dir = fd
        .as_fd()
        .try_clone_to_owned()
        .and_then(|owned| File::from(owned).metadata())
        .map_err(|e| format!("stat {}: {e}", path.display()))?
        .is_dir();
    let access = if is_dir {
        access
    } else {
        access & AccessFs::from_file(abi)
    };
    if access.is_empty() {
        notes.push(format!(
            "{}: no applicable access rights, no rule added",
            path.display()
        ));
        return Ok(created);
    }
    created
        .add_rule(PathBeneath::new(fd, access))
        .map_err(|e| format!("allow {}: {e}", path.display()))
}
