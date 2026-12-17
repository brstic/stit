//! Shared helpers for the integration tests: a scratch directory and a thin
//! wrapper around the built `stit-sandbox` binary.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

pub const BIN: &str = env!("CARGO_BIN_EXE_stit-sandbox");

static SEQ: AtomicU32 = AtomicU32::new(0);

/// A unique directory under the system temp dir, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "stit-sb-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        // Resolve symlinks (/tmp -> /private/tmp on macOS) so that paths in
        // profiles are the real ones.
        Scratch(dir.canonicalize().expect("canonicalize scratch dir"))
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn str(&self, name: &str) -> String {
        self.path(name).to_str().expect("utf-8 path").to_string()
    }

    pub fn write(&self, name: &str, content: &str) -> PathBuf {
        let p = self.path(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent");
        }
        std::fs::write(&p, content).expect("write file");
        p
    }

    pub fn mkdir(&self, name: &str) -> PathBuf {
        let p = self.path(name);
        std::fs::create_dir_all(&p).expect("mkdir");
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What one invocation produced.
pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    /// stdout parsed as the single JSON document the tool promises.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_str(self.stdout.trim()).unwrap_or_else(|e| {
            panic!(
                "stdout is not JSON ({e}): {:?}\nstderr: {}",
                self.stdout, self.stderr
            )
        })
    }
}

fn finish(out: Output) -> Run {
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Runs the binary with `args` and a clean, explicit environment.
pub fn sandbox(args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    finish(cmd.output().expect("spawn stit-sandbox"))
}

pub fn check(profile: &Path) -> Run {
    sandbox(&["check", "--profile", profile.to_str().unwrap()], &[])
}

pub fn probe(profile: &Path, probes: &Path) -> Run {
    sandbox(
        &[
            "probe",
            "--profile",
            profile.to_str().unwrap(),
            "--probes",
            probes.to_str().unwrap(),
            "--connect-timeout-ms",
            "500",
        ],
        &[],
    )
}

pub fn run(profile: &Path, command: &[&str], env: &[(&str, &str)]) -> Run {
    let mut args = vec!["run", "--profile", profile.to_str().unwrap(), "--"];
    args.extend_from_slice(command);
    sandbox(&args, env)
}

/// Looks up one result by probe id.
pub fn result<'a>(doc: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    doc["results"]
        .as_array()
        .expect("results array")
        .iter()
        .find(|r| r["id"] == id)
        .unwrap_or_else(|| panic!("no result for probe {id}: {doc}"))
}
