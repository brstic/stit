//! The `stit-agent` binary end to end: `inventory` against the fixture tree
//! and `probe` against a stand-in launcher.

mod common;

use std::process::{Command, Output, Stdio};

use serde_json::{json, Value};

use common::fixture_root;

fn agent(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_stit-agent"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run stit-agent")
}

fn stdout_json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {:?}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn inventory_prints_the_contract_document() {
    let root = fixture_root();
    let out = agent(&["inventory", "--root", root.to_str().unwrap()]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = stdout_json(&out);
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "capabilities",
            "collectedAt",
            "connections",
            "host",
            "interfaces",
            "listeners",
            "unixSockets"
        ]
    );
    assert_eq!(
        v["host"],
        json!({"hostname": "web-01", "kernel": "6.8.0-45-generic", "os": "Ubuntu 24.04"})
    );
    assert_eq!(v["listeners"].as_array().unwrap().len(), 16);
    assert!(v["collectedAt"].as_i64().unwrap() > 1_700_000_000);
    assert_eq!(v["capabilities"]["nftables"], json!(true));
}

#[test]
fn inventory_of_the_live_host_succeeds() {
    let out = agent(&["inventory"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout_json(&out).get("listeners").is_some());
}

#[test]
fn usage_errors_exit_2_with_a_json_log_line() {
    for args in [
        &[][..],
        &["frobnicate"][..],
        &["inventory", "--root"][..],
        &["inventory", "--root", "/nonexistent-stit-root"][..],
        &["inventory", "extra"][..],
        &["probe", "--profile", "x.json"][..],
        &["probe", "--probes", "x.json"][..],
        &["run"][..],
    ] {
        let out = agent(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}");
        if !args.is_empty() {
            let line = String::from_utf8_lossy(&out.stderr);
            let v: Value = serde_json::from_str(line.trim())
                .unwrap_or_else(|e| panic!("{args:?}: {e}: {line:?}"));
            assert_eq!(v["level"], json!("error"));
        }
    }
}

#[test]
fn help_and_version() {
    let out = agent(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("stit-agent inventory"));
    let out = agent(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("stit-agent {}", env!("CARGO_PKG_VERSION"))
    );
}

#[cfg(unix)]
mod probe {
    use super::*;
    use common::TempDir;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Mutex;

    static SERIAL: Mutex<()> = Mutex::new(());

    fn stage(label: &str, script: &str) -> (TempDir, PathBuf, PathBuf, PathBuf) {
        let dir = TempDir::new(label);
        let bin = dir.path().join("fake-sandbox");
        fs::write(&bin, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        let profile = dir.path().join("profile.json");
        fs::write(&profile, r#"{"workload":"shop-web","profile":"isolated"}"#).unwrap();
        let probes = dir.path().join("probes.json");
        fs::write(&probes, "[]").unwrap();
        (dir, bin, profile, probes)
    }

    #[test]
    fn passing_probe_exits_0_and_prints_evidence() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, bin, profile, probes) = stage(
            "cli-pass",
            r#"echo '{"active":true,"results":[{"id":"fs.read-own","kind":"read","expect":"allowed","actual":"allowed","ok":true}],"passed":true}'"#,
        );
        let out = agent(&[
            "probe",
            "--profile",
            profile.to_str().unwrap(),
            "--probes",
            probes.to_str().unwrap(),
            "--sandbox-bin",
            bin.to_str().unwrap(),
            "--image-digest=sha256:1111",
            "--revision",
            "42",
            "--bundle-hash",
            "sha256:2222",
            "--instance",
            "agent-1",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v = stdout_json(&out);
        let collected_at = v["collectedAt"].as_i64().unwrap();
        assert!(collected_at > 1_700_000_000);
        assert_eq!(
            v,
            json!({
                // Taken from the profile file because no flags were given.
                "workload": "shop-web", "profile": "isolated",
                "imageDigest": "sha256:1111", "revision": 42, "bundleHash": "sha256:2222",
                "instance": "agent-1", "collectedAt": collected_at, "active": true, "passed": true,
                "results": [{"id": "fs.read-own", "kind": "read", "expect": "allowed", "actual": "allowed", "ok": true}]
            })
        );
    }

    #[test]
    fn inactive_profile_exits_1_and_names_the_reason_on_stderr() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, bin, profile, probes) = stage(
            "cli-inactive",
            "echo '{\"active\":false,\"missing\":[\"landlock\"],\"results\":[],\"passed\":false}'\nexit 78",
        );
        let out = agent(&[
            "probe",
            "--profile",
            profile.to_str().unwrap(),
            "--probes",
            probes.to_str().unwrap(),
            "--sandbox-bin",
            bin.to_str().unwrap(),
            "--workload",
            "other-name",
            "--profile-name",
            "strict",
        ]);
        assert_eq!(out.status.code(), Some(1));
        let v = stdout_json(&out);
        assert_eq!(v["active"], json!(false));
        assert_eq!(v["passed"], json!(false));
        assert_eq!(v["results"], json!([]));
        assert_eq!(v["workload"], json!("other-name"));
        assert_eq!(v["profile"], json!("strict"));
        let log: Value = serde_json::from_str(String::from_utf8_lossy(&out.stderr).trim()).unwrap();
        assert_eq!(log["reason"], json!("missing:landlock"));
    }

    #[test]
    fn missing_launcher_exits_1() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (dir, _bin, profile, probes) = stage("cli-missing", "exit 0");
        let missing = dir.path().join("nope");
        let out = agent(&[
            "probe",
            "--profile",
            profile.to_str().unwrap(),
            "--probes",
            probes.to_str().unwrap(),
            "--sandbox-bin",
            missing.to_str().unwrap(),
        ]);
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(stdout_json(&out)["active"], json!(false));
    }
}
