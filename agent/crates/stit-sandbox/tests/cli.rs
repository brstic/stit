//! Behaviour of the binary that does not depend on Linux enforcement:
//! argument and file handling, exit statuses, the fail-closed refusal path
//! and environment filtering. Runs on every unix host.
#![cfg(unix)]

mod common;

use common::{check, probe, run, sandbox, Scratch};
use serde_json::json;

const CONTRACT_PROFILE: &str = r#"{"workload": "shop-web", "profile": "isolated",
 "require": ["no_new_privs", "landlock", "seccomp", "rlimits"],
 "user": {"uid": 2001, "gid": 2001},
 "fs": {"readOnly": ["/usr", "/lib", "/srv/shop/code"], "readWrite": ["/srv/shop/uploads"], "execute": ["/usr/bin/php"]},
 "net": {"connectTcpPorts": [8443], "bindTcpPorts": [9000]},
 "limits": {"memoryBytes": 536870912, "maxProcesses": 64, "maxOpenFiles": 1024, "maxFileBytes": 104857600},
 "seccomp": {"deny": ["ptrace", "mount", "bpf", "kexec_load", "init_module", "finit_module", "setns", "unshare"]},
 "env": {"allow": ["PATH", "LANG"], "set": {"APP_ENV": "production"}}}"#;

#[test]
fn usage_errors_exit_2_with_a_json_document() {
    for args in [
        &[][..],
        &["frobnicate"],
        &["check"],
        &["run", "--profile", "/x"],
        &["probe", "--profile", "/x"],
    ] {
        let r = sandbox(args, &[]);
        assert_eq!(r.code, 2, "{args:?}: {}", r.stderr);
        assert_eq!(
            r.json(),
            json!({"active": false, "error": "usage"}),
            "{args:?}"
        );
    }
    let r = sandbox(&["--help"], &[]);
    assert_eq!(r.code, 0);
    assert!(r.stdout.contains("stit-sandbox run"));
    let r = sandbox(&["--version"], &[]);
    assert_eq!(r.code, 0);
    assert!(r.stdout.starts_with("stit-sandbox "));
}

#[test]
fn unreadable_and_invalid_files_exit_2() {
    let dir = Scratch::new("files");
    let missing = dir.path("missing.json");
    let r = check(&missing);
    assert_eq!(
        (r.code, r.json()),
        (2, json!({"active": false, "error": "profile_unreadable"}))
    );

    for bad in [
        r#"{"workload":"w","surprise":true}"#,
        r#"{"workload":"a","workload":"b"}"#,
        r#"{"fs":{"readOnly":["relative/path"]}}"#,
        r#"{"require":["landlock"]}"#,
        r#"[]"#,
        r#"{} trailing"#,
        "",
    ] {
        let profile = dir.write("bad.json", bad);
        let r = check(&profile);
        assert_eq!(
            (r.code, r.json()),
            (2, json!({"active": false, "error": "profile_invalid"})),
            "{bad}"
        );
        // The same profile never starts anything.
        let marker = dir.path("marker");
        let r = run(&profile, &["/usr/bin/touch", marker.to_str().unwrap()], &[]);
        assert_eq!(r.code, 2, "{bad}");
        assert!(
            !marker.exists(),
            "{bad}: command ran despite an invalid profile"
        );
    }

    let profile = dir.write("ok.json", "{}");
    let r = probe(&profile, &missing);
    assert_eq!(
        (r.code, r.json()),
        (2, json!({"active": false, "error": "probes_unreadable"}))
    );
    for bad in [
        r#"{"id":"a"}"#,
        r#"[{"id":"a","kind":"read","path":"/x","expect":"perhaps"}]"#,
        r#"[{"id":"a","kind":"read","path":"/x","expect":"denied","x":1}]"#,
    ] {
        let probes = dir.write("probes.json", bad);
        let r = probe(&profile, &probes);
        assert_eq!(
            (r.code, r.json()),
            (2, json!({"active": false, "error": "probes_invalid"})),
            "{bad}"
        );
    }
}

#[test]
fn an_unknown_requirement_is_never_satisfied() {
    // Holds on every OS and kernel: a token this build does not know blocks.
    let dir = Scratch::new("unknown-req");
    let profile = dir.write(
        "p.json",
        r#"{"workload":"w","require":["quantum_isolation"]}"#,
    );

    let r = check(&profile);
    assert_eq!(r.code, 78, "{}", r.stderr);
    let doc = r.json();
    assert_eq!(doc["active"], false);
    assert!(
        doc["missing"]
            .as_array()
            .unwrap()
            .contains(&json!("quantum_isolation")),
        "{doc}"
    );

    let marker = dir.path("marker");
    let r = run(&profile, &["/usr/bin/touch", marker.to_str().unwrap()], &[]);
    assert_eq!(r.code, 78);
    assert_eq!(r.json()["active"], false);
    assert!(
        !marker.exists(),
        "workload started although a requirement is missing"
    );

    let probes = dir.write(
        "probes.json",
        r#"[{"id":"r","kind":"read","path":"/","expect":"allowed"}]"#,
    );
    let r = probe(&profile, &probes);
    assert_eq!(r.code, 78);
    let doc = r.json();
    assert_eq!(
        (&doc["active"], &doc["passed"], &doc["results"]),
        (&json!(false), &json!(false), &json!([]))
    );
    assert!(doc["missing"]
        .as_array()
        .unwrap()
        .contains(&json!("quantum_isolation")));
}

#[test]
fn environment_is_filtered_and_argv_passed_through() {
    // Only `env` is configured, so this runs everywhere (on Linux
    // no_new_privs is applied as well).
    let dir = Scratch::new("env");
    let profile = dir.write(
        "p.json",
        r#"{"workload":"w","env":{"allow":["KEEP","NOT_SET"],"set":{"APP_ENV":"production"}}}"#,
    );
    let script = r#"echo "${KEEP-unset}|${SECRET-unset}|${APP_ENV-unset}|${NOT_SET-unset}|$1|$2""#;
    let r = run(
        &profile,
        &["/bin/sh", "-c", script, "sh", "first arg", "--profile"],
        &[("KEEP", "kept"), ("SECRET", "hunter2"), ("APP_ENV", "dev")],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout,
        "kept|unset|production|unset|first arg|--profile\n"
    );

    // Without an env section nothing is inherited at all.
    let profile = dir.write("bare.json", r#"{"workload":"w"}"#);
    let r = run(
        &profile,
        &["/bin/sh", "-c", r#"echo "${KEEP-unset}""#],
        &[("KEEP", "kept")],
    );
    assert_eq!((r.code, r.stdout.as_str()), (0, "unset\n"), "{}", r.stderr);
}

#[test]
fn exit_status_of_the_workload_and_missing_commands() {
    let dir = Scratch::new("exit");
    let profile = dir.write("p.json", r#"{"workload":"w"}"#);
    let r = run(&profile, &["/bin/sh", "-c", "exit 7"], &[]);
    assert_eq!(r.code, 7, "{}", r.stderr);
    assert_eq!(r.stdout, "");
    let r = run(&profile, &["/nonexistent/stit/command"], &[]);
    assert_eq!(r.code, 127);
    let r = run(&profile, &["stit-no-such-command-anywhere"], &[]);
    assert_eq!(r.code, 127);
    // Bare names are resolved through the workload's PATH, not the launcher's.
    let profile = dir.write(
        "path.json",
        r#"{"workload":"w","env":{"set":{"PATH":"/bin:/usr/bin"}}}"#,
    );
    let r = run(
        &profile,
        &["sh", "-c", "exit 3"],
        &[("PATH", "/nonexistent")],
    );
    assert_eq!(r.code, 3, "{}", r.stderr);
}

#[cfg(not(target_os = "linux"))]
mod off_linux {
    use super::*;

    #[test]
    fn contract_profile_is_refused_with_every_mechanism_missing() {
        let dir = Scratch::new("off-linux");
        let profile = dir.write("p.json", CONTRACT_PROFILE);
        let r = check(&profile);
        assert_eq!(r.code, 78);
        assert_eq!(
            r.stdout.trim(),
            r#"{"active":false,"missing":["rlimits","no_new_privs","landlock","landlock_net","seccomp","dedicated_user"]}"#
        );
        let marker = dir.path("marker");
        let r = run(&profile, &["/usr/bin/touch", marker.to_str().unwrap()], &[]);
        assert_eq!(r.code, 78);
        assert_eq!(r.json()["active"], false);
        assert!(!marker.exists());
    }

    #[test]
    fn optional_mechanisms_are_reported_but_do_not_block() {
        let dir = Scratch::new("off-linux-opt");
        let file = dir.write("data", "x");
        let profile = dir.write(
            "p.json",
            r#"{"workload":"w","seccomp":{"deny":["ptrace"]},"limits":{"maxOpenFiles":64}}"#,
        );
        let r = check(&profile);
        assert_eq!(r.code, 0);
        assert_eq!(
            r.stdout.trim(),
            r#"{"active":false,"missing":["rlimits","no_new_privs","seccomp"]}"#
        );

        // Probes still run (unsandboxed) and say so.
        let probes = dir.write(
            "probes.json",
            &format!(
                r#"[{{"id":"own","kind":"read","path":"{f}","expect":"allowed"}},{{"id":"gone","kind":"read","path":"{f}.missing","expect":"denied"}}]"#,
                f = file.display()
            ),
        );
        let r = probe(&profile, &probes);
        assert_eq!(r.code, 1, "{}", r.stderr);
        let doc = r.json();
        assert_eq!(doc["active"], false);
        assert_eq!(doc["passed"], false);
        assert_eq!(
            doc["missing"],
            json!(["rlimits", "no_new_privs", "seccomp"])
        );
        assert_eq!(
            common::result(&doc, "own"),
            &json!({"id":"own","kind":"read","expect":"allowed","actual":"allowed","ok":true})
        );
        assert_eq!(
            common::result(&doc, "gone"),
            &json!({"id":"gone","kind":"read","expect":"denied","actual":"error","errno":"ENOENT","ok":false})
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn contract_profile_check_is_consistent_with_the_kernel() {
    // What the kernel offers varies; the document must be well-formed and the
    // exit status must agree with it. Unprivileged, `user` cannot be applied,
    // so the profile is never fully active here.
    let dir = Scratch::new("linux-contract");
    let profile = dir.write("p.json", CONTRACT_PROFILE);
    let r = check(&profile);
    let doc = r.json();
    let missing: Vec<&str> = doc["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.as_str().unwrap())
        .collect();
    assert_eq!(doc["active"], json!(missing.is_empty()));
    let required = [
        "no_new_privs",
        "landlock",
        "landlock_net",
        "seccomp",
        "rlimits",
    ];
    let blocked = missing
        .iter()
        .any(|m| required.contains(m) || m.starts_with("seccomp:"));
    assert_eq!(r.code, if blocked { 78 } else { 0 }, "{doc}");
}
