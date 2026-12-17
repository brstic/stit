//! `evidence::collect` against stand-in launchers: small shell scripts that
//! behave like `stit-sandbox probe` in each of its outcomes. The real
//! launcher only enforces anything on Linux; what is tested here is how the
//! agent treats its output.
#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use stit_agent::evidence::{self, Collected, EvidenceMeta, ProbeRun};

use common::TempDir;

/// Writing an executable and running it right away races with other threads
/// forking (ETXTBSY); the tests in this file therefore run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

struct Stage {
    dir: TempDir,
    bin: PathBuf,
    profile: PathBuf,
    probes: PathBuf,
}

/// Creates a fake launcher from a shell script body plus profile/probe files.
fn stage(label: &str, script: &str) -> Stage {
    let dir = TempDir::new(label);
    let bin = dir.path().join("fake-sandbox");
    fs::write(&bin, format!("#!/bin/sh\n{script}\n")).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let profile = dir.path().join("shop-web.json");
    fs::write(
        &profile,
        r#"{"workload":"shop-web","profile":"isolated","require":["landlock"]}"#,
    )
    .unwrap();
    let probes = dir.path().join("shop-web.probes.json");
    fs::write(
        &probes,
        r#"[{"id":"fs.read-own","kind":"read","path":"/etc/hostname","expect":"allowed"}]"#,
    )
    .unwrap();
    Stage {
        dir,
        bin,
        profile,
        probes,
    }
}

fn meta() -> EvidenceMeta {
    EvidenceMeta {
        workload: "shop-web".into(),
        profile: "isolated".into(),
        image_digest: "sha256:1111".into(),
        revision: 42,
        bundle_hash: "sha256:2222".into(),
        instance: "agent-1".into(),
        collected_at: 1_797_465_600,
    }
}

fn run(stage: &Stage, timeout: Duration) -> Collected {
    evidence::collect(
        meta(),
        &ProbeRun {
            sandbox_bin: &stage.bin,
            profile_path: &stage.profile,
            probes_path: &stage.probes,
            timeout,
        },
    )
}

const TEN_S: Duration = Duration::from_secs(10);

#[test]
fn active_and_passed() {
    let _g = serial();
    // The script also checks the command line it is given.
    let s = stage(
        "pass",
        r#"[ "$1" = probe ] && [ "$2" = --profile ] && [ -f "$3" ] && [ "$4" = --probes ] && [ -f "$5" ] && [ $# -eq 5 ] || { echo '{"active":false,"error":"bad_args"}'; exit 2; }
cat <<'JSON'
{"active":true,"results":[{"id":"fs.read-other-app","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true},{"id":"fs.read-own","kind":"read","expect":"allowed","actual":"allowed","ok":true}],"passed":true}
JSON
exit 0"#,
    );
    let c = run(&s, TEN_S);
    assert_eq!(c.inactive_reason, None);
    assert!(c.evidence.active && c.evidence.passed);
    assert_eq!(c.evidence.results.len(), 2);
    assert_eq!(c.evidence.results[0].errno.as_deref(), Some("EACCES"));
    assert_eq!(
        (
            c.evidence.workload.as_str(),
            c.evidence.profile.as_str(),
            c.evidence.revision,
            c.evidence.instance.as_str()
        ),
        ("shop-web", "isolated", 42, "agent-1")
    );
}

#[test]
fn active_but_a_probe_did_not_match() {
    let _g = serial();
    let s = stage(
        "mismatch",
        r#"echo '{"active":true,"results":[{"id":"sock.control","kind":"connect_unix","expect":"denied","actual":"allowed","ok":false}],"passed":false}'
exit 1"#,
    );
    let c = run(&s, TEN_S);
    assert_eq!(c.inactive_reason, None);
    assert!(c.evidence.active);
    assert!(!c.evidence.passed);
    assert_eq!(c.evidence.results[0].actual, "allowed");
}

#[test]
fn lying_launcher_does_not_pass() {
    let _g = serial();
    // Says passed and exits 0, but the result itself does not match.
    let s = stage(
        "liar",
        r#"echo '{"active":true,"results":[{"id":"a","kind":"read","expect":"denied","actual":"allowed","ok":true}],"passed":true}'
exit 0"#,
    );
    let c = run(&s, TEN_S);
    assert!(c.evidence.active);
    assert!(!c.evidence.passed);

    // Says passed with matching results, but exits 1.
    let s = stage(
        "liar-exit",
        r#"echo '{"active":true,"results":[{"id":"a","kind":"read","expect":"denied","actual":"denied","ok":true}],"passed":true}'
exit 1"#,
    );
    let c = run(&s, TEN_S);
    assert!(c.evidence.active);
    assert!(!c.evidence.passed);
}

#[test]
fn inactive_profile_exit_78() {
    let _g = serial();
    let s = stage(
        "inactive",
        r#"echo '{"active":false,"missing":["landlock","seccomp"],"results":[],"passed":false}'
exit 78"#,
    );
    let c = run(&s, TEN_S);
    assert!(!c.evidence.active);
    assert!(!c.evidence.passed);
    assert!(c.evidence.results.is_empty());
    assert_eq!(
        c.inactive_reason.as_deref(),
        Some("missing:landlock,seccomp")
    );
}

#[test]
fn launcher_usage_error_exit_2() {
    let _g = serial();
    let s = stage(
        "usage",
        "echo '{\"active\":false,\"error\":\"profile_invalid\"}'\nexit 2",
    );
    let c = run(&s, TEN_S);
    assert!(!c.evidence.active);
    assert_eq!(
        c.inactive_reason.as_deref(),
        Some("probe_error:profile_invalid")
    );
}

#[test]
fn garbage_and_empty_output() {
    let _g = serial();
    for (label, script) in [
        ("garbage", "echo 'Segmentation fault'\nexit 139"),
        ("empty", "exit 0"),
        ("crash", "kill -9 $$"),
        (
            "two-docs",
            "echo '{\"active\":true,\"results\":[],\"passed\":true}{\"active\":true}'\nexit 0",
        ),
    ] {
        let s = stage(label, script);
        let c = run(&s, TEN_S);
        assert!(!c.evidence.active, "{label}");
        assert!(!c.evidence.passed, "{label}");
        assert_eq!(
            c.inactive_reason.as_deref(),
            Some("probe_output_invalid"),
            "{label}"
        );
    }
}

#[test]
fn active_claim_from_a_killed_launcher_is_not_believed() {
    let _g = serial();
    let s = stage(
        "signal",
        "echo '{\"active\":true,\"results\":[],\"passed\":true}'\nkill -9 $$",
    );
    let c = run(&s, TEN_S);
    assert!(!c.evidence.active);
    assert_eq!(c.inactive_reason.as_deref(), Some("probe_output_invalid"));
}

#[test]
fn oversized_output_is_refused() {
    let _g = serial();
    let s = stage("huge", "head -c 3000000 /dev/zero | tr '\\0' ' '\necho '{\"active\":true,\"results\":[],\"passed\":true}'\nexit 0");
    let c = run(&s, TEN_S);
    assert!(!c.evidence.active);
    assert_eq!(c.inactive_reason.as_deref(), Some("probe_output_invalid"));
}

#[test]
fn hung_launcher_is_killed_at_the_timeout() {
    let _g = serial();
    let s = stage(
        "hang",
        "sleep 30\necho '{\"active\":true,\"results\":[],\"passed\":true}'\nexit 0",
    );
    let started = Instant::now();
    let c = run(&s, Duration::from_millis(300));
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    assert!(!c.evidence.active);
    assert!(!c.evidence.passed);
    assert_eq!(c.inactive_reason.as_deref(), Some("probe_timeout"));
}

#[test]
fn output_pipe_held_open_by_a_leftover_process() {
    let _g = serial();
    // The launcher exits at once but a background child keeps stdout open:
    // the agent must not wait for it.
    let s = stage(
        "leftover",
        "sleep 30 &\necho '{\"active\":true,\"results\":[],\"passed\":true}'\nexit 0",
    );
    let started = Instant::now();
    let c = run(&s, TEN_S);
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "{:?}",
        started.elapsed()
    );
    assert!(!c.evidence.active);
    assert_eq!(c.inactive_reason.as_deref(), Some("probe_output_invalid"));
}

#[test]
fn not_executable_or_missing_launcher() {
    let _g = serial();
    let s = stage("noexec", "exit 0");
    fs::set_permissions(&s.bin, fs::Permissions::from_mode(0o644)).unwrap();
    let c = run(&s, TEN_S);
    assert_eq!(c.inactive_reason.as_deref(), Some("probe_spawn_failed"));

    let missing = s.dir.path().join("does-not-exist");
    let c = evidence::collect(
        meta(),
        &ProbeRun {
            sandbox_bin: &missing,
            profile_path: &s.profile,
            probes_path: &s.probes,
            timeout: TEN_S,
        },
    );
    assert!(!c.evidence.active && !c.evidence.passed);
    assert_eq!(c.inactive_reason.as_deref(), Some("probe_spawn_failed"));
}

#[test]
fn default_sandbox_bin_is_named_stit_sandbox() {
    let bin = evidence::default_sandbox_bin();
    assert_eq!(
        bin.file_name().and_then(|n| n.to_str()),
        Some("stit-sandbox")
    );
    assert!(bin == Path::new("stit-sandbox") || bin.is_file());
}
