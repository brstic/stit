//! Isolation evidence (contracts §7.2).
//!
//! The agent does not judge a sandbox by its configuration. It runs
//! `stit-sandbox probe`, which applies the workload's profile to itself and
//! then *attempts* every listed action from inside, and reports what actually
//! happened.
//!
//! The probe output is treated as untrusted input: it is size limited, parsed
//! into known fields only, and the verdict is recomputed here. A profile
//! counts as passed only when the launcher says it is active, exited with
//! status 0 and every single result matches its expectation. Anything else —
//! a missing binary, a timeout, unparsable output — is reported as *not
//! active, not passed*, never as success.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::sys;

/// Largest probe output accepted.
const MAX_OUTPUT_BYTES: u64 = 1 << 20;
/// Most results accepted from one probe run.
const MAX_RESULTS: usize = 1024;
/// Longest string kept from a result field.
const MAX_FIELD_CHARS: usize = 512;
/// How long to wait for the output pipe to close after the launcher exited.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// What the evidence is about; supplied by the caller from the active bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EvidenceMeta {
    pub workload: String,
    pub profile: String,
    pub image_digest: String,
    pub revision: i64,
    pub bundle_hash: String,
    pub instance: String,
    pub collected_at: i64,
}

/// One invocation of `stit-sandbox probe`.
#[derive(Debug, Clone, Copy)]
pub struct ProbeRun<'a> {
    pub sandbox_bin: &'a Path,
    pub profile_path: &'a Path,
    pub probes_path: &'a Path,
    /// The launcher is killed when it runs longer than this.
    pub timeout: Duration,
}

/// Outcome of one probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub kind: String,
    /// `allowed` or `denied`.
    pub expect: String,
    /// `allowed`, `denied` or `error`.
    pub actual: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno: Option<String>,
    pub ok: bool,
}

/// The evidence record reported through sync. Serialises to exactly the keys
/// of contracts §7.2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub workload: String,
    pub profile: String,
    pub image_digest: String,
    pub revision: i64,
    pub bundle_hash: String,
    pub instance: String,
    pub collected_at: i64,
    pub active: bool,
    pub passed: bool,
    pub results: Vec<ProbeResult>,
}

/// Evidence plus, when the profile is not active, the reason to put into the
/// `sandbox.inactive` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Collected {
    pub evidence: Evidence,
    /// `missing:<mechanism,…>`, `probe_error:<code>`, `probe_timeout`,
    /// `probe_spawn_failed`, `probe_output_invalid` or `inactive`.
    pub inactive_reason: Option<String>,
}

/// `stit-sandbox` next to the running executable when it exists there,
/// otherwise the bare name (resolved through `PATH` when spawned).
pub fn default_sandbox_bin() -> PathBuf {
    const NAME: &str = "stit-sandbox";
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join(NAME);
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    PathBuf::from(NAME)
}

/// Runs the probe and wraps its verdict. Blocks for at most `run.timeout`
/// plus a short grace period; never panics.
pub fn collect(meta: EvidenceMeta, run: &ProbeRun<'_>) -> Collected {
    match execute(run) {
        Execution::SpawnFailed => inactive(meta, "probe_spawn_failed".to_owned()),
        Execution::TimedOut => inactive(meta, "probe_timeout".to_owned()),
        Execution::OutputUnusable => inactive(meta, "probe_output_invalid".to_owned()),
        Execution::Finished { exit_code, stdout } => interpret_output(meta, exit_code, &stdout),
    }
}

/// Turns the launcher's exit status and standard output into evidence. This
/// is the whole trust decision and has no side effects.
pub fn interpret_output(meta: EvidenceMeta, exit_code: Option<i32>, stdout: &[u8]) -> Collected {
    if stdout.len() as u64 > MAX_OUTPUT_BYTES {
        return inactive(meta, "probe_output_invalid".to_owned());
    }
    let Ok(out) = serde_json::from_slice::<ProbeOutput>(stdout) else {
        return inactive(meta, "probe_output_invalid".to_owned());
    };

    if !out.active {
        let reason = if !out.missing.is_empty() {
            let list: Vec<String> = out.missing.iter().take(32).map(|m| token(m)).collect();
            format!("missing:{}", list.join(","))
        } else if let Some(code) = out.error.as_deref().filter(|c| !c.is_empty()) {
            format!("probe_error:{}", token(code))
        } else {
            "inactive".to_owned()
        };
        // The launcher also probes when only mechanisms the profile does not
        // *require* are missing (exit status 0 or 1). What it observed is
        // kept for diagnosis, but a profile that is not fully in force is
        // never reported as active or passed.
        let results = if matches!(exit_code, Some(0) | Some(1)) && out.results.len() <= MAX_RESULTS
        {
            sanitize(out.results)
        } else {
            Vec::new()
        };
        return Collected {
            evidence: build(meta, false, false, results),
            inactive_reason: Some(reason),
        };
    }

    // An active profile exits 0 (all probes matched) or 1 (some did not).
    // Any other status contradicts the output and nothing in it is believed.
    if !matches!(exit_code, Some(0) | Some(1)) || out.results.len() > MAX_RESULTS {
        return inactive(meta, "probe_output_invalid".to_owned());
    }

    let results = sanitize(out.results);
    let passed = exit_code == Some(0) && results.iter().all(|r| r.ok);
    Collected {
        evidence: build(meta, true, passed, results),
        inactive_reason: None,
    }
}

/// Bounds every field and recomputes each verdict.
fn sanitize(results: Vec<ProbeResult>) -> Vec<ProbeResult> {
    results
        .into_iter()
        .map(|r| {
            let expect = bounded(&r.expect);
            let actual = bounded(&r.actual);
            // Recomputed: the launcher's own `ok` can only make it worse.
            let ok = r.ok && actual == expect && matches!(expect.as_str(), "allowed" | "denied");
            ProbeResult {
                id: bounded(&r.id),
                kind: bounded(&r.kind),
                expect,
                actual,
                errno: r.errno.map(|e| bounded(&e)).filter(|e| !e.is_empty()),
                ok,
            }
        })
        .collect()
}

/// What `stit-sandbox probe` prints. Unknown members are ignored; a repeated
/// known member is an error.
#[derive(Deserialize)]
struct ProbeOutput {
    active: bool,
    #[serde(default)]
    results: Vec<ProbeResult>,
    #[serde(default)]
    missing: Vec<String>,
    #[serde(default)]
    error: Option<String>,
}

fn build(meta: EvidenceMeta, active: bool, passed: bool, results: Vec<ProbeResult>) -> Evidence {
    Evidence {
        workload: meta.workload,
        profile: meta.profile,
        image_digest: meta.image_digest,
        revision: meta.revision,
        bundle_hash: meta.bundle_hash,
        instance: meta.instance,
        collected_at: meta.collected_at,
        active,
        passed,
        results,
    }
}

fn inactive(meta: EvidenceMeta, reason: String) -> Collected {
    Collected {
        evidence: build(meta, false, false, Vec::new()),
        inactive_reason: Some(reason),
    }
}

fn bounded(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_FIELD_CHARS)
        .collect()
}

/// Reduces a string from the launcher to a short identifier that is safe to
/// embed in an event reason.
fn token(s: &str) -> String {
    let t: String = s
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() {
        "unknown".to_owned()
    } else {
        t
    }
}

enum Execution {
    SpawnFailed,
    TimedOut,
    OutputUnusable,
    Finished {
        exit_code: Option<i32>,
        stdout: Vec<u8>,
    },
}

fn execute(run: &ProbeRun<'_>) -> Execution {
    let mut cmd = Command::new(run.sandbox_bin);
    cmd.arg("probe")
        .arg("--profile")
        .arg(run.profile_path)
        .arg("--probes")
        .arg(run.probes_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    #[cfg(unix)]
    {
        // Own process group, so a timeout can take down the launcher together
        // with anything it forked.
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return Execution::SpawnFailed,
    };
    let Some(pipe) = child.stdout.take() else {
        kill(&mut child);
        return Execution::SpawnFailed;
    };

    // Read in a helper thread so a chatty launcher cannot block on a full
    // pipe while this thread waits for it to exit.
    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    let reader = thread::Builder::new()
        .name("stit-probe-output".to_owned())
        .spawn(move || {
            let mut buf = Vec::new();
            let read = pipe.take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut buf);
            let _ = tx.send(read.ok().map(|_| buf));
        });
    if reader.is_err() {
        kill(&mut child);
        return Execution::SpawnFailed;
    }

    let deadline = Instant::now() + run.timeout;
    let mut pause = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill(&mut child);
                    return Execution::TimedOut;
                }
                thread::sleep(pause.min(deadline - now));
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            Err(_) => {
                kill(&mut child);
                return Execution::OutputUnusable;
            }
        }
    };

    match rx.recv_timeout(DRAIN_GRACE) {
        Ok(Some(stdout)) if stdout.len() as u64 <= MAX_OUTPUT_BYTES => Execution::Finished {
            exit_code: status.code(),
            stdout,
        },
        Ok(_) => Execution::OutputUnusable,
        Err(_) => {
            // The launcher exited but something it started still holds the
            // pipe open: end that too and give up on the output.
            sys::kill_group(child.id());
            Execution::OutputUnusable
        }
    }
}

fn kill(child: &mut Child) {
    sys::kill_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> EvidenceMeta {
        EvidenceMeta {
            workload: "shop-web".into(),
            profile: "isolated".into(),
            image_digest: "sha256:abc".into(),
            revision: 42,
            bundle_hash: "sha256:def".into(),
            instance: "agent-1".into(),
            collected_at: 1_797_465_600,
        }
    }

    const PASSING: &str = r#"{"active":true,"results":[
        {"id":"fs.read-other-app","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true},
        {"id":"fs.read-own","kind":"read","expect":"allowed","actual":"allowed","ok":true}],"passed":true}"#;

    #[test]
    fn passing_probe_becomes_contract_shaped_evidence() {
        let c = interpret_output(meta(), Some(0), PASSING.as_bytes());
        assert_eq!(c.inactive_reason, None);
        assert_eq!(
            serde_json::to_value(&c.evidence).unwrap(),
            serde_json::json!({
                "workload": "shop-web", "profile": "isolated", "imageDigest": "sha256:abc",
                "revision": 42, "bundleHash": "sha256:def", "instance": "agent-1",
                "collectedAt": 1_797_465_600i64, "active": true, "passed": true,
                "results": [
                    {"id": "fs.read-other-app", "kind": "read", "expect": "denied", "actual": "denied", "errno": "EACCES", "ok": true},
                    {"id": "fs.read-own", "kind": "read", "expect": "allowed", "actual": "allowed", "ok": true}
                ]
            })
        );
    }

    #[test]
    fn evidence_has_exactly_the_contract_keys() {
        let c = interpret_output(meta(), Some(0), PASSING.as_bytes());
        let v = serde_json::to_value(&c.evidence).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "active",
                "bundleHash",
                "collectedAt",
                "imageDigest",
                "instance",
                "passed",
                "profile",
                "results",
                "revision",
                "workload"
            ]
        );
    }

    #[test]
    fn passed_is_recomputed_not_believed() {
        // The launcher claims passed, but one result does not match.
        let out = r#"{"active":true,"results":[
            {"id":"a","kind":"read","expect":"denied","actual":"allowed","ok":false}],"passed":true}"#;
        let c = interpret_output(meta(), Some(0), out.as_bytes());
        assert!(c.evidence.active);
        assert!(!c.evidence.passed);

        // `ok` contradicts expect/actual: recomputed to false.
        let out = r#"{"active":true,"results":[
            {"id":"a","kind":"read","expect":"denied","actual":"allowed","ok":true}],"passed":true}"#;
        let c = interpret_output(meta(), Some(0), out.as_bytes());
        assert!(!c.evidence.passed);
        assert!(!c.evidence.results[0].ok);

        // The launcher's own `ok: false` is never upgraded.
        let out = r#"{"active":true,"results":[
            {"id":"a","kind":"read","expect":"denied","actual":"denied","ok":false}],"passed":true}"#;
        let c = interpret_output(meta(), Some(0), out.as_bytes());
        assert!(!c.evidence.passed);

        // Expectation outside the vocabulary can never be satisfied.
        let out = r#"{"active":true,"results":[
            {"id":"a","kind":"read","expect":"whatever","actual":"whatever","ok":true}],"passed":true}"#;
        let c = interpret_output(meta(), Some(0), out.as_bytes());
        assert!(!c.evidence.passed);

        // An `error` outcome never matches.
        let out = r#"{"active":true,"results":[
            {"id":"a","kind":"exec","expect":"denied","actual":"error","errno":"EAGAIN","ok":false}],"passed":false}"#;
        let c = interpret_output(meta(), Some(1), out.as_bytes());
        assert!(c.evidence.active);
        assert!(!c.evidence.passed);
        assert_eq!(c.evidence.results[0].errno.as_deref(), Some("EAGAIN"));
    }

    #[test]
    fn non_zero_exit_never_passes() {
        let c = interpret_output(meta(), Some(1), PASSING.as_bytes());
        assert!(c.evidence.active);
        assert!(!c.evidence.passed);
        assert_eq!(c.evidence.results.len(), 2);
    }

    #[test]
    fn active_output_with_contradicting_status_is_invalid() {
        for code in [Some(78), Some(2), Some(127), None] {
            let c = interpret_output(meta(), code, PASSING.as_bytes());
            assert!(!c.evidence.active, "{code:?}");
            assert!(!c.evidence.passed);
            assert!(c.evidence.results.is_empty());
            assert_eq!(c.inactive_reason.as_deref(), Some("probe_output_invalid"));
        }
    }

    #[test]
    fn inactive_profile_reports_missing_mechanisms() {
        let out =
            br#"{"active":false,"missing":["landlock","seccomp"],"results":[],"passed":false}"#;
        let c = interpret_output(meta(), Some(78), out);
        assert!(!c.evidence.active);
        assert!(!c.evidence.passed);
        assert_eq!(
            c.inactive_reason.as_deref(),
            Some("missing:landlock,seccomp")
        );
        assert_eq!(c.evidence.workload, "shop-web");
    }

    #[test]
    fn inactive_is_never_passed_whatever_it_claims() {
        let out = br#"{"active":false,"missing":["landlock"],"results":[{"id":"a","kind":"read","expect":"denied","actual":"denied","ok":true}],"passed":true}"#;
        let c = interpret_output(meta(), Some(0), out);
        assert!(!c.evidence.active);
        assert!(!c.evidence.passed);
        // Only a non-required mechanism was missing, so the launcher still
        // probed: its observations are kept, the verdict is not.
        assert_eq!(c.evidence.results.len(), 1);
        assert_eq!(c.inactive_reason.as_deref(), Some("missing:landlock"));
        // With the "nothing was started" status the results are not believed.
        let c = interpret_output(meta(), Some(78), out);
        assert!(!c.evidence.active && !c.evidence.passed && c.evidence.results.is_empty());
    }

    #[test]
    fn launcher_errors_are_reported_with_their_code() {
        let c = interpret_output(
            meta(),
            Some(2),
            br#"{"active":false,"error":"profile_invalid"}"#,
        );
        assert_eq!(
            c.inactive_reason.as_deref(),
            Some("probe_error:profile_invalid")
        );
        let c = interpret_output(meta(), Some(2), br#"{"active":false}"#);
        assert_eq!(c.inactive_reason.as_deref(), Some("inactive"));
        // Reason strings are reduced to identifier characters.
        let c = interpret_output(
            meta(),
            Some(2),
            br#"{"active":false,"error":"bad thing\n\"x\" <script>"}"#,
        );
        assert_eq!(
            c.inactive_reason.as_deref(),
            Some("probe_error:bad_thing__x___script_")
        );
        let c = interpret_output(
            meta(),
            Some(78),
            br#"{"active":false,"missing":["land lock", ""]}"#,
        );
        assert_eq!(
            c.inactive_reason.as_deref(),
            Some("missing:land_lock,unknown")
        );
    }

    #[test]
    fn unusable_output_is_inactive() {
        let huge = vec![b' '; (MAX_OUTPUT_BYTES + 1) as usize];
        let cases: [&[u8]; 12] = [
            b"",
            b"not json",
            b"[]",
            b"null",
            b"{}",
            br#"{"active":"yes"}"#,
            br#"{"active":true,"results":{}}"#,
            br#"{"active":true,"results":[{"id":"a"}],"passed":true}"#,
            br#"{"active":true,"results":[],"passed":true} trailing"#,
            br#"{"active":false,"active":true,"results":[],"passed":true}"#,
            br#"{"active":true,"results":[{"id":"a","kind":"read","expect":"denied","actual":"denied","ok":"true"}]}"#,
            &huge,
        ];
        for out in cases {
            let c = interpret_output(meta(), Some(0), out);
            assert!(
                !c.evidence.active,
                "{:?}",
                String::from_utf8_lossy(&out[..out.len().min(60)])
            );
            assert!(!c.evidence.passed);
            assert_eq!(c.inactive_reason.as_deref(), Some("probe_output_invalid"));
        }
    }

    #[test]
    fn too_many_results_are_refused() {
        let one = r#"{"id":"a","kind":"read","expect":"denied","actual":"denied","ok":true}"#;
        let many = vec![one; MAX_RESULTS + 1].join(",");
        let out = format!(r#"{{"active":true,"results":[{many}],"passed":true}}"#);
        let c = interpret_output(meta(), Some(0), out.as_bytes());
        assert_eq!(c.inactive_reason.as_deref(), Some("probe_output_invalid"));
    }

    #[test]
    fn no_probes_is_vacuously_passed_when_active() {
        let c = interpret_output(
            meta(),
            Some(0),
            br#"{"active":true,"results":[],"passed":true}"#,
        );
        assert!(c.evidence.active && c.evidence.passed);
        assert_eq!(c.inactive_reason, None);
    }

    #[test]
    fn result_fields_are_bounded_and_cleaned() {
        let long = "x".repeat(5000);
        let out = format!(
            r#"{{"active":true,"results":[{{"id":"{long}","kind":"re\u0007ad","expect":"denied","actual":"denied","errno":"","ok":true,"extra":1}}],"passed":true}}"#
        );
        let c = interpret_output(meta(), Some(0), out.as_bytes());
        let r = &c.evidence.results[0];
        assert_eq!(r.id.len(), MAX_FIELD_CHARS);
        assert_eq!(r.kind, "read");
        assert_eq!(r.errno, None);
        assert!(r.ok);
        let v = serde_json::to_value(r).unwrap();
        assert!(v.get("extra").is_none());
        assert!(v.get("errno").is_none());
    }

    #[test]
    fn missing_binary_is_a_spawn_failure() {
        let run = ProbeRun {
            sandbox_bin: Path::new("/nonexistent/stit-sandbox"),
            profile_path: Path::new("/nonexistent/profile.json"),
            probes_path: Path::new("/nonexistent/probes.json"),
            timeout: Duration::from_secs(5),
        };
        let c = collect(meta(), &run);
        assert!(!c.evidence.active);
        assert!(!c.evidence.passed);
        assert_eq!(c.inactive_reason.as_deref(), Some("probe_spawn_failed"));
    }
}
