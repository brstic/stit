//! Command line front end: `run`, `check`, `probe`, `jobs`.
//!
//! stdout carries exactly one JSON document per invocation (nothing at all
//! for a `run` that reaches `execve`); diagnostics go to stderr as one-line
//! JSON records.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use crate::apply;
use crate::ceilings::{self, Ceilings, Output};
use crate::logfile::LogFile;
use crate::plan::{self, Plan};
use crate::probe;
use crate::profile::{self, Profile};

/// A required mechanism is missing; the workload was not started (EX_CONFIG).
pub const EXIT_INACTIVE: i32 = 78;
/// Usage error or unreadable / invalid input file.
pub const EXIT_USAGE: i32 = 2;
/// At least one probe did not match its expectation.
pub const EXIT_PROBE_FAILED: i32 = 1;
/// The command could not be executed / was not found (shell conventions).
pub const EXIT_CANNOT_EXEC: i32 = 126;
pub const EXIT_NOT_FOUND: i32 = 127;
/// The virtual machine ended without the command's status.
pub const EXIT_MACHINE_LOST: i32 = 70;
/// The virtual machine reached `maxSeconds`.
pub const EXIT_TIMED_OUT: i32 = 124;

const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 1000;
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

const USAGE: &str = "\
stit-sandbox - apply a STIT sandbox profile

USAGE:
    stit-sandbox run   --profile <file> [--log <file> | --output-bounded]
                       -- <command> [args...]
    stit-sandbox check --profile <file> [--log <file> | --output-bounded]
    stit-sandbox probe --profile <file> --probes <file> [--connect-timeout-ms <n>]
    stit-sandbox jobs  --profile <file> --queue <dir> [--max-seconds <n>]
                       [--max-result-mib <n>] [--once] -- <command> [args...]

--log keeps the command's output in <file> and <file>.1, together no larger
than limits.logBytes; --output-bounded says that whoever reads it sees to that.

jobs starts the command anew for every file in <dir>/in. The job finds it as
\"input\" in the profile's only writable directory; its standard output becomes
<dir>/done/<name>, its standard error <dir>/log/<name>. The input of a job that
failed is in <dir>/failed. Linux only.

A profile that requires microvm runs in a virtual machine of its own; the
host's part is configured in /etc/stit/microvm.json ($STIT_MICROVM_CONFIG).

EXIT STATUS:
    0    ok (check: nothing required is missing; probe: every probe matched)
    1    probe: at least one result did not match its expectation;
         jobs: the queue cannot be served, or with --once a job failed
    2    usage error, unreadable or invalid profile / probes file
    70   run: the virtual machine was lost while the command ran
    78   a required mechanism is unavailable; nothing was started
    126  run: the command could not be executed inside the sandbox
    124  run: the virtual machine reached its time limit and was stopped
    127  run: command not found
";

/// Parsed command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Run {
        profile: PathBuf,
        output: Output,
        command: Vec<OsString>,
    },
    Check {
        profile: PathBuf,
        output: Output,
    },
    /// Started by `run --log`.
    Log {
        file: PathBuf,
        max_bytes: u64,
        detached: bool,
    },
    Probe {
        profile: PathBuf,
        probes: PathBuf,
        connect_timeout: Duration,
    },
    Jobs {
        profile: PathBuf,
        queue: PathBuf,
        max_seconds: u64,
        max_result_mib: u64,
        once: bool,
        command: Vec<OsString>,
    },
    Help,
    Version,
}

/// Parses arguments (without the program name).
pub fn parse_args<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let sub = match args.next() {
        Some(s) => s
            .into_string()
            .map_err(|_| "subcommand is not valid UTF-8".to_string())?,
        None => return Err("missing subcommand".into()),
    };
    match sub.as_str() {
        "-h" | "--help" | "help" => return Ok(Command::Help),
        "-V" | "--version" | "version" => return Ok(Command::Version),
        "run" | "check" | "probe" | "jobs" => {}
        "log" => return parse_log(args),
        other => return Err(format!("unknown subcommand {other:?}")),
    }

    let mut profile: Option<PathBuf> = None;
    let mut probes: Option<PathBuf> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut queue: Option<PathBuf> = None;
    let (mut max_seconds, mut max_result_mib) = (None, None);
    let mut once = false;
    let mut output = Output::default();
    let mut command: Vec<OsString> = Vec::new();
    let mut saw_separator = false;

    while let Some(arg) = args.next() {
        if arg == "--" {
            saw_separator = true;
            command.extend(args.by_ref());
            break;
        }
        let Some(text) = arg.to_str() else {
            return Err("option is not valid UTF-8".into());
        };
        let (flag, inline) = match text.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(OsString::from(v))),
            _ => (text, None),
        };
        let mut value = |name: &str| -> Result<OsString, String> {
            match inline.clone().or_else(|| args.next()) {
                Some(v) if !v.is_empty() => Ok(v),
                _ => Err(format!("{name} needs a value")),
            }
        };
        let set_once =
            |slot: &mut Option<PathBuf>, name: &str, v: OsString| -> Result<(), String> {
                if slot.replace(PathBuf::from(v)).is_some() {
                    return Err(format!("{name} given twice"));
                }
                Ok(())
            };
        match flag {
            "--profile" => {
                let v = value("--profile")?;
                set_once(&mut profile, "--profile", v)?;
            }
            "--probes" if sub == "probe" => {
                let v = value("--probes")?;
                set_once(&mut probes, "--probes", v)?;
            }
            "--connect-timeout-ms" if sub == "probe" => {
                let v = value("--connect-timeout-ms")?;
                let ms = v
                    .to_str()
                    .and_then(|s| s.parse::<u64>().ok())
                    .filter(|ms| (1..=60_000).contains(ms));
                match (ms, timeout_ms) {
                    (Some(ms), None) => timeout_ms = Some(ms),
                    (Some(_), Some(_)) => return Err("--connect-timeout-ms given twice".into()),
                    (None, _) => return Err("--connect-timeout-ms must be 1..=60000".into()),
                }
            }
            "--queue" if sub == "jobs" => {
                let v = value("--queue")?;
                set_once(&mut queue, "--queue", v)?;
            }
            "--max-seconds" | "--max-result-mib" if sub == "jobs" => {
                let (slot, max) = if flag == "--max-seconds" {
                    (&mut max_seconds, 7 * 86_400)
                } else {
                    (&mut max_result_mib, 1 << 20)
                };
                let n = value(flag)?.to_str().and_then(|s| s.parse::<u64>().ok());
                match n.filter(|n| (1..=max).contains(n)) {
                    Some(n) if slot.is_none() => *slot = Some(n),
                    Some(_) => return Err(format!("{flag} given twice")),
                    None => return Err(format!("{flag} must be 1..={max}")),
                }
            }
            "--once" if sub == "jobs" && inline.is_none() => once = true,
            "--log" if sub == "run" || sub == "check" => {
                let v = value("--log")?;
                set_once(&mut output.log, "--log", v)?;
            }
            "--output-bounded" if (sub == "run" || sub == "check") && inline.is_none() => {
                output.bounded = true;
            }
            "-h" | "--help" => return Ok(Command::Help),
            other => return Err(format!("unexpected argument {other:?} for {sub}")),
        }
    }

    let profile = profile.ok_or("--profile is required")?;
    if output.bounded && output.log.is_some() {
        return Err("--log and --output-bounded exclude each other".into());
    }
    if output.log.as_ref().is_some_and(|f| !f.is_absolute()) {
        return Err("--log needs an absolute path".into());
    }
    match sub.as_str() {
        "run" | "jobs" => {
            if !saw_separator || command.is_empty() || command[0].is_empty() {
                return Err(format!("{sub} needs `-- <command> [args...]`"));
            }
            if sub == "run" {
                return Ok(Command::Run {
                    profile,
                    output,
                    command,
                });
            }
            Ok(Command::Jobs {
                profile,
                queue: queue.ok_or("--queue is required")?,
                max_seconds: max_seconds.unwrap_or(3600),
                max_result_mib: max_result_mib.unwrap_or(64),
                once,
                command,
            })
        }
        _ if saw_separator => Err(format!("{sub} does not take a command")),
        "check" => Ok(Command::Check { profile, output }),
        _ => Ok(Command::Probe {
            profile,
            probes: probes.ok_or("--probes is required")?,
            connect_timeout: Duration::from_millis(
                timeout_ms.unwrap_or(DEFAULT_CONNECT_TIMEOUT_MS),
            ),
        }),
    }
}

fn parse_log(args: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let args: Vec<_> = args.collect();
    let (file, size, detached) = match &args[..] {
        [f, file, size] if f == "--file" => (file, size, false),
        [f, file, size, d] if f == "--file" && d == "--detached" => (file, size, true),
        _ => return Err("log is started by run --log".into()),
    };
    let size = size.to_str().and_then(|s| s.strip_prefix("--max-bytes="));
    Ok(Command::Log {
        file: file.into(),
        max_bytes: size
            .and_then(|s| s.parse().ok())
            .ok_or("--max-bytes needs a number")?,
        detached,
    })
}

/// The first of two processes sees whether the file can be written and leaves
/// the other one behind, so that the workload has no child it did not start.
fn write_log(file: &Path, max_bytes: u64, detached: bool) -> i32 {
    let failed = |e: std::io::Error| {
        log(
            "error",
            "log not written",
            json!({ "file": file.display().to_string(), "detail": e.to_string() }),
        );
        EXIT_PROBE_FAILED
    };
    let mut to = match LogFile::open(file, max_bytes) {
        Ok(f) => f,
        Err(e) => return failed(e),
    };
    if detached {
        #[cfg(target_os = "linux")]
        crate::sys::linux::ignore_termination();
        return to
            .follow(std::io::stdin().lock())
            .map_or_else(failed, |()| 0);
    }
    let again = std::env::current_exe().and_then(|me| {
        std::process::Command::new(me)
            .arg("log")
            .arg("--file")
            .arg(file)
            .arg(format!("--max-bytes={max_bytes}"))
            .arg("--detached")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
    });
    again.map_or_else(failed, |_| 0)
}

/// Entry point; returns the process exit status (unless `run` replaced the
/// process image).
pub fn main_from<I>(args: I) -> i32
where
    I: IntoIterator<Item = OsString>,
{
    let cmd = match parse_args(args) {
        Ok(cmd) => cmd,
        Err(msg) => {
            log("error", "usage error", json!({ "detail": msg }));
            eprint!("{USAGE}");
            return fail("usage");
        }
    };
    match cmd {
        Command::Help => {
            print!("{USAGE}");
            0
        }
        Command::Version => {
            println!("stit-sandbox {}", env!("CARGO_PKG_VERSION"));
            0
        }
        Command::Check { profile, output } => match load_profile(&profile) {
            Ok(p) => check(&p, &output),
            Err(code) => fail(code),
        },
        Command::Log {
            file,
            max_bytes,
            detached,
        } => write_log(&file, max_bytes, detached),
        Command::Run {
            profile,
            output,
            command,
        } => match load_profile(&profile) {
            Ok(p) => run(&p, &output, &command),
            Err(code) => fail(code),
        },
        #[cfg(target_os = "linux")]
        Command::Jobs {
            profile: file,
            queue,
            max_seconds,
            max_result_mib,
            once,
            command,
        } => {
            let opts = crate::jobs::Options {
                queue,
                max_seconds,
                max_result_bytes: max_result_mib << 20,
                once,
            };
            crate::jobs::main(&file, &command, &opts)
        }
        #[cfg(not(target_os = "linux"))]
        Command::Jobs { .. } => {
            log("error", "jobs needs Linux", json!({}));
            EXIT_INACTIVE
        }
        Command::Probe {
            profile,
            probes,
            connect_timeout,
        } => {
            let p = match load_profile(&profile) {
                Ok(p) => p,
                Err(code) => return fail(code),
            };
            let list = match std::fs::read(&probes) {
                Ok(raw) => match profile::parse_probes(&raw) {
                    Ok(list) => list,
                    Err(e) => {
                        log(
                            "error",
                            "invalid probes file",
                            json!({ "file": probes.display().to_string(), "detail": e }),
                        );
                        return fail("probes_invalid");
                    }
                },
                Err(e) => {
                    log(
                        "error",
                        "cannot read probes file",
                        json!({ "file": probes.display().to_string(), "detail": e.to_string() }),
                    );
                    return fail("probes_unreadable");
                }
            };
            probe_cmd(&p, &list, connect_timeout)
        }
    }
}

fn load_profile(path: &Path) -> Result<Profile, &'static str> {
    let raw = std::fs::read(path).map_err(|e| {
        log(
            "error",
            "cannot read profile",
            json!({ "file": path.display().to_string(), "detail": e.to_string() }),
        );
        "profile_unreadable"
    })?;
    Profile::parse(&raw).map_err(|e| {
        log(
            "error",
            "invalid profile",
            json!({ "file": path.display().to_string(), "detail": e }),
        );
        "profile_invalid"
    })
}

#[derive(Serialize)]
struct ErrorDoc<'a> {
    active: bool,
    error: &'a str,
}

#[derive(Serialize)]
struct StatusDoc {
    active: bool,
    missing: Vec<String>,
}

#[derive(Serialize)]
struct ProbeDoc<'a> {
    active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    missing: Option<&'a [String]>,
    results: &'a [probe::ProbeResult],
    passed: bool,
}

fn to_line<T: Serialize>(doc: &T) -> String {
    // These types contain only strings, booleans and lists: encoding cannot fail.
    serde_json::to_string(doc)
        .unwrap_or_else(|_| r#"{"active":false,"error":"internal"}"#.to_string())
}

/// `{"active":false,"error":"<code>"}` on stdout, exit 2.
fn fail(code: &str) -> i32 {
    emit(&to_line(&ErrorDoc {
        active: false,
        error: code,
    }));
    EXIT_USAGE
}

/// The `check` / refused-`run` document.
pub fn status_document(plan: &Plan) -> String {
    to_line(&StatusDoc {
        active: plan.active(),
        missing: plan.report(),
    })
}

/// The document printed when applying an available mechanism failed.
fn apply_failed_document(mechanism: &str) -> String {
    to_line(&StatusDoc {
        active: false,
        missing: vec![mechanism.to_string()],
    })
}

/// The `probe` document. `results` is `None` when the probes were not run
/// (the sandbox could not be applied): that is never a pass. `missing` is
/// present only when the profile is not fully active.
pub fn probe_document(
    active: bool,
    missing: &[String],
    results: Option<&[probe::ProbeResult]>,
) -> String {
    to_line(&ProbeDoc {
        active,
        missing: (!active).then_some(missing),
        results: results.unwrap_or(&[]),
        passed: results.is_some_and(probe::passed),
    })
}

/// `plan` with what the ceilings add to its two lists.
fn with(mut plan: Plan, c: &Ceilings) -> Plan {
    plan.missing.extend(c.missing.iter().cloned());
    plan.skipped.extend(c.skipped.iter().cloned());
    plan
}

fn check(profile: &Profile, output: &Output) -> i32 {
    let limits = ceilings::resolve(profile, output, &ceilings::offer(profile));
    #[cfg(target_os = "linux")]
    if let Some(host) = machine::host(profile) {
        return machine::check(profile, &limits, host);
    }
    let plan = with(plan::resolve(profile, &apply::detect()), &limits);
    log_plan("check", profile, &plan);
    emit(&status_document(&plan));
    if plan.blocked() {
        EXIT_INACTIVE
    } else {
        0
    }
}

/// The limits outside the sandbox: they take root, which the sandbox drops.
fn put_ceilings(profile: &Profile, c: &Ceilings) -> Result<Option<std::io::PipeWriter>, i32> {
    let to = c.apply().map_err(|e| {
        log(
            "error",
            "limit could not be applied",
            json!({ "workload": profile.workload, "mechanism": e.mechanism, "detail": e.detail }),
        );
        emit(&apply_failed_document(e.mechanism));
        EXIT_INACTIVE
    })?;
    if !c.kept.is_empty() || !c.notes.is_empty() {
        log(
            if c.notes.is_empty() { "info" } else { "warn" },
            "limits",
            json!({ "workload": profile.workload, "applied": c.kept, "notEnforced": c.skipped, "notes": c.notes }),
        );
    }
    Ok(to)
}

/// From here on what this process prints is in the workload's log.
fn hand_over(to: Option<std::io::PipeWriter>) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    if let Some(to) = to {
        if let Err(e) = crate::sys::linux::output_to(&to) {
            log("error", "no log", json!({ "detail": e.to_string() }));
            return Err(EXIT_INACTIVE);
        }
    }
    #[cfg(not(target_os = "linux"))]
    drop(to);
    Ok(())
}

fn run(profile: &Profile, output: &Output, command: &[OsString]) -> i32 {
    let limits = ceilings::resolve(profile, output, &ceilings::offer(profile));
    #[cfg(target_os = "linux")]
    if let Some(host) = machine::host(profile) {
        if !limits.missing.is_empty() {
            emit(&to_line(&StatusDoc {
                active: false,
                missing: limits.missing,
            }));
            return EXIT_INACTIVE;
        }
        let ready = put_ceilings(profile, &limits).and_then(hand_over);
        return ready.map_or_else(|code| code, |()| machine::run(profile, command, host));
    }
    let plan = with(plan::resolve(profile, &apply::detect()), &limits);
    if plan.blocked() {
        log_plan("run refused", profile, &plan);
        emit(&status_document(&plan));
        return EXIT_INACTIVE;
    }
    let env = profile.child_env(
        std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))),
    );
    let Some(program) = resolve_command(&command[0], env.get("PATH").map(String::as_str)) else {
        log(
            "error",
            "command not found",
            json!({ "command": command[0].to_string_lossy() }),
        );
        return EXIT_NOT_FOUND;
    };
    let to = match put_ceilings(profile, &limits) {
        Ok(to) => to,
        Err(code) => return code,
    };
    match apply::apply(&plan, std::slice::from_ref(&program)) {
        Ok(notes) => {
            log(
                "info",
                "sandbox applied",
                json!({ "workload": profile.workload, "applied": plan.applied(), "notEnforced": plan.report(), "notes": notes }),
            );
        }
        Err(e) => {
            // Partially sandboxed is not what was authorised: do not start.
            log(
                "error",
                "sandbox could not be applied",
                json!({ "workload": profile.workload, "mechanism": e.mechanism, "detail": e.detail }),
            );
            emit(&apply_failed_document(e.mechanism));
            return EXIT_INACTIVE;
        }
    }
    match hand_over(to) {
        Ok(()) => exec(&program, command, &env),
        Err(code) => code,
    }
}

fn probe_cmd(profile: &Profile, probes: &[profile::Probe], connect_timeout: Duration) -> i32 {
    #[cfg(target_os = "linux")]
    if let Some(host) = machine::host(profile) {
        return machine::probe(profile, probes, connect_timeout, host);
    }
    let plan = plan::resolve(profile, &apply::detect());
    if plan.blocked() {
        log_plan("probe refused", profile, &plan);
        emit(&probe_document(false, &plan.report(), None));
        return EXIT_INACTIVE;
    }
    // Opened before the sandbox: exec probes use it as stdio.
    let ctx = probe::Context::new(connect_timeout);
    match apply::apply(&plan, &[]) {
        Ok(notes) => log(
            "info",
            "sandbox applied for probing",
            json!({ "workload": profile.workload, "applied": plan.applied(), "notEnforced": plan.report(), "notes": notes }),
        ),
        Err(e) => {
            log(
                "error",
                "sandbox could not be applied",
                json!({ "workload": profile.workload, "mechanism": e.mechanism, "detail": e.detail }),
            );
            emit(&probe_document(false, &[e.mechanism.to_string()], None));
            return EXIT_INACTIVE;
        }
    }
    let results = probe::run_all(probes, &ctx);
    emit(&probe_document(
        plan.active(),
        &plan.report(),
        Some(&results),
    ));
    if probe::passed(&results) {
        0
    } else {
        EXIT_PROBE_FAILED
    }
}

/// The three commands for a profile that requires a machine of its own. The
/// launcher inside the guest does the work; this side passes it on.
#[cfg(target_os = "linux")]
mod machine {
    use super::*;
    use crate::microvm::{refine, Message, DEFAULT_CONFIG, GUEST_DIR, MISSING_NET, REQ_MICROVM};
    use crate::probe::ProbeResult;
    use crate::vm::{End, Host};
    use serde::Deserialize;
    use std::io::{self, Write};

    /// `None` when the profile needs no machine, or this host cannot start
    /// one: resolution then reports `microvm` as missing and nothing starts.
    pub fn host(profile: &Profile) -> Option<Result<Host, &'static str>> {
        if !profile.requires(REQ_MICROVM) {
            return None;
        }
        let ports = profile
            .net
            .as_ref()
            .is_some_and(|n| !n.connect_tcp_ports.is_empty() || !n.bind_tcp_ports.is_empty());
        if ports {
            return Some(Err(MISSING_NET));
        }
        let config = std::env::var_os("STIT_MICROVM_CONFIG").unwrap_or(DEFAULT_CONFIG.into());
        match Host::detect(Path::new(&config)) {
            Ok(h) => Some(Ok(h)),
            Err(why) => {
                log("error", "no virtual machine", json!({ "detail": why }));
                None
            }
        }
    }

    fn environment(profile: &Profile) -> BTreeMap<String, String> {
        profile.child_env(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?))),
        )
    }

    fn guest_args(sub: &str, rest: &[&str]) -> Vec<String> {
        let profile = format!("{GUEST_DIR}/profile.json");
        [sub, "--profile", &profile]
            .iter()
            .chain(rest)
            .map(|s| s.to_string())
            .collect()
    }

    /// Why there is no status, and what to answer instead.
    fn failed(profile: &Profile, end: End) -> (i32, &'static str) {
        let (code, what, detail) = match end {
            End::NotStarted(d) => (EXIT_INACTIVE, "virtual machine did not start", d),
            End::Lost(d) => (EXIT_MACHINE_LOST, "virtual machine lost", d),
            End::TimedOut => (
                EXIT_TIMED_OUT,
                "virtual machine stopped",
                "maxSeconds".into(),
            ),
            End::Exit(_) => (EXIT_MACHINE_LOST, "virtual machine", "no answer".into()),
        };
        log(
            "error",
            what,
            json!({ "workload": profile.workload, "detail": detail }),
        );
        (code, REQ_MICROVM)
    }

    pub fn run(profile: &Profile, command: &[OsString], host: Result<Host, &'static str>) -> i32 {
        let host = match host {
            Ok(h) => h,
            Err(missing) => {
                emit(&apply_failed_document(missing));
                return EXIT_INACTIVE;
            }
        };
        let mut args = guest_args("run", &["--"]);
        for a in command {
            match a.to_str() {
                Some(a) => args.push(a.to_string()),
                None => {
                    log("error", "command is not valid UTF-8", json!({}));
                    return fail("usage");
                }
            }
        }
        let end = host.launch(profile, environment(profile), args, &[], &mut |m| match m {
            Message::Stdout(b) => {
                let mut out = io::stdout().lock();
                out.write_all(b)?;
                out.flush()
            }
            Message::Stderr(b) => io::stderr().lock().write_all(b),
            _ => Ok(()),
        });
        match end {
            End::Exit(code) => i32::from(code),
            other => {
                let (code, mechanism) = failed(profile, other);
                if code == EXIT_INACTIVE {
                    emit(&apply_failed_document(mechanism));
                }
                code
            }
        }
    }

    /// Runs `args` and returns the JSON document the guest printed.
    fn ask(
        host: &Host,
        profile: &Profile,
        args: Vec<String>,
        files: &[(&str, Vec<u8>)],
    ) -> Result<(i32, String), End> {
        let mut answer = Vec::new();
        let end = host.launch(
            profile,
            environment(profile),
            args,
            files,
            &mut |m| match m {
                Message::Stdout(b) if answer.len() + b.len() > 4 << 20 => {
                    Err(io::Error::other("answer too long"))
                }
                Message::Stdout(b) => {
                    answer.extend_from_slice(b);
                    Ok(())
                }
                Message::Stderr(b) => io::stderr().lock().write_all(b),
                _ => Ok(()),
            },
        );
        match (end, String::from_utf8(answer)) {
            (End::Exit(code), Ok(text)) => Ok((i32::from(code), text.trim().to_string())),
            (End::Exit(_), Err(_)) => Err(End::Lost("answer is not UTF-8".into())),
            (other, _) => Err(other),
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Status {
        active: bool,
        missing: Vec<String>,
    }

    /// Starts a machine and asks the launcher in it: what is reported as
    /// active has been seen to work.
    pub fn check(profile: &Profile, limits: &Ceilings, host: Result<Host, &'static str>) -> i32 {
        let missing = match host {
            Err(m) => m,
            Ok(host) => match ask(&host, profile, guest_args("check", &[]), &[]) {
                Ok((code, text)) => match serde_json::from_str::<Status>(&text) {
                    Ok(s) => {
                        emit(&to_line(&StatusDoc {
                            active: s.active
                                && code == 0
                                && limits.missing.is_empty()
                                && limits.skipped.is_empty(),
                            missing: [&s.missing, &limits.missing, &limits.skipped]
                                .into_iter()
                                .flatten()
                                .cloned()
                                .collect(),
                        }));
                        return if code == 0 && limits.missing.is_empty() {
                            0
                        } else {
                            EXIT_INACTIVE
                        };
                    }
                    Err(e) => failed(profile, End::Lost(e.to_string())).1,
                },
                Err(end) => failed(profile, end).1,
            },
        };
        emit(&apply_failed_document(missing));
        EXIT_INACTIVE
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Answer {
        active: bool,
        #[serde(default)]
        missing: Vec<String>,
        results: Vec<ProbeResult>,
        #[serde(rename = "passed")]
        _passed: bool,
    }

    pub fn probe(
        profile: &Profile,
        probes: &[profile::Probe],
        timeout: Duration,
        host: Result<Host, &'static str>,
    ) -> i32 {
        let refuse = |missing: &str| {
            emit(&probe_document(false, &[missing.to_string()], None));
            EXIT_INACTIVE
        };
        let host = match host {
            Ok(h) => h,
            Err(missing) => return refuse(missing),
        };
        let list = match serde_json::to_vec(probes) {
            Ok(l) => l,
            Err(_) => return refuse(REQ_MICROVM),
        };
        let file = format!("{GUEST_DIR}/probes.json");
        let ms = timeout.as_millis().to_string();
        let args = guest_args("probe", &["--probes", &file, "--connect-timeout-ms", &ms]);
        let answer = ask(&host, profile, args, &[("probes.json", list)]).and_then(|(_, text)| {
            serde_json::from_str::<Answer>(&text).map_err(|e| End::Lost(e.to_string()))
        });
        let mut answer = match answer {
            Ok(a) => a,
            Err(end) => return refuse(failed(profile, end).1),
        };
        if !answer.active && answer.results.is_empty() {
            emit(&probe_document(false, &answer.missing, None));
            return EXIT_INACTIVE;
        }
        // One result per probe, in order, or the answer means nothing.
        let same = answer.results.len() == probes.len()
            && answer.results.iter().zip(probes).all(|(r, p)| r.id == p.id);
        if !same {
            return refuse(failed(profile, End::Lost("results do not match".into())).1);
        }
        for (r, p) in answer.results.iter_mut().zip(probes) {
            let on_host = p
                .path
                .as_deref()
                .is_some_and(|path| std::fs::symlink_metadata(path).is_ok());
            r.expect = p.expect;
            r.ok = r.actual.matches(p.expect);
            refine(r, p, on_host);
        }
        emit(&probe_document(
            answer.active,
            &answer.missing,
            Some(&answer.results),
        ));
        if crate::probe::passed(&answer.results) {
            0
        } else {
            EXIT_PROBE_FAILED
        }
    }
}

/// Finds the program to execute: a name containing `/` is used as given,
/// anything else is looked up in `path` (the workload's PATH, or a fixed
/// default when the profile passes none).
pub fn resolve_command(command: &OsString, path: Option<&str>) -> Option<PathBuf> {
    let as_path = Path::new(command);
    if command.to_string_lossy().contains('/') {
        return as_path.is_file().then(|| as_path.to_path_buf());
    }
    path.unwrap_or(DEFAULT_PATH)
        .split(':')
        .filter(|dir| dir.starts_with('/'))
        .map(|dir| Path::new(dir).join(as_path))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(unix)]
fn exec(program: &Path, command: &[OsString], env: &BTreeMap<String, String>) -> i32 {
    use std::os::unix::process::CommandExt;
    let err = std::process::Command::new(program)
        .arg0(&command[0])
        .args(&command[1..])
        .env_clear()
        .envs(env)
        .exec();
    log(
        "error",
        "exec failed",
        json!({ "program": program.display().to_string(), "detail": err.to_string() }),
    );
    if err.kind() == std::io::ErrorKind::NotFound {
        EXIT_NOT_FOUND
    } else {
        EXIT_CANNOT_EXEC
    }
}

#[cfg(not(unix))]
fn exec(program: &Path, _command: &[OsString], _env: &BTreeMap<String, String>) -> i32 {
    log(
        "error",
        "exec is not supported on this platform",
        json!({ "program": program.display().to_string() }),
    );
    EXIT_CANNOT_EXEC
}

fn emit(doc: &str) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    // A closed stdout must not turn into a panic (and thereby a different exit status).
    let _ = writeln!(out, "{doc}");
    let _ = out.flush();
}

fn log_plan(what: &str, profile: &Profile, plan: &Plan) {
    let level = if plan.blocked() {
        "error"
    } else if plan.active() {
        "info"
    } else {
        "warn"
    };
    log(
        level,
        what,
        json!({ "workload": profile.workload, "applied": plan.applied(), "missing": plan.missing, "skipped": plan.skipped }),
    );
}

pub(crate) fn log(level: &str, msg: &str, fields: Value) {
    use std::io::Write;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut record = serde_json::Map::new();
    record.insert("ts".into(), json!(ts));
    record.insert("level".into(), json!(level));
    record.insert("component".into(), json!("stit-sandbox"));
    record.insert("msg".into(), json!(msg));
    if let Value::Object(extra) = fields {
        record.extend(extra);
    }
    let _ = writeln!(std::io::stderr().lock(), "{}", Value::Object(record));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::Actual;
    use crate::plan::{resolve, HostCaps};
    use crate::profile::Expect;
    use crate::testdata::CONTRACT_PROFILE;

    fn args(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn parses_run() {
        let cmd = parse_args(args(&[
            "run",
            "--profile",
            "/p.json",
            "--",
            "/usr/bin/php",
            "-S",
            "--profile",
        ]))
        .unwrap();
        assert_eq!(
            cmd,
            Command::Run {
                profile: "/p.json".into(),
                output: Output::default(),
                command: args(&["/usr/bin/php", "-S", "--profile"])
            }
        );
        let cmd = parse_args(args(&["run", "--profile=/p.json", "--", "true"])).unwrap();
        assert_eq!(
            cmd,
            Command::Run {
                profile: "/p.json".into(),
                output: Output::default(),
                command: args(&["true"])
            }
        );
        for bad in [
            &["run", "--profile", "/p.json"][..],
            &["run", "--profile", "/p.json", "--"],
            &["run", "--profile", "/p.json", "true"],
            &["run", "--", "true"],
            &["run", "--profile", "/a", "--profile", "/b", "--", "true"],
            &["run", "--profile", "/a", "--probes", "/b", "--", "true"],
            &["run", "--profile"],
            &["run", "--profile="],
        ] {
            assert!(parse_args(args(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parses_check_and_probe() {
        assert_eq!(
            parse_args(args(&["check", "--profile", "p"])).unwrap(),
            Command::Check {
                profile: "p".into(),
                output: Output::default(),
            }
        );
        assert_eq!(
            parse_args(args(&["probe", "--profile", "p", "--probes", "q"])).unwrap(),
            Command::Probe {
                profile: "p".into(),
                probes: "q".into(),
                connect_timeout: Duration::from_millis(1000)
            }
        );
        assert_eq!(
            parse_args(args(&[
                "probe",
                "--probes=q",
                "--connect-timeout-ms=250",
                "--profile=p"
            ]))
            .unwrap(),
            Command::Probe {
                profile: "p".into(),
                probes: "q".into(),
                connect_timeout: Duration::from_millis(250)
            }
        );
        for bad in [
            &["check"][..],
            &["check", "--profile", "p", "--", "true"],
            &["check", "--profile", "p", "extra"],
            &["probe", "--profile", "p"],
            &[
                "probe",
                "--profile",
                "p",
                "--probes",
                "q",
                "--connect-timeout-ms",
                "0",
            ],
            &[
                "probe",
                "--profile",
                "p",
                "--probes",
                "q",
                "--connect-timeout-ms",
                "abc",
            ],
            &["probe", "--profile", "p", "--probes", "q", "--probes", "r"],
            &["frobnicate"],
            &[],
        ] {
            assert!(parse_args(args(bad)).is_err(), "{bad:?}");
        }
        assert_eq!(parse_args(args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(args(&["check", "-h"])).unwrap(), Command::Help);
        assert_eq!(parse_args(args(&["--version"])).unwrap(), Command::Version);
    }

    #[test]
    fn status_document_shape() {
        let profile = Profile::parse(CONTRACT_PROFILE.as_bytes()).unwrap();
        let plan = resolve(&profile, &HostCaps::none());
        assert_eq!(
            status_document(&plan),
            r#"{"active":false,"missing":["rlimits","no_new_privs","landlock","landlock_net","seccomp","dedicated_user"]}"#
        );
        let plan = Plan {
            no_new_privs: true,
            ..Plan::default()
        };
        assert_eq!(status_document(&plan), r#"{"active":true,"missing":[]}"#);
    }

    #[test]
    fn probe_document_shapes() {
        let ok = probe::ProbeResult {
            id: "a".into(),
            kind: "read".into(),
            expect: Expect::Denied,
            actual: Actual::Denied,
            errno: Some("EACCES".into()),
            ok: true,
        };
        let bad = probe::ProbeResult {
            actual: Actual::Allowed,
            errno: None,
            ok: false,
            ..ok.clone()
        };
        assert_eq!(
            probe_document(true, &[], Some(std::slice::from_ref(&ok))),
            r#"{"active":true,"results":[{"id":"a","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true}],"passed":true}"#
        );
        assert_eq!(
            probe_document(true, &[], Some(&[ok.clone(), bad])),
            r#"{"active":true,"results":[{"id":"a","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true},{"id":"a","kind":"read","expect":"denied","actual":"allowed","ok":false}],"passed":false}"#
        );
        // Refused: the probes did not run, which is never a pass.
        assert_eq!(
            probe_document(
                false,
                &["landlock".to_string(), "seccomp".to_string()],
                None
            ),
            r#"{"active":false,"missing":["landlock","seccomp"],"results":[],"passed":false}"#
        );
        // Partially enforced (only optional mechanisms unavailable): probes ran, the gap is visible.
        assert_eq!(
            probe_document(
                false,
                &["dedicated_user".to_string()],
                Some(std::slice::from_ref(&ok))
            ),
            r#"{"active":false,"missing":["dedicated_user"],"results":[{"id":"a","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true}],"passed":true}"#
        );
        // An empty probe list under an active profile passes vacuously.
        assert_eq!(
            probe_document(true, &[], Some(&[])),
            r#"{"active":true,"results":[],"passed":true}"#
        );
    }

    #[test]
    fn command_resolution() {
        let dir = std::env::temp_dir().join(format!("stit-cli-{}", std::process::id()));
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let tool = bin.join("tool");
        std::fs::write(&tool, "#!/bin/sh\n").unwrap();
        let plain = bin.join("plain");
        std::fs::write(&plain, "data").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let path = format!("relative/dir:/nonexistent:{}", bin.display());
        assert_eq!(
            resolve_command(&OsString::from("tool"), Some(&path)),
            Some(tool.clone())
        );
        assert_eq!(
            resolve_command(&OsString::from("absent"), Some(&path)),
            None
        );
        #[cfg(unix)]
        assert_eq!(resolve_command(&OsString::from("plain"), Some(&path)), None);
        // With a slash the name is used as given, PATH is not consulted.
        assert_eq!(
            resolve_command(&tool.clone().into_os_string(), Some("/nonexistent")),
            Some(tool)
        );
        assert_eq!(
            resolve_command(&bin.join("absent").into_os_string(), Some(&path)),
            None
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
