//! `stit-agent` — the read-only STIT host agent.
//!
//! ```text
//! stit-agent inventory [--root <dir>]
//! stit-agent probe --profile <file> --probes <file> [--sandbox-bin <path>] [metadata…]
//! stit-agent run --config <path>
//! ```
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use stit_agent::{evidence, inventory};

const USAGE: &str = "\
stit-agent — read-only STIT host agent

USAGE:
    stit-agent inventory [--root <dir>]
        Print the host inventory (listeners, UNIX sockets, interfaces,
        kernel capabilities) as JSON. --root reads a file system tree other
        than / (for tests and offline images).

    stit-agent probe --profile <file> --probes <file> [--sandbox-bin <path>]
                     [--workload <name>] [--profile-name <name>]
                     [--image-digest <digest>] [--revision <n>]
                     [--bundle-hash <hash>] [--instance <id>]
                     [--timeout-seconds <n>]
        Run `stit-sandbox probe` once and print the evidence record as JSON.
        Exit status 0 only when the profile is active and every probe matched.

    stit-agent run --config <path>
        Run the agent: control sync, periodic inventory and isolation evidence.

    stit-agent --version | --help
";

/// Exit status for usage and input errors.
const EXIT_USAGE: i32 = 2;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(dispatch(&args));
}

fn dispatch(args: &[String]) -> i32 {
    let Some((command, rest)) = args.split_first() else {
        eprint!("{USAGE}");
        return EXIT_USAGE;
    };
    let result = match command.as_str() {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            return 0;
        }
        "-V" | "--version" | "version" => {
            println!("stit-agent {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        "inventory" => cmd_inventory(rest),
        "probe" => cmd_probe(rest),
        "run" => cmd_run(rest),
        other => Err(format!("unknown command {other:?}")),
    };
    match result {
        Ok(code) => code,
        Err(msg) => {
            log_error(&msg);
            EXIT_USAGE
        }
    }
}

/// One structured line on stderr; stdout is reserved for the command result.
fn log_error(msg: &str) {
    eprintln!(
        "{}",
        serde_json::json!({"level": "error", "component": "stit-agent", "msg": msg})
    );
}

fn log_warn(msg: &str, reason: &str) {
    eprintln!(
        "{}",
        serde_json::json!({"level": "warn", "component": "stit-agent", "msg": msg, "reason": reason})
    );
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// Parses `--name value` / `--name=value` pairs. Unknown, repeated and
/// positional arguments are errors.
fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let Some(body) = arg.strip_prefix("--") else {
            return Err(format!("unexpected argument {arg:?}"));
        };
        let (name, value) = match body.split_once('=') {
            Some((n, v)) => (n, v.to_owned()),
            None => match it.next() {
                Some(v) => (body, v.clone()),
                None => return Err(format!("--{body} needs a value")),
            },
        };
        if !allowed.contains(&name) {
            return Err(format!("unknown option --{name}"));
        }
        if out.insert(name.to_owned(), value).is_some() {
            return Err(format!("--{name} given more than once"));
        }
    }
    Ok(out)
}

fn required<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    match flags.get(name).map(String::as_str) {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("--{name} is required")),
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| format!("encoding output: {e}"))?;
    println!("{text}");
    Ok(())
}

fn cmd_inventory(args: &[String]) -> Result<i32, String> {
    let flags = parse_flags(args, &["root"])?;
    let root = PathBuf::from(flags.get("root").map_or("/", String::as_str));
    if !root.is_dir() {
        return Err(format!("--root {} is not a directory", root.display()));
    }
    print_json(&inventory::collect(&root, now_unix()))?;
    Ok(0)
}

fn cmd_probe(args: &[String]) -> Result<i32, String> {
    let flags = parse_flags(
        args,
        &[
            "profile",
            "probes",
            "sandbox-bin",
            "workload",
            "profile-name",
            "image-digest",
            "revision",
            "bundle-hash",
            "instance",
            "timeout-seconds",
        ],
    )?;
    let profile_path = PathBuf::from(required(&flags, "profile")?);
    let probes_path = PathBuf::from(required(&flags, "probes")?);
    let sandbox_bin = flags
        .get("sandbox-bin")
        .map_or_else(evidence::default_sandbox_bin, PathBuf::from);
    let revision = match flags.get("revision") {
        Some(v) => v
            .parse::<i64>()
            .map_err(|_| "--revision must be an integer".to_owned())?,
        None => 0,
    };
    let timeout = match flags.get("timeout-seconds") {
        Some(v) => match v.parse::<u64>() {
            Ok(n) if (1..=3600).contains(&n) => Duration::from_secs(n),
            _ => return Err("--timeout-seconds must be between 1 and 3600".to_owned()),
        },
        None => Duration::from_secs(30),
    };

    // Workload and profile name default to what the profile file says.
    let (file_workload, file_profile) = profile_names(&profile_path);
    let flag = |name: &str| flags.get(name).cloned();
    let meta = evidence::EvidenceMeta {
        workload: flag("workload").or(file_workload).unwrap_or_default(),
        profile: flag("profile-name").or(file_profile).unwrap_or_default(),
        image_digest: flag("image-digest").unwrap_or_default(),
        revision,
        bundle_hash: flag("bundle-hash").unwrap_or_default(),
        instance: flag("instance").unwrap_or_else(inventory::hostname),
        collected_at: now_unix(),
    };
    let run = evidence::ProbeRun {
        sandbox_bin: &sandbox_bin,
        profile_path: &profile_path,
        probes_path: &probes_path,
        timeout,
    };
    let collected = evidence::collect(meta, &run);
    if let Some(reason) = &collected.inactive_reason {
        log_warn("sandbox profile is not active", reason);
    }
    print_json(&collected.evidence)?;
    Ok(if collected.evidence.active && collected.evidence.passed {
        0
    } else {
        1
    })
}

/// `workload` and `profile` members of a sandbox profile file, read leniently
/// (the launcher is the one that validates the profile).
fn profile_names(path: &Path) -> (Option<String>, Option<String>) {
    let mut buf = Vec::new();
    let read = std::fs::File::open(path).and_then(|f| f.take(1 << 20).read_to_end(&mut buf));
    if read.is_err() {
        return (None, None);
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&buf) else {
        return (None, None);
    };
    let get = |k: &str| value.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    (get("workload"), get("profile"))
}

fn cmd_run(args: &[String]) -> Result<i32, String> {
    let flags = parse_flags(args, &["config"])?;
    let config = PathBuf::from(required(&flags, "config")?);
    Ok(stit_agent::run::main(&config))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_both_flag_forms() {
        let flags = parse_flags(&args(&["--root", "/x", "--name=a=b"]), &["root", "name"]).unwrap();
        assert_eq!(flags.get("root").map(String::as_str), Some("/x"));
        assert_eq!(flags.get("name").map(String::as_str), Some("a=b"));
        assert!(parse_flags(&[], &["root"]).unwrap().is_empty());
    }

    #[test]
    fn rejects_unknown_repeated_positional_and_dangling() {
        assert!(parse_flags(&args(&["--nope", "1"]), &["root"]).is_err());
        assert!(parse_flags(&args(&["--root", "/a", "--root=/b"]), &["root"]).is_err());
        assert!(parse_flags(&args(&["stray"]), &["root"]).is_err());
        assert!(parse_flags(&args(&["--root"]), &["root"]).is_err());
        assert!(parse_flags(&args(&["-r", "/a"]), &["root"]).is_err());
    }

    #[test]
    fn required_rejects_missing_and_empty() {
        let flags = parse_flags(&args(&["--profile="]), &["profile", "probes"]).unwrap();
        assert!(required(&flags, "profile").is_err());
        assert!(required(&flags, "probes").is_err());
    }

    #[test]
    fn usage_errors_exit_with_status_2() {
        assert_eq!(dispatch(&[]), EXIT_USAGE);
        assert_eq!(dispatch(&args(&["frobnicate"])), EXIT_USAGE);
        assert_eq!(dispatch(&args(&["inventory", "--bogus", "x"])), EXIT_USAGE);
        assert_eq!(
            dispatch(&args(&["inventory", "--root", "/nonexistent-stit-root"])),
            EXIT_USAGE
        );
        assert_eq!(
            dispatch(&args(&["probe", "--profile", "p.json"])),
            EXIT_USAGE
        );
        assert_eq!(
            dispatch(&args(&[
                "probe",
                "--profile",
                "p",
                "--probes",
                "q",
                "--revision",
                "x"
            ])),
            EXIT_USAGE
        );
        assert_eq!(
            dispatch(&args(&[
                "probe",
                "--profile",
                "p",
                "--probes",
                "q",
                "--timeout-seconds",
                "0"
            ])),
            EXIT_USAGE
        );
        assert_eq!(dispatch(&args(&["run"])), EXIT_USAGE);
    }
}
