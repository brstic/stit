//! `stit-connector --config <path>`

use std::path::PathBuf;
use std::process::ExitCode;

use stit_connector::config::Config;
use stit_connector::Connector;
use stit_runtime::{error, log, shutdown};

const USAGE: &str = "usage: stit-connector --config <path>";

fn parse_args(args: &[String]) -> Result<PathBuf, String> {
    let mut config = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--config" => match it.next() {
                Some(v) if config.is_none() => config = Some(PathBuf::from(v)),
                _ => return Err(USAGE.to_owned()),
            },
            other => match other.strip_prefix("--config=") {
                Some(v) if config.is_none() && !v.is_empty() => config = Some(PathBuf::from(v)),
                _ => return Err(USAGE.to_owned()),
            },
        }
    }
    config.ok_or_else(|| USAGE.to_owned())
}

fn main() -> ExitCode {
    log::init("stit-connector");
    let args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("--version" | "-V")) {
        println!("stit-connector {}", stit_core::VERSION);
        return ExitCode::SUCCESS;
    }
    let path = match parse_args(&args) {
        Ok(p) => p,
        Err(usage) => {
            eprintln!("{usage}");
            return ExitCode::from(2);
        }
    };
    let cfg = match Config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            error!("configuration rejected", error = e.to_string());
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            error!("runtime could not start", error = e.to_string());
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(async {
        let connector = match Connector::start(cfg, stit_core::clock::system()).await {
            Ok(c) => c,
            Err(e) => {
                error!("start failed", error = e.to_string());
                return ExitCode::FAILURE;
            }
        };
        shutdown::signal().await;
        connector.shutdown().await;
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn argument_parsing() {
        assert_eq!(
            parse_args(&args(&["--config", "/etc/stit/c.json"])).unwrap(),
            PathBuf::from("/etc/stit/c.json")
        );
        assert_eq!(
            parse_args(&args(&["--config=/etc/stit/c.json"])).unwrap(),
            PathBuf::from("/etc/stit/c.json")
        );
        for bad in [
            &[][..],
            &["--config"],
            &["--config", "a", "--config", "b"],
            &["--confg", "a"],
            &["a"],
            &["--config="],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad:?}");
        }
    }
}
