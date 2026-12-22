//! `stit-nethelper --config <path>` — applies the nftables chains of a signed
//! bundle for the unprivileged agent. See `stit_agent::nethelper`.
#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;

use stit_agent::nethelper::{self, Config, Helper};

fn log(level: &str, msg: &str, detail: serde_json::Value) {
    eprintln!(
        "{}",
        serde_json::json!({"level": level, "component": "stit-nethelper", "msg": msg, "detail": detail})
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let path = match args[..] {
        ["--version"] => {
            println!("stit-nethelper {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        ["--config", path] => path,
        _ => {
            eprintln!("usage: stit-nethelper --config <path> | --version");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(Path::new(path)) {
        log("error", "stit-nethelper stopped", e.into());
        std::process::exit(1);
    }
}

fn run(path: &Path) -> Result<(), String> {
    let cfg: Config = stit_runtime::config::read(path).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let clock = Arc::new(stit_core::clock::SystemClock);
        let helper = Helper::open(cfg.clone(), clock).map_err(|e| e.to_string())?;
        let l = nethelper::listen(&cfg).map_err(|e| format!("{}: {e}", cfg.socket.display()))?;
        log(
            "info",
            "listening",
            serde_json::json!({"socket": cfg.socket, "allowUid": cfg.allow_uid}),
        );
        nethelper::serve(l, helper, |uid, a| {
            let (level, msg) = if a.ok {
                ("info", "network layer applied")
            } else {
                ("warn", "request refused")
            };
            log(level, msg, serde_json::json!({"uid": uid, "answer": a}));
        })
        .await;
        Err("a request could not be finished".into())
    })
}
