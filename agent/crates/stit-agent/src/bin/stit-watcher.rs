//! `stit-watcher --config <path>` — counts, in the kernel, where the accounts
//! of this host connect to and which programs they start, for the agent. See
//! `stit_agent::watch`.
#![forbid(unsafe_code)]

fn log(level: &str, msg: &str, detail: serde_json::Value) {
    eprintln!(
        "{}",
        serde_json::json!({"level": level, "component": "stit-watcher", "msg": msg, "detail": detail})
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let path = match args[..] {
        ["--version"] => {
            println!("stit-watcher {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        ["--config", path] => path,
        _ => {
            eprintln!("usage: stit-watcher --config <path> | --version");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(std::path::Path::new(path)) {
        log("error", "stit-watcher stopped", e.into());
        std::process::exit(1);
    }
}

#[cfg(target_os = "linux")]
fn run(path: &std::path::Path) -> Result<(), String> {
    use stit_agent::{nethelper, watch};
    let cfg: watch::Config = stit_runtime::config::read(path).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let mut m = watch::Monitor::open(&cfg.cgroup, cfg.room).map_err(|e| e.to_string())?;
        let l = nethelper::bind(&cfg.socket, cfg.allow_uid)
            .map_err(|e| format!("{}: {e}", cfg.socket.display()))?;
        log(
            "info",
            "watching",
            serde_json::json!({"socket": cfg.socket, "allowUid": cfg.allow_uid}),
        );
        watch::serve(l, cfg.allow_uid, move || m.take()).await;
        Ok(())
    })
}

#[cfg(not(target_os = "linux"))]
fn run(_: &std::path::Path) -> Result<(), String> {
    Err("needs Linux".into())
}
