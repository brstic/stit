//! The independent network layer: the nftables output chain of every
//! workload of this site, applied as the bundle says (contracts §7.3).
//!
//! The chains come from the signed bundle; the agent adds nothing to them. It
//! only checks that each chain is the table STIT owns for that workload
//! (`table inet stit_<workload>`) and applies all of them - and removes the
//! tables of workloads that left the bundle - in one `nft -f` transaction:
//! either every chain is in place or none changed.
//!
//! This repeats, in the kernel's packet filter, what the egress proxy and the
//! sandbox decide for the process: a workload that opens a socket around the
//! proxy still meets the chain.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use stit_core::bundle::Workload;

/// One workload's chain as it will be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub workload: String,
    pub table: String,
    pub rules: String,
}

/// The table STIT owns for a workload.
pub fn table_name(workload: &str) -> String {
    format!("stit_{}", workload.replace('-', "_"))
}

/// Picks the chains of `workloads` and checks each: the text must define
/// exactly the workload's own table and nothing else at the top level. A
/// chain that fails the check is reported by name and not applied.
pub fn chains<'a>(workloads: impl IntoIterator<Item = &'a Workload>) -> (Vec<Chain>, Vec<String>) {
    let mut ok = Vec::new();
    let mut refused = Vec::new();
    for w in workloads {
        let Some(rules) = &w.nftables else { continue };
        let table = table_name(&w.name);
        let header = format!("table inet {table} {{");
        let top: Vec<&str> = rules
            .lines()
            .filter(|l| !l.starts_with(' ') && !l.starts_with('#') && !l.trim().is_empty())
            .collect();
        if top.len() == 2 && top[0] == header && top[1] == "}" {
            ok.push(Chain {
                workload: w.name.clone(),
                table,
                rules: rules.clone(),
            });
        } else {
            refused.push(w.name.clone());
        }
    }
    ok.sort_by(|a, b| a.table.cmp(&b.table));
    (ok, refused)
}

/// Workload name → Unix time.
pub type Times = BTreeMap<String, i64>;

/// Closes the network of revoked workloads: in place of its chain such a
/// workload gets one that drops everything its account sends, answers on open
/// connections and loopback included. The processes keep running, so that
/// somebody can look at them. It lasts until whoever installs the application
/// anew writes the time into `reinstalled`; a process cannot end it.
///
/// Returns the names that are closed. A chain that does not say whose it is
/// stays as it was, and its name goes to `refused`.
pub fn contain(
    chains: &mut [Chain],
    revoked: &Times,
    reinstalled: &Times,
    refused: &mut Vec<String>,
) -> Vec<String> {
    let mut closed = Vec::new();
    for c in chains {
        let Some(cutoff) = revoked.get(&c.workload) else {
            continue;
        };
        if reinstalled.get(&c.workload).is_some_and(|at| at > cutoff) {
            continue;
        }
        let uid = c.rules.lines().find_map(|l| {
            let id = l
                .trim()
                .strip_prefix("meta skuid != ")?
                .strip_suffix(" return")?;
            id.parse::<u32>().ok()
        });
        let Some(uid) = uid else {
            refused.push(c.workload.clone());
            continue;
        };
        c.rules = format!(
            "table inet {} {{\n  chain output {{\n    type filter hook output priority filter; policy accept;\n    meta skuid {uid} counter drop comment \"revoked\"\n  }}\n}}\n",
            c.table
        );
        closed.push(c.workload.clone());
    }
    closed
}

/// The transaction: tables no longer wanted are removed, the wanted ones are
/// replaced. `table inet X` before `delete table inet X` makes the delete
/// valid whether or not the table exists.
pub fn script(chains: &[Chain], previous: &BTreeSet<String>) -> String {
    let mut out = String::new();
    let wanted: BTreeSet<&str> = chains.iter().map(|c| c.table.as_str()).collect();
    for t in previous {
        if !wanted.contains(t.as_str()) {
            out.push_str(&format!("table inet {t}\ndelete table inet {t}\n"));
        }
    }
    for c in chains {
        out.push_str(&format!(
            "table inet {t}\ndelete table inet {t}\n",
            t = c.table
        ));
        out.push_str(&c.rules);
        if !c.rules.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Runs `nft -f -` with the script. Errors carry the first lines nft wrote.
pub fn apply(nft: &Path, script: &str, timeout: Duration) -> Result<(), String> {
    if script.is_empty() {
        return Ok(());
    }
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("nft_spawn_failed: {e}"))?;
    // An nft that gives up early closes its input. What it says about that is
    // the reason worth reporting, so the write error waits for the outcome.
    let written = child
        .stdin
        .take()
        .map_or(Ok(()), |mut stdin| stdin.write_all(script.as_bytes()));
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    // Rules it did not read are not in force.
                    return written.map_err(|e| format!("nft_write_failed: {e}"));
                }
                let mut err = String::new();
                if let Some(mut e) = child.stderr.take() {
                    let _ = std::io::Read::read_to_string(&mut e, &mut err);
                }
                let first: Vec<&str> = err.lines().take(3).collect();
                return Err(format!("nft_failed: {}", first.join(" | ")));
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("nft_timeout".into());
            }
            Err(e) => return Err(format!("nft_wait_failed: {e}")),
        }
    }
}

/// Where the names of the tables applied last are kept, so that a restart
/// still removes the tables of workloads that left the bundle meanwhile.
pub fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join("nftables.applied.json")
}

pub fn load_applied(state_dir: &Path) -> BTreeSet<String> {
    std::fs::read(state_path(state_dir))
        .ok()
        .and_then(|raw| serde_json::from_slice::<Vec<String>>(&raw).ok())
        .map(|v| {
            v.into_iter()
                .filter(|t| {
                    t.starts_with("stit_")
                        && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn store_applied(state_dir: &Path, tables: &BTreeSet<String>) -> std::io::Result<()> {
    let raw = serde_json::to_vec(&tables.iter().collect::<Vec<_>>()).unwrap_or_default();
    stit_core::fsutil::atomic_write(state_dir, "nftables.applied.json", &raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn nft_that_gives_up_before_reading_still_says_why() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("stit-nft-early-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // More than a pipe holds, so that the write cannot succeed.
        let script = "#".repeat(1 << 20);
        for (name, body, want) in [
            (
                "fails",
                "exec <&-; echo 'no such device' >&2; exit 1",
                "nft_failed: no such device",
            ),
            ("lies", "exec <&-; exit 0", "nft_write_failed"),
        ] {
            let nft = dir.join(name);
            std::fs::write(&nft, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
            let got = apply(&nft, &script, Duration::from_secs(5)).unwrap_err();
            assert!(got.starts_with(want), "{name}: {got}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn w(name: &str, rules: Option<&str>) -> Workload {
        Workload {
            name: name.into(),
            site: "s".into(),
            image_digest: String::new(),
            profile: String::new(),
            sandbox: None,
            probes: None,
            nftables: rules.map(str::to_owned),
        }
    }

    const SHOP: &str = "# Generated by STIT\ntable inet stit_shop_web {\n  chain output {\n    meta skuid != 2001 return\n  }\n}\n";

    #[test]
    fn only_the_workloads_own_table_is_accepted() {
        let evil = "table inet stit_shop_web {\n}\ntable inet filter {\n}\n";
        let other = "table inet stit_other {\n}\n";
        let ws = [
            w("shop-web", Some(SHOP)),
            w("report-worker", Some(other)),
            w("orders-api", Some(evil)),
            w("no-account", None),
        ];
        let (ok, refused) = chains(&ws);
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].table, "stit_shop_web");
        assert_eq!(
            refused,
            vec!["report-worker".to_string(), "orders-api".to_string()]
        );
    }

    #[test]
    fn a_revoked_workload_is_closed_until_it_is_installed_anew() {
        let times = |t: i64| Times::from([("shop-web".to_string(), t)]);
        let run = |revoked: &Times, reinstalled: &Times, rules: &str| {
            let (mut ok, mut refused) = chains(&[w("shop-web", Some(rules))]);
            let closed = contain(&mut ok, revoked, reinstalled, &mut refused);
            (ok[0].rules.clone(), closed, refused)
        };
        let (rules, closed, refused) = run(&times(100), &Times::new(), SHOP);
        assert!(rules.contains("meta skuid 2001 counter drop"), "{rules}");
        assert_eq!((closed.len(), refused.len()), (1, 0));
        // Installed in the same second or before: the certificate is void.
        assert_eq!(run(&times(100), &times(100), SHOP).1.len(), 1);
        for (revoked, reinstalled) in [(times(100), times(101)), (Times::new(), Times::new())] {
            let (rules, closed, _) = run(&revoked, &reinstalled, SHOP);
            assert_eq!((rules.as_str(), closed.len()), (SHOP, 0));
        }
        // Nobody's chain is not opened and not claimed to be closed.
        let nobody = "table inet stit_shop_web {\n}\n";
        let (rules, closed, refused) = run(&times(100), &Times::new(), nobody);
        assert_eq!(
            (rules.as_str(), closed.len(), refused.len()),
            (nobody, 0, 1)
        );
    }

    #[test]
    fn the_script_replaces_wanted_tables_and_removes_the_rest() {
        let (ok, _) = chains(&[w("shop-web", Some(SHOP))]);
        let prev: BTreeSet<String> = ["stit_gone".to_string(), "stit_shop_web".to_string()].into();
        let s = script(&ok, &prev);
        assert!(s.starts_with("table inet stit_gone\ndelete table inet stit_gone\n"));
        assert!(s.contains("table inet stit_shop_web\ndelete table inet stit_shop_web\n# Generated by STIT\ntable inet stit_shop_web {"));
        assert_eq!(script(&[], &BTreeSet::new()), "");
    }

    #[test]
    fn applied_state_survives_and_rejects_foreign_names() {
        let dir = std::env::temp_dir().join(format!("stit-netlayer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let t: BTreeSet<String> = ["stit_a".to_string()].into();
        store_applied(&dir, &t).unwrap();
        assert_eq!(load_applied(&dir), t);
        std::fs::write(
            state_path(&dir),
            br#"["stit_a","filter","stit_b; flush ruleset"]"#,
        )
        .unwrap();
        assert_eq!(load_applied(&dir), t);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
