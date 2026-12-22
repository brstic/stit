//! `stit-agent run` against an in-process control plane and a stand-in for
//! `stit-sandbox` (a shell script), so the loop is tested on any Unix.
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value as Json};

use stit_agent::run::{Agent, Config, PROFILES_DIR};
use stit_core::clock::{ManualClock, SharedClock};
use stit_core::strictjson;
use stit_runtime::testkit::{FakeControl, Pki, Signers, TempDir, SITE, T0, TRUST_DOMAIN};

/// Stand-in launcher: `shop-web` is contained and passes, `billing` runs on
/// a kernel without Landlock, `reports` fails a probe; anything else prints
/// garbage. Every invocation is appended to `calls.log`.
const FAKE_SANDBOX: &str = r#"#!/bin/sh
dir=$(dirname "$0")
echo "$@" >> "$dir/calls.log"
[ "$1" = probe ] && [ "$2" = --profile ] && [ "$4" = --probes ] || exit 2
grep -q '"workload"' "$3" || { echo '{"active":false,"error":"profile_invalid"}'; exit 2; }
case "$3" in
  */shop-web.json)
    grep -q 'fs.read-other-app' "$5" || exit 2
    echo '{"active":true,"results":[{"id":"fs.read-other-app","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true},{"id":"fs.read-own","kind":"read","expect":"allowed","actual":"allowed","ok":true}],"passed":true}'
    exit 0;;
  */billing.json)
    echo '{"active":false,"missing":["landlock","landlock_net"],"results":[],"passed":false}'
    exit 78;;
  */reports.json)
    echo '{"active":true,"results":[{"id":"net.metadata","kind":"connect_tcp","expect":"denied","actual":"allowed","ok":false}],"passed":false}'
    exit 1;;
  *) echo 'not json'; exit 0;;
esac
"#;

fn profile(workload: &str) -> Json {
    json!({"workload": workload, "profile": "isolated", "require": ["no_new_privs", "landlock", "seccomp", "rlimits"],
           "fs": {"readOnly": ["/usr"], "readWrite": [], "execute": []},
           "net": {"connectTcpPorts": [8443], "bindTcpPorts": []},
           "limits": {"memoryBytes": 536870912, "maxProcesses": 64, "maxOpenFiles": 1024, "maxFileBytes": 0},
           "seccomp": {"deny": ["bpf", "mount", "ptrace"]},
           "env": {"allow": ["PATH"], "set": {}}})
}

fn workload(name: &str, site: &str) -> Json {
    json!({"name": name, "site": site, "imageDigest": format!("sha256:{name}"), "profile": "isolated", "sandbox": profile(name),
           "probes": [{"id": "fs.read-other-app", "kind": "read", "path": "/srv/other/secret", "expect": "denied"},
                      {"id": "fs.read-own", "kind": "read", "path": "/srv/shop/code/index.php", "expect": "allowed"}]})
}

struct World {
    pki: Pki,
    signers: Signers,
    clock: Arc<ManualClock>,
    control: FakeControl,
    state: TempDir,
    bin: TempDir,
}

impl World {
    async fn new() -> Self {
        let pki = Pki::new(TRUST_DOMAIN);
        let signers = Signers::new();
        let clock = Arc::new(ManualClock::new(T0));
        let shared: SharedClock = clock.clone();
        let control = FakeControl::start(&pki, signers.clone(), shared).await;
        let bin = TempDir::new("agent-bin");
        let script = bin.path().join("stit-sandbox");
        std::fs::write(&script, FAKE_SANDBOX).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            pki,
            signers,
            clock,
            control,
            state: TempDir::new("agent-state"),
            bin,
        }
    }

    fn offer(&self, revision: i64, workloads: Json) {
        let content = json!({"services": [], "workloads": workloads}).to_string();
        let e = self.signers.bundle(revision, &content, 1, T0, T0 + 86_400);
        self.control.with(|s| {
            s.bundle = Some(e);
            s.lease_revision = revision;
            s.lease_epoch = 1;
        });
    }

    fn config(&self, probe_interval: u64, sandbox_bin: &Path) -> Config {
        let files = self.pki.instance("agent", "agent-1").write_files(&self.pki);
        let cfg = json!({
            "instance": "agent-1", "tenant": "workshop", "environment": "production", "site": SITE,
            "trustDomain": TRUST_DOMAIN,
            "control": {"url": self.control.url(), "serverName": "control.stit.internal"},
            "tls": {"cert": files.cert, "key": files.key, "ca": files.ca},
            "trust": self.signers.trust_json(),
            "stateDir": self.state.path(), "targets": ["all", format!("site:{SITE}")],
            "syncWaitSeconds": 1,
            "inventoryIntervalSeconds": 1, "probeIntervalSeconds": probe_interval, "probeTimeoutSeconds": 10,
            "sandboxBin": sandbox_bin,
            "inventoryRoot": common::fixture_root(),
            "tuning": {"syncMinIntervalMillis": 25, "retryMinMillis": 20, "retryMaxMillis": 100, "tickMillis": 20}
        });
        strictjson::decode(cfg.to_string().as_bytes()).unwrap()
    }

    fn script(&self) -> PathBuf {
        self.bin.path().join("stit-sandbox")
    }

    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.bin.path().join("calls.log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn evidence(&self, workload: &str) -> Vec<Json> {
        self.control.with(|s| {
            s.evidence
                .iter()
                .filter(|e| e["workload"] == workload)
                .cloned()
                .collect()
        })
    }

    async fn start(&self, probe_interval: u64) -> Agent {
        Agent::start(
            self.config(probe_interval, &self.script()),
            self.clock.clone(),
        )
        .await
        .unwrap()
    }
}

async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inventory_evidence_and_inactive_events_reach_the_control_plane() {
    let w = World::new().await;
    w.offer(
        42,
        json!([
            workload("shop-web", SITE),
            workload("billing", SITE),
            workload("reports", SITE),
            workload("elsewhere", "novi-sad")
        ]),
    );
    let agent = w.start(3600).await;

    eventually("evidence for three workloads", || {
        ["shop-web", "billing", "reports"]
            .iter()
            .all(|n| !w.evidence(n).is_empty())
    })
    .await;
    let hash = agent.node.bundle_hash();

    // The sync identifies the instance as an agent, over its own identity.
    let (kind, peer) = w
        .control
        .with(|s| (s.requests[0]["kind"].clone(), s.peers[0].clone()));
    assert_eq!(kind, "agent");
    assert_eq!(
        peer,
        "spiffe://stit.example/tenant/workshop/env/production/site/belgrade-dc/agent/agent-1"
    );

    // Contained and verified.
    let ok = w.evidence("shop-web").remove(0);
    assert_eq!(
        ok,
        json!({"workload": "shop-web", "profile": "isolated", "imageDigest": "sha256:shop-web", "revision": 42, "bundleHash": hash,
               "instance": "agent-1", "collectedAt": T0, "active": true, "passed": true,
               "results": [{"id": "fs.read-other-app", "kind": "read", "expect": "denied", "actual": "denied", "errno": "EACCES", "ok": true},
                           {"id": "fs.read-own", "kind": "read", "expect": "allowed", "actual": "allowed", "ok": true}]})
    );
    // Not in force: reported as such, never as passed.
    let inactive = w.evidence("billing").remove(0);
    assert_eq!(inactive["active"], false);
    assert_eq!(inactive["passed"], false);
    assert_eq!(inactive["revision"], 42);
    // In force but a probe got through.
    let failed = w.evidence("reports").remove(0);
    assert_eq!(
        (failed["active"].clone(), failed["passed"].clone()),
        (json!(true), json!(false))
    );
    assert_eq!(failed["results"][0]["actual"], "allowed");
    assert_eq!(failed["results"][0]["ok"], false);
    // A workload of another site is none of this agent's business.
    assert!(w.evidence("elsewhere").is_empty());
    assert!(!w.calls().iter().any(|c| c.contains("elsewhere")));

    // The launcher was given the signed profile and probes, byte for byte
    // in canonical form.
    let dir = w.state.path().join(PROFILES_DIR);
    let on_disk = std::fs::read(dir.join("shop-web.json")).unwrap();
    assert_eq!(
        on_disk,
        stit_core::canon::canonicalize(profile("shop-web").to_string().as_bytes()).unwrap()
    );
    let probes: Json =
        serde_json::from_slice(&std::fs::read(dir.join("shop-web.probes.json")).unwrap()).unwrap();
    assert_eq!(probes[0]["id"], "fs.read-other-app");
    assert!(!dir.join("elsewhere.json").exists());
    let call = format!(
        "probe --profile {} --probes {}",
        dir.join("shop-web.json").display(),
        dir.join("shop-web.probes.json").display()
    );
    assert!(w.calls().contains(&call), "{:?}", w.calls());

    // One sandbox.inactive event, for the workload whose profile is not in
    // force; a failed probe is evidence, not "inactive".
    eventually("sandbox.inactive event", || {
        !w.control
            .with(|s| s.events_of("sandbox.inactive"))
            .is_empty()
    })
    .await;
    let events = w.control.with(|s| s.events_of("sandbox.inactive"));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["reason"], "missing:landlock,landlock_net");
    assert_eq!(events[0]["subject"], "workload:billing");
    assert_eq!(events[0]["tenant"], "workshop");
    assert_eq!(
        events[0]["detail"],
        json!({"workload": "billing", "profile": "isolated", "revision": 42})
    );

    // The inventory arrives and is refreshed.
    eventually("two inventories", || {
        w.control.with(|s| s.inventories.len() >= 2)
    })
    .await;
    let inv = w.control.with(|s| s.inventories[0].clone());
    assert_eq!(inv["collectedAt"], T0);
    assert!(
        inv["host"]["os"].as_str().unwrap().contains("Ubuntu"),
        "{inv}"
    );
    assert!(!inv["listeners"].as_array().unwrap().is_empty());

    // A new revision is probed at once: the workload set changed.
    let before = w.calls().len();
    w.offer(43, json!([workload("shop-web", SITE)]));
    eventually("evidence for revision 43", || {
        w.evidence("shop-web").iter().any(|e| e["revision"] == 43)
    })
    .await;
    assert_eq!(
        w.calls().len(),
        before + 1,
        "only the remaining workload was probed"
    );
    assert!(
        !dir.join("billing.json").exists() && !dir.join("billing.probes.json").exists(),
        "files of removed workloads are deleted"
    );
    assert!(dir.join("shop-web.json").exists());

    agent.shutdown().await;
    // Everything queued was delivered; numbering is gap free.
    let (acked, total) = w
        .control
        .with(|s| (s.events_acked(), s.events.len() as u64));
    assert_eq!(acked, total);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workloads_are_probed_again_periodically_without_repeating_the_event() {
    let w = World::new().await;
    w.offer(7, json!([workload("billing", SITE)]));
    let agent = w.start(1).await;
    eventually("three probe rounds", || w.evidence("billing").len() >= 3).await;
    assert!(w.calls().len() >= 3);
    // A standing condition is one event.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(w.control.with(|s| s.events_of("sandbox.inactive")).len(), 1);
    agent.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_launcher_that_cannot_be_trusted_never_yields_a_pass() {
    let w = World::new().await;
    let mut odd = workload("no-profile", SITE);
    odd.as_object_mut().unwrap().remove("sandbox");
    w.offer(
        5,
        json!([
            workload("unknown-to-the-script", SITE),
            odd,
            workload("../escape", SITE)
        ]),
    );

    // Launcher missing altogether.
    let missing = w.bin.path().join("no-such-binary");
    let agent = Agent::start(w.config(3600, &missing), w.clock.clone())
        .await
        .unwrap();
    eventually("evidence", || w.control.with(|s| s.evidence.len() >= 3)).await;
    assert!(w.control.with(|s| s
        .evidence
        .iter()
        .all(|e| e["active"] == false && e["passed"] == false)));
    eventually("events", || {
        w.control.with(|s| s.events_of("sandbox.inactive")).len() == 3
    })
    .await;
    let reason = |workload: &str| {
        w.control.with(|s| {
            s.events_of("sandbox.inactive")
                .into_iter()
                .find(|e| e["detail"]["workload"] == workload)
                .map(|e| e["reason"].as_str().unwrap().to_owned())
        })
    };
    assert_eq!(
        reason("unknown-to-the-script").as_deref(),
        Some("probe_spawn_failed")
    );
    assert_eq!(reason("no-profile").as_deref(), Some("profile_missing"));
    assert_eq!(
        reason("../escape").as_deref(),
        Some("workload_name_invalid")
    );
    // Nothing was written outside the profiles directory.
    assert!(!w.state.path().join("escape.json").exists());
    let names: Vec<String> = std::fs::read_dir(w.state.path().join(PROFILES_DIR))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        names
            .iter()
            .filter(|n| !n.starts_with("unknown-to-the-script"))
            .count(),
        0,
        "{names:?}"
    );
    agent.shutdown().await;

    // Launcher present but printing garbage: same outcome, different reason.
    w.control.with(|s| {
        s.evidence.clear();
    });
    let state2 = TempDir::new("agent-state-2");
    let mut cfg = w.config(3600, &w.script());
    cfg.state_dir = state2.path().to_path_buf();
    cfg.instance = "agent-1".into();
    let agent = Agent::start(cfg, w.clock.clone()).await.unwrap();
    eventually("evidence from the second run", || {
        w.control.with(|s| {
            s.evidence
                .iter()
                .any(|e| e["workload"] == "unknown-to-the-script")
        })
    })
    .await;
    let e = w.evidence("unknown-to-the-script").remove(0);
    assert_eq!(
        (e["active"].clone(), e["passed"].clone()),
        (json!(false), json!(false))
    );
    agent.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_network_layer_goes_through_the_helper() {
    use std::os::unix::fs::MetadataExt;
    use stit_agent::nethelper::{self, Helper};
    let w = World::new().await;
    let nft = w.bin.path().join("nft");
    let out = w.bin.path().join("applied");
    std::fs::write(&nft, format!("#!/bin/sh\ncat >> {}\n", out.display())).unwrap();
    std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut web = workload("shop-web", SITE);
    web["nftables"] =
        "table inet stit_shop_web {\n  chain output {\n    meta skuid != 2001 return\n  }\n}\n"
            .into();
    let mut odd = workload("billing", SITE);
    odd["nftables"] = "table inet filter {\n}\n".into();
    w.offer(3, json!([web, odd]));

    let socket = PathBuf::from(format!("/tmp/stit-{}-agent", std::process::id()));
    let mut cfg = w.config(3600, &w.script());
    cfg.network = serde_json::from_value(json!({"apply": true, "helper": socket})).unwrap();
    let agent = Agent::start(cfg, w.clock.clone()).await.unwrap();
    let events = |kind: &str, reason: &str| {
        w.control
            .with(|s| s.events_of(kind))
            .into_iter()
            .filter(|e| e["reason"] == reason)
            .count()
    };
    // The helper is not there yet: reported once, asked again.
    eventually("the missing helper", || {
        events("network.refused", "helper_unreachable") == 1
    })
    .await;

    let helper: nethelper::Config = serde_json::from_value(json!({
        "tenant": "workshop", "environment": "production", "site": SITE, "targets": [format!("site:{SITE}")],
        "bundleSigners": w.signers.trust_json()["bundleSigners"], "socket": socket,
        "revocationSigners": w.signers.trust_json()["revocationSigners"],
        "allowUid": std::fs::metadata(&nft).unwrap().uid(), "stateDir": w.bin.path().join("helper"), "nft": nft,
    }))
    .unwrap();
    let listener = nethelper::listen(&helper).unwrap();
    let helper = Helper::open(helper, w.clock.clone()).unwrap();
    tokio::spawn(nethelper::serve(listener, helper, |_, _| {}));
    eventually("the applied layer", || events("network.applied", "ok") == 1).await;
    assert_eq!(events("network.refused", "chain_not_owned"), 1);
    assert_eq!(events("network.refused", "helper_unreachable"), 1);
    let applied = std::fs::read_to_string(&out).unwrap();
    assert!(applied.contains("stit_shop_web") && !applied.contains("filter"));
    assert!(!applied.contains("drop"));

    // The application is revoked: the policy stays, its network closes.
    w.control
        .with(|s| s.notice = Some(w.signers.workload_notice(7, "shop-web", T0)));
    eventually("the closed network", || {
        w.control
            .with(|s| s.events_of("network.applied"))
            .iter()
            .any(|e| e["detail"]["contained"] == json!(["shop-web"]))
    })
    .await;
    let applied = std::fs::read_to_string(&out).unwrap();
    assert!(applied.contains("meta skuid 2001 counter drop"));
    agent.shutdown().await;
    let _ = std::fs::remove_file(&socket);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_watcher_counted_is_in_the_inventory_without_the_probes() {
    use stit_agent::inventory::{Connection, Program};
    use stit_agent::{nethelper, watch};
    let w = World::new().await;
    let mut shop = workload("shop-web", SITE);
    shop["sandbox"]["user"] = json!({"uid": 2001, "gid": 2001});
    shop["sandbox"]["fs"]["execute"] = json!(["/usr/sbin/php-fpm"]);
    shop["probes"].as_array_mut().unwrap().push(
        json!({"id": "net.db", "kind": "connect_tcp", "address": "192.0.2.7:5432", "expect": "denied"}),
    );
    w.offer(7, json!([shop]));
    // The path of a socket has to be short.
    let socket = std::env::temp_dir().join(format!("stit-w{}", std::process::id()));
    let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(w.state.path()).unwrap());
    let mut cfg = w.config(3600, &w.script());
    cfg.watcher = Some(socket.clone());
    let agent = Agent::start(cfg, w.clock.clone()).await.unwrap();
    // One event for a watcher that is not there, however often it is asked.
    eventually("three inventories", || {
        w.control.with(|s| s.inventories.len() >= 3)
    })
    .await;
    let events = w.control.with(|s| s.events_of("agent.watch"));
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["reason"], "watcher_unreachable");
    eventually("the probes", || !w.evidence("shop-web").is_empty()).await;

    let tcp = |address: &str, count| Connection {
        address: address.into(),
        port: 5432,
        uid: 2001,
        count,
        proto: None,
    };
    let program = |name: &str| Program {
        name: name.into(),
        uid: 2001,
        count: 1,
    };
    let mut rounds = 0;
    let l = nethelper::bind(&socket, me).unwrap();
    let server = tokio::spawn(watch::serve(l, me, move || {
        rounds += 1;
        watch::Seen {
            // The probe ran once; what is beyond it is the workload's.
            connections: vec![tcp("192.0.2.7", 2), tcp("192.0.2.8", 1)],
            programs: vec![program("php-fpm"), program("sh")],
            lost: u64::from(rounds == 2),
        }
    }));
    eventually("what the watcher counted", || {
        w.control
            .with(|s| s.inventories.last().unwrap()["programs"].is_array())
    })
    .await;
    let inv = w.control.with(|s| {
        s.inventories
            .iter()
            .find(|i| i["programs"].is_array())
            .unwrap()
            .clone()
    });
    assert_eq!(
        inv["programs"],
        json!([{"name": "sh", "uid": 2001, "count": 1}])
    );
    let of = |inv: &Json, address: &str| {
        inv["connections"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["address"] == address)
            .map(|c| c["count"].clone())
    };
    assert_eq!(of(&inv, "192.0.2.8"), Some(json!(1)));
    assert_ne!(of(&inv, "192.0.2.7"), Some(json!(2)), "a probe was counted");
    eventually("the lost call", || {
        w.control.with(|s| s.events_of("agent.watch").len() >= 3)
    })
    .await;
    let events = w.control.with(|s| s.events_of("agent.watch"));
    assert!(events[1].get("reason").is_none(), "{events:?}");
    assert_eq!(events[2]["reason"], "watch_incomplete");
    assert_eq!(events[2]["detail"]["lost"], 1);
    // Without a probe in between all of it is the workload's.
    eventually("both", || {
        let last = w.control.with(|s| s.inventories.last().unwrap().clone());
        of(&last, "192.0.2.7") == Some(json!(2))
    })
    .await;
    server.abort();
    agent.shutdown().await;
    let _ = std::fs::remove_file(&socket);
}
