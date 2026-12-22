//! The privileged helper of the network layer: what it applies, what it
//! refuses, and the socket in front of it. `nft` is a stand-in that keeps the
//! script; `netlayer_linux.rs` runs the same helper with the real one.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::json;
use stit_agent::nethelper::{self, Answer, Config, Helper};
use stit_core::clock::ManualClock;
use stit_core::dsse::Envelope;
use stit_runtime::testkit::{Signers, TempDir, ENVIRONMENT, SITE, T0, TENANT};

const UID: u32 = 4001;

fn content(workloads: &[(&str, &str)]) -> String {
    let list: Vec<_> = workloads
        .iter()
        .map(|(name, table)| {
            json!({"name": name, "site": SITE, "imageDigest": "", "profile": "isolated",
                   "nftables": format!("table inet {table} {{\n  chain output {{\n  }}\n}}\n")})
        })
        .collect();
    json!({"services": [], "workloads": list}).to_string()
}

struct Lab {
    dir: TempDir,
    /// In /tmp: the path of a socket may have about a hundred characters.
    socket: PathBuf,
    signers: Signers,
    clock: Arc<ManualClock>,
}

impl Lab {
    fn new(name: &str) -> Self {
        let dir = TempDir::new(name);
        let nft = dir.path().join("nft");
        // Every run is appended, so a test also sees that nothing ran.
        let out = dir.path().join("applied");
        std::fs::write(
            &nft,
            format!(
                "#!/bin/sh\n[ -e {0}.fail ] && {{ echo broken >&2; exit 1; }}\ncat >> {0}\necho '#run' >> {0}\n",
                out.display()
            ),
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        let socket = PathBuf::from(format!("/tmp/stit-{}-{name}", std::process::id()));
        Self {
            dir,
            socket,
            signers: Signers::new(),
            clock: Arc::new(ManualClock::new(T0)),
        }
    }

    fn config(&self, uid: u32) -> Config {
        serde_json::from_value(json!({
            "tenant": TENANT, "environment": ENVIRONMENT, "site": SITE, "targets": [format!("site:{SITE}")],
            "bundleSigners": self.signers.trust_json()["bundleSigners"],
            "revocationSigners": self.signers.trust_json()["revocationSigners"],
            "socket": self.socket, "allowUid": uid,
            "stateDir": self.dir.path().join("state"), "nft": self.dir.path().join("nft"),
        }))
        .unwrap()
    }

    fn helper(&self, uid: u32) -> Helper {
        Helper::open(self.config(uid), self.clock.clone()).unwrap()
    }

    fn bundle(&self, revision: i64, epoch: i64, workloads: &[(&str, &str)]) -> Envelope {
        self.signers
            .bundle(revision, &content(workloads), epoch, T0, T0 + 900)
    }

    fn applied(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("applied")).unwrap_or_default()
    }

    fn runs(&self) -> usize {
        self.applied().matches("#run").count()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn refused(a: &Answer) -> &str {
    assert!(!a.ok, "{a:?}");
    a.reason.split(':').next().unwrap()
}

#[test]
fn applies_only_what_the_signers_signed() {
    let l = Lab::new("nethelper-signed");
    let mut h = l.helper(UID);
    let good = l.bundle(5, 3, &[("shop-web", "stit_shop_web")]);

    // Another account, however good its bundle.
    assert_eq!(refused(&h.handle(0, &good.to_json())), "caller_not_allowed");
    // One signature of two, a changed payload, no bundle at all.
    let mut one = l.signers.unsigned_bundle(
        5,
        &content(&[("shop-web", "stit_shop_web")]),
        3,
        T0,
        T0 + 900,
    );
    one.sign("policy-a", &l.signers.bundle_a).unwrap();
    assert_eq!(
        refused(&h.handle(UID, &one.to_json())),
        "bundle_signer_threshold"
    );
    let mut changed = good.clone();
    changed.payload = l.bundle(6, 3, &[]).payload;
    assert!(!h.handle(UID, &changed.to_json()).ok);
    assert!(!h.handle(UID, b"table inet filter {}").ok);
    assert!(!h.handle(UID, b"").ok);
    assert_eq!(l.runs(), 0, "nft ran for a refused request");

    let a = h.handle(UID, &good.to_json());
    assert!(a.ok && a.tables == 1 && a.revision == 5, "{a:?}");
    assert!(l.applied().contains("table inet stit_shop_web {"));
}

#[test]
fn an_older_policy_does_not_come_back() {
    let l = Lab::new("nethelper-rollback");
    let mut h = l.helper(UID);
    let old = l.bundle(5, 3, &[]);
    let new = l.bundle(6, 3, &[("shop-web", "stit_shop_web")]);
    assert!(h.handle(UID, &new.to_json()).ok);
    // The one in force may be applied again: the host may have lost it.
    assert!(h.handle(UID, &new.to_json()).ok);
    assert_eq!(
        refused(&h.handle(UID, &old.to_json())),
        "bundle_stale_revision"
    );
    // Also after a restart.
    let mut h = l.helper(UID);
    assert_eq!(
        refused(&h.handle(UID, &old.to_json())),
        "bundle_stale_revision"
    );
    assert!(h.handle(UID, &new.to_json()).ok);
    assert_eq!(l.runs(), 3);
    let behind = l.bundle(7, 2, &[]);
    assert_eq!(
        refused(&h.handle(UID, &behind.to_json())),
        "bundle_revocation_regression"
    );
    l.clock.set(T0 + 901);
    assert_eq!(refused(&h.handle(UID, &new.to_json())), "bundle_expired");
    // A memory that cannot be read is not a first start.
    std::fs::write(l.dir.path().join("state/nethelper.state.json"), "{").unwrap();
    assert!(Helper::open(l.config(UID), l.clock.clone()).is_err());
}

#[test]
fn tables_follow_the_policy() {
    let l = Lab::new("nethelper-tables");
    let mut h = l.helper(UID);
    let a = h.handle(
        UID,
        &l.bundle(
            1,
            0,
            &[("shop-web", "stit_shop_web"), ("evil", "stit_other")],
        )
        .to_json(),
    );
    assert!(a.ok && a.tables == 1, "{a:?}");
    assert_eq!(a.refused, ["evil"]);
    // nft fails: an error now, and the same bundle may be tried again.
    let gone = l.bundle(2, 0, &[]).to_json();
    let fail = l.dir.path().join("applied.fail");
    std::fs::write(&fail, "").unwrap();
    assert_eq!(refused(&h.handle(UID, &gone)), "nft_failed");
    std::fs::remove_file(&fail).unwrap();
    assert!(h.handle(UID, &gone).ok);
    assert!(l
        .applied()
        .trim_end()
        .ends_with("delete table inet stit_shop_web\n#run"));
}

/// The account this test runs as: that of a file it makes.
fn me(dir: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(dir).unwrap().uid()
}

async fn serve(l: &Lab, uid: u32) {
    let cfg = l.config(uid);
    let listener = nethelper::listen(&cfg).unwrap();
    tokio::spawn(nethelper::serve(listener, l.helper(uid), |_, _| {}));
}

#[tokio::test]
async fn the_kernel_names_the_caller() {
    use std::os::unix::fs::PermissionsExt;
    let l = Lab::new("nethelper-socket");
    let uid = me(l.dir.path());
    let bundle = l.bundle(1, 0, &[("shop-web", "stit_shop_web")]);

    let socket = l.socket.clone();
    let a = nethelper::request(&socket, &bundle, None).await;
    assert_eq!(refused(&a), nethelper::UNREACHABLE);

    serve(&l, uid).await;
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    // Someone who connects and says nothing useful does not stop it.
    drop(tokio::net::UnixStream::connect(&socket).await.unwrap());
    let a = nethelper::request(&socket, &bundle, None).await;
    assert!(a.ok && a.tables == 1, "{a:?}");
    assert_eq!(l.runs(), 1);
}

#[tokio::test]
async fn another_account_is_not_heard() {
    // The helper expects another account than the one this test has. Giving
    // the socket away needs root, so the listener is bound here.
    let l = Lab::new("nethelper-stranger");
    let uid = me(l.dir.path()) + 1;
    let socket = l.socket.clone();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(nethelper::serve(listener, l.helper(uid), |_, _| {}));
    let bundle = l.bundle(1, 0, &[("shop-web", "stit_shop_web")]);
    let a = nethelper::request(&socket, &bundle, None).await;
    assert_eq!(refused(&a), "caller_not_allowed");
    assert_eq!(l.runs(), 0);
}

#[tokio::test]
async fn a_file_that_is_not_a_socket_is_left_alone() {
    let l = Lab::new("nethelper-path");
    let cfg = l.config(me(l.dir.path()));
    std::fs::write(&cfg.socket, "keep").unwrap();
    assert!(nethelper::listen(&cfg).is_err());
    assert_eq!(std::fs::read_to_string(&cfg.socket).unwrap(), "keep");
}

#[test]
fn a_revoked_workload_loses_its_network_and_does_not_get_it_back_by_asking() {
    let l = Lab::new("nethelper-revoked");
    let chain = |uid: u32, t: &str| {
        format!("table inet {t} {{\n  chain output {{\n    meta skuid != {uid} return\n  }}\n}}\n")
    };
    let content = json!({"services": [], "workloads": [
        {"name": "shop-web", "site": SITE, "imageDigest": "", "profile": "isolated", "nftables": chain(2001, "stit_shop_web")},
        {"name": "billing", "site": SITE, "imageDigest": "", "profile": "isolated", "nftables": chain(2002, "stit_billing")}]})
    .to_string();
    let bundle = |rev: i64| l.signers.bundle(rev, &content, 0, T0, T0 + 900);
    let with = |b: &Envelope, n: &Envelope| {
        serde_json::to_vec(&json!({"bundle": b, "revocations": n})).unwrap()
    };
    let last = || {
        let a = l.applied();
        a.rsplit("#run").nth(1).unwrap().to_owned()
    };
    let mut h = l.helper(UID);
    assert!(h.handle(UID, &bundle(1).to_json()).contained.is_empty());

    let a = h.handle(UID, &with(&bundle(1), &l.signers.forged_notice(1, &[])));
    assert_eq!(refused(&a), "revocation_bad_signature");
    let other = l.signers.notice_for("rival", ENVIRONMENT, 1);
    assert_eq!(
        refused(&h.handle(UID, &with(&bundle(1), &other))),
        "revocation_wrong_tenant"
    );
    assert_eq!(l.runs(), 1);

    let notice = l.signers.workload_notice(1, "shop-web", T0);
    let a = h.handle(UID, &with(&bundle(1), &notice));
    assert!(a.ok && a.contained == ["shop-web"], "{a:?}");
    assert!(last().contains("meta skuid 2001 counter drop"));
    assert!(last().contains("meta skuid != 2002 return"));

    // Leaving the notice out, a new policy and a restart change nothing.
    assert_eq!(h.handle(UID, &bundle(2).to_json()).contained, ["shop-web"]);
    let mut h = l.helper(UID);
    assert_eq!(h.handle(UID, &bundle(2).to_json()).contained, ["shop-web"]);

    // Whoever installs the application anew says when.
    let mut cfg = l.config(UID);
    cfg.reinstalled = [("shop-web".to_owned(), T0 + 1)].into();
    let mut h = Helper::open(cfg, l.clock.clone()).unwrap();
    assert!(h
        .handle(UID, &with(&bundle(2), &notice))
        .contained
        .is_empty());
    assert!(last().contains("meta skuid != 2001 return"));
    // A later revocation counts again.
    let again = l.signers.workload_notice(2, "shop-web", T0 + 1);
    assert_eq!(
        h.handle(UID, &with(&bundle(2), &again)).contained,
        ["shop-web"]
    );
}
