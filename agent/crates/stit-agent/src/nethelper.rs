//! The privileged helper of the network layer.
//!
//! Changing the packet filter needs `CAP_NET_ADMIN`; talking to the control
//! plane does not. `stit-nethelper` holds the one and the agent does the
//! other. Between them is a UNIX socket on which exactly one thing can be
//! asked: "apply the chains of this bundle".
//!
//! The helper does not take the caller's word for anything:
//!
//! * the kernel says which account called (`SO_PEERCRED`), and only the one
//!   in the helper's configuration is heard;
//! * the caller hands over the whole signed bundle. The helper verifies the
//!   signatures against its own copy of the trusted keys, picks the chains
//!   itself and refuses a revision older than the newest it has seen.
//!
//! With the bundle comes the newest signed revocation notice. A workload it
//! voids loses the network (`netlayer::contain`), also when a later caller
//! leaves the notice out.
//!
//! So whoever takes over the agent's account can have the current policy
//! applied again, and nothing else.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use stit_core::bundle::{Reason, State, Verifier};
use stit_core::clock::SharedClock;
use stit_core::dsse::{Envelope, TrustRoot};
use stit_core::fsutil;
use stit_core::revocation;
use stit_runtime::config::{self, ConfigError, SignerSetConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::netlayer::{self, Times};

/// Largest request the helper reads.
const MAX_REQUEST: u64 = 16 << 20;
/// How long a caller may take to hand over its request.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the agent waits for the answer; longer than nft may run.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);
const NFT_TIMEOUT: Duration = Duration::from_secs(10);
const STATE_NAME: &str = "nethelper.state.json";

/// Reason of an agent that cannot reach its helper. Worth trying again.
pub const UNREACHABLE: &str = "helper_unreachable";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub tenant: String,
    pub environment: String,
    pub site: String,
    pub targets: Vec<String>,
    #[serde(rename = "bundleSigners")]
    pub bundle_signers: SignerSetConfig,
    /// Keys of revocation notices. Without them a revocation closes a
    /// workload's network only when the next bundle carries it.
    #[serde(rename = "revocationSigners", default)]
    pub revocation_signers: Option<SignerSetConfig>,
    /// When a revoked workload was installed anew; an earlier revocation
    /// closes its network no longer.
    #[serde(default)]
    pub reinstalled: Times,
    pub socket: PathBuf,
    /// The account the agent runs as; nobody else is heard.
    #[serde(rename = "allowUid")]
    pub allow_uid: u32,
    #[serde(rename = "stateDir")]
    pub state_dir: PathBuf,
    /// Path of `nft` (default: `nft` from `PATH`).
    #[serde(default)]
    pub nft: Option<PathBuf>,
}

/// The newest policy this helper has accepted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Seen {
    revision: i64,
    hash: String,
    epoch: i64,
    /// The latest revocation of each workload.
    #[serde(default)]
    workloads: Times,
}

/// What the agent hands over: the bundle alone, or this.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    bundle: Envelope,
    revocations: Envelope,
}

/// The helper's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub ok: bool,
    /// A code, with details after a colon.
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub revision: i64,
    #[serde(default)]
    pub tables: usize,
    /// Workloads whose chain is not their own table.
    #[serde(default)]
    pub refused: Vec<String>,
    /// Revoked workloads whose network is closed.
    #[serde(default)]
    pub contained: Vec<String>,
}

pub struct Helper {
    cfg: Config,
    verifier: Verifier,
    revocations: Option<TrustRoot>,
    seen: Seen,
}

impl fmt::Debug for Helper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Helper")
            .field("site", &self.cfg.site)
            .field("seen", &self.seen)
            .finish_non_exhaustive()
    }
}

impl Helper {
    pub fn open(cfg: Config, clock: SharedClock) -> Result<Self, ConfigError> {
        if cfg.targets.is_empty() {
            return Err(ConfigError("targets must not be empty".into()));
        }
        let root = config::signer_set("bundleSigners", &cfg.bundle_signers)?;
        let revocations = cfg
            .revocation_signers
            .as_ref()
            .map(|s| config::signer_set("revocationSigners", s))
            .transpose()?;
        let dir = cfg.state_dir.display();
        fsutil::create_private_dir(&cfg.state_dir)
            .map_err(|e| ConfigError(format!("state directory {dir}: {e}")))?;
        // A state that cannot be read must not look like a first start: that
        // would let an old policy back in.
        let seen = match std::fs::read(cfg.state_dir.join(STATE_NAME)) {
            Ok(raw) => serde_json::from_slice(&raw)
                .map_err(|e| ConfigError(format!("{dir}/{STATE_NAME}: {e}")))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Seen::default(),
            Err(e) => return Err(ConfigError(format!("{dir}/{STATE_NAME}: {e}"))),
        };
        let verifier = Verifier {
            root,
            tenant: cfg.tenant.clone(),
            environment: cfg.environment.clone(),
            targets: cfg.targets.clone(),
            agent_version: stit_core::VERSION.to_owned(),
            clock,
        };
        Ok(Self {
            cfg,
            verifier,
            revocations,
            seen,
        })
    }

    /// Decides on one request and carries it out.
    pub fn handle(&mut self, uid: u32, raw: &[u8]) -> Answer {
        self.apply(uid, raw).unwrap_or_else(|reason| Answer {
            reason,
            ..Answer::default()
        })
    }

    fn apply(&mut self, uid: u32, raw: &[u8]) -> Result<Answer, String> {
        if uid != self.cfg.allow_uid {
            return Err("caller_not_allowed".into());
        }
        let reason = |r: Reason| r.as_str().to_owned();
        let (e, notice) = match serde_json::from_slice::<Request>(raw) {
            Ok(r) => (r.bundle, Some(r.revocations)),
            Err(_) => (
                Envelope::parse(raw).map_err(|_| reason(Reason::Malformed))?,
                None,
            ),
        };
        let m = if e.hash() == self.seen.hash {
            // The policy already in force, after a restart of either side.
            let m = self.verifier.authenticate(&e).map_err(reason)?;
            if !self.verifier.still_valid(&m) {
                return Err(reason(Reason::Expired));
            }
            m
        } else {
            let cur = State {
                revision: self.seen.revision,
                hash: self.seen.hash.clone(),
                revocation_epoch: self.seen.epoch,
            };
            self.verifier.verify(&e, &cur).map_err(reason)?
        };
        let content = m.parsed_content().map_err(|_| reason(Reason::Malformed))?;

        let mut workloads = self.seen.workloads.clone();
        let mut void = |set: Times| {
            for (name, at) in set {
                let t = workloads.entry(name).or_insert(at);
                *t = at.max(*t);
            }
        };
        void(m.revocations.workloads.clone());
        if let (Some(n), Some(root)) = (notice, &self.revocations) {
            let n = revocation::open_notice(&n, root, &self.cfg.tenant, &self.cfg.environment)
                .map_err(|e| e.reason().to_owned())?;
            void(n.set.workloads);
        }

        // Remembered before it is applied: if nft fails the same bundle may
        // come again, an older one may not.
        let seen = Seen {
            revision: m.revision,
            hash: e.hash(),
            epoch: m.revocations.epoch,
            workloads,
        };
        serde_json::to_vec(&seen)
            .map_err(io::Error::from)
            .and_then(|raw| fsutil::atomic_write(&self.cfg.state_dir, STATE_NAME, &raw))
            .map_err(|e| format!("helper_state_not_stored: {e}"))?;
        self.seen = seen;

        let site = &self.cfg.site;
        let (mut chains, mut refused) =
            netlayer::chains(content.workloads.iter().filter(|w| &w.site == site));
        let contained = netlayer::contain(
            &mut chains,
            &self.seen.workloads,
            &self.cfg.reinstalled,
            &mut refused,
        );
        let previous = netlayer::load_applied(&self.cfg.state_dir);
        let nft = self.cfg.nft.clone().unwrap_or_else(|| "nft".into());
        netlayer::apply(&nft, &netlayer::script(&chains, &previous), NFT_TIMEOUT)?;
        let tables: BTreeSet<String> = chains.into_iter().map(|c| c.table).collect();
        netlayer::store_applied(&self.cfg.state_dir, &tables)
            .map_err(|e| format!("helper_state_not_stored: {e}"))?;
        Ok(Answer {
            ok: true,
            reason: String::new(),
            revision: m.revision,
            tables: tables.len(),
            refused,
            contained,
        })
    }
}

/// Binds the socket and leaves it to the allowed account.
pub fn listen(cfg: &Config) -> io::Result<UnixListener> {
    bind(&cfg.socket, cfg.allow_uid)
}

/// Binds `socket` for the account `uid` alone.
pub fn bind(socket: &Path, uid: u32) -> io::Result<UnixListener> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    match std::fs::symlink_metadata(socket) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(socket)?,
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "the socket path exists and is not a socket",
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let l = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    if std::fs::metadata(socket)?.uid() != uid {
        std::os::unix::fs::chown(socket, Some(uid), None)?;
    }
    Ok(l)
}

/// Serves one caller after another, for ever. `log` gets every outcome.
pub async fn serve(l: UnixListener, mut helper: Helper, log: impl Fn(u32, &Answer)) {
    loop {
        let Ok((mut s, _)) = l.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(uid) = s.peer_cred().map(|c| c.uid()) else {
            continue;
        };
        // A stranger's request is not even read.
        let mut raw = Vec::new();
        if uid == helper.cfg.allow_uid {
            let read = async { (&mut s).take(MAX_REQUEST).read_to_end(&mut raw).await };
            if !matches!(tokio::time::timeout(READ_TIMEOUT, read).await, Ok(Ok(_))) {
                continue;
            }
        }
        let task = tokio::task::spawn_blocking(move || {
            let a = helper.handle(uid, &raw);
            (helper, a)
        });
        let Ok((h, answer)) = task.await else {
            // It panicked: its memory of what it has seen is gone with it.
            return;
        };
        helper = h;
        log(uid, &answer);
        let reply = serde_json::to_vec(&answer).unwrap_or_default();
        let _ = tokio::time::timeout(READ_TIMEOUT, s.write_all(&reply)).await;
    }
}

/// The agent's side: hands the bundle and the newest revocation notice over
/// and returns the answer.
pub async fn request(socket: &Path, bundle: &Envelope, notice: Option<Envelope>) -> Answer {
    let body = match notice {
        None => bundle.to_json(),
        Some(revocations) => serde_json::to_vec(&Request {
            bundle: bundle.clone(),
            revocations,
        })
        .unwrap_or_default(),
    };
    let call = async {
        let mut s = UnixStream::connect(socket).await?;
        // A helper that refuses the caller answers without reading.
        let sent = s.write_all(&body).await;
        let _ = s.shutdown().await;
        let mut raw = Vec::new();
        let got = (&mut s).take(1 << 20).read_to_end(&mut raw).await;
        if raw.is_empty() {
            sent?;
            got?;
        }
        serde_json::from_slice::<Answer>(&raw).map_err(io::Error::from)
    };
    let failed = |e: String| Answer {
        reason: format!("{UNREACHABLE}: {e}"),
        ..Answer::default()
    };
    match tokio::time::timeout(ANSWER_TIMEOUT, call).await {
        Ok(Ok(a)) => a,
        Ok(Err(e)) => failed(e.to_string()),
        Err(_) => failed("no answer in time".into()),
    }
}
