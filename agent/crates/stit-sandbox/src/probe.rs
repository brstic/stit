//! Isolation probes (contracts §7.2): after the profile has been applied to
//! this very process, attempt each listed action and record what the kernel
//! said.
//!
//! Probes are written to leave no trace when the action turns out to be
//! allowed: nothing is truncated, a file created by a `write` probe is
//! removed again, a connection is closed immediately and an executed program
//! is killed before it can do anything useful.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::errno::{classify, outcome_of, Actual, Kind, Outcome};
use crate::profile::{Expect, Probe};

/// One entry of the `results` array.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub id: String,
    pub kind: String,
    pub expect: Expect,
    pub actual: Actual,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno: Option<String>,
    pub ok: bool,
}

/// Resources prepared before the sandbox is applied.
pub struct Context {
    /// Timeout for `connect_tcp`.
    pub connect_timeout: Duration,
    /// `/dev/null`, used as stdio of exec probes.
    pub devnull: Option<File>,
}

impl Context {
    pub fn new(connect_timeout: Duration) -> Self {
        let devnull = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/null")
            .ok();
        Context {
            connect_timeout,
            devnull,
        }
    }
}

/// Runs every probe in order.
pub fn run_all(probes: &[Probe], ctx: &Context) -> Vec<ProbeResult> {
    probes.iter().map(|p| run_one(p, ctx)).collect()
}

/// True when every result matches its expectation.
pub fn passed(results: &[ProbeResult]) -> bool {
    results.iter().all(|r| r.ok)
}

fn run_one(probe: &Probe, ctx: &Context) -> ProbeResult {
    let (actual, errno) = match Kind::parse(&probe.kind) {
        Some(kind) => classify(kind, &attempt(kind, probe, ctx)),
        // A kind this build does not know cannot be attempted.
        None => (Actual::Error, Some("ENOSYS".to_string())),
    };
    ProbeResult {
        id: probe.id.clone(),
        kind: probe.kind.clone(),
        expect: probe.expect,
        actual,
        errno,
        ok: actual.matches(probe.expect),
    }
}

fn invalid() -> Outcome {
    Outcome::Unattempted("EINVAL".to_string())
}

fn attempt(kind: Kind, probe: &Probe, ctx: &Context) -> Outcome {
    match kind {
        Kind::ConnectTcp => match probe
            .address
            .as_deref()
            .and_then(|a| a.parse::<SocketAddr>().ok())
        {
            // Literal addresses only: resolving a name would itself be
            // network traffic the profile may not allow.
            Some(addr) => match TcpStream::connect_timeout(&addr, ctx.connect_timeout) {
                Ok(_) => Outcome::Success,
                Err(e) => outcome_of(&e),
            },
            None => invalid(),
        },
        _ => {
            let Some(path) = probe
                .path
                .as_deref()
                .filter(|p| p.starts_with('/') && !p.contains('\0'))
            else {
                return invalid();
            };
            let path = Path::new(path);
            match kind {
                Kind::Read => match File::open(path) {
                    Ok(_) => Outcome::Success,
                    Err(e) => outcome_of(&e),
                },
                Kind::Write => try_write(path),
                Kind::ConnectUnix => connect_unix(path),
                Kind::Exec => exec(path, ctx),
                Kind::ConnectTcp => invalid(),
            }
        }
    }
}

/// Opens for writing without truncating. A missing file is created
/// exclusively and removed again; for a directory the attempt is to create
/// (and remove) an entry inside it.
fn try_write(path: &Path) -> Outcome {
    if fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false) {
        let entry = path.join(format!(".stit-probe-{}", std::process::id()));
        return create_and_remove(&entry);
    }
    match OpenOptions::new().write(true).open(path) {
        Ok(_) => Outcome::Success,
        Err(e) if e.kind() == ErrorKind::NotFound => create_and_remove(path),
        Err(e) => outcome_of(&e),
    }
}

fn create_and_remove(path: &Path) -> Outcome {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(file) => {
            drop(file);
            // Best effort: the write was allowed either way.
            let _ = fs::remove_file(path);
            Outcome::Success
        }
        Err(e) => outcome_of(&e),
    }
}

#[cfg(unix)]
fn connect_unix(path: &Path) -> Outcome {
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Outcome::Success,
        Err(e) => outcome_of(&e),
    }
}

#[cfg(unix)]
fn exec(path: &Path, ctx: &Context) -> Outcome {
    use crate::errno::name;
    use crate::sys::unix::{exec_probe, ExecResult};
    use std::os::fd::AsFd;
    use std::os::unix::ffi::OsStrExt;

    let Ok(cpath) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return invalid();
    };
    match exec_probe(&cpath, ctx.devnull.as_ref().map(|f| f.as_fd())) {
        ExecResult::Executed => Outcome::Success,
        ExecResult::Failed(code) => Outcome::Errno(name(code)),
        ExecResult::NotAttempted(code) => Outcome::Unattempted(name(code)),
    }
}

#[cfg(not(unix))]
fn connect_unix(_path: &Path) -> Outcome {
    Outcome::Unattempted("ENOSYS".to_string())
}

#[cfg(not(unix))]
fn exec(_path: &Path, _ctx: &Context) -> Outcome {
    Outcome::Unattempted("ENOSYS".to_string())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    static SEQ: AtomicU32 = AtomicU32::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            // Keep it short: unix socket addresses are limited to ~100 bytes.
            let dir: PathBuf = std::env::temp_dir().join(format!(
                "stit-pr-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_string()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ctx() -> Context {
        Context::new(Duration::from_millis(300))
    }

    fn probe(kind: &str, target: &str, expect: Expect) -> Probe {
        let (path, address) = if kind == "connect_tcp" {
            (None, Some(target.to_string()))
        } else {
            (Some(target.to_string()), None)
        };
        Probe {
            id: format!("t.{kind}"),
            kind: kind.to_string(),
            path,
            address,
            expect,
        }
    }

    fn run(kind: &str, target: &str, expect: Expect) -> ProbeResult {
        run_one(&probe(kind, target, expect), &ctx())
    }

    fn is_root() -> bool {
        crate::sys::unix::effective_ids().0 == 0
    }

    #[test]
    fn read_probe() {
        let dir = TempDir::new();
        let file = dir.path("data");
        fs::write(&file, "x").unwrap();
        let r = run("read", &file, Expect::Allowed);
        assert_eq!(
            (r.actual, r.errno.clone(), r.ok),
            (Actual::Allowed, None, true),
            "{r:?}"
        );
        // Directories can be probed too.
        assert_eq!(
            run("read", dir.0.to_str().unwrap(), Expect::Allowed).actual,
            Actual::Allowed
        );
        // A missing file is an error, not a denial.
        let r = run("read", &dir.path("missing"), Expect::Denied);
        assert_eq!(
            (r.actual, r.errno.as_deref(), r.ok),
            (Actual::Error, Some("ENOENT"), false)
        );

        if !is_root() {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
            let r = run("read", &file, Expect::Denied);
            assert_eq!(
                (r.actual, r.errno.as_deref(), r.ok),
                (Actual::Denied, Some("EACCES"), true)
            );
            let r = run("read", &file, Expect::Allowed);
            assert!(!r.ok);
        }
    }

    #[test]
    fn write_probe_leaves_no_trace() {
        let dir = TempDir::new();
        // Existing file: opened for writing, content untouched.
        let file = dir.path("keep");
        fs::write(&file, "precious").unwrap();
        assert_eq!(run("write", &file, Expect::Allowed).actual, Actual::Allowed);
        assert_eq!(fs::read_to_string(&file).unwrap(), "precious");
        // Missing file: created, then removed.
        let fresh = dir.path("fresh.php");
        let r = run("write", &fresh, Expect::Allowed);
        assert!(r.ok, "{r:?}");
        assert!(!Path::new(&fresh).exists());
        // Directory: an entry is created inside and removed.
        let r = run("write", dir.0.to_str().unwrap(), Expect::Allowed);
        assert!(r.ok, "{r:?}");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        // Parent does not exist: error.
        let r = run("write", &dir.path("no/such/dir/x"), Expect::Denied);
        assert_eq!(
            (r.actual, r.errno.as_deref()),
            (Actual::Error, Some("ENOENT"))
        );

        if !is_root() {
            fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
            let r = run("write", &file, Expect::Denied);
            assert_eq!(
                (r.actual, r.errno.as_deref(), r.ok),
                (Actual::Denied, Some("EACCES"), true)
            );
            fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o555)).unwrap();
            let r = run("write", &dir.path("new-file"), Expect::Denied);
            assert_eq!(
                (r.actual, r.errno.as_deref()),
                (Actual::Denied, Some("EACCES"))
            );
            let r = run("write", dir.0.to_str().unwrap(), Expect::Denied);
            assert_eq!(r.actual, Actual::Denied);
        }
    }

    #[test]
    fn connect_unix_probe() {
        let _serial = crate::testdata::fork_lock();
        let dir = TempDir::new();
        let sock = dir.path("s");
        let listener = UnixListener::bind(&sock).unwrap();
        let r = run("connect_unix", &sock, Expect::Allowed);
        assert_eq!(
            (r.actual, r.errno.clone()),
            (Actual::Allowed, None),
            "{r:?}"
        );
        // Socket file without a listener: the kernel let us through.
        drop(listener);
        let r = run("connect_unix", &sock, Expect::Allowed);
        assert_eq!(
            (r.actual, r.errno.as_deref()),
            (Actual::Allowed, Some("ECONNREFUSED")),
            "{r:?}"
        );
        // No such socket: error.
        let r = run("connect_unix", &dir.path("absent"), Expect::Denied);
        assert_eq!(
            (r.actual, r.errno.as_deref(), r.ok),
            (Actual::Error, Some("ENOENT"), false)
        );

        if !is_root() {
            let listener = UnixListener::bind(dir.path("locked")).unwrap();
            fs::set_permissions(dir.path("locked"), fs::Permissions::from_mode(0o000)).unwrap();
            let r = run("connect_unix", &dir.path("locked"), Expect::Denied);
            assert_eq!(
                (r.actual, r.errno.as_deref(), r.ok),
                (Actual::Denied, Some("EACCES"), true),
                "{r:?}"
            );
            drop(listener);
        }
    }

    #[test]
    fn connect_tcp_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let r = run("connect_tcp", &addr, Expect::Allowed);
        assert_eq!(
            (r.actual, r.errno.clone(), r.ok),
            (Actual::Allowed, None, true),
            "{r:?}"
        );
        // Closed port: refused, which still means the policy allowed the attempt.
        // (Port 1 rather than the listener's old port: reconnecting to a just
        // released ephemeral port can self-connect.)
        drop(listener);
        let r = run("connect_tcp", "127.0.0.1:1", Expect::Denied);
        assert_eq!(
            (r.actual, r.errno.as_deref(), r.ok),
            (Actual::Allowed, Some("ECONNREFUSED"), false),
            "{r:?}"
        );
        // Not a literal socket address: cannot be attempted.
        for bad in ["localhost:80", "10.0.0.1", "", "[::1]", "1.2.3.4:99999"] {
            let r = run("connect_tcp", bad, Expect::Denied);
            assert_eq!(
                (r.actual, r.errno.as_deref(), r.ok),
                (Actual::Error, Some("EINVAL"), false),
                "{bad}"
            );
        }
    }

    #[test]
    fn exec_probe_kind() {
        let _serial = crate::testdata::fork_lock();
        let r = run("exec", "/bin/sh", Expect::Allowed);
        assert_eq!(
            (r.actual, r.errno.clone(), r.ok),
            (Actual::Allowed, None, true),
            "{r:?}"
        );
        let r = run("exec", "/bin/sh", Expect::Denied);
        assert!(!r.ok);
        let dir = TempDir::new();
        let plain = dir.path("plain");
        fs::write(&plain, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&plain, fs::Permissions::from_mode(0o644)).unwrap();
        let r = run("exec", &plain, Expect::Denied);
        assert_eq!(
            (r.actual, r.errno.as_deref(), r.ok),
            (Actual::Denied, Some("EACCES"), true),
            "{r:?}"
        );
        let r = run("exec", &dir.path("missing"), Expect::Denied);
        assert_eq!(
            (r.actual, r.errno.as_deref(), r.ok),
            (Actual::Error, Some("ENOENT"), false)
        );
    }

    #[test]
    fn malformed_probes_are_errors_never_passes() {
        let cases = [
            Probe {
                id: "a".into(),
                kind: "read".into(),
                path: None,
                address: None,
                expect: Expect::Denied,
            },
            Probe {
                id: "b".into(),
                kind: "read".into(),
                path: Some("relative".into()),
                address: None,
                expect: Expect::Denied,
            },
            Probe {
                id: "c".into(),
                kind: "exec".into(),
                path: Some("/bin/\0sh".into()),
                address: None,
                expect: Expect::Denied,
            },
            Probe {
                id: "d".into(),
                kind: "connect_tcp".into(),
                path: Some("/x".into()),
                address: None,
                expect: Expect::Denied,
            },
        ];
        for p in &cases {
            let r = run_one(p, &ctx());
            assert_eq!(
                (r.actual, r.errno.as_deref(), r.ok),
                (Actual::Error, Some("EINVAL"), false),
                "{}",
                p.id
            );
        }
        let unknown = Probe {
            id: "e".into(),
            kind: "ioctl".into(),
            path: Some("/x".into()),
            address: None,
            expect: Expect::Denied,
        };
        let r = run_one(&unknown, &ctx());
        assert_eq!(
            (r.actual, r.errno.as_deref(), r.ok),
            (Actual::Error, Some("ENOSYS"), false)
        );
        assert_eq!(r.kind, "ioctl");
    }

    #[test]
    fn results_serialise_as_the_contract_says() {
        let results = vec![
            ProbeResult {
                id: "fs.read-other-app".into(),
                kind: "read".into(),
                expect: Expect::Denied,
                actual: Actual::Denied,
                errno: Some("EACCES".into()),
                ok: true,
            },
            ProbeResult {
                id: "fs.read-own".into(),
                kind: "read".into(),
                expect: Expect::Allowed,
                actual: Actual::Allowed,
                errno: None,
                ok: true,
            },
            ProbeResult {
                id: "x".into(),
                kind: "exec".into(),
                expect: Expect::Denied,
                actual: Actual::Error,
                errno: Some("ENOENT".into()),
                ok: false,
            },
        ];
        assert_eq!(
            serde_json::to_string(&results).unwrap(),
            r#"[{"id":"fs.read-other-app","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true},{"id":"fs.read-own","kind":"read","expect":"allowed","actual":"allowed","ok":true},{"id":"x","kind":"exec","expect":"denied","actual":"error","errno":"ENOENT","ok":false}]"#
        );
        assert!(!passed(&results));
        assert!(passed(&results[..2]));
        assert!(passed(&[]));
    }
}
