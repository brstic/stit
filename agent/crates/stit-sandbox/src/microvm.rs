//! The `microvm` mechanism (profile "ephemeral"), the portable half: what
//! goes into the machine and how its answers are read. Starting it is in
//! `vm` (Linux with KVM and Firecracker).
//!
//! The machine has no network device and one disk, built for this start from
//! exactly the paths the profile grants. The launcher itself is its init and
//! applies the rest of the profile inside, so a break out of the workload
//! still meets the guest's Landlock and seccomp, then the hypervisor. What
//! the workload writes is gone with the machine.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::errno::Actual;
use crate::probe::ProbeResult;
use crate::profile::{
    Env, Probe, Profile, User, REQ_CPU, REQ_DISK, REQ_LANDLOCK_NET, REQ_LOG, REQ_PRIVATE_NETWORK,
};
use crate::strict;

pub const REQ_MICROVM: &str = "microvm";
/// Reported when a profile lists TCP ports: the machine has no network.
pub const MISSING_NET: &str = "microvm:net";
pub const DEFAULT_CONFIG: &str = "/etc/stit/microvm.json";
/// Directory of the launcher's own files inside the guest.
pub const GUEST_DIR: &str = "/.stit";
pub const GUEST_INIT: &str = "/.stit/init";
/// Where the guest reports (vsock port on the host side).
pub const PORT: u32 = 1024;

/// Host configuration of the mechanism.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Config {
    pub firecracker: PathBuf,
    /// Uncompressed guest kernel with virtio-mmio, vsock, ext4, Landlock and
    /// seccomp built in.
    pub kernel: PathBuf,
    /// Statically linked `stit-sandbox`; the running program when absent.
    #[serde(default)]
    pub init: Option<PathBuf>,
    #[serde(default = "default_work_dir")]
    pub work_dir: PathBuf,
    /// Memory when the profile sets no `memoryBytes`.
    #[serde(default = "default_memory")]
    pub memory_mib: u64,
    /// Free space on the disk for what the workload writes.
    #[serde(default = "default_scratch")]
    pub scratch_mib: u64,
    /// Largest amount of granted files that is copied into a machine.
    #[serde(default = "default_image")]
    pub max_image_mib: u64,
    /// A machine still running after this is stopped.
    #[serde(default = "default_seconds")]
    pub max_seconds: u64,
}

fn default_work_dir() -> PathBuf {
    std::env::temp_dir()
}
fn default_memory() -> u64 {
    512
}
fn default_scratch() -> u64 {
    256
}
fn default_image() -> u64 {
    4096
}
fn default_seconds() -> u64 {
    3600
}

impl Config {
    pub fn parse(data: &[u8]) -> Result<Config, String> {
        let c: Config = strict::object_from_slice(data)?;
        let paths = [Some(&c.firecracker), Some(&c.kernel), c.init.as_ref()];
        for p in paths.into_iter().flatten().chain([&c.work_dir]) {
            if !p.is_absolute() {
                return Err(format!("{} is not an absolute path", p.display()));
            }
        }
        if c.memory_mib < 64 || c.scratch_mib == 0 || c.max_image_mib == 0 || c.max_seconds == 0 {
            return Err("memoryMib must be at least 64, the other limits at least 1".into());
        }
        Ok(c)
    }

    /// Free space on the machine's disk: the workload's limit when it has one.
    pub fn scratch_bytes(&self, profile: &Profile) -> u64 {
        match profile.limits.map_or(0, |l| l.disk_bytes) {
            0 => self.scratch_mib << 20,
            n => n,
        }
    }

    /// Memory of the machine: the workload's limit plus room for the kernel.
    pub fn machine_mib(&self, profile: &Profile) -> u64 {
        match profile.limits.map_or(0, |l| l.memory_bytes) {
            0 => self.memory_mib,
            n => n.div_ceil(1 << 20).saturating_add(96).max(128),
        }
    }
}

/// What the guest's init is told to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Job {
    /// Arguments of the launcher inside the guest.
    pub args: Vec<String>,
}

/// The profile applied inside the guest. The environment is already
/// resolved. Without a network device there is no TCP to restrict, which is
/// why `net` goes (profiles that list ports are refused before this).
/// `fallback` is the identity to use when the profile names none.
pub fn inner_profile(
    profile: &Profile,
    env: BTreeMap<String, String>,
    fallback: Option<User>,
) -> Profile {
    let mut p = profile.clone();
    // The host keeps these, and the machine's disk has the size it has.
    let outside = [
        REQ_MICROVM,
        REQ_LANDLOCK_NET,
        REQ_PRIVATE_NETWORK,
        REQ_CPU,
        REQ_DISK,
        REQ_LOG,
    ];
    p.require.retain(|r| !outside.contains(&r.as_str()));
    if let Some(l) = &mut p.limits {
        (l.cpu_percent, l.disk_bytes, l.log_bytes) = (0, 0, 0);
    }
    p.net = None;
    p.user = p.user.or(fallback);
    p.env = Some(Env {
        allow: Vec::new(),
        set: env,
    });
    p
}

/// Reads a probe result the way it must be read for a machine: a path that
/// exists on the host and not in the guest is out of reach, and so is every
/// address without a network. A path missing on both sides stays an error,
/// since such a probe says nothing.
pub fn refine(result: &mut ProbeResult, probe: &Probe, exists_on_host: bool) {
    let out_of_reach = match (probe.kind.as_str(), result.errno.as_deref()) {
        ("connect_tcp", Some("ENETUNREACH")) => true,
        ("read" | "write" | "connect_unix" | "exec", Some("ENOENT")) => exists_on_host,
        _ => false,
    };
    if out_of_reach {
        result.actual = Actual::Denied;
        result.ok = result.actual.matches(probe.expect);
    }
}

// ---- messages from the guest ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Init runs; the workload is about to start.
    Ready,
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// The workload ended with this status; nothing follows.
    Exit(u8),
}

/// Largest payload of one message.
pub const MAX_MESSAGE: usize = 64 * 1024;

pub fn send(w: &mut impl Write, m: &Message) -> io::Result<()> {
    let (tag, body): (u8, &[u8]) = match m {
        Message::Ready => (0, &[]),
        Message::Stdout(b) => (1, b),
        Message::Stderr(b) => (2, b),
        Message::Exit(code) => (3, std::slice::from_ref(code)),
    };
    let len = u32::try_from(body.len())
        .ok()
        .filter(|n| *n as usize <= MAX_MESSAGE)
        .ok_or_else(|| io::Error::other("message too long"))?;
    let mut buf = Vec::with_capacity(5 + body.len());
    buf.push(tag);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    w.write_all(&buf)
}

/// The guest is not trusted: lengths are bounded and unknown tags refused.
pub fn receive(r: &mut impl Read) -> io::Result<Message> {
    let mut head = [0u8; 5];
    r.read_exact(&mut head)?;
    let len = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
    if len > MAX_MESSAGE {
        return Err(io::Error::other("message too long"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    match (head[0], body.as_slice()) {
        (0, []) => Ok(Message::Ready),
        (1, _) => Ok(Message::Stdout(body)),
        (2, _) => Ok(Message::Stderr(body)),
        (3, [code]) => Ok(Message::Exit(*code)),
        _ => Err(io::Error::other("unknown message")),
    }
}

// ---- the disk ----

/// Copies granted paths into a directory that becomes the guest's disk.
/// Symbolic links are kept as links, also the ones on the way (`/lib` on a
/// merged-usr system), so every path means the same inside.
#[cfg(unix)]
pub struct Stage {
    root: PathBuf,
    limit: u64,
    /// Bytes on disk, rounded to blocks.
    pub bytes: u64,
    pub files: u64,
    /// Things left out: unreadable for the launcher, or not files.
    pub skipped: u64,
}

#[cfg(unix)]
impl Stage {
    pub fn new(root: PathBuf, limit: u64) -> io::Result<Stage> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir(&root)?;
        // The guest's "/": open to its users, whatever the umask here is.
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755))?;
        Ok(Stage {
            root,
            limit,
            bytes: 0,
            files: 0,
            skipped: 0,
        })
    }

    fn inside(&self, path: &Path) -> PathBuf {
        self.root.join(path.strip_prefix("/").unwrap_or(path))
    }

    /// Adds `path` and everything below it. A path that does not exist
    /// grants nothing. `/proc`, `/sys` and `/dev` are the guest's own.
    pub fn add(&mut self, path: &Path) -> io::Result<()> {
        self.add_at(path, 0)
    }

    fn add_at(&mut self, path: &Path, links: u32) -> io::Result<()> {
        use std::path::Component;
        if links > 40 {
            return Err(io::Error::other(format!(
                "{}: too many links",
                path.display()
            )));
        }
        let parts: Vec<_> = path.components().collect();
        let mut cur = PathBuf::from("/");
        for (i, part) in parts.iter().enumerate() {
            match part {
                Component::RootDir | Component::CurDir => continue,
                Component::ParentDir => {
                    cur.pop();
                    continue;
                }
                Component::Normal(name) => cur.push(name),
                Component::Prefix(_) => return Err(io::Error::other("not a unix path")),
            }
            if ["/proc", "/sys", "/dev", GUEST_DIR]
                .iter()
                .any(|own| cur == Path::new(own))
            {
                return Ok(());
            }
            let meta = match std::fs::symlink_metadata(&cur) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.skipped += 1;
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            if meta.is_symlink() {
                self.link(&cur)?;
                let target = std::fs::read_link(&cur)?;
                let mut next = cur.parent().unwrap_or(Path::new("/")).join(target);
                next.extend(parts[i + 1..].iter().map(|c| c.as_os_str()));
                return self.add_at(&next, links + 1);
            }
            if i + 1 < parts.len() {
                self.dir(&cur, &meta)?;
            }
        }
        self.tree(&cur)
    }

    fn tree(&mut self, path: &Path) -> io::Result<()> {
        if ["/proc", "/sys", "/dev", GUEST_DIR]
            .iter()
            .any(|own| path == Path::new(own))
            || path.starts_with(&self.root)
        {
            return Ok(());
        }
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_symlink() {
            return self.link(path);
        }
        if meta.is_dir() {
            self.dir(path, &meta)?;
            let entries = match std::fs::read_dir(path) {
                Ok(e) => e,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    self.skipped += 1;
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            for entry in entries {
                match self.tree(&entry?.path()) {
                    // Gone between the listing and the copy.
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    other => other?,
                }
            }
            return Ok(());
        }
        if !meta.is_file() {
            self.skipped += 1;
            return Ok(());
        }
        let to = self.inside(path);
        if std::fs::symlink_metadata(&to).is_ok() {
            return Ok(());
        }
        self.account(meta.len(), path)?;
        match std::fs::copy(path, &to) {
            Ok(_) => own(&to, &meta),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                self.skipped += 1;
                match std::fs::remove_file(&to) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn account(&mut self, len: u64, path: &Path) -> io::Result<()> {
        self.files += 1;
        self.bytes = self.bytes.saturating_add(len.div_ceil(4096) * 4096);
        if self.bytes > self.limit {
            return Err(io::Error::other(format!(
                "the granted files are larger than maxImageMib (at {})",
                path.display()
            )));
        }
        Ok(())
    }

    fn dir(&mut self, path: &Path, meta: &std::fs::Metadata) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let to = self.inside(path);
        match std::fs::create_dir(&to) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
            Err(e) => return Err(e),
        }
        self.account(4096, path)?;
        // The launcher must be able to fill it, whatever the original says.
        let mode = meta.permissions().mode() & 0o7777 | 0o700;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode))?;
        own(&to, meta)
    }

    fn link(&mut self, path: &Path) -> io::Result<()> {
        let to = self.inside(path);
        if std::fs::symlink_metadata(&to).is_ok() {
            return Ok(());
        }
        self.account(0, path)?;
        std::os::unix::fs::symlink(std::fs::read_link(path)?, to)
    }

    /// Writes one of the launcher's own files.
    pub fn put(&mut self, guest_path: &str, data: &[u8]) -> io::Result<()> {
        self.account(data.len() as u64, Path::new(guest_path))?;
        std::fs::write(self.inside(Path::new(guest_path)), data)
    }

    pub fn mkdir(&mut self, guest_path: &str) -> io::Result<()> {
        match std::fs::create_dir(self.inside(Path::new(guest_path))) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            other => other,
        }
    }

    /// Size of the disk with `scratch` bytes free, and its inode count.
    pub fn disk(&self, scratch: u64) -> (u64, u64) {
        let inodes = self.files + self.files / 8 + 4096;
        let bytes = self.bytes + self.bytes / 10 + inodes * 256 + scratch + (16 << 20);
        (bytes.div_ceil(1 << 20) << 20, inodes)
    }
}

/// Keeps the owner when the launcher may (root). An unprivileged launcher
/// owns its copies; Landlock inside still separates read from write.
#[cfg(unix)]
fn own(to: &Path, meta: &std::fs::Metadata) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if crate::sys::unix::effective_ids().0 != 0 || meta.uid() == 0 && meta.gid() == 0 {
        return Ok(());
    }
    std::os::unix::fs::lchown(to, Some(meta.uid()), Some(meta.gid()))?;
    // chown clears set-id bits; everything else must be as it was.
    std::fs::set_permissions(
        to,
        std::fs::Permissions::from_mode(std::fs::metadata(to)?.permissions().mode() & 0o1777),
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::profile::Expect;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn config_is_strict() {
        let ok = br#"{"firecracker":"/usr/bin/firecracker","kernel":"/usr/lib/stit/vmlinux"}"#;
        let c = Config::parse(ok).unwrap();
        assert_eq!((c.memory_mib, c.max_seconds), (512, 3600));
        for bad in [
            r#"{"firecracker":"firecracker","kernel":"/k"}"#,
            r#"{"firecracker":"/f","kernel":"/k","network":true}"#,
            r#"{"firecracker":"/f","kernel":"/k","maxSeconds":0}"#,
            r#"{"kernel":"/k"}"#,
        ] {
            assert!(Config::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let mut p = Profile::default();
        assert_eq!(c.machine_mib(&p), 512);
        p.limits = Some(crate::profile::Limits {
            memory_bytes: 256 << 20,
            ..Default::default()
        });
        assert_eq!(c.machine_mib(&p), 352);
    }

    #[test]
    fn the_inner_profile_keeps_everything_but_the_machine() {
        let p = Profile::parse(
            br#"{"workload":"job","profile":"ephemeral",
                "require":["no_new_privs","landlock","landlock_net","seccomp","microvm"],
                "fs":{"readOnly":["/usr"]},"net":{},"seccomp":{"deny":["ptrace"]},
                "env":{"allow":["PATH"],"set":{"A":"1"}}}"#,
        )
        .unwrap();
        let env = BTreeMap::from([("PATH".to_string(), "/bin".to_string())]);
        let user = User { uid: 7, gid: 8 };
        let inner = inner_profile(&p, env, Some(user));
        assert_eq!(inner.require, ["no_new_privs", "landlock", "seccomp"]);
        assert_eq!((inner.net.clone(), inner.user), (None, Some(user)));
        assert_eq!(inner.fs, p.fs);
        assert_eq!(inner.seccomp, p.seccomp);
        // It survives the way into the guest.
        let raw = serde_json::to_vec(&inner).unwrap();
        assert_eq!(Profile::parse(&raw).unwrap(), inner);
    }

    #[test]
    fn messages_round_trip_and_hostile_ones_are_refused() {
        let all = [
            Message::Ready,
            Message::Stdout(b"out".to_vec()),
            Message::Stderr(Vec::new()),
            Message::Exit(3),
        ];
        let mut wire = Vec::new();
        for m in &all {
            send(&mut wire, m).unwrap();
        }
        let mut r = wire.as_slice();
        for m in &all {
            assert_eq!(&receive(&mut r).unwrap(), m);
        }
        assert!(receive(&mut r).is_err()); // end
        for bad in [
            &[1u8, 0xff, 0xff, 0xff, 0xff][..],
            &[3, 0, 0, 0, 0],
            &[9, 0, 0, 0, 0],
            &[0, 0, 0, 0, 1, 1],
        ] {
            assert!(receive(&mut &bad[..]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn what_is_not_in_the_machine_is_denied() {
        let probe = |kind: &str| Probe {
            id: "p".into(),
            kind: kind.into(),
            path: None,
            address: None,
            expect: Expect::Denied,
        };
        let result = |errno: &str| ProbeResult {
            id: "p".into(),
            kind: "k".into(),
            expect: Expect::Denied,
            actual: Actual::Error,
            errno: Some(errno.into()),
            ok: false,
        };
        for (kind, errno, on_host, denied) in [
            ("read", "ENOENT", true, true),
            ("read", "ENOENT", false, false), // a typo must not pass
            ("exec", "ENOENT", true, true),
            ("read", "EIO", true, false),
            ("connect_tcp", "ENETUNREACH", false, true),
            ("connect_tcp", "ECONNREFUSED", true, false),
        ] {
            let mut r = result(errno);
            refine(&mut r, &probe(kind), on_host);
            assert_eq!(r.ok, denied, "{kind} {errno} {on_host}");
        }
    }

    #[test]
    fn the_disk_holds_the_granted_paths_and_nothing_else() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stit-stage-{}", std::process::id()));
        let src = base.join("src");
        std::fs::create_dir_all(src.join("real/sub")).unwrap();
        std::fs::write(src.join("real/sub/a"), "granted").unwrap();
        std::fs::write(src.join("real/tool"), "#!").unwrap();
        std::fs::set_permissions(
            src.join("real/tool"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::write(src.join("secret"), "not granted").unwrap();
        std::os::unix::fs::symlink("real", src.join("alias")).unwrap();
        std::os::unix::fs::symlink("../../secret", src.join("real/sub/out")).unwrap();

        let mut stage = Stage::new(base.join("disk"), 1 << 20).unwrap();
        stage.add(&src.join("alias/sub")).unwrap();
        stage.add(&src.join("real/tool")).unwrap();
        stage.add(&src.join("missing")).unwrap();
        stage.add(Path::new("/dev")).unwrap();
        let at = |p: &str| stage.inside(&src.join(p));
        // Reached through the link, as on the host.
        assert_eq!(
            std::fs::read_to_string(at("alias/sub/a")).unwrap(),
            "granted"
        );
        let mode = std::fs::metadata(at("real/tool"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        // A link out of the granted tree stays a link to nothing.
        assert!(std::fs::symlink_metadata(at("real/sub/out")).is_ok());
        assert!(std::fs::metadata(at("real/sub/out")).is_err());
        assert!(std::fs::symlink_metadata(at("secret")).is_err());
        assert!(!base.join("disk/dev").exists());

        let mut small = Stage::new(base.join("small"), 4096).unwrap();
        assert!(small.add(&src.join("real")).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }
}
