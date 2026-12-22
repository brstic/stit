//! Starts the machine of [`crate::microvm`] with Firecracker, and is its
//! init on the other side.

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;

use crate::elf;
use crate::microvm::{
    self, receive, send, Config, Job, Message, Stage, GUEST_DIR, GUEST_INIT, PORT,
};
use crate::profile::{Profile, User};
use crate::sys::{linux, unix};

const BOOT_TIMEOUT: Duration = Duration::from_secs(20);

/// A host that can start machines.
pub struct Host {
    config: Config,
    init: PathBuf,
    mkfs: PathBuf,
    kvm_gid: u32,
}

/// How a machine ended.
#[derive(Debug, PartialEq, Eq)]
pub enum End {
    Exit(u8),
    /// Never reported ready: the workload did not start.
    NotStarted(String),
    /// Started, then the machine was lost.
    Lost(String),
    TimedOut,
}

/// A file that decides what runs must not be writable by others.
fn trusted(path: &Path) -> Result<(), String> {
    let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (euid, _) = unix::effective_ids();
    if !m.is_file() {
        return Err(format!("{} is not a file", path.display()));
    }
    if (m.uid() != 0 && m.uid() != euid) || m.permissions().mode() & 0o022 != 0 {
        return Err(format!("{} can be changed by others", path.display()));
    }
    Ok(())
}

impl Host {
    /// Everything needed is here, or why not.
    pub fn detect(config: &Path) -> Result<Host, String> {
        trusted(config)?;
        let raw = std::fs::read(config).map_err(|e| format!("{}: {e}", config.display()))?;
        let config = Config::parse(&raw).map_err(|e| format!("{}: {e}", config.display()))?;
        trusted(&config.firecracker)?;
        trusted(&config.kernel)?;
        let init = match &config.init {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| e.to_string())?,
        };
        trusted(&init)?;
        match elf::interp_of(&init) {
            Ok(None) => {}
            Ok(Some(_)) => {
                return Err(format!(
                    "{} is not statically linked and cannot be the guest's init",
                    init.display()
                ))
            }
            Err(e) => return Err(format!("{}: {e}", init.display())),
        }
        let mkfs = [
            "/usr/sbin/mkfs.ext4",
            "/sbin/mkfs.ext4",
            "/usr/bin/mkfs.ext4",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .ok_or("mkfs.ext4 not found")?;
        let kvm = std::fs::metadata("/dev/kvm").map_err(|e| format!("/dev/kvm: {e}"))?;
        if !kvm.file_type().is_char_device() {
            return Err("/dev/kvm is not a device".into());
        }
        File::options()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .map_err(|e| format!("/dev/kvm: {e}"))?;
        Ok(Host {
            config,
            init,
            mkfs,
            kvm_gid: kvm.gid(),
        })
    }

    /// Runs the launcher with `args` inside a machine that holds what
    /// `profile` grants. `files` are extra files under [`GUEST_DIR`].
    /// Output is handed to `out` as it comes.
    pub fn launch(
        &self,
        profile: &Profile,
        env: std::collections::BTreeMap<String, String>,
        args: Vec<String>,
        files: &[(&str, Vec<u8>)],
        out: &mut dyn FnMut(&Message) -> io::Result<()>,
    ) -> End {
        let dir = match WorkDir::new(&self.config.work_dir) {
            Ok(d) => d,
            Err(e) => return End::NotStarted(format!("work directory: {e}")),
        };
        match self.start(&dir, profile, env, args, files) {
            Ok((child, listener)) => self.follow(child, listener, dir, out),
            Err(e) => End::NotStarted(e),
        }
    }

    fn start(
        &self,
        dir: &WorkDir,
        profile: &Profile,
        env: std::collections::BTreeMap<String, String>,
        args: Vec<String>,
        files: &[(&str, Vec<u8>)],
    ) -> Result<(Vm, UnixListener), String> {
        let (euid, egid) = unix::effective_ids();
        let fallback = (euid != 0).then_some(User {
            uid: euid,
            gid: egid,
        });
        let inner = microvm::inner_profile(profile, env, fallback);

        let text = |e: io::Error| format!("disk: {e}");
        let mut stage =
            Stage::new(dir.0.join("disk"), self.config.max_image_mib << 20).map_err(text)?;
        for d in ["/proc", "/dev", GUEST_DIR] {
            stage.mkdir(d).map_err(text)?;
        }
        if let Some(fs) = &inner.fs {
            for path in fs.read_only.iter().chain(&fs.read_write).chain(&fs.execute) {
                stage.add(Path::new(path)).map_err(text)?;
            }
            for path in &fs.execute {
                if let Ok(Some(interp)) = elf::interp_of(Path::new(path)) {
                    stage.add(&interp).map_err(text)?;
                }
            }
        }
        let init = std::fs::read(&self.init).map_err(text)?;
        stage.put(GUEST_INIT, &init).map_err(text)?;
        std::fs::set_permissions(
            dir.0.join("disk").join(&GUEST_INIT[1..]),
            std::fs::Permissions::from_mode(0o755),
        )
        .map_err(text)?;
        let json = |e: serde_json::Error| format!("disk: {e}");
        let own = [
            ("profile.json", serde_json::to_vec(&inner).map_err(json)?),
            ("job.json", serde_json::to_vec(&Job { args }).map_err(json)?),
        ];
        for (name, data) in own.iter().chain(files) {
            stage
                .put(&format!("{GUEST_DIR}/{name}"), data)
                .map_err(text)?;
        }

        let image = dir.0.join("disk.ext4");
        let (size, inodes) = stage.disk(self.config.scratch_bytes(profile));
        File::create_new(&image)
            .and_then(|f| f.set_len(size))
            .map_err(text)?;
        let made = Command::new(&self.mkfs)
            .args(["-q", "-F", "-m", "0", "-O", "^has_journal", "-E"])
            .arg("root_owner=0:0")
            .args(["-N", &inodes.to_string(), "-d"])
            .arg(dir.0.join("disk"))
            .arg(&image)
            .stdin(Stdio::null())
            .output()
            .map_err(text)?;
        if !made.status.success() {
            return Err(format!(
                "mkfs.ext4: {}",
                String::from_utf8_lossy(&made.stderr).trim()
            ));
        }
        std::fs::remove_dir_all(dir.0.join("disk")).map_err(text)?;

        let socket = dir.0.join("v.sock");
        let port = dir.0.join(format!("v.sock_{PORT}"));
        let listener = UnixListener::bind(&port).map_err(|e| format!("socket: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("socket: {e}"))?;
        let config = dir.0.join("vm.json");
        let machine = json!({
            "boot-source": {
                "kernel_image_path": self.config.kernel,
                "boot_args": format!("console=ttyS0 reboot=k panic=-1 pci=off quiet loglevel=3 random.trust_cpu=on init={GUEST_INIT}"),
            },
            "drives": [{"drive_id": "root", "path_on_host": image, "is_root_device": true, "is_read_only": false}],
            "machine-config": {"vcpu_count": 1, "mem_size_mib": self.config.machine_mib(profile)},
            "vsock": {"guest_cid": 3, "uds_path": socket},
        });
        std::fs::write(&config, machine.to_string()).map_err(|e| format!("machine: {e}"))?;

        let mut cmd = Command::new(&self.config.firecracker);
        cmd.arg("--no-api")
            .arg("--config-file")
            .arg(&config)
            .env_clear()
            .current_dir(&dir.0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if euid == 0 {
            // The machine monitor needs /dev/kvm and its own files, not root.
            let uid = profile.user.map_or(65534, |u| u.uid);
            for p in [&dir.0, &image, &port, &config] {
                std::os::unix::fs::lchown(p, Some(uid), None).map_err(|e| e.to_string())?;
            }
            cmd.uid(uid).gid(self.kvm_gid);
        }
        linux::die_with_parent(&mut cmd);
        let mut child = cmd.spawn().map_err(|e| format!("firecracker: {e}"))?;
        let console = Arc::new(Mutex::new(Vec::new()));
        if let Some(r) = child.stdout.take() {
            keep_tail(r, console.clone());
        }
        if let Some(r) = child.stderr.take() {
            keep_tail(r, console.clone());
        }
        Ok((Vm { child, console }, listener))
    }

    fn follow(
        &self,
        mut vm: Vm,
        listener: UnixListener,
        dir: WorkDir,
        out: &mut dyn FnMut(&Message) -> io::Result<()>,
    ) -> End {
        let deadline = Instant::now() + BOOT_TIMEOUT;
        let mut conn = loop {
            match listener.accept() {
                Ok((c, _)) => break c,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return End::NotStarted(format!("socket: {e}")),
            }
            if let Ok(Some(status)) = vm.child.try_wait() {
                std::thread::sleep(Duration::from_millis(50)); // the last output
                return End::NotStarted(format!("firecracker: {status}: {}", vm.tail()));
            }
            if Instant::now() > deadline {
                return End::NotStarted(format!("the guest did not report: {}", vm.tail()));
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let ready = conn
            .set_nonblocking(false)
            .and_then(|()| conn.set_read_timeout(Some(BOOT_TIMEOUT)))
            .and_then(|()| receive(&mut conn));
        if !matches!(ready, Ok(Message::Ready)) {
            return End::NotStarted(format!("the guest did not start: {}", vm.tail()));
        }
        // Firecracker holds the disk open; nothing of it stays on the host.
        drop(listener);
        drop(dir);

        let timed_out = Arc::new(AtomicBool::new(false));
        if let Err(e) = conn
            .set_read_timeout(None)
            .and_then(|()| watchdog(&conn, self.config.max_seconds, timed_out.clone()))
        {
            return End::Lost(e.to_string());
        }
        loop {
            match receive(&mut conn) {
                Ok(Message::Exit(code)) => {
                    // The guest waits for this before it goes down.
                    let _ = conn.write_all(b"k");
                    return End::Exit(code);
                }
                Ok(m) => {
                    if let Err(e) = out(&m) {
                        return End::Lost(format!("output: {e}"));
                    }
                }
                Err(_) if timed_out.load(Ordering::SeqCst) => return End::TimedOut,
                Err(e) => return End::Lost(format!("{e}: {}", vm.tail())),
            }
        }
    }
}

/// Ends the conversation when the time is up; the reader then sees the end.
fn watchdog(conn: &UnixStream, seconds: u64, fired: Arc<AtomicBool>) -> io::Result<()> {
    let conn = conn.try_clone()?;
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(seconds));
        fired.store(true, Ordering::SeqCst);
        let _ = conn.shutdown(std::net::Shutdown::Both);
    });
    Ok(())
}

struct Vm {
    child: Child,
    console: Arc<Mutex<Vec<u8>>>,
}

impl Vm {
    /// The end of the console, for the log.
    fn tail(&self) -> String {
        let buf = self.console.lock().unwrap_or_else(|e| e.into_inner());
        let from = buf.len().saturating_sub(600);
        String::from_utf8_lossy(&buf[from..]).trim().to_string()
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn keep_tail(mut r: impl Read + Send + 'static, into: Arc<Mutex<Vec<u8>>>) {
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = r.read(&mut buf) {
            if n == 0 {
                return;
            }
            let mut b = into.lock().unwrap_or_else(|e| e.into_inner());
            b.extend_from_slice(&buf[..n]);
            let excess = b.len().saturating_sub(16 * 1024);
            b.drain(..excess);
        }
    });
}

/// A private directory, removed with everything in it.
struct WorkDir(PathBuf);

impl WorkDir {
    fn new(base: &Path) -> io::Result<WorkDir> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = base.join(format!("stit-vm-{}-{nanos:x}", std::process::id()));
        // Fails when the name exists, whoever made it.
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        Ok(WorkDir(dir))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---- inside the guest ----

/// This process is the init of a machine started by [`Host::launch`].
pub fn is_guest_init(argv0: Option<&OsString>) -> bool {
    std::process::id() == 1 && argv0.is_some_and(|a| a == GUEST_INIT)
}

/// Init: runs the launcher once, passes on its output, reports its status
/// and ends the machine.
pub fn guest_main() -> ! {
    if let Err(e) = guest() {
        eprintln!("stit guest: {e}");
    }
    linux::restart();
}

fn guest() -> io::Result<()> {
    linux::mount_guest("proc", "/proc")?;
    linux::mount_guest("devtmpfs", "/dev")?;
    let raw = std::fs::read(format!("{GUEST_DIR}/job.json"))?;
    let job: Job = serde_json::from_slice(&raw)?;
    let conn = linux::vsock_connect(libc::VMADDR_CID_HOST, PORT)?;
    let shared = Arc::new(Mutex::new(conn.try_clone()?));
    say(&shared, &Message::Ready)?;

    let mut child = Command::new(GUEST_INIT)
        .args(&job.args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pumps = [
        child
            .stdout
            .take()
            .map(|r| pump(r, shared.clone(), Message::Stdout)),
        child
            .stderr
            .take()
            .map(|r| pump(r, shared.clone(), Message::Stderr)),
    ];
    let status = child.wait()?;
    // The job is its first process. What it left behind ends with it, and
    // with that the pipes do too.
    linux::kill_all();
    for p in pumps.into_iter().flatten() {
        let _ = p.join();
    }
    let code = match (status.code(), status.signal()) {
        (Some(c), _) => c,
        (None, Some(s)) => 128 + s,
        _ => 255,
    };
    say(&shared, &Message::Exit(u8::try_from(code).unwrap_or(255)))?;
    // The host has everything once it answers.
    let _ = (&conn).read(&mut [0u8; 1]);
    Ok(())
}

fn say(conn: &Mutex<File>, m: &Message) -> io::Result<()> {
    send(&mut *conn.lock().unwrap_or_else(|e| e.into_inner()), m)
}

fn pump(
    mut r: impl Read + Send + 'static,
    conn: Arc<Mutex<File>>,
    wrap: fn(Vec<u8>) -> Message,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) => return,
                Ok(n) => {
                    if say(&conn, &wrap(buf[..n].to_vec())).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    })
}
