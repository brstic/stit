//! `stit-sandbox jobs`: one process, one job. Takes files out of a queue
//! directory and starts the workload anew for each, in its profile. When a
//! job ends every process it left is killed and its directory is made anew,
//! so the next job finds nothing of it (contracts §7.1.1).

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;

use crate::cli::{log, EXIT_INACTIVE, EXIT_PROBE_FAILED, EXIT_USAGE};
use crate::microvm::REQ_MICROVM;
use crate::profile::Profile;
use crate::sys::linux as sys;

/// The file with the job's input, in the workload's writable directory.
pub const INPUT: &str = "input";
/// What is kept of a job's standard error.
const LOG_BYTES: u64 = 64 << 10;
const POLL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub queue: PathBuf,
    pub max_seconds: u64,
    pub max_result_bytes: u64,
    /// Work off what is there and end.
    pub once: bool,
}

/// Why the dispatcher stops. A job that fails is not among them.
struct Stop(i32, String);

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Stop(EXIT_PROBE_FAILED, e.to_string())
    }
}

fn at(what: &str, path: &Path) -> impl FnOnce(io::Error) -> Stop {
    let text = format!("{what} {}", path.display());
    move |e| Stop(EXIT_PROBE_FAILED, format!("{text}: {e}"))
}

struct Dispatcher<'a> {
    profile: &'a Profile,
    /// The profile as it was checked. The launcher reads this copy, so a
    /// profile replaced meanwhile never meets a directory it was not
    /// checked against.
    file: PathBuf,
    command: &'a [OsString],
    opts: &'a Options,
    program: PathBuf,
    work: PathBuf,
}

pub fn main(file: &Path, command: &[OsString], opts: &Options) -> i32 {
    let read = fs::read(file).map_err(|e| e.to_string());
    let read = read.and_then(|raw| Ok((Profile::parse(&raw)?, raw)));
    let (profile, raw) = match read {
        Ok(r) => r,
        Err(detail) => {
            log(
                "error",
                "invalid profile",
                json!({ "file": file, "detail": detail }),
            );
            return EXIT_USAGE;
        }
    };
    match serve(&profile, &raw, file, command, opts) {
        Ok(true) => 0,
        Ok(false) => EXIT_PROBE_FAILED,
        Err(Stop(code, detail)) => {
            log(
                "error",
                "job queue stopped",
                json!({ "workload": profile.workload, "detail": detail }),
            );
            code
        }
    }
}

/// The one directory a job may write to. A second one, or a writable file,
/// would carry something from one job to the next.
fn work_dir(profile: &Profile) -> Result<PathBuf, String> {
    if !profile.requires("landlock") && !profile.requires(REQ_MICROVM) {
        return Err("the profile must require landlock or microvm".into());
    }
    let writable = profile.fs.iter().flat_map(|f| &f.read_write);
    let mut dirs = writable.filter(|p| !p.starts_with("/dev/"));
    match (dirs.next(), dirs.next()) {
        (Some(d), None) => Ok(PathBuf::from(d)),
        _ => Err("the profile must have exactly one writable directory".into()),
    }
}

/// A job must not reach the queue: it holds the other jobs.
fn reaches(profile: &Profile, queue: &Path) -> Option<String> {
    let fs = profile.fs.as_ref()?;
    let paths = fs.read_only.iter().chain(&fs.read_write).chain(&fs.execute);
    paths
        .filter(|p| {
            let real = fs::canonicalize(p).unwrap_or_else(|_| PathBuf::from(p));
            real.starts_with(queue) || queue.starts_with(&real)
        })
        .map(String::from)
        .next()
}

/// Names a producer may give a job. A file being written has a name with a
/// dot in front and is renamed when it is complete.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn serve(
    profile: &Profile,
    raw: &[u8],
    source: &Path,
    command: &[OsString],
    opts: &Options,
) -> Result<bool, Stop> {
    let usage = |detail: String| Stop(EXIT_USAGE, detail);
    let work = work_dir(profile).map_err(usage)?;
    let queue = fs::canonicalize(&opts.queue).map_err(at("queue", &opts.queue))?;
    if let Some(p) = reaches(profile, &queue) {
        return Err(usage(format!(
            "the profile gives jobs {p}, and so the queue"
        )));
    }
    for d in ["in", "running", "done", "failed", "log"] {
        let dir = queue.join(d);
        if !dir.is_dir() {
            DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(at("create", &dir))?;
        }
    }
    let lock = queue.join(".lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&lock)
        .map_err(at("open", &lock))?;
    if lock_file.try_lock().is_err() {
        return Err(Stop(
            EXIT_PROBE_FAILED,
            "another dispatcher works on this queue".into(),
        ));
    }
    let file = queue.join(".profile.json");
    fs::write(&file, raw).map_err(at("write", &file))?;
    let d = Dispatcher {
        profile,
        file,
        command,
        opts: &Options {
            queue,
            ..opts.clone()
        },
        program: std::env::current_exe()?,
        work,
    };
    if profile.limits.is_some_and(|l| l.cpu_percent != 0) {
        if let Err(detail) = crate::ceilings::leave_service_group() {
            log("warn", "no control group", json!({ "detail": detail }));
        }
    }
    d.adopt_work_dir()?;
    sys::adopt_orphans()?;
    d.fresh()?;
    d.check()?;
    d.interrupted()?;
    log(
        "info",
        "job queue served",
        json!({ "workload": profile.workload, "queue": d.opts.queue }),
    );
    let mut all_well = true;
    let mut ignored = HashSet::new();
    loop {
        if !opts.once && !fs::read(source).is_ok_and(|now| now == raw) {
            log(
                "info",
                "profile replaced: start again",
                json!({ "workload": profile.workload }),
            );
            return Ok(true);
        }
        match d.next(&mut ignored)? {
            Some(name) => all_well &= d.job(&name)?,
            None if opts.once => return Ok(all_well),
            None => thread::sleep(POLL),
        }
    }
}

impl Dispatcher<'_> {
    fn dir(&self, kind: &str) -> PathBuf {
        self.opts.queue.join(kind)
    }

    /// The directory is deleted before every job. One that holds something
    /// when it is first used was not meant for that.
    fn adopt_work_dir(&self) -> Result<(), Stop> {
        let mark = self.opts.queue.join(".workdir");
        let own = self.work.as_os_str().as_encoded_bytes();
        if fs::read(&mark).is_ok_and(|m| m == own) {
            return Ok(());
        }
        let used = match fs::read_dir(&self.work) {
            Ok(mut entries) => entries.next().is_some(),
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(e) => return Err(at("read", &self.work)(e)),
        };
        if used {
            let detail = format!(
                "{} is not empty, and jobs start in an empty one: move its content away first",
                self.work.display()
            );
            return Err(Stop(EXIT_USAGE, detail));
        }
        fs::write(&mark, own).map_err(at("write", &mark))
    }

    /// Asks the launcher whether the profile is in force on this host.
    fn check(&self) -> Result<(), Stop> {
        let status = Command::new(&self.program)
            .arg("check")
            .arg("--output-bounded")
            .arg("--profile")
            .arg(&self.file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()?;
        match status.code() {
            Some(0) => Ok(()),
            code => Err(Stop(
                code.unwrap_or(EXIT_INACTIVE),
                "the profile is not active on this host".into(),
            )),
        }
    }

    /// What a dispatcher that was stopped left. Such a job may have done
    /// half of its work, so a person decides whether it runs again.
    fn interrupted(&self) -> Result<(), Stop> {
        let running = self.dir("running");
        for entry in fs::read_dir(&running)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".") {
                fs::remove_file(entry.path()).map_err(at("remove", &entry.path()))?;
                continue;
            }
            let to = self.dir("failed").join(&name);
            fs::rename(entry.path(), &to).map_err(at("move to", &to))?;
            self.report("error", &name.to_string_lossy(), "interrupted", None);
        }
        Ok(())
    }

    /// Takes the oldest job out of `in`.
    fn next(&self, ignored: &mut HashSet<OsString>) -> Result<Option<String>, Stop> {
        let dir = self.dir("in");
        let mut found: Option<(SystemTime, String)> = None;
        for entry in fs::read_dir(&dir).map_err(at("read", &dir))? {
            let entry = entry?;
            let file_name = entry.file_name();
            if file_name.as_encoded_bytes().starts_with(b".") {
                continue;
            }
            // Withdrawn by the producer in the meantime.
            let Ok(meta) = entry.metadata() else { continue };
            let name = match file_name.to_str() {
                Some(n) if valid_name(n) && meta.is_file() => n.to_string(),
                _ => {
                    if ignored.insert(file_name.clone()) {
                        self.report("warn", &file_name.to_string_lossy(), "not_a_job", None);
                    }
                    continue;
                }
            };
            let this = (meta.modified()?, name);
            if found.as_ref().is_none_or(|f| this < *f) {
                found = Some(this);
            }
        }
        let Some((_, name)) = found else {
            return Ok(None);
        };
        let to = self.dir("running").join(&name);
        fs::rename(dir.join(&name), &to).map_err(at("move to", &to))?;
        Ok(Some(name))
    }

    /// Makes the directory anew: its mode, owner and attributes could carry
    /// something between jobs too.
    fn fresh(&self) -> Result<(), Stop> {
        match fs::remove_dir_all(&self.work) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(at("empty", &self.work)(e))
            }
            _ => {}
        }
        DirBuilder::new()
            .mode(0o700)
            .create(&self.work)
            .map_err(at("create", &self.work))?;
        if let Some(u) = &self.profile.user {
            chown(&self.work, Some(u.uid), Some(u.gid)).map_err(at("chown", &self.work))?;
        }
        Ok(())
    }

    /// Puts the input into a new directory of the workload's account.
    fn prepare(&self, input: &Path) -> Result<bool, Stop> {
        let mut from = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(input)
            .map_err(at("open", input))?;
        if !from.metadata()?.is_file() {
            return Ok(false);
        }
        self.fresh()?;
        let path = self.work.join(INPUT);
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(&path)
            .map_err(at("create", &path))?;
        io::copy(&mut from, &mut to).map_err(at("write", &path))?;
        if let Some(u) = &self.profile.user {
            chown(&path, Some(u.uid), Some(u.gid)).map_err(at("chown", &path))?;
        }
        Ok(true)
    }

    /// Runs one job; false when it failed.
    fn job(&self, name: &str) -> Result<bool, Stop> {
        let input = self.dir("running").join(name);
        let result = self.dir("running").join(format!(".{name}"));
        let began = Instant::now();
        let outcome = if self.prepare(&input)? {
            self.run(name, &result)?
        } else {
            "not_a_file".into()
        };
        self.fresh()?;
        if outcome == format!("exit_{EXIT_INACTIVE}") {
            // Either the job's own status, or the launcher refusing it.
            if let Err(stop) = self.check() {
                let back = self.dir("in").join(name);
                fs::rename(&input, &back).map_err(at("move to", &back))?;
                return Err(stop);
            }
        }
        let well = outcome == "ok";
        if well {
            let done = self.dir("done");
            let to = done.join(name);
            // Whoever may list the results may read them.
            let meta = fs::metadata(&done).map_err(at("read", &done))?;
            if meta.mode() & 0o040 != 0 {
                chown(&result, None, Some(meta.gid())).map_err(at("chown", &result))?;
                fs::set_permissions(&result, Permissions::from_mode(0o640))?;
            }
            fs::rename(&result, &to).map_err(at("move to", &to))?;
            fs::remove_file(&input).map_err(at("remove", &input))?;
        } else {
            let _ = fs::remove_file(&result);
            let to = self.dir("failed").join(name);
            fs::rename(&input, &to).map_err(at("move to", &to))?;
        }
        self.report(
            if well { "info" } else { "error" },
            name,
            &outcome,
            Some(began.elapsed()),
        );
        Ok(well)
    }

    fn run(&self, name: &str, result: &Path) -> Result<String, Stop> {
        let create = |path: &Path| -> Result<File, Stop> {
            let f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(path)
                .map_err(at("create", path))?;
            f.set_permissions(Permissions::from_mode(0o600))?;
            Ok(f)
        };
        let out = create(result)?;
        let err = create(&self.dir("log").join(name))?;
        let mut cmd = Command::new(&self.program);
        // What it prints is cut at `max_result_bytes` and `LOG_BYTES`.
        cmd.arg("run")
            .arg("--output-bounded")
            .arg("--profile")
            .arg(&self.file)
            .arg("--")
            .args(self.command)
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        sys::on_its_own(&mut cmd);
        let mut child = cmd.spawn()?;
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            return Err(Stop(EXIT_PROBE_FAILED, "no pipes".into()));
        };
        let limit = self.opts.max_result_bytes;
        let stdout = thread::spawn(move || keep(stdout, out, limit, false));
        let stderr = thread::spawn(move || keep(stderr, err, LOG_BYTES, true));
        let deadline = Instant::now() + Duration::from_secs(self.opts.max_seconds);
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break Some(s);
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                break None;
            }
            thread::sleep(Duration::from_millis(20));
        };
        // Whatever the job started and left running, before anything else:
        // it holds the pipes and could write into the next job's directory.
        let until = Instant::now() + Duration::from_secs(10);
        while !sys::kill_children()? {
            if Instant::now() >= until {
                return Err(Stop(
                    EXIT_PROBE_FAILED,
                    format!("processes of job {name} do not end"),
                ));
            }
            thread::sleep(Duration::from_millis(5));
        }
        let gone = |_| Stop(EXIT_PROBE_FAILED, "output lost".into());
        let complete = stdout.join().map_err(gone)??;
        stderr.join().map_err(gone)??;
        Ok(match status {
            None => "timed_out".into(),
            Some(_) if !complete => "result_too_large".into(),
            Some(s) if s.success() => "ok".into(),
            Some(s) => match s.code() {
                Some(code) => format!("exit_{code}"),
                None => "killed".into(),
            },
        })
    }

    fn report(&self, level: &str, job: &str, outcome: &str, took: Option<Duration>) {
        log(
            level,
            "job",
            json!({ "workload": self.profile.workload, "job": job, "outcome": outcome,
                "ms": took.map(|t| u64::try_from(t.as_millis()).unwrap_or(u64::MAX)) }),
        );
    }
}

/// Stores up to `limit` bytes; false when there was more. The rest is read
/// and dropped with `drain`, otherwise the writer finds the pipe closed.
fn keep(mut from: impl Read, mut to: File, limit: u64, drain: bool) -> io::Result<bool> {
    io::copy(&mut from.by_ref().take(limit), &mut to)?;
    to.flush()?;
    to.sync_all()?;
    let more = from.read(&mut [0u8; 1])? != 0;
    if more && drain {
        io::copy(&mut from, &mut io::sink())?;
    }
    Ok(!more)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(require: &str, fs: &str) -> Profile {
        let text = format!(r#"{{"workload":"w","require":[{require}],"fs":{fs}}}"#);
        Profile::parse(text.as_bytes()).unwrap()
    }

    #[test]
    fn jobs_need_one_writable_directory_and_a_closed_file_system() {
        let one = r#"{"readWrite":["/srv/job","/dev/null"]}"#;
        assert_eq!(
            work_dir(&profile(r#""landlock""#, one)),
            Ok("/srv/job".into())
        );
        assert!(work_dir(&profile(r#""no_new_privs""#, one)).is_err());
        let two = r#"{"readWrite":["/srv/job","/srv/cache"]}"#;
        assert!(work_dir(&profile(r#""landlock""#, two)).is_err());
        assert!(work_dir(&profile(r#""landlock""#, r#"{"readOnly":["/usr"]}"#)).is_err());
    }

    #[test]
    fn a_profile_that_shows_the_queue_is_noticed() {
        let q = Path::new("/nowhere/jobs/reports");
        for (path, seen) in [
            ("/nowhere/jobs", true),
            ("/nowhere/jobs/reports/in", true),
            ("/nowhere/jobs/rep", false),
            ("/nowhere/other", false),
        ] {
            let p = profile(r#""landlock""#, &format!(r#"{{"readOnly":["{path}"]}}"#));
            assert_eq!(reaches(&p, q).is_some(), seen, "{path}");
        }
    }

    #[test]
    fn names_stay_inside_the_queue() {
        for good in ["a", "report-7.csv", "A_b"] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", ".", "..", ".part", "a/b", "a b", "a\n", "č"] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert!(!valid_name(&"a".repeat(129)));
    }
}
