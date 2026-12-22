//! `stit-sandbox jobs`: one process, one job, and nothing from one job to
//! the next. As root the jobs run with an account of their own; CI runs the
//! file both ways.
#![cfg(target_os = "linux")]

mod common;

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{sandbox, Run, Scratch};
use serde_json::{json, Value};
use stit_sandbox::apply::detect;

struct Queue {
    dir: Scratch,
    profile: PathBuf,
}

fn is_root() -> bool {
    stit_sandbox::sys::unix::effective_ids().0 == 0
}

impl Queue {
    /// `None` on a kernel that cannot keep jobs apart.
    fn new(tag: &str, change: impl FnOnce(&Scratch, &mut Value)) -> Option<Queue> {
        let caps = detect();
        if caps.landlock_abi == 0 || !caps.seccomp {
            eprintln!("SKIP {tag}: needs Landlock and seccomp");
            return None;
        }
        let dir = Scratch::new(tag);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        dir.mkdir("queue/in");
        let mut p = json!({
            "workload": "report-worker", "profile": "isolated",
            "require": ["no_new_privs", "landlock", "seccomp", "rlimits"],
            "fs": {"readOnly": ["/usr", "/lib", "/lib64", "/bin", "/etc"],
                   "readWrite": [dir.str("job"), "/dev/null"],
                   "execute": ["/usr/bin", "/bin"]},
            "limits": {"maxOpenFiles": 256},
            "seccomp": {"deny": ["ptrace"]},
            "env": {"set": {"PATH": "/usr/bin:/bin", "JOB": dir.str("job")}},
        });
        if is_root() {
            p["user"] = json!({"uid": 2003, "gid": 2003});
        }
        change(&dir, &mut p);
        let profile = dir.write("profile.json", &p.to_string());
        Some(Queue { dir, profile })
    }

    fn put(&self, name: &str, content: &str) {
        self.dir.write(&format!("queue/in/{name}"), content);
    }

    fn args(&self, more: &[&str], script: &str) -> Vec<String> {
        let queue = self.dir.str("queue");
        let mut a = vec!["jobs", "--profile", self.profile.to_str().unwrap()];
        a.extend(["--queue", &queue]);
        a.extend(more);
        a.extend(["--", "/bin/sh", "-c", script]);
        a.into_iter().map(String::from).collect()
    }

    fn once(&self, more: &[&str], script: &str) -> Run {
        let args = self.args(&[&["--once"], more].concat(), script);
        sandbox(&args.iter().map(String::as_str).collect::<Vec<_>>(), &[])
    }

    fn read(&self, path: &str) -> String {
        fs::read_to_string(self.dir.path("queue").join(path))
            .unwrap_or_else(|e| panic!("{path}: {e}"))
    }

    fn list(&self, path: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.dir.path("queue").join(path))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

#[test]
fn every_job_starts_with_its_input_and_nothing_of_another() {
    let Some(q) = Queue::new("jobs-apart", |_, _| {}) else {
        return;
    };
    for n in ["a", "b", "c"] {
        q.put(n, &format!("input of {n}\n"));
    }
    // Each lists what it finds, then leaves files of every kind.
    let r = q.once(
        &[],
        r#"cat "$JOB/input"; ls -A "$JOB"; id -u; echo "note" >&2
           mkdir -p "$JOB/x/y"; echo secret > "$JOB/x/y/left"; ln -s /etc "$JOB/link"; chmod 755 "$JOB""#,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let uid = if is_root() {
        2003
    } else {
        stit_sandbox::sys::unix::effective_ids().0
    };
    for n in ["a", "b", "c"] {
        assert_eq!(
            q.read(&format!("done/{n}")),
            format!("input of {n}\ninput\n{uid}\n")
        );
        assert!(q.read(&format!("log/{n}")).contains("note"));
    }
    for d in ["in", "running", "failed"] {
        assert!(q.list(d).is_empty(), "{d}: {:?}", q.list(d));
    }
    assert_eq!(fs::read_dir(q.dir.path("job")).unwrap().count(), 0);
    assert!(PathBuf::from("/etc/passwd").exists());
}

#[test]
fn a_process_left_behind_does_not_see_the_next_job() {
    let Some(q) = Queue::new("jobs-left", |_, _| {}) else {
        return;
    };
    q.put("1", "first\n");
    q.put("2", "second\n");
    // Out of its session and its parent, holding the output open.
    let r = q.once(
        &[],
        r#"cat "$JOB/input"
           setsid sh -c 'setsid sh -c "while :; do cat $JOB/input > $JOB/seen; sleep 0.01; done" & exit 0' &
           sleep 0.3; ls /proc >/dev/null 2>&1; ls "$JOB" | grep -c seen"#,
    );
    // The loop of the job itself is seen by it (1), never one of the other.
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(q.read("done/1"), "first\n1\n");
    assert_eq!(q.read("done/2"), "second\n1\n");
    let mark = q.dir.str("job");
    let alive = fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| fs::read(e.unwrap().path().join("cmdline")).ok())
        .filter(|c| String::from_utf8_lossy(c).contains(&format!("cat {mark}/input")))
        .count();
    assert_eq!(alive, 0, "processes of the jobs are still there");
}

#[test]
fn a_job_reaches_neither_the_queue_nor_the_results() {
    let Some(q) = Queue::new("jobs-queue", |dir, p| {
        p["env"]["set"]["QUEUE"] = json!(dir.str("queue"));
    }) else {
        return;
    };
    q.put("1", "");
    let r = q.once(
        &[],
        r#"for d in in running done log failed; do ls "$QUEUE/$d" 2>/dev/null && echo "saw $d"; done; echo end"#,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(q.read("done/1"), "end\n");
}

#[test]
fn failures_keep_the_input_and_the_queue_goes_on() {
    let Some(q) = Queue::new("jobs-fail", |_, _| {}) else {
        return;
    };
    for n in ["exit", "inactive", "long", "loud", "well"] {
        q.put(n, n);
    }
    let began = Instant::now();
    let r = q.once(
        &["--max-seconds", "2", "--max-result-mib=1"],
        r#"case "$(cat "$JOB/input")" in
             exit) echo half; exit 3;; inactive) exit 78;; long) sleep 60;;
             loud) head -c 3000000 /usr/bin/env /usr/bin/bash /usr/bin/bash /usr/bin/bash;;
             *) head -c 200000 /usr/bin/bash >&2; echo fine;;
           esac"#,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(began.elapsed() < Duration::from_secs(30));
    assert_eq!(q.list("done"), ["well"]);
    assert_eq!(q.read("done/well"), "fine\n");
    assert_eq!(q.list("failed"), ["exit", "inactive", "long", "loud"]);
    assert_eq!(q.read("failed/exit"), "exit");
    assert!(fs::metadata(q.dir.path("queue/log/well")).unwrap().len() <= 64 << 10);
    for o in ["exit_3", "exit_78", "timed_out", "result_too_large"] {
        assert!(r.stderr.contains(o), "{o}: {}", r.stderr);
    }
}

#[test]
fn only_complete_files_with_plain_names_are_jobs() {
    let Some(q) = Queue::new("jobs-names", |_, _| {}) else {
        return;
    };
    q.put(".being-written", "x");
    q.put("with space", "x");
    q.dir.mkdir("queue/in/directory");
    symlink("/etc/passwd", q.dir.path("queue/in/link")).unwrap();
    let r = q.once(&[], "echo ran");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(q.list("done").is_empty());
    assert_eq!(q.list("in").len(), 4);
}

#[test]
fn an_interrupted_job_is_not_repeated_and_a_queue_has_one_dispatcher() {
    let Some(q) = Queue::new("jobs-stop", |_, _| {}) else {
        return;
    };
    q.put("1", "x");
    let mut first = Command::new(common::BIN)
        .args(q.args(&[], "sleep 5"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !q.dir.path("queue/log/1").exists() {
        assert!(Instant::now() < until, "the job did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    let second = q.once(&[], "echo again");
    assert_eq!(second.code, 1);
    assert!(second.stderr.contains("another dispatcher"));
    first.kill().unwrap();
    first.wait().unwrap();
    let r = q.once(&[], "echo again");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("interrupted"));
    assert_eq!(q.list("failed"), ["1"]);
    assert!(q.list("done").is_empty());
}

#[test]
fn a_replaced_profile_ends_the_dispatcher() {
    let Some(q) = Queue::new("jobs-replaced", |_, _| {}) else {
        return;
    };
    let mut d = Command::new(common::BIN)
        .args(q.args(&[], "echo ran"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    q.put("1", "x");
    let until = Instant::now() + Duration::from_secs(10);
    while !q.dir.path("queue/done/1").exists() {
        assert!(Instant::now() < until, "the job did not run");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(d.try_wait().unwrap().is_none());
    let text = fs::read_to_string(&q.profile).unwrap();
    fs::write(&q.profile, text.replace("256", "128")).unwrap();
    while d.try_wait().unwrap().is_none() {
        assert!(Instant::now() < until, "the dispatcher goes on");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(d.wait().unwrap().success());
}

#[test]
fn a_profile_that_cannot_keep_jobs_apart_is_refused() {
    let refused = |tag: &str, change: fn(&Scratch, &mut Value), code: i32| {
        let Some(q) = Queue::new(tag, change) else {
            return;
        };
        q.put("1", "x");
        let r = q.once(&[], "echo ran");
        assert_eq!(r.code, code, "{tag}: {}", r.stderr);
        assert_eq!(q.list("in"), ["1"], "{tag}");
    };
    refused(
        "jobs-open",
        |d, p| p["fs"]["readOnly"] = json!([d.0.to_str().unwrap()]),
        2,
    );
    refused(
        "jobs-two",
        |d, p| p["fs"]["readWrite"] = json!([d.str("job"), d.str("cache")]),
        2,
    );
    refused(
        "jobs-full",
        |d, _| {
            d.write("job/kept.txt", "somebody's data");
        },
        2,
    );
    refused(
        "jobs-inactive",
        |_, p| p["require"] = json!(["landlock", "no_such_mechanism"]),
        78,
    );
}

/// Shared memory outlives the process that made it and no file rule covers
/// it. Only root can give each job its own.
#[test]
fn shared_memory_ends_with_the_job() {
    if !is_root() || !PathBuf::from("/usr/bin/ipcmk").exists() {
        eprintln!("SKIP shared memory: needs root and ipcmk");
        return;
    }
    let Some(q) = Queue::new("jobs-ipc", |_, p| {
        p["fs"]["readOnly"]
            .as_array_mut()
            .unwrap()
            .push(json!("/proc"));
    }) else {
        return;
    };
    q.put("1", "");
    q.put("2", "");
    let r = q.once(
        &[],
        "tail -n +2 /proc/sysvipc/shm | wc -l; ipcmk -M 4096 > /dev/null; tail -n +2 /proc/sysvipc/shm | wc -l",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    for n in ["1", "2"] {
        assert_eq!(q.read(&format!("done/{n}")), "0\n1\n");
    }
}
