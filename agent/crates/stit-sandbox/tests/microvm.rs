//! The "ephemeral" profile in real virtual machines. Needs Linux with KVM,
//! Firecracker, a guest kernel and a static `stit-sandbox`, named by the
//! configuration in `STIT_MICROVM_CONFIG`; without it every test says SKIP.
#![cfg(target_os = "linux")]

mod common;

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::{Scratch, BIN};
use serde_json::{json, Value};

struct Out {
    code: i32,
    stdout: Vec<u8>,
    stderr: String,
}

impl Out {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}\n{}", self.text(), self.stderr))
    }
}

#[cfg(target_arch = "x86_64")]
const LIBC: &str = "/lib/x86_64-linux-gnu/libc.so.6";
#[cfg(not(target_arch = "x86_64"))]
const LIBC: &str = "/lib/aarch64-linux-gnu/libc.so.6";

struct Lab {
    dir: Scratch,
    config: Value,
}

impl Lab {
    fn new(tag: &str) -> Option<Lab> {
        let Some(file) = std::env::var_os("STIT_MICROVM_CONFIG") else {
            eprintln!("SKIP {tag}: STIT_MICROVM_CONFIG is not set");
            return None;
        };
        let mut config: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
        let dir = Scratch::new(tag);
        let work = dir.mkdir("work");
        if is_root() {
            // The machine monitor runs as another user and has to get there.
            use std::os::unix::fs::PermissionsExt;
            for d in [&dir.0, &work] {
                std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        config["workDir"] = json!(work);
        config["scratchMib"] = json!(32);
        dir.write("app/data.txt", "granted\n");
        dir.write("other/secret.txt", "of another application\n");
        {
            // Readable for the job's account whatever the umask is: modes
            // are carried into the machine as they are.
            use std::os::unix::fs::PermissionsExt;
            for (name, mode) in [("app", 0o755), ("app/data.txt", 0o644)] {
                let mode = std::fs::Permissions::from_mode(mode);
                std::fs::set_permissions(dir.path(name), mode).unwrap();
            }
        }
        dir.mkdir("out");
        if is_root() {
            std::os::unix::fs::chown(dir.path("out"), Some(2001), Some(2001)).unwrap();
        }
        Some(Lab { dir, config })
    }

    fn profile(&self, change: impl FnOnce(&mut Value)) -> PathBuf {
        let mut p = json!({
            "workload": "job", "profile": "ephemeral",
            "require": ["no_new_privs", "rlimits", "landlock", "seccomp", "microvm"],
            "fs": {
                "readOnly": [self.dir.str("app"), LIBC, "/proc", "/dev/zero"],
                "readWrite": [self.dir.str("out"), "/dev/null"],
                "execute": ["/bin/sh", "/bin/cat", "/bin/uname", "/bin/sleep", "/usr/bin/head"],
            },
            "net": {"connectTcpPorts": [], "bindTcpPorts": []},
            "limits": {"memoryBytes": 134217728, "maxOpenFiles": 256},
            "seccomp": {"deny": ["ptrace", "mount", "bpf", "unshare"]},
            "env": {"allow": [], "set": {"PATH": "/bin:/usr/bin", "GREETING": "hello"}},
        });
        if is_root() {
            p["user"] = json!({"uid": 2001, "gid": 2001});
        }
        change(&mut p);
        self.dir.write("profile.json", &p.to_string())
    }

    fn command(&self) -> Command {
        let config = self.dir.write("microvm.json", &self.config.to_string());
        {
            // With a umask of 002 the launcher would refuse it, rightly.
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(&config, mode).unwrap();
        }
        let mut c = Command::new(BIN);
        c.env("STIT_MICROVM_CONFIG", config);
        c
    }

    fn call(&self, args: &[&str]) -> Out {
        let out = self.command().args(args).output().unwrap();
        // Nothing of a machine is left behind, whatever happened.
        let left = std::fs::read_dir(self.dir.path("work")).unwrap().count();
        assert_eq!(left, 0, "files left in the work directory");
        Out {
            code: out.status.code().unwrap_or(-1),
            stdout: out.stdout,
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    fn sh(&self, script: &str) -> Out {
        let p = self.profile(|_| ());
        let args = ["run", "--profile", p.to_str().unwrap(), "--", "sh", "-c"];
        self.call(&[&args[..], &[script]].concat())
    }
}

fn is_root() -> bool {
    stit_sandbox::sys::unix::effective_ids().0 == 0
}

fn host_kernel() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap()
}

#[test]
fn check_asks_a_real_machine() {
    let Some(lab) = Lab::new("vm-check") else {
        return;
    };
    let p = lab.profile(|_| ());
    let r = lab.call(&["check", "--profile", p.to_str().unwrap()]);
    assert_eq!(r.code, 0, "{}{}", r.text(), r.stderr);
    assert_eq!(r.json(), json!({"active": true, "missing": []}));
}

#[test]
fn a_job_runs_on_another_kernel_with_only_what_it_was_granted() {
    let Some(lab) = Lab::new("vm-run") else {
        return;
    };
    let begin = Instant::now();
    let r = lab.sh(&format!(
        "uname -r; echo $GREETING; cat {}; cat {} || echo no secret; echo to stderr >&2; \
         echo kept > {}/note && cat {}/note; echo x > {} || echo read only; exit 7",
        lab.dir.str("app/data.txt"),
        lab.dir.str("other/secret.txt"),
        lab.dir.str("out"),
        lab.dir.str("out"),
        lab.dir.str("app/data.txt"),
    ));
    eprintln!("one job in its own machine: {:?}", begin.elapsed());
    assert_eq!(r.code, 7, "{}{}", r.text(), r.stderr);
    let text = r.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_ne!(lines[0], host_kernel().trim(), "the host's kernel");
    assert_eq!(
        lines[1..],
        ["hello", "granted", "no secret", "kept", "read only"],
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains("to stderr"));
    // What it wrote ended with the machine; the original is untouched.
    assert!(!lab.dir.path("out/note").exists());
    assert_eq!(
        std::fs::read_to_string(lab.dir.path("app/data.txt")).unwrap(),
        "granted\n"
    );
}

#[test]
fn the_disk_ends_where_the_policy_says() {
    let Some(mut lab) = Lab::new("vm-disk") else {
        return;
    };
    // The job writes 60 MiB. The host's default is not what decides.
    let script = format!(
        "head -c 62914560 /dev/zero > {0}/big && echo fits || echo full",
        lab.dir.str("out")
    );
    for (host, policy, want) in [(256, 8 << 20, "full\n"), (8, 96 << 20, "fits\n")] {
        lab.config["scratchMib"] = json!(host);
        let p = lab.profile(|p| p["limits"]["diskBytes"] = json!(policy));
        let args = ["run", "--profile", p.to_str().unwrap(), "--", "sh", "-c"];
        let r = lab.call(&[&args[..], &[script.as_str()]].concat());
        assert_eq!(r.text(), want, "{policy} bytes: {}", r.stderr);
    }
}

#[test]
fn the_job_is_not_root_in_its_machine_and_sees_no_other_process() {
    let Some(lab) = Lab::new("vm-ids") else {
        return;
    };
    let r = lab.sh("cat /proc/self/status; cat /proc/1/cmdline; cat /proc/net/dev");
    let text = r.text();
    let uid = if is_root() {
        2001
    } else {
        stit_sandbox::sys::unix::effective_ids().0
    };
    assert!(
        text.contains(&format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}")),
        "{text}{}",
        r.stderr
    );
    for line in [
        "NoNewPrivs:\t1",
        "Seccomp:\t2",
        "CapEff:\t0000000000000000",
        "/.stit/init",
    ] {
        assert!(text.contains(line), "{line} not in {text}");
    }
    assert!(!text.contains("eth0"), "{text}");
}

#[test]
fn probes_read_the_machine_correctly() {
    let Some(lab) = Lab::new("vm-probe") else {
        return;
    };
    let socket = std::os::unix::net::UnixListener::bind(lab.dir.path("s")).unwrap();
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let probes = json!([
        {"id": "own", "kind": "read", "path": lab.dir.str("app/data.txt"), "expect": "allowed"},
        {"id": "out", "kind": "write", "path": lab.dir.str("out"), "expect": "allowed"},
        {"id": "code", "kind": "write", "path": lab.dir.str("app/data.txt"), "expect": "denied"},
        {"id": "other", "kind": "read", "path": lab.dir.str("other/secret.txt"), "expect": "denied"},
        {"id": "socket", "kind": "connect_unix", "path": lab.dir.str("s"), "expect": "denied"},
        {"id": "exec", "kind": "exec", "path": "/usr/bin/env", "expect": "denied"},
        {"id": "launcher", "kind": "exec", "path": "/.stit/init", "expect": "denied"},
        {"id": "host", "kind": "connect_tcp", "address": tcp.local_addr().unwrap().to_string(), "expect": "denied"},
        {"id": "metadata", "kind": "connect_tcp", "address": "169.254.169.254:80", "expect": "denied"},
    ]);
    let p = lab.profile(|_| ());
    let list = lab.dir.write("probes.json", &probes.to_string());
    let args = [
        "probe",
        "--profile",
        p.to_str().unwrap(),
        "--probes",
        list.to_str().unwrap(),
    ];
    let r = lab.call(&args);
    assert_eq!(r.code, 0, "{}{}", r.text(), r.stderr);
    let doc = r.json();
    assert_eq!(
        (&doc["active"], &doc["passed"]),
        (&json!(true), &json!(true))
    );
    assert_eq!(doc["results"].as_array().unwrap().len(), 9);
    drop(socket);

    // A path that exists nowhere proves nothing, in a machine too.
    lab.dir.write(
        "probes.json",
        r#"[{"id": "typo", "kind": "read", "path": "/srv/no/such/file", "expect": "denied"}]"#,
    );
    let r = lab.call(&args);
    assert_eq!(r.code, 1, "{}{}", r.text(), r.stderr);
    assert_eq!(r.json()["results"][0]["actual"], "error");
}

#[test]
fn output_arrives_whole_and_what_is_left_behind_ends() {
    let Some(lab) = Lab::new("vm-output") else {
        return;
    };
    let r = lab.sh("sleep 1000 & head -c 20000000 /dev/zero; echo end");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.len(), 20_000_004);
    assert!(r.stdout.ends_with(b"end\n"));
}

#[test]
fn a_machine_does_not_outlive_its_time_or_its_launcher() {
    let Some(mut lab) = Lab::new("vm-time") else {
        return;
    };
    lab.config["maxSeconds"] = json!(2);
    let begin = Instant::now();
    let r = lab.sh("echo started; sleep 1000");
    assert_eq!(r.code, 124, "{}", r.stderr);
    assert_eq!(r.text(), "started\n");
    assert!(begin.elapsed() < Duration::from_secs(15));

    // The launcher is killed: the machine goes with it.
    lab.config["maxSeconds"] = json!(600);
    let p = lab.profile(|_| ());
    let mut child = lab
        .command()
        .args([
            "run",
            "--profile",
            p.to_str().unwrap(),
            "--",
            "sh",
            "-c",
            "echo started; sleep 1000",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = [0u8; 8];
    std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut first).unwrap();
    let ours = lab.dir.str("work");
    assert_eq!(machines(&ours), 1);
    child.kill().unwrap();
    child.wait().unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while machines(&ours) > 0 {
        assert!(Instant::now() < end, "the machine is still running");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Running machine monitors whose files are under `dir`.
fn machines(dir: &str) -> usize {
    std::fs::read_dir("/proc")
        .unwrap()
        .flatten()
        .filter(|e| {
            let cmd = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
            let cmd = String::from_utf8_lossy(&cmd).into_owned();
            cmd.contains("--config-file") && cmd.contains(dir)
        })
        .count()
}

#[test]
fn without_a_working_machine_nothing_starts() {
    let Some(mut lab) = Lab::new("vm-none") else {
        return;
    };
    let marker = lab.dir.str("out/marker");
    let script = format!("echo x > {marker}");
    let good = lab.config.clone();
    let kernel = lab.dir.write("not-a-kernel", "nothing to boot");
    for (key, value) in [
        ("kernel", json!(kernel)),
        ("kernel", json!("/no/such/kernel")),
        ("firecracker", json!("/bin/false")),
        ("init", json!("/bin/sh")), // dynamically linked
        ("maxImageMib", json!(1)),
    ] {
        lab.config = good.clone();
        lab.config[key] = value.clone();
        let r = lab.sh(&script);
        assert_eq!(r.code, 78, "{key}={value}: {}{}", r.text(), r.stderr);
        assert_eq!(r.json(), json!({"active": false, "missing": ["microvm"]}));
        assert!(!lab.dir.path("out/marker").exists());
    }
    lab.config = good;
    // The machine has no network, so a profile that wants ports is refused.
    let p = lab.profile(|p| p["net"]["connectTcpPorts"] = json!([443]));
    let r = lab.call(&["check", "--profile", p.to_str().unwrap()]);
    assert_eq!(r.code, 78);
    assert_eq!(r.json()["missing"], json!(["microvm:net"]));
    // The rest of the profile stays required inside.
    let p = lab.profile(|p| p["seccomp"]["deny"] = json!(["no_such_call"]));
    let r = lab.call(&["check", "--profile", p.to_str().unwrap()]);
    assert_eq!(r.code, 78);
    assert_eq!(r.json()["missing"], json!(["seccomp:no_such_call"]));
}

#[test]
fn a_queue_gives_every_job_a_machine() {
    let Some(lab) = Lab::new("vm-jobs") else {
        return;
    };
    let profile = lab.profile(|_| {});
    let input = lab.dir.str("out/input");
    for n in ["1", "2"] {
        lab.dir
            .write(&format!("queue/in/{n}"), &format!("input {n}\n"));
    }
    let (profile, queue) = (profile.to_str().unwrap(), lab.dir.str("queue"));
    let script = format!("cat {input}; echo left > {input}.left; cat {input}.left");
    let r = lab.call(&[
        "jobs",
        "--once",
        "--profile",
        profile,
        "--queue",
        &queue,
        "--",
        "/bin/sh",
        "-c",
        &script,
    ]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for n in ["1", "2"] {
        let result = std::fs::read_to_string(lab.dir.path(&format!("queue/done/{n}"))).unwrap();
        assert_eq!(result, format!("input {n}\nleft\n"));
    }
}
