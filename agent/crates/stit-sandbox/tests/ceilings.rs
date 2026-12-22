//! Processor time, disk space and the size of the log, on a real kernel.
//! Needs Linux and root (the disk also `mkfs.ext4` and a loop device);
//! `STIT_REQUIRE_CEILINGS=1` makes a skip a failure.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::{Scratch, BIN};

const SYSTEM: &str = r#""/usr","/lib","/lib64","/bin","/etc","/dev/zero","/proc""#;

fn root() -> bool {
    let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
    if !root {
        assert!(std::env::var_os("STIT_REQUIRE_CEILINGS").is_none());
        eprintln!("SKIP ceilings: needs root");
    }
    root
}

fn profile(dir: &Scratch, workload: &str, require: &str, writable: &str, limits: &str) -> String {
    let shell = std::fs::canonicalize("/bin/sh").unwrap();
    let doc = format!(
        r#"{{"workload":"{workload}","require":["dedicated_user","landlock",{require}],
            "user":{{"uid":2077,"gid":2077}},
            "fs":{{"readOnly":[{SYSTEM}],"readWrite":["/dev/null"{writable}],"execute":["{}","/usr/bin/dd","/usr/bin/sleep"]}},
            "limits":{{{limits}}}}}"#,
        shell.display()
    );
    dir.write(&format!("{workload}.json"), &doc)
        .display()
        .to_string()
}

/// Runs the launcher from a scope of its own, as from a shell of root: the
/// test itself may run in a service.
fn stit(args: &[&str]) -> Output {
    Command::new("systemd-run")
        .args(["--quiet", "--scope", "--collect", BIN])
        .args(args)
        .output()
        .unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

#[test]
fn the_processor_share_is_that_of_all_its_processes() {
    if !root() {
        return;
    }
    let dir = Scratch::new("cpu");
    let p = profile(&dir, "t-cpu", r#""cpu_limit""#, "", r#""cpuPercent":20"#);
    let used = || -> u64 {
        let stat = std::fs::read_to_string("/sys/fs/cgroup/stit-w-t-cpu/cpu.stat").unwrap();
        let line = stat.lines().next().unwrap();
        line.strip_prefix("usage_usec ").unwrap().parse().unwrap()
    };
    let out = stit(&["run", "--profile", &p, "--", "/bin/sh", "-c", "exit 7"]);
    assert_eq!(out.status.code(), Some(7), "{}", text(&out.stderr));
    let (before, began) = (used(), Instant::now());
    let burn = "(while :; do :; done) & a=$!; (while :; do :; done) & b=$!; sleep 2; kill $a $b";
    let out = stit(&["run", "--profile", &p, "--", "/bin/sh", "-c", burn]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let took = u64::try_from(began.elapsed().as_micros()).unwrap();
    let share = (used() - before) * 100 / took;
    // Two busy loops would use 200.
    assert!((10..=30).contains(&share), "{share} %");

    // The workload cannot lift it.
    let lift = "echo max > /sys/fs/cgroup/stit-w-t-cpu/cpu.max";
    let out = stit(&["run", "--profile", &p, "--", "/bin/sh", "-c", lift]);
    assert!(!out.status.success());
    let _ = std::fs::remove_dir("/sys/fs/cgroup/stit-w-t-cpu");
}

#[test]
fn a_service_that_kept_its_group_is_refused_and_a_delegated_one_works() {
    if !root() {
        return;
    }
    let dir = Scratch::new("svc");
    let p = profile(&dir, "t-svc", r#""cpu_limit""#, "", r#""cpuPercent":50"#);
    let service = |delegate: &str| {
        Command::new("systemd-run")
            .args([
                "--quiet",
                "--wait",
                "--collect",
                "--pipe",
                "-p",
                delegate,
                BIN,
            ])
            .args(["run", "--profile", &p, "--", "/bin/sh", "-c"])
            .arg("read g < /proc/self/cgroup; echo $g")
            .output()
            .unwrap()
    };
    let out = service("Delegate=no");
    assert_eq!(out.status.code(), Some(78), "{}", text(&out.stderr));
    assert_eq!(
        text(&out.stdout).trim(),
        r#"{"active":false,"missing":["cpu_limit"]}"#
    );
    let out = service("Delegate=cpu");
    let group = text(&out.stdout);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        group.trim().ends_with(".service/stit-w-t-svc"),
        "still in the service: {group}"
    );
}

#[test]
fn the_log_ends_where_the_policy_says() {
    if !root() {
        return;
    }
    let dir = Scratch::new("log");
    let p = profile(&dir, "t-log", r#""log_limit""#, "", r#""logBytes":65536"#);
    let file = dir.str("w.log");
    let talk =
        "i=0; while [ $i -lt 40000 ]; do echo line $i; i=$((i+1)); done; echo oops >&2; echo last";
    let run = |log: &[&str]| {
        let mut args = vec!["run", "--profile", &p];
        args.extend(log);
        args.extend(["--", "/bin/sh", "-c", talk]);
        stit(&args)
    };
    let out = run(&[]);
    assert_eq!(out.status.code(), Some(78), "a log nobody bounds");
    let out = run(&["--log", &file]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(out.stdout.is_empty());
    let size = |f: &str| std::fs::metadata(f).map_or(0, |m| m.len());
    let old = format!("{file}.1");
    let until = Instant::now() + Duration::from_secs(5);
    while !std::fs::read_to_string(&file)
        .unwrap()
        .ends_with("oops\nlast\n")
    {
        assert!(Instant::now() < until, "the end is missing");
        std::thread::sleep(Duration::from_millis(10));
    }
    let total = size(&file) + size(&old);
    assert!((32_768..=65_536).contains(&total), "{total}");
    let meta = std::fs::metadata(&file).unwrap();
    assert_eq!((meta.uid(), meta.permissions().mode() & 0o777), (0, 0o600));
    // Nobody is left who would write.
    let ps = Command::new("pgrep").args(["-f", &file]).output().unwrap();
    assert_eq!(text(&ps.stdout), "");
}

#[test]
fn the_disk_ends_where_the_policy_says() {
    if !root() {
        return;
    }
    let dir = Scratch::new("disk");
    // The account has to get there.
    std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    let at = dir.mkdir("fs").display().to_string();
    let p = profile(
        &dir,
        "t-disk",
        r#""disk_limit""#,
        &format!(r#","{at}""#),
        r#""diskBytes":4194304"#,
    );
    let image = dir.str("image");
    let sh = |line: &str| {
        let ok = Command::new("sh").args(["-c", line]).status().unwrap();
        assert!(ok.success(), "{line}");
    };
    let fill = format!("dd if=/dev/zero of={at}/x bs=1M count=16");
    let run = || stit(&["run", "--profile", &p, "--", "/bin/sh", "-c", &fill]);
    sh(&format!(
        "truncate -s 64M {image} && mkfs.ext4 -q -O quota {image}"
    ));
    // Usage is counted here, but no limit is enforced.
    sh(&format!(
        "mount -o loop,noquota {image} {at} && chown 2077:2077 {at}"
    ));
    let refused = run();
    sh(&format!(
        "umount {at} && mount -o loop,usrquota {image} {at}"
    ));
    let out = run();
    let size = std::fs::metadata(Path::new(&at).join("x")).map_or(0, |m| m.len());
    sh(&format!("umount {at}"));
    assert_eq!(refused.status.code(), Some(78), "{}", text(&refused.stderr));
    assert!(!out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("quota"), "{}", text(&out.stderr));
    assert!((3 << 20..=4 << 20).contains(&size), "{size}");
}
