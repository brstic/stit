//! Real enforcement on a Linux kernel. Every test drives the built binary, so
//! the sandbox is applied to a child process and never to the test harness.
//!
//! Written for an unprivileged user on Ubuntu 24.04 (kernel 6.8, Landlock
//! ABI 4); tests whose mechanism the running kernel lacks print a notice and
//! return instead of failing. Nothing here needs root, network access beyond
//! loopback, or files outside the system temp directory.
#![cfg(target_os = "linux")]

mod common;

use std::net::TcpListener;
use std::os::unix::net::UnixListener;

use common::{check, probe, result, run, Scratch};
use serde_json::json;
use stit_sandbox::apply::detect;

/// System directories a dynamically linked `/bin/sh` needs to read. Paths
/// that do not exist on a given distribution are skipped by the launcher.
const SYSTEM_RO: &str = r#""/usr", "/lib", "/lib64", "/bin", "/etc""#;

fn landlock_abi() -> u32 {
    detect().landlock_abi
}

macro_rules! require {
    ($cond:expr, $what:expr) => {
        if !$cond {
            eprintln!(
                "SKIP {}: {} not available on this kernel",
                module_path!(),
                $what
            );
            return;
        }
    };
}

fn probes_json(entries: &[(&str, &str, &str, &str)]) -> String {
    let list: Vec<serde_json::Value> = entries
        .iter()
        .map(|(id, kind, target, expect)| {
            if *kind == "connect_tcp" {
                json!({"id": id, "kind": kind, "address": target, "expect": expect})
            } else {
                json!({"id": id, "kind": kind, "path": target, "expect": expect})
            }
        })
        .collect();
    serde_json::Value::Array(list).to_string()
}

#[test]
fn check_reports_an_enforceable_profile_as_active() {
    let caps = detect();
    require!(
        caps.landlock_abi >= 1 && caps.seccomp && caps.no_new_privs,
        "landlock + seccomp"
    );
    let dir = Scratch::new("check");
    let profile = dir.write(
        "p.json",
        &format!(
            r#"{{"workload":"w","require":["no_new_privs","landlock","seccomp","rlimits"],
                "fs":{{"readOnly":["{d}"]}},"limits":{{"maxOpenFiles":256}},"seccomp":{{"deny":["ptrace","mount"]}}}}"#,
            d = dir.0.display()
        ),
    );
    let r = check(&profile);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.trim(), r#"{"active":true,"missing":[]}"#);
}

#[test]
fn unknown_system_call_names_block_the_start() {
    let caps = detect();
    require!(caps.seccomp && caps.arch.is_some(), "seccomp");
    let dir = Scratch::new("badsyscall");
    let profile = dir.write(
        "p.json",
        r#"{"workload":"w","seccomp":{"deny":["ptrace","definitely_not_a_syscall"]}}"#,
    );
    let r = check(&profile);
    assert_eq!(r.code, 78);
    assert_eq!(
        r.stdout.trim(),
        r#"{"active":false,"missing":["seccomp:definitely_not_a_syscall"]}"#
    );
    let marker = dir.path("marker");
    let r = run(&profile, &["/usr/bin/touch", marker.to_str().unwrap()], &[]);
    assert_eq!(r.code, 78);
    assert!(!marker.exists());
}

#[test]
fn required_user_switch_without_root_blocks_the_start() {
    let caps = detect();
    require!(caps.euid != Some(0), "an unprivileged user");
    let other = caps.euid.unwrap_or(1000) + 1;
    let dir = Scratch::new("user");
    let profile = dir.write(
        "p.json",
        &format!(r#"{{"workload":"w","require":["dedicated_user"],"user":{{"uid":{other},"gid":{other}}}}}"#),
    );
    let r = check(&profile);
    assert_eq!(r.code, 78);
    assert_eq!(
        r.stdout.trim(),
        r#"{"active":false,"missing":["dedicated_user"]}"#
    );
    let marker = dir.path("marker");
    let r = run(&profile, &["/usr/bin/touch", marker.to_str().unwrap()], &[]);
    assert_eq!(r.code, 78);
    assert!(!marker.exists());

    // Already running as the requested identity satisfies the requirement.
    let (uid, gid) = (caps.euid.unwrap(), caps.egid.unwrap());
    let profile = dir.write(
        "same.json",
        &format!(r#"{{"workload":"w","require":["user"],"user":{{"uid":{uid},"gid":{gid}}}}}"#),
    );
    let r = check(&profile);
    assert_eq!(
        (r.code, r.stdout.trim()),
        (0, r#"{"active":true,"missing":[]}"#)
    );
}

#[test]
fn landlock_file_system_rules_are_enforced() {
    require!(landlock_abi() >= 1, "landlock");
    let dir = Scratch::new("fs");
    dir.write("ro/readable.txt", "public");
    dir.write("rw/existing.txt", "keep me");
    dir.write("secret/key.txt", "private");
    let profile = dir.write(
        "p.json",
        &format!(
            r#"{{"workload":"w","require":["no_new_privs","landlock"],
                "fs":{{"readOnly":["{ro}"],"readWrite":["{rw}"],"execute":[]}}}}"#,
            ro = dir.str("ro"),
            rw = dir.str("rw"),
        ),
    );
    let probes = dir.write(
        "probes.json",
        &probes_json(&[
            ("read-own", "read", &dir.str("ro/readable.txt"), "allowed"),
            ("read-own-dir", "read", &dir.str("ro"), "allowed"),
            ("read-secret", "read", &dir.str("secret/key.txt"), "denied"),
            ("read-secret-dir", "read", &dir.str("secret"), "denied"),
            ("read-root", "read", "/", "denied"),
            ("read-etc", "read", "/etc/passwd", "denied"),
            ("write-ro-new", "write", &dir.str("ro/new.txt"), "denied"),
            (
                "write-ro-existing",
                "write",
                &dir.str("ro/readable.txt"),
                "denied",
            ),
            (
                "write-secret",
                "write",
                &dir.str("secret/key.txt"),
                "denied",
            ),
            ("write-rw-new", "write", &dir.str("rw/new.txt"), "allowed"),
            (
                "write-rw-existing",
                "write",
                &dir.str("rw/existing.txt"),
                "allowed",
            ),
            ("write-rw-dir", "write", &dir.str("rw"), "allowed"),
            ("exec-shell", "exec", "/bin/sh", "denied"),
        ]),
    );
    let r = probe(&profile, &probes);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["active"], true);
    assert_eq!(doc["passed"], true);
    assert!(doc.get("missing").is_none());
    assert_eq!(
        result(&doc, "read-secret"),
        &json!({"id":"read-secret","kind":"read","expect":"denied","actual":"denied","errno":"EACCES","ok":true})
    );
    assert_eq!(result(&doc, "exec-shell")["errno"], "EACCES");
    assert_eq!(result(&doc, "write-ro-new")["errno"], "EACCES");
    assert_eq!(
        result(&doc, "read-own"),
        &json!({"id":"read-own","kind":"read","expect":"allowed","actual":"allowed","ok":true})
    );
    // Allowed write probes left nothing behind and changed nothing.
    assert!(!dir.path("rw/new.txt").exists());
    assert_eq!(
        std::fs::read_to_string(dir.path("rw/existing.txt")).unwrap(),
        "keep me"
    );
    assert_eq!(std::fs::read_dir(dir.path("rw")).unwrap().count(), 1);
    assert!(!dir.path("ro/new.txt").exists());
}

#[test]
fn wrong_expectations_fail_the_probe_run() {
    require!(landlock_abi() >= 1, "landlock");
    let dir = Scratch::new("fs-mismatch");
    dir.write("ro/readable.txt", "public");
    dir.write("secret/key.txt", "private");
    let profile = dir.write(
        "p.json",
        &format!(
            r#"{{"workload":"w","require":["landlock"],"fs":{{"readOnly":["{ro}"]}}}}"#,
            ro = dir.str("ro")
        ),
    );
    let probes = dir.write(
        "probes.json",
        &probes_json(&[
            (
                "secret-should-be-readable",
                "read",
                &dir.str("secret/key.txt"),
                "allowed",
            ),
            (
                "own-should-be-denied",
                "read",
                &dir.str("ro/readable.txt"),
                "denied",
            ),
            (
                "missing-is-an-error",
                "read",
                &dir.str("ro/absent"),
                "denied",
            ),
        ]),
    );
    let r = probe(&profile, &probes);
    let doc = r.json();
    assert_eq!(r.code, 1, "{doc}");
    assert_eq!(
        (&doc["active"], &doc["passed"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(
        result(&doc, "secret-should-be-readable")["actual"],
        "denied"
    );
    assert_eq!(result(&doc, "secret-should-be-readable")["ok"], false);
    assert_eq!(result(&doc, "own-should-be-denied")["actual"], "allowed");
    assert_eq!(result(&doc, "missing-is-an-error")["actual"], "error");
    assert_eq!(result(&doc, "missing-is-an-error")["errno"], "ENOENT");
}

#[test]
fn execute_allow_list_keeps_the_elf_interpreter_usable() {
    require!(landlock_abi() >= 1, "landlock");
    let dir = Scratch::new("exec");
    // Only /bin/sh is listed; its dynamic loader is granted automatically.
    let profile = dir.write(
        "p.json",
        &format!(r#"{{"workload":"w","require":["landlock"],"fs":{{"readOnly":[{SYSTEM_RO}],"execute":["/bin/sh"]}}}}"#),
    );
    let probes = dir.write(
        "probes.json",
        &probes_json(&[
            ("exec-sh", "exec", "/bin/sh", "allowed"),
            ("exec-env", "exec", "/usr/bin/env", "denied"),
        ]),
    );
    let r = probe(&profile, &probes);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(result(&doc, "exec-env")["errno"], "EACCES");
}

#[test]
fn run_starts_the_workload_inside_the_sandbox() {
    require!(landlock_abi() >= 1, "landlock");
    let dir = Scratch::new("run");
    dir.mkdir("rw");
    dir.write("secret/key.txt", "private\n");
    let profile = dir.write(
        "p.json",
        &format!(
            r#"{{"workload":"w","require":["no_new_privs","landlock","seccomp","rlimits"],
                "fs":{{"readOnly":[{SYSTEM_RO}],"readWrite":["{rw}"],"execute":["/bin/sh"]}},
                "limits":{{"maxOpenFiles":64}},
                "seccomp":{{"deny":["ptrace","mount","bpf","kexec_load","init_module","finit_module","setns","unshare"]}},
                "env":{{"set":{{"OUT":"{rw}/out.txt","SECRET":"{secret}"}}}}}}"#,
            rw = dir.str("rw"),
            secret = dir.str("secret/key.txt"),
        ),
    );
    // Shell built-ins only, so no second program has to be on the allow-list.
    let script = r#"
        echo written > "$OUT" || exit 10
        if read line < "$SECRET"; then echo "leaked:$line"; else echo "secret:denied"; fi
        if read line < /proc/self/status; then echo "proc:readable"; else echo "proc:denied"; fi
        echo "nofile:$(ulimit -n)"
        exit 0
    "#;
    let r = run(&profile, &["/bin/sh", "-c", script], &[]);
    assert_eq!(r.code, 0, "stdout: {}\nstderr: {}", r.stdout, r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert!(lines.contains(&"secret:denied"), "{:?}", r.stdout);
    assert!(lines.contains(&"nofile:64"), "{:?}", r.stdout);
    assert!(!r.stdout.contains("leaked"), "{:?}", r.stdout);
    assert_eq!(
        std::fs::read_to_string(dir.path("rw/out.txt")).unwrap(),
        "written\n"
    );
    // /proc is not on the allow-list either: the profile decides what is readable.
    assert!(lines.contains(&"proc:denied"), "{:?}", r.stdout);
}

#[test]
fn no_new_privs_seccomp_and_rlimits_are_visible_to_the_workload() {
    let caps = detect();
    require!(caps.seccomp && caps.no_new_privs, "seccomp");
    let dir = Scratch::new("status");
    // No fs section: Landlock stays out of the way and /proc is readable.
    let profile = dir.write(
        "p.json",
        r#"{"workload":"w","require":["no_new_privs","seccomp","rlimits"],
            "limits":{"maxOpenFiles":48,"maxFileBytes":4096},
            "seccomp":{"deny":["ptrace","mount","unshare","setns"]}}"#,
    );
    let script = r#"
        echo "nofile:$(ulimit -n)"
        while read key value; do
            case "$key" in NoNewPrivs:|Seccomp:) echo "$key$value";; esac
        done < /proc/self/status
    "#;
    let r = run(&profile, &["/bin/sh", "-c", script], &[]);
    assert_eq!(r.code, 0, "stdout: {}\nstderr: {}", r.stdout, r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert!(lines.contains(&"nofile:48"), "{:?}", r.stdout);
    assert!(lines.contains(&"NoNewPrivs:1"), "{:?}", r.stdout);
    assert!(lines.contains(&"Seccomp:2"), "{:?}", r.stdout);
}

#[test]
fn a_workload_cannot_make_memory_executable() {
    let caps = detect();
    require!(caps.no_exec_memory, "PR_SET_MDWE");
    let python = "/usr/bin/python3";
    require!(std::path::Path::new(python).exists(), "python3");
    let dir = Scratch::new("mdwe");
    // The ban has to outlive two execve calls: the shell and the interpreter.
    let script = r#"
import ctypes, mmap
def attempt(name, f):
    try:
        f()
        print(name, "allowed")
    except PermissionError:
        print(name, "denied")
def later():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t] + [ctypes.c_int] * 3 + [ctypes.c_long]
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    at = libc.mmap(None, 4096, 3, 0x22, -1, 0)
    if libc.mprotect(at, 4096, 5) != 0:
        raise PermissionError(ctypes.get_errno())
attempt("at once", lambda: mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC))
attempt("later", later)
attempt("data", lambda: mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE))
"#;
    let script = dir.write("try.py", script);
    let command = format!("{python} {}; exit $?", script.to_str().unwrap());
    let with = dir.write(
        "with.json",
        r#"{"workload":"w","require":["no_new_privs","no_exec_memory"],"denyExecutableMemory":true}"#,
    );
    let r = run(&with, &["/bin/sh", "-c", &command], &[]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert_eq!(r.stdout, "at once denied\nlater denied\ndata allowed\n");

    // Control: a runtime with a JIT keeps its executable memory.
    let without = dir.write(
        "without.json",
        r#"{"workload":"w","require":["no_new_privs"]}"#,
    );
    let r = run(&without, &["/bin/sh", "-c", &command], &[]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert_eq!(r.stdout, "at once allowed\nlater allowed\ndata allowed\n");
}

#[test]
fn seccomp_denied_calls_fail_with_eperm() {
    let caps = detect();
    require!(caps.seccomp && caps.arch.is_some(), "seccomp");
    let dir = Scratch::new("seccomp");
    let file = dir.write("data.txt", "x");
    let sock = dir.str("s");
    let _listener = UnixListener::bind(&sock).unwrap();
    // No Landlock here, so every denial below comes from the filter and
    // carries EPERM (Landlock would say EACCES).
    let profile = dir.write(
        "p.json",
        r#"{"workload":"w","require":["no_new_privs","seccomp"],"seccomp":{"deny":["socket","execve","execveat"]}}"#,
    );
    let probes = dir.write(
        "probes.json",
        &probes_json(&[
            ("tcp", "connect_tcp", "127.0.0.1:1", "denied"),
            ("unix", "connect_unix", &sock, "denied"),
            ("exec", "exec", "/bin/sh", "denied"),
            ("read", "read", file.to_str().unwrap(), "allowed"),
            ("write", "write", file.to_str().unwrap(), "allowed"),
        ]),
    );
    let r = probe(&profile, &probes);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["active"], true);
    for id in ["tcp", "unix", "exec"] {
        assert_eq!(result(&doc, id)["errno"], "EPERM", "{id}: {doc}");
    }

    // Control: the same probes without the filter are let through.
    let open = dir.write(
        "open.json",
        r#"{"workload":"w","require":["no_new_privs"]}"#,
    );
    let probes = dir.write(
        "probes-open.json",
        &probes_json(&[
            ("tcp", "connect_tcp", "127.0.0.1:1", "allowed"),
            ("unix", "connect_unix", &sock, "allowed"),
            ("exec", "exec", "/bin/sh", "allowed"),
        ]),
    );
    let r = probe(&open, &probes);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert_eq!(result(&r.json(), "tcp")["errno"], "ECONNREFUSED");
}

#[test]
fn a_workload_cannot_start_when_the_filter_denies_execve() {
    // Not a supported configuration for `run`, but it must fail closed.
    let caps = detect();
    require!(caps.seccomp && caps.arch.is_some(), "seccomp");
    let dir = Scratch::new("noexec");
    let profile = dir.write(
        "p.json",
        r#"{"workload":"w","require":["seccomp"],"seccomp":{"deny":["execve","execveat"]}}"#,
    );
    let marker = dir.path("marker");
    let r = run(&profile, &["/usr/bin/touch", marker.to_str().unwrap()], &[]);
    assert_eq!(r.code, 126, "{}", r.stderr);
    assert!(!marker.exists());
}

#[test]
fn landlock_tcp_port_rules_are_enforced() {
    require!(landlock_abi() >= 4, "landlock ABI 4 (TCP rules)");
    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    let other_port = other.local_addr().unwrap().port();
    let dir = Scratch::new("net");
    let profile = dir.write(
        "p.json",
        &format!(r#"{{"workload":"w","require":["landlock","landlock_net"],"net":{{"connectTcpPorts":[{allowed_port}]}}}}"#),
    );
    let probes = dir.write(
        "probes.json",
        &probes_json(&[
            (
                "listed",
                "connect_tcp",
                &format!("127.0.0.1:{allowed_port}"),
                "allowed",
            ),
            (
                "unlisted-open",
                "connect_tcp",
                &format!("127.0.0.1:{other_port}"),
                "denied",
            ),
            ("unlisted-closed", "connect_tcp", "127.0.0.1:1", "denied"),
            // The file system is not restricted by this profile.
            ("fs-untouched", "read", "/", "allowed"),
        ]),
    );
    let r = probe(&profile, &probes);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["active"], true);
    assert_eq!(result(&doc, "listed").get("errno"), None);
    for id in ["unlisted-open", "unlisted-closed"] {
        assert_eq!(result(&doc, id)["errno"], "EACCES", "{id}: {doc}");
    }

    // An empty net section denies every TCP connect.
    let closed = dir.write(
        "closed.json",
        r#"{"workload":"w","require":["landlock"],"net":{}}"#,
    );
    let probes = dir.write(
        "probes-closed.json",
        &probes_json(&[(
            "any",
            "connect_tcp",
            &format!("127.0.0.1:{allowed_port}"),
            "denied",
        )]),
    );
    let r = probe(&closed, &probes);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
}

#[test]
fn a_net_only_profile_runs_the_workload_and_denies_unlisted_connects() {
    require!(landlock_abi() >= 4, "landlock ABI 4 (TCP rules)");
    // Find a free port, release it, and list only that one for bind.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dir = Scratch::new("bind");
    let profile = dir.write(
        "p.json",
        &format!(r#"{{"workload":"w","require":["landlock"],"net":{{"bindTcpPorts":[{port}]}}}}"#),
    );
    // Without an fs section the file system is not restricted, so any
    // program can be the workload; the launcher itself is one we know exists.
    let r = run(&profile, &[common::BIN, "--version"], &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.starts_with("stit-sandbox "));
    // Only bind ports are listed, so every connect is denied.
    let probes = dir.write(
        "probes.json",
        &probes_json(&[("connect", "connect_tcp", "127.0.0.1:1", "denied")]),
    );
    let r = probe(&profile, &probes);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    assert_eq!(result(&r.json(), "connect")["errno"], "EACCES");
}

/// Landlock filters TCP only. A network of its own also ends UDP, services on
/// the host's loopback and abstract Unix sockets; a socket with a path stays
/// the one way in and out.
#[test]
fn a_private_network_leads_nowhere() {
    require!(detect().private_network, "a network namespace");
    let python = "/usr/bin/python3";
    require!(std::path::Path::new(python).exists(), "python3");
    let dir = Scratch::new("private-net");
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_read_timeout(Some(std::time::Duration::from_millis(300)))
        .unwrap();
    let path = dir.str("door.sock");
    let _door = UnixListener::bind(&path).unwrap();
    let name = format!("stit-test-{}", std::process::id());
    let hidden =
        <std::os::unix::net::SocketAddr as std::os::linux::net::SocketAddrExt>::from_abstract_name(
            &name,
        )
        .unwrap();
    let _hidden = UnixListener::bind_addr(&hidden).unwrap();
    let script = dir.write(
        "try.py",
        &format!(
            r#"
import os, socket
def attempt(name, f):
    try: f(); print(name, "yes")
    except OSError: print(name, "no")
def tcp(a): return lambda: socket.create_connection(a, 2).close()
def unix(a): return lambda: socket.socket(socket.AF_UNIX).connect(a)
def udp(a): return lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"secret", a)
def own():
    s = socket.create_server(("127.0.0.1", 0)); socket.create_connection(s.getsockname(), 2).close()
print([n for _, n in socket.if_nameindex()])
attempt("host tcp", tcp(("127.0.0.1", {tcp})))
udp(("127.0.0.1", {udp}))()
attempt("outside udp", udp(("192.0.2.1", 53)))
attempt("abstract", unix("\0{name}"))
attempt("door", unix("{path}"))
attempt("own loopback", own)
status = dict(l.split(":\t", 1) for l in open("/proc/self/status").read().splitlines() if ":\t" in l)
print("account", os.getuid(), "capabilities", int(status["CapEff"], 16) if os.getuid() else 0)
"#,
            tcp = tcp.local_addr().unwrap().port(),
            udp = udp.local_addr().unwrap().port(),
        ),
    );
    let command = [python, script.to_str().unwrap()];
    let open = dir.write(
        "open.json",
        r#"{"workload":"w","require":["no_new_privs"]}"#,
    );
    let r = run(&open, &command, &[]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    for line in ["host tcp yes", "abstract yes", "door yes"] {
        assert!(r.stdout.contains(line), "control: {}", r.stdout);
    }
    let mut buf = [0u8; 16];
    assert_eq!(udp.recv(&mut buf).unwrap(), 6, "control: UDP arrives");

    let closed = dir.write(
        "closed.json",
        r#"{"workload":"w","require":["no_new_privs","private_network"]}"#,
    );
    let r = run(&closed, &command, &[]);
    assert_eq!(r.code, 0, "{}\n{}", r.stdout, r.stderr);
    let uid = detect().euid.unwrap();
    assert_eq!(
        r.stdout,
        format!("['lo']\nhost tcp no\noutside udp no\nabstract no\ndoor yes\nown loopback yes\naccount {uid} capabilities 0\n")
    );
    assert!(udp.recv(&mut buf).is_err(), "UDP left the network");
}

#[test]
fn pathname_unix_sockets_are_reported_truthfully() {
    // Landlock before ABI 9 does not mediate connect(2) to pathname sockets,
    // so a profile that only uses Landlock cannot deny it on kernel 6.8. The
    // probe must say what really happened instead of what the profile hoped.
    let abi = landlock_abi();
    require!((1..9).contains(&abi), "landlock ABI 1..=8");
    let dir = Scratch::new("unix");
    dir.mkdir("ro");
    let sock = dir.str("outside.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    let profile = dir.write(
        "p.json",
        &format!(
            r#"{{"workload":"w","require":["landlock"],"fs":{{"readOnly":["{ro}"]}}}}"#,
            ro = dir.str("ro")
        ),
    );
    let probes = dir.write(
        "probes.json",
        &probes_json(&[("sock", "connect_unix", &sock, "denied")]),
    );
    let r = probe(&profile, &probes);
    let doc = r.json();
    assert_eq!(r.code, 1, "abi {abi}: {doc}\n{}", r.stderr);
    assert_eq!(doc["active"], true);
    assert_eq!(doc["passed"], false);
    assert_eq!(result(&doc, "sock")["actual"], "allowed");
    assert_eq!(result(&doc, "sock")["ok"], false);
}
