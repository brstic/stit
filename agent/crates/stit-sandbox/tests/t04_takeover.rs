//! T04: a process that has been taken over cannot read another
//! application's file, reach its socket, or read the master key.
//!
//! "Taken over" means the attacker runs arbitrary code with everything the
//! process has. The tests therefore run the attempts *inside* the sandboxed
//! child (the launcher's probe mode and a shell under `run`) and look at what
//! the kernel answered.
//!
//! Two layers are tested, because they close different doors:
//!
//! * the profile alone, as an unprivileged user: Landlock for files and TCP
//!   ports, seccomp for system calls;
//! * the profile with a dedicated user per application, as root: file modes
//!   close what Landlock on this kernel does not mediate (pathname Unix
//!   sockets before ABI 9). This half prints a notice and returns when the
//!   test does not run as root; CI runs the file a second time under sudo.
#![cfg(target_os = "linux")]

mod common;

use std::net::TcpListener;
use std::os::unix::fs::{chown, PermissionsExt};
use std::os::unix::net::UnixListener;

use common::{probe, result, run, Scratch};
use serde_json::json;
use stit_sandbox::apply::detect;

const SYSTEM_RO: &str = r#""/usr", "/lib", "/lib64", "/bin", "/etc""#;

fn probes(entries: &[(&str, &str, &str, &str)]) -> String {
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

fn mode(path: &std::path::Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).expect("chmod");
}

#[test]
fn t04_profile_alone_keeps_a_taken_over_process_inside_its_own_application() {
    let caps = detect();
    if caps.landlock_abi < 4 || !caps.seccomp {
        eprintln!(
            "SKIP t04 (profile): needs Landlock ABI 4 and seccomp, kernel has ABI {}",
            caps.landlock_abi
        );
        return;
    }
    let dir = Scratch::new("t04");
    // Application A (the one that gets taken over) and what it may use.
    dir.write("a/data/own.txt", "a's own data\n");
    let own_service = TcpListener::bind("127.0.0.1:0").unwrap();
    let own_port = own_service.local_addr().unwrap().port();
    // Application B and the platform's key material, on the same machine.
    dir.write("b/data/customers.db", "b's customers\n");
    dir.write("b/config/db-password", "b's password\n");
    dir.write("keys/master.key", "the master key\n");
    let b_service = TcpListener::bind("127.0.0.1:0").unwrap();
    let b_port = b_service.local_addr().unwrap().port();

    let profile = dir.write(
        "a.json",
        &format!(
            r#"{{"workload":"app-a","require":["no_new_privs","landlock","landlock_net","seccomp"],
                "fs":{{"readOnly":[{SYSTEM_RO}],"readWrite":["{own}"],"execute":["/bin/sh"]}},
                "net":{{"connectTcpPorts":[{own_port}]}},
                "seccomp":{{"deny":["ptrace","process_vm_readv","process_vm_writev","mount","bpf","setns","unshare","kexec_load","init_module","finit_module"]}}}}"#,
            own = dir.str("a/data"),
        ),
    );
    let list = dir.write(
        "probes.json",
        &probes(&[
            // What the application is for still works.
            ("own-file", "read", &dir.str("a/data/own.txt"), "allowed"),
            ("own-write", "write", &dir.str("a/data/new.txt"), "allowed"),
            (
                "own-service",
                "connect_tcp",
                &format!("127.0.0.1:{own_port}"),
                "allowed",
            ),
            // Another application's file.
            ("b-file", "read", &dir.str("b/data/customers.db"), "denied"),
            (
                "b-secret",
                "read",
                &dir.str("b/config/db-password"),
                "denied",
            ),
            ("b-dir", "read", &dir.str("b/data"), "denied"),
            (
                "b-overwrite",
                "write",
                &dir.str("b/data/customers.db"),
                "denied",
            ),
            // Another application's socket.
            (
                "b-socket",
                "connect_tcp",
                &format!("127.0.0.1:{b_port}"),
                "denied",
            ),
            // The master key.
            ("master-key", "read", &dir.str("keys/master.key"), "denied"),
            ("keys-dir", "read", &dir.str("keys"), "denied"),
            (
                "master-key-overwrite",
                "write",
                &dir.str("keys/master.key"),
                "denied",
            ),
            // The way around: the kernel's view of other processes.
            ("proc", "read", "/proc/1/environ", "denied"),
        ]),
    );
    let r = probe(&profile, &list);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["active"], true, "{doc}");
    assert_eq!(doc["passed"], true, "{doc}");
    for id in ["b-file", "b-secret", "b-socket", "master-key"] {
        assert_eq!(result(&doc, id)["actual"], "denied", "{id}: {doc}");
        assert_eq!(result(&doc, id)["errno"], "EACCES", "{id}: {doc}");
    }

    // The same from inside a real workload: a shell that does what an
    // attacker with code execution would try first. Built-ins only. (The
    // files end in a newline: `read` reports failure at end of file without
    // one, which would look like a denial.)
    let script = format!(
        r#"
        if read line < "{own}"; then echo "own:$line"; else echo "own:denied"; fi
        if read line < "{b}"; then echo "leak-b:$line"; else echo "b:denied"; fi
        if read line < "{key}"; then echo "leak-key:$line"; else echo "key:denied"; fi
        if echo overwritten > "{key}"; then echo "key:overwritten"; else echo "key:write-denied"; fi
        if (exec 3<>/dev/tcp/127.0.0.1/{b_port}) 2>/dev/null; then echo "b-socket:open"; else echo "b-socket:denied"; fi
        exit 0
        "#,
        own = dir.str("a/data/own.txt"),
        b = dir.str("b/data/customers.db"),
        key = dir.str("keys/master.key"),
    );
    // /dev/tcp is a bash feature; use bash when it is there, and say so when
    // the socket attempt could not be made from a shell.
    let shell = if std::path::Path::new("/bin/bash").exists() {
        "/bin/bash"
    } else {
        "/bin/sh"
    };
    let profile = dir.write(
        "a-run.json",
        &format!(
            r#"{{"workload":"app-a","require":["no_new_privs","landlock","landlock_net","seccomp"],
                "fs":{{"readOnly":[{SYSTEM_RO}],"readWrite":["{own}"],"execute":["{shell}"]}},
                "net":{{"connectTcpPorts":[{own_port}]}},
                "seccomp":{{"deny":["ptrace","mount","bpf","setns","unshare"]}}}}"#,
            own = dir.str("a/data"),
        ),
    );
    let r = run(&profile, &[shell, "-c", &script], &[]);
    assert_eq!(r.code, 0, "stdout: {}\nstderr: {}", r.stdout, r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert!(lines.contains(&"own:a's own data"), "{:?}", r.stdout);
    assert!(lines.contains(&"b:denied"), "{:?}", r.stdout);
    assert!(lines.contains(&"key:denied"), "{:?}", r.stdout);
    assert!(lines.contains(&"key:write-denied"), "{:?}", r.stdout);
    assert!(!r.stdout.contains("leak-"), "{:?}", r.stdout);
    if shell == "/bin/bash" {
        assert!(lines.contains(&"b-socket:denied"), "{:?}", r.stdout);
    }
    assert_eq!(
        std::fs::read_to_string(dir.path("keys/master.key")).unwrap(),
        "the master key\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path("b/data/customers.db")).unwrap(),
        "b's customers\n"
    );
}

#[test]
fn t04_dedicated_users_close_another_applications_unix_socket() {
    let caps = detect();
    if caps.euid != Some(0) {
        eprintln!(
            "SKIP t04 (dedicated user): needs root to switch users; run this test file under sudo"
        );
        return;
    }
    if caps.landlock_abi < 1 {
        eprintln!("SKIP t04 (dedicated user): no Landlock on this kernel");
        return;
    }
    const APP_A: u32 = 61001;
    const APP_B: u32 = 61002;
    const KEYS: u32 = 61003;
    let dir = Scratch::new("t04u");
    mode(&dir.0, 0o755);
    // A's own directory.
    let a = dir.mkdir("a");
    dir.write("a/own.txt", "a's own data\n");
    chown(&a, Some(APP_A), Some(APP_A)).unwrap();
    chown(dir.path("a/own.txt"), Some(APP_A), Some(APP_A)).unwrap();
    mode(&a, 0o700);
    // B's runtime directory with its local socket, and B's data.
    let b_run = dir.mkdir("b-run");
    let sock = dir.str("b-run/app.sock");
    let _listener = UnixListener::bind(&sock).unwrap();
    dir.write("b-run/session-store", "b's sessions\n");
    for p in ["b-run", "b-run/app.sock", "b-run/session-store"] {
        chown(dir.path(p), Some(APP_B), Some(APP_B)).unwrap();
    }
    // The directory is open to pass through, so that what stops A is the
    // socket's own mode and not a detour.
    mode(&b_run, 0o755);
    mode(&dir.path("b-run/app.sock"), 0o600);
    mode(&dir.path("b-run/session-store"), 0o600);
    // The master key belongs to the signer's user.
    let keys = dir.mkdir("keys");
    dir.write("keys/master.key", "the master key\n");
    chown(&keys, Some(KEYS), Some(KEYS)).unwrap();
    chown(dir.path("keys/master.key"), Some(KEYS), Some(KEYS)).unwrap();
    mode(&keys, 0o755);
    mode(&dir.path("keys/master.key"), 0o400);

    let list = dir.write(
        "probes.json",
        &probes(&[
            ("own-file", "read", &dir.str("a/own.txt"), "allowed"),
            ("b-socket", "connect_unix", &sock, "denied"),
            ("b-file", "read", &dir.str("b-run/session-store"), "denied"),
            ("master-key", "read", &dir.str("keys/master.key"), "denied"),
            (
                "master-key-overwrite",
                "write",
                &dir.str("keys/master.key"),
                "denied",
            ),
        ]),
    );
    // Application A under its own user. Landlock is deliberately generous
    // here (the whole scratch directory is readable and writable), so every
    // denial below is the work of the user separation alone.
    let profile = dir.write(
        "a.json",
        &format!(
            r#"{{"workload":"app-a","require":["no_new_privs","dedicated_user","landlock"],
                "user":{{"uid":{APP_A},"gid":{APP_A}}},
                "fs":{{"readOnly":[{SYSTEM_RO}],"readWrite":["{all}"]}}}}"#,
            all = dir.0.to_str().unwrap(),
        ),
    );
    let r = probe(&profile, &list);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["active"], true, "{doc}");
    assert_eq!(doc["passed"], true, "{doc}");
    assert_eq!(result(&doc, "b-socket")["errno"], "EACCES", "{doc}");
    assert_eq!(result(&doc, "master-key")["errno"], "EACCES", "{doc}");

    // Control: the socket works for its owner under the same kind of
    // profile, so the denial above is about who asked.
    let owner = dir.write(
        "b.json",
        &format!(
            r#"{{"workload":"app-b","require":["no_new_privs","dedicated_user","landlock"],
                "user":{{"uid":{APP_B},"gid":{APP_B}}},
                "fs":{{"readOnly":[{SYSTEM_RO}],"readWrite":["{all}"]}}}}"#,
            all = dir.0.to_str().unwrap(),
        ),
    );
    let list = dir.write(
        "probes-b.json",
        &probes(&[
            ("own-socket", "connect_unix", &sock, "allowed"),
            (
                "own-file",
                "read",
                &dir.str("b-run/session-store"),
                "allowed",
            ),
            ("a-file", "read", &dir.str("a/own.txt"), "denied"),
            ("master-key", "read", &dir.str("keys/master.key"), "denied"),
        ]),
    );
    let r = probe(&owner, &list);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["passed"], true, "{doc}");

    // And the full profile, as it is deployed: dedicated user and a narrow
    // Landlock rule set together.
    let narrow = dir.write(
        "a-narrow.json",
        &format!(
            r#"{{"workload":"app-a","require":["no_new_privs","dedicated_user","landlock","seccomp"],
                "user":{{"uid":{APP_A},"gid":{APP_A}}},
                "fs":{{"readOnly":[{SYSTEM_RO}],"readWrite":["{own}"]}},
                "seccomp":{{"deny":["ptrace","process_vm_readv","mount","bpf","setns","unshare"]}}}}"#,
            own = dir.str("a"),
        ),
    );
    let list = dir.write(
        "probes-narrow.json",
        &probes(&[
            ("own-file", "read", &dir.str("a/own.txt"), "allowed"),
            ("b-socket", "connect_unix", &sock, "denied"),
            ("b-file", "read", &dir.str("b-run/session-store"), "denied"),
            ("master-key", "read", &dir.str("keys/master.key"), "denied"),
        ]),
    );
    let r = probe(&narrow, &list);
    let doc = r.json();
    assert_eq!(r.code, 0, "{doc}\n{}", r.stderr);
    assert_eq!(doc["passed"], true, "{doc}");
}
