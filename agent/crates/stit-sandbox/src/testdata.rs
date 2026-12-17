//! Test support: the examples from `docs/contracts.md` §7.1 and §7.2,
//! verbatim, and a lock for tests that must not overlap.

use std::sync::{Mutex, MutexGuard};

static FORK_LOCK: Mutex<()> = Mutex::new(());

/// Serialises tests that `fork` with tests that depend on a descriptor being
/// closed everywhere: the test harness is multi-threaded, so a child forked
/// by one test briefly holds copies of another test's sockets. (The binary
/// itself is single-threaded and has no such window.)
pub fn fork_lock() -> MutexGuard<'static, ()> {
    FORK_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub const CONTRACT_PROFILE: &str = r#"{"workload": "shop-web", "profile": "isolated",
 "require": ["no_new_privs", "landlock", "seccomp", "rlimits"],
 "user": {"uid": 2001, "gid": 2001},
 "fs": {"readOnly": ["/usr", "/lib", "/srv/shop/code"], "readWrite": ["/srv/shop/uploads"], "execute": ["/usr/bin/php"]},
 "net": {"connectTcpPorts": [8443], "bindTcpPorts": [9000]},
 "limits": {"memoryBytes": 536870912, "maxProcesses": 64, "maxOpenFiles": 1024, "maxFileBytes": 104857600},
 "seccomp": {"deny": ["ptrace", "mount", "bpf", "kexec_load", "init_module", "finit_module", "setns", "unshare"]},
 "env": {"allow": ["PATH", "LANG"], "set": {"APP_ENV": "production"}}}"#;

pub const CONTRACT_PROBES: &str = r#"[{"id": "fs.read-other-app", "kind": "read", "path": "/srv/other/secret", "expect": "denied"},
 {"id": "fs.write-code", "kind": "write", "path": "/srv/shop/code/x.php", "expect": "denied"},
 {"id": "sock.control", "kind": "connect_unix", "path": "/run/stit/control.sock", "expect": "denied"},
 {"id": "net.metadata", "kind": "connect_tcp", "address": "169.254.169.254:80", "expect": "denied"},
 {"id": "proc.exec", "kind": "exec", "path": "/bin/sh", "expect": "denied"},
 {"id": "fs.read-own", "kind": "read", "path": "/srv/shop/code/index.php", "expect": "allowed"}]"#;

/// A profile shaped like the control plane's generator output
/// (`internal/sandbox.ForWorkload`): every section present, empty lists,
/// zero for unset limits, the baseline deny list, `dedicated_user`.
pub const GENERATED_PROFILE: &str = r#"{"workload":"shop-web","profile":"isolated",
 "require":["no_new_privs","rlimits","landlock","seccomp","dedicated_user"],
 "user":{"uid":2001,"gid":2001},
 "fs":{"readOnly":["/usr","/lib","/srv/shop/code"],"readWrite":["/srv/shop/uploads"],"execute":["/usr/sbin/php-fpm8.3"]},
 "net":{"connectTcpPorts":[],"bindTcpPorts":[]},
 "limits":{"memoryBytes":0,"maxProcesses":0,"maxOpenFiles":1024,"maxFileBytes":0},
 "seccomp":{"deny":["acct","add_key","bpf","chroot","clock_settime","delete_module","finit_module","init_module","ioperm","iopl","kexec_file_load","kexec_load","keyctl","memfd_create","mount","open_by_handle_at","perf_event_open","pivot_root","process_vm_readv","process_vm_writev","ptrace","reboot","request_key","setns","settimeofday","swapoff","swapon","umount2","unshare","userfaultfd"]},
 "env":{"allow":["PATH"],"set":{}}}"#;
