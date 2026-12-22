//! The inventory parsers against the committed fixture tree. Nothing here
//! needs Linux: the fixture is a directory of text files.

mod common;

use std::fs;
use std::path::Path;

use serde_json::{json, Value};
use stit_agent::inventory::{self, Family, Inventory, Proto, Scope};

use common::{copy_tree, fixture_root, TempDir};

const NOW: i64 = 1_797_465_600;

/// Copies the fixture and adds what cannot be committed: `/proc/<pid>/fd`
/// links and the permission bits of the socket stand-ins.
#[cfg(unix)]
fn prepared_root(label: &str) -> TempDir {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = TempDir::new(label);
    copy_tree(&fixture_root(), tmp.path());
    let fds: [(u32, &[&str]); 6] = [
        (
            812,
            &[
                "/dev/null",
                "socket:[5630]",
                "socket:[5629]",
                "anon_inode:[eventpoll]",
            ],
        ),
        (
            1044,
            &["/dev/null", "socket:[7412]", "socket:[7414]", "pipe:[4410]"],
        ),
        (
            1310,
            &[
                "/var/lib/postgresql/16/main/postmaster.pid",
                "socket:[9120]",
            ],
        ),
        (
            1522,
            &[
                "socket:[10344]",
                "socket:[10346]",
                "socket:[10350]",
                "socket:[10352]",
            ],
        ),
        // A worker that inherited the master's listening sockets.
        (
            1523,
            &[
                "socket:[10344]",
                "socket:[10346]",
                "socket:[10350]",
                "socket:[10352]",
                "socket:[77777]",
            ],
        ),
        (2210, &["socket:[14002]"]),
    ];
    for (pid, targets) in fds {
        let dir = tmp.path().join(format!("proc/{pid}/fd"));
        fs::create_dir_all(&dir).unwrap();
        for (n, target) in targets.iter().enumerate() {
            symlink(target, dir.join(n.to_string())).unwrap();
        }
    }
    // A process whose descriptors cannot be listed (no fd directory), and
    // entries in /proc that are not processes.
    fs::create_dir_all(tmp.path().join("proc/1")).unwrap();
    fs::write(tmp.path().join("proc/1/comm"), "systemd\n").unwrap();
    fs::write(tmp.path().join("proc/uptime"), "1.0 1.0\n").unwrap();

    fs::set_permissions(
        tmp.path().join("run/php/app.sock"),
        fs::Permissions::from_mode(0o660),
    )
    .unwrap();
    fs::set_permissions(
        tmp.path().join("run/user/1000/my app.sock"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    tmp
}

fn listener(inv: &Inventory, proto: Proto, family: Family, port: u16) -> &inventory::Listener {
    let found: Vec<_> = inv
        .listeners
        .iter()
        .filter(|l| l.proto == proto && l.family == family && l.port == port)
        .collect();
    assert_eq!(found.len(), 1, "{proto:?} {family:?} {port}: {found:?}");
    found[0]
}

#[test]
fn host_and_capabilities_from_fixture() {
    let inv = inventory::collect(&fixture_root(), NOW);
    assert_eq!(inv.collected_at, NOW);
    assert_eq!(inv.host.hostname, "web-01");
    assert_eq!(inv.host.kernel, "6.8.0-45-generic");
    assert_eq!(inv.host.os, "Ubuntu 24.04");

    let caps = serde_json::to_value(&inv.capabilities).unwrap();
    assert_eq!(
        caps,
        json!({"cgroupV2": true, "seccomp": true, "landlockAbi": 0, "userNamespaces": false,
               "systemd": true, "bpfLsm": false, "nftables": true, "kvm": false})
    );
}

#[test]
fn interfaces_from_fixture() {
    let inv = inventory::collect(&fixture_root(), NOW);
    assert_eq!(
        serde_json::to_value(&inv.interfaces).unwrap(),
        json!([
            {"name": "docker0", "addresses": ["fe80::42:acff:fe11:1/64"]},
            {"name": "eth0", "addresses": ["2001:db8:4::12/64", "fe80::200:4ff:fe04:c/64"]},
            {"name": "lo", "addresses": ["::1/128"]}
        ])
    );
}

#[test]
fn listeners_without_readable_fd_tables_have_no_pid() {
    // The committed fixture has no /proc/<pid>/fd at all: the situation of an
    // agent that may not look into other users' processes.
    let inv = inventory::collect(&fixture_root(), NOW);
    assert_eq!(inv.listeners.len(), 16);
    assert!(inv
        .listeners
        .iter()
        .all(|l| l.pid.is_none() && l.process.is_none()));
    let pg = listener(&inv, Proto::Tcp, Family::Ipv4, 5432);
    assert_eq!(
        (pg.address.as_str(), pg.scope, pg.uid),
        ("10.0.4.12", Scope::Private, 70)
    );
    assert_eq!(
        serde_json::to_value(pg).unwrap(),
        json!({"proto": "tcp", "family": "ipv4", "address": "10.0.4.12", "port": 5432, "scope": "private", "uid": 70})
    );
}

#[cfg(unix)]
#[test]
fn listeners_with_owners() {
    let root = prepared_root("listeners");
    let inv = inventory::collect(root.path(), NOW);
    let got: Vec<Value> = inv
        .listeners
        .iter()
        .map(|l| serde_json::to_value(l).unwrap())
        .collect();
    let want = json!([
        {"proto": "tcp", "family": "ipv4", "address": "0.0.0.0", "port": 22, "scope": "any", "pid": 1044, "process": "sshd", "uid": 0},
        {"proto": "tcp", "family": "ipv6", "address": "::", "port": 22, "scope": "any", "pid": 1044, "process": "sshd", "uid": 0},
        {"proto": "tcp", "family": "ipv4", "address": "127.0.0.53", "port": 53, "scope": "loopback", "pid": 812, "process": "systemd-resolve", "uid": 991},
        {"proto": "tcp", "family": "ipv4", "address": "169.254.169.254", "port": 80, "scope": "link-local", "uid": 0},
        {"proto": "tcp", "family": "ipv4", "address": "203.0.113.10", "port": 443, "scope": "public", "pid": 1522, "process": "nginx", "uid": 0},
        {"proto": "tcp", "family": "ipv6", "address": "2001:db8:4::12", "port": 443, "scope": "public", "pid": 1522, "process": "nginx", "uid": 0},
        {"proto": "tcp", "family": "ipv4", "address": "10.0.4.12", "port": 5432, "scope": "private", "pid": 1310, "process": "postgres", "uid": 70},
        {"proto": "tcp", "family": "ipv4", "address": "127.0.0.1", "port": 8080, "scope": "loopback", "pid": 1522, "process": "nginx", "uid": 33},
        {"proto": "tcp", "family": "ipv6", "address": "::1", "port": 8080, "scope": "loopback", "pid": 1522, "process": "nginx", "uid": 33},
        {"proto": "tcp", "family": "ipv6", "address": "::ffff:10.0.4.12", "port": 8443, "scope": "private", "uid": 2001},
        {"proto": "tcp", "family": "ipv6", "address": "fe80::200:4ff:fe04:c", "port": 9100, "scope": "link-local", "pid": 2210, "process": "node_exporter", "uid": 114},
        {"proto": "udp", "family": "ipv4", "address": "127.0.0.53", "port": 53, "scope": "loopback", "pid": 812, "process": "systemd-resolve", "uid": 991},
        {"proto": "udp", "family": "ipv4", "address": "10.0.4.12", "port": 68, "scope": "private", "uid": 998},
        {"proto": "udp", "family": "ipv4", "address": "127.0.0.1", "port": 323, "scope": "loopback", "uid": 0},
        {"proto": "udp", "family": "ipv6", "address": "::1", "port": 323, "scope": "loopback", "uid": 0},
        {"proto": "udp", "family": "ipv6", "address": "fe80::200:4ff:fe04:c", "port": 546, "scope": "link-local", "uid": 998}
    ]);
    assert_eq!(Value::Array(got), want);
}

#[cfg(unix)]
#[test]
fn established_connections_are_not_listeners() {
    let root = prepared_root("established");
    let inv = inventory::collect(root.path(), NOW);
    // 10.0.4.12:40000 → postgres client, :22 established ssh, connected UDP.
    assert!(!inv
        .listeners
        .iter()
        .any(|l| l.port == 40000 || l.port == 50000));
    assert_eq!(
        inv.listeners
            .iter()
            .filter(|l| l.proto == Proto::Tcp && l.port == 22)
            .count(),
        2
    );
}

#[cfg(unix)]
#[test]
fn unix_sockets_with_mode_and_owner() {
    use std::os::unix::fs::MetadataExt;

    let root = prepared_root("unix");
    let inv = inventory::collect(root.path(), NOW);
    let md = fs::metadata(root.path().join("run/php/app.sock")).unwrap();
    let (uid, gid) = (md.uid(), md.gid());
    assert_eq!(
        serde_json::to_value(&inv.unix_sockets).unwrap(),
        json!([
            // Refused to stat: the path leaves the root through `..`.
            {"path": "/run/../etc/escape.sock"},
            {"path": "/run/php/app.sock", "mode": "0660", "uid": uid, "gid": gid},
            // Listed by the kernel but not present in this tree.
            {"path": "/run/systemd/notify"},
            {"path": "/run/systemd/private"},
            {"path": "/run/user/1000/my app.sock", "mode": "0600", "uid": uid, "gid": gid}
        ])
    );
}

#[cfg(unix)]
#[test]
fn capability_probes_follow_the_files() {
    let root = prepared_root("caps");
    let p = |rel: &str| root.path().join(rel);

    let caps = inventory::collect(root.path(), NOW).capabilities;
    assert!(!caps.user_namespaces && !caps.bpf_lsm && !caps.kvm && caps.nftables && caps.systemd);

    // AppArmor restriction lifted → unprivileged user namespaces usable.
    fs::write(
        p("proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        "0\n",
    )
    .unwrap();
    assert!(
        inventory::collect(root.path(), NOW)
            .capabilities
            .user_namespaces
    );
    // Debian switch off.
    fs::write(p("proc/sys/kernel/unprivileged_userns_clone"), "0\n").unwrap();
    assert!(
        !inventory::collect(root.path(), NOW)
            .capabilities
            .user_namespaces
    );
    fs::write(p("proc/sys/kernel/unprivileged_userns_clone"), "1\n").unwrap();
    // An unreadable value is "no", an absent optional sysctl is fine.
    fs::write(
        p("proc/sys/kernel/apparmor_restrict_unprivileged_userns"),
        "maybe\n",
    )
    .unwrap();
    assert!(
        !inventory::collect(root.path(), NOW)
            .capabilities
            .user_namespaces
    );
    fs::remove_file(p("proc/sys/kernel/apparmor_restrict_unprivileged_userns")).unwrap();
    fs::remove_file(p("proc/sys/kernel/unprivileged_userns_clone")).unwrap();
    assert!(
        inventory::collect(root.path(), NOW)
            .capabilities
            .user_namespaces
    );
    fs::write(p("proc/sys/user/max_user_namespaces"), "0\n").unwrap();
    assert!(
        !inventory::collect(root.path(), NOW)
            .capabilities
            .user_namespaces
    );

    fs::write(
        p("sys/kernel/security/lsm"),
        "lockdown,capability,landlock,yama,apparmor,bpf",
    )
    .unwrap();
    fs::create_dir_all(p("dev")).unwrap();
    fs::write(p("dev/kvm"), "").unwrap();
    let caps = inventory::collect(root.path(), NOW).capabilities;
    assert!(caps.bpf_lsm && caps.kvm);

    // nftables: module list, then the binary, then nothing.
    fs::remove_file(p("proc/modules")).unwrap();
    assert!(inventory::collect(root.path(), NOW).capabilities.nftables);
    fs::remove_file(p("usr/sbin/nft")).unwrap();
    assert!(!inventory::collect(root.path(), NOW).capabilities.nftables);

    fs::remove_dir_all(p("run/systemd")).unwrap();
    fs::remove_file(p("sys/fs/cgroup/cgroup.controllers")).unwrap();
    fs::write(p("proc/sys/kernel/seccomp/actions_avail"), "\n").unwrap();
    let caps = inventory::collect(root.path(), NOW).capabilities;
    assert!(!caps.systemd && !caps.cgroup_v2 && !caps.seccomp);
}

#[cfg(unix)]
#[test]
fn hostile_tables_are_survived() {
    let root = prepared_root("hostile");
    let p = |rel: &str| root.path().join(rel);
    let mut garbage: Vec<u8> = b"  sl  local_address rem_address   st\n".to_vec();
    garbage.extend_from_slice(&[0xff, 0xfe, 0x00, b'\n']);
    garbage.extend_from_slice(b"   0: 0100007F:0CEA 00000000:0000 0A\n");
    garbage.extend_from_slice(b"   1: ZZZZZZZZ:0CEA 00000000:0000 0A 0:0 0:0 0 0 0 1\n");
    garbage.extend_from_slice(
        b"   2: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 424242 1 0 100 0 0 10 0\n",
    );
    garbage.extend_from_slice(
        b"   3: 0100007F:0CEB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 4242",
    );
    fs::write(p("proc/net/tcp"), &garbage).unwrap();
    fs::write(p("proc/net/tcp6"), [0u8; 512]).unwrap();
    fs::write(p("proc/net/udp"), "\n\n\n").unwrap();
    fs::remove_file(p("proc/net/udp6")).unwrap();
    fs::write(p("proc/net/unix"), "Num RefCount\n\u{0}\n: : : : : : :\n").unwrap();
    fs::write(p("proc/net/if_inet6"), "zz\nfe80 1 2 3 4 eth0\n").unwrap();
    fs::write(p("etc/os-release"), [0xffu8, 0x00, b'=', b'\n']).unwrap();
    fs::write(
        p("proc/sys/kernel/hostname"),
        "evil\u{1b}[2Jhost\nsecond line\n",
    )
    .unwrap();

    let inv = inventory::collect(root.path(), NOW);
    let ports: Vec<u16> = inv.listeners.iter().map(|l| l.port).collect();
    assert_eq!(ports, [3306, 3307]);
    assert!(inv.unix_sockets.is_empty());
    assert_eq!(inv.host.hostname, "evil[2Jhost");
    assert_eq!(inv.host.os, "");
    assert!(inv.interfaces.iter().all(|i| i.addresses.is_empty()));
    // And the result still serialises.
    serde_json::to_string(&inv).unwrap();
}

#[test]
fn empty_root_yields_an_empty_inventory() {
    let tmp = TempDir::new("empty");
    let inv = inventory::collect(tmp.path(), NOW);
    assert_eq!(
        serde_json::to_value(&inv).unwrap(),
        json!({
            "collectedAt": NOW,
            "host": {"hostname": "", "kernel": "", "os": ""},
            "capabilities": {"cgroupV2": false, "seccomp": false, "landlockAbi": 0, "userNamespaces": false,
                             "systemd": false, "bpfLsm": false, "nftables": false, "kvm": false},
            "listeners": [], "unixSockets": [], "interfaces": [], "connections": []
        })
    );
}

#[test]
fn collection_is_deterministic() {
    let a = inventory::collect(&fixture_root(), NOW);
    let b = inventory::collect(&fixture_root(), NOW);
    assert_eq!(a, b);
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
}

/// The live host: whatever it is, collection must not fail and must be
/// internally consistent. (On Linux this exercises the real /proc.)
#[test]
fn live_host_inventory_is_well_formed() {
    let inv = inventory::collect(Path::new("/"), NOW);
    let v = serde_json::to_value(&inv).unwrap();
    for key in [
        "collectedAt",
        "host",
        "capabilities",
        "listeners",
        "unixSockets",
        "interfaces",
        "connections",
    ] {
        assert!(v.get(key).is_some(), "missing {key}");
    }
    for l in &inv.listeners {
        assert_eq!(l.scope, inventory::classify(l.address.parse().unwrap()));
    }
    for i in &inv.interfaces {
        for a in &i.addresses {
            let (ip, prefix) = a.split_once('/').expect("cidr");
            ip.parse::<std::net::IpAddr>().expect("address");
            assert!(prefix.parse::<u8>().expect("prefix") <= 128);
        }
    }
    #[cfg(unix)]
    assert!(!inv.host.hostname.is_empty());
    #[cfg(target_os = "linux")]
    {
        assert!(!inv.host.kernel.is_empty());
        assert!(inv.interfaces.iter().any(|i| i.name == "lo"));
    }
}
