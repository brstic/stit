//! The watcher on a real kernel. Needs Linux and root; `STIT_REQUIRE_BPF=1`
//! makes a kernel that does not let it in a failure instead of a skip.
#![cfg(target_os = "linux")]

use std::io::Write;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::Duration;

use stit_agent::watch::{Monitor, Seen};

fn monitor(room: u32) -> Option<Monitor> {
    match Monitor::open(Path::new("/sys/fs/cgroup"), room) {
        Ok(m) => Some(m),
        Err(e) if std::env::var_os("STIT_REQUIRE_BPF").is_none() => {
            eprintln!("skipped: {e}");
            None
        }
        Err(e) => panic!("{e}"),
    }
}

fn count(s: &Seen, address: &str, port: u16, proto: Option<&str>) -> u32 {
    let hits: Vec<_> = s
        .connections
        .iter()
        .filter(|c| c.address == address && c.port == port && c.proto.as_deref() == proto)
        .collect();
    assert!(hits.len() < 2, "{hits:?}");
    hits.first().map_or(0, |c| c.count)
}

// One test: the counters are those of the whole host.
#[test]
fn what_is_over_before_anyone_looks_is_still_counted() {
    let Some(mut m) = monitor(1024) else { return };
    m.take();

    // 192.0.2.0/24 and 2001:db8::/32 are for documentation: nobody answers,
    // and an attempt counts.
    let brief = |a: &str| {
        let a: SocketAddr = a.parse().unwrap();
        let _ = TcpStream::connect_timeout(&a, Duration::from_millis(20));
    };
    for _ in 0..3 {
        brief("192.0.2.7:4431");
    }
    brief("[2001:db8::7]:4432");
    brief("[::ffff:192.0.2.8]:4433");
    let u = UdpSocket::bind("0.0.0.0:0").unwrap();
    for _ in 0..2 {
        let _ = u.send_to(b"x", "192.0.2.9:5353");
    }
    // As a resolver does to order addresses: nothing is sent.
    let quiet = UdpSocket::bind("0.0.0.0:0").unwrap();
    quiet.connect("192.0.2.10:443").unwrap();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    TcpStream::connect(l.local_addr().unwrap())
        .unwrap()
        .write_all(b"x")
        .unwrap();
    for _ in 0..2 {
        assert!(std::process::Command::new("/bin/true")
            .status()
            .unwrap()
            .success());
    }

    let s = m.take();
    assert_eq!(count(&s, "192.0.2.7", 4431, None), 3, "{s:?}");
    assert_eq!(count(&s, "2001:db8::7", 4432, None), 1, "{s:?}");
    assert_eq!(count(&s, "192.0.2.8", 4433, None), 1, "{s:?}");
    assert_eq!(count(&s, "192.0.2.9", 5353, Some("udp")), 2, "{s:?}");
    assert_eq!(
        count(&s, "192.0.2.10", 443, Some("udp-connect")),
        1,
        "{s:?}"
    );
    assert_eq!(count(&s, "192.0.2.10", 443, Some("udp")), 0, "{s:?}");
    assert!(s.connections.iter().all(|c| c.address != "127.0.0.1"));
    let me = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata("/proc/self").unwrap());
    let started = s.programs.iter().find(|p| p.name == "true" && p.uid == me);
    assert!(started.is_some_and(|p| p.count >= 2), "{s:?}");
    assert_eq!(s.lost, 0);

    // Taken is taken.
    assert_eq!(count(&m.take(), "192.0.2.7", 4431, None), 0);
    drop(m);

    // What does not fit is not silently missing.
    let Some(mut m) = monitor(4) else { return };
    m.take();
    for port in 1..=20 {
        let _ = u.send_to(b"x", ("192.0.2.9", port));
    }
    let s = m.take();
    assert!(s.connections.len() <= 4 && s.lost >= 16, "{s:?}");
    for port in 21..=22 {
        let _ = u.send_to(b"x", ("192.0.2.9", port));
    }
    let s = m.take();
    assert!(count(&s, "192.0.2.9", 21, Some("udp")) == 1, "{s:?}");
}
