//! UNIX domain sockets bound to a path, from `/proc/net/unix`.

use std::collections::BTreeSet;
use std::path::Path;

use super::{at, clean, read_capped, UnixSocket};

const MAX_TABLE_BYTES: u64 = 32 << 20;
const MAX_SOCKETS: usize = 4096;
const MAX_PATH_BYTES: usize = 4096;

/// Extracts the bound path of one `/proc/net/unix` line.
///
/// Format: `Num: RefCount Protocol Flags Type St Inode[ Path]`. The path is
/// everything after the single space following the inode and may itself
/// contain spaces. Abstract sockets (`@name`) and unbound sockets yield `None`.
pub(crate) fn parse_unix_line(line: &str) -> Option<&str> {
    let mut rest = line;
    for i in 0..7 {
        rest = rest.trim_start_matches(' ');
        let end = rest.find(' ').unwrap_or(rest.len());
        let token = &rest[..end];
        if token.is_empty() {
            return None;
        }
        match i {
            0 => {
                let num = token.strip_suffix(':')?;
                if num.is_empty() || !num.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
            }
            6 => {
                if !token.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
            }
            _ => {
                if !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
            }
        }
        rest = &rest[end..];
    }
    let path = rest.strip_prefix(' ')?;
    if !path.starts_with('/') || path.len() > MAX_PATH_BYTES || path.chars().any(char::is_control) {
        return None;
    }
    Some(path)
}

/// Distinct bound paths of a table, in order of first appearance.
pub(crate) fn bound_paths(table: &str) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    table
        .lines()
        .filter_map(parse_unix_line)
        .filter(|p| seen.insert(*p))
        .take(MAX_SOCKETS)
        .collect()
}

pub(crate) fn collect(root: &Path) -> Vec<UnixSocket> {
    let Some(text) = at(root, "/proc/net/unix").and_then(|p| read_capped(&p, MAX_TABLE_BYTES))
    else {
        return Vec::new();
    };
    let mut out: Vec<UnixSocket> = bound_paths(&text)
        .into_iter()
        .map(|path| {
            let (mode, uid, gid) = match at(root, path).and_then(|p| stat(&p)) {
                Some((mode, uid, gid)) => (Some(mode), Some(uid), Some(gid)),
                None => (None, None, None),
            };
            UnixSocket {
                path: clean(path, MAX_PATH_BYTES),
                mode,
                uid,
                gid,
            }
        })
        .collect();
    out.sort();
    out
}

/// Permission bits (four octal digits), owner and group of the socket file.
/// The final path component is not followed if it is a symbolic link.
#[cfg(unix)]
fn stat(path: &Path) -> Option<(String, u32, u32)> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(path).ok()?;
    Some((format!("{:04o}", md.mode() & 0o7777), md.uid(), md.gid()))
}

#[cfg(not(unix))]
fn stat(_path: &Path) -> Option<(String, u32, u32)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_bound_paths() {
        assert_eq!(
            parse_unix_line(
                "0000000000000000: 00000002 00000000 00010000 0001 01 20893 /run/systemd/private"
            ),
            Some("/run/systemd/private")
        );
        assert_eq!(
            parse_unix_line("ffff8f1dc0f3a400: 00000002 00000000 00010000 0001 01  9087 /run/user/1000/my app.sock"),
            Some("/run/user/1000/my app.sock")
        );
    }

    #[test]
    fn skips_header_abstract_unbound_and_garbage() {
        for bad in [
            "Num       RefCount Protocol Flags    Type St Inode Path",
            "0000000000000000: 00000002 00000000 00010000 0001 01 20110 @/tmp/.X11-unix/X0",
            "0000000000000000: 00000003 00000000 00000000 0001 03 22001",
            "0000000000000000: 00000003 00000000 00000000 0001 03 22001 ",
            "0000000000000000: 00000002 00000000 00010000 0001 01 20893 relative/path.sock",
            "0000000000000000: 00000002 00000000 00010000 0001 01 x20893 /run/a.sock",
            "0000000000000000: 00000002 0000zz00 00010000 0001 01 20893 /run/a.sock",
            "0000000000000000 00000002 00000000 00010000 0001 01 20893 /run/a.sock",
            "0000000000000000: 00000002 00000000 00010000 0001 01 20893 /run/a\u{7}.sock",
            "",
            ":",
            "é: é é é é é 1 /x",
        ] {
            assert_eq!(parse_unix_line(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn deduplicates_paths() {
        let table = "Num       RefCount Protocol Flags    Type St Inode Path\n\
            0000000000000000: 00000002 00000000 00010000 0001 01 31337 /run/php/app.sock\n\
            0000000000000000: 00000003 00000000 00000000 0001 03 31400 /run/php/app.sock\n\
            0000000000000000: 00000002 00000000 00000000 0002 01 19001 /run/systemd/notify\n";
        assert_eq!(
            bound_paths(table),
            ["/run/php/app.sock", "/run/systemd/notify"]
        );
    }
}
