//! Host identity: name, kernel release and distribution.

use std::path::Path;

use super::{at, clean, read_capped, read_line, Host};
use crate::sys;

const MAX_FIELD_CHARS: usize = 256;

pub(crate) fn collect(root: &Path, live: bool) -> Host {
    Host {
        hostname: hostname(root, live),
        kernel: kernel(root, live),
        os: os(root),
    }
}

pub(crate) fn hostname(root: &Path, live: bool) -> String {
    let from_proc = at(root, "/proc/sys/kernel/hostname")
        .and_then(|p| read_line(&p, MAX_FIELD_CHARS))
        .filter(|s| !s.is_empty());
    match from_proc {
        Some(name) => name,
        None if live => sys::hostname()
            .map(|s| clean(&s, MAX_FIELD_CHARS))
            .unwrap_or_default(),
        None => String::new(),
    }
}

fn kernel(root: &Path, live: bool) -> String {
    let from_proc = at(root, "/proc/sys/kernel/osrelease")
        .and_then(|p| read_line(&p, MAX_FIELD_CHARS))
        .filter(|s| !s.is_empty());
    match from_proc {
        Some(release) => release,
        None if live => sys::kernel_release()
            .map(|s| clean(&s, MAX_FIELD_CHARS))
            .unwrap_or_default(),
        None => String::new(),
    }
}

fn os(root: &Path) -> String {
    ["/etc/os-release", "/usr/lib/os-release"]
        .iter()
        .filter_map(|f| at(root, f))
        .filter_map(|p| read_capped(&p, 64 << 10))
        .map(|text| os_name(&text))
        .find(|name| !name.is_empty())
        .unwrap_or_default()
}

/// Value of one `KEY=value` assignment in os-release syntax (optionally
/// quoted, with backslash escapes inside double quotes).
fn os_release_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        let v = v.trim();
        let value = if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
            let inner = &v[1..v.len() - 1];
            let mut out = String::with_capacity(inner.len());
            let mut chars = inner.chars();
            while let Some(c) = chars.next() {
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                } else {
                    out.push(c);
                }
            }
            out
        } else if v.len() >= 2 && v.starts_with('\'') && v.ends_with('\'') {
            v[1..v.len() - 1].to_owned()
        } else {
            v.to_owned()
        };
        return Some(clean(value.trim(), MAX_FIELD_CHARS));
    }
    None
}

/// `NAME VERSION_ID`, falling back to `PRETTY_NAME`, then `NAME`.
pub(crate) fn os_name(text: &str) -> String {
    let get = |k| os_release_value(text, k).filter(|s| !s.is_empty());
    match (get("NAME"), get("VERSION_ID")) {
        (Some(name), Some(version)) => format!("{name} {version}"),
        (name, _) => get("PRETTY_NAME").or(name).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ubuntu_os_release() {
        let text = "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nID=ubuntu\n";
        assert_eq!(os_name(text), "Ubuntu 24.04");
    }

    #[test]
    fn falls_back_to_pretty_name_then_name() {
        assert_eq!(
            os_name("NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\n"),
            "Arch Linux"
        );
        assert_eq!(os_name("NAME=Gentoo\n"), "Gentoo");
        assert_eq!(os_name("# nothing here\nID=x\n"), "");
        assert_eq!(os_name(""), "");
    }

    #[test]
    fn handles_quoting_comments_and_garbage() {
        assert_eq!(
            os_name("# NAME=Commented\nNAME='Debian GNU/Linux'\nVERSION_ID=12\n"),
            "Debian GNU/Linux 12"
        );
        assert_eq!(
            os_name("NAME=\"A \\\"quoted\\\" name\"\nVERSION_ID=\"1\"\n"),
            "A \"quoted\" name 1"
        );
        assert_eq!(
            os_name("NAME=\"\nVERSION_ID=\"\"\n=\n\u{0}\u{1}\nno equals sign\n"),
            "\""
        );
        assert_eq!(
            os_name("NAME=\"Evil\u{1b}[31m\"\nVERSION_ID=1\n"),
            "Evil[31m 1"
        );
    }
}
