//! Symbolic errno names and the probe verdict rules (contracts §7.2).
//!
//! Classification works on names, not numbers, so the rules are identical and
//! testable on every OS; only the number → name table is platform specific.

use serde::{Deserialize, Serialize};

use crate::profile::Expect;

/// The probe kinds this build can attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Read,
    Write,
    ConnectUnix,
    ConnectTcp,
    Exec,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "read" => Kind::Read,
            "write" => Kind::Write,
            "connect_unix" => Kind::ConnectUnix,
            "connect_tcp" => Kind::ConnectTcp,
            "exec" => Kind::Exec,
            _ => return None,
        })
    }
}

/// What happened when the action was attempted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The system call sequence succeeded.
    Success,
    /// No answer within the probe timeout (connect only).
    Timeout,
    /// Failed with this errno name.
    Errno(String),
    /// The probe itself could not be attempted (bad target, unknown kind,
    /// could not fork, ...). Carries an errno-style name for the report.
    Unattempted(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Actual {
    Allowed,
    Denied,
    Error,
}

impl Actual {
    pub fn matches(self, expect: Expect) -> bool {
        matches!(
            (self, expect),
            (Actual::Allowed, Expect::Allowed) | (Actual::Denied, Expect::Denied)
        )
    }
}

/// The verdict for one attempt, plus the errno name to report (if any).
///
/// * `EACCES` / `EPERM` are a denial (and `EROFS` for writes: the kernel
///   refused the write, whichever layer said so).
/// * Success is "allowed". For connects, so is every failure that can only
///   happen after the kernel let the attempt through: refused, timed out,
///   unreachable, reset.
/// * Everything else is an error: the probe says nothing about the policy.
pub fn classify(kind: Kind, outcome: &Outcome) -> (Actual, Option<String>) {
    match outcome {
        Outcome::Success => (Actual::Allowed, None),
        Outcome::Timeout => {
            let actual = if kind == Kind::ConnectTcp {
                Actual::Allowed
            } else {
                Actual::Error
            };
            (actual, Some("ETIMEDOUT".to_string()))
        }
        Outcome::Unattempted(name) => (Actual::Error, Some(name.clone())),
        Outcome::Errno(name) => {
            let actual = match (kind, name.as_str()) {
                (_, "EACCES" | "EPERM") => Actual::Denied,
                (Kind::Write, "EROFS") => Actual::Denied,
                (
                    Kind::ConnectTcp,
                    "ECONNREFUSED" | "ETIMEDOUT" | "ENETUNREACH" | "EHOSTUNREACH" | "ECONNRESET"
                    | "ENETDOWN" | "EHOSTDOWN" | "ECONNABORTED",
                ) => Actual::Allowed,
                (Kind::ConnectUnix, "ECONNREFUSED" | "EAGAIN") => Actual::Allowed,
                _ => Actual::Error,
            };
            (actual, Some(name.clone()))
        }
    }
}

/// Symbolic name for a raw OS error number on this platform.
pub fn name(code: i32) -> String {
    lookup(code)
        .map(str::to_string)
        .unwrap_or_else(|| format!("E{code}"))
}

#[cfg(unix)]
fn lookup(code: i32) -> Option<&'static str> {
    // EAGAIN/EWOULDBLOCK and ENOTSUP/EOPNOTSUPP may share a number; first match wins.
    const TABLE: &[(i32, &str)] = &[
        (libc::EPERM, "EPERM"),
        (libc::ENOENT, "ENOENT"),
        (libc::EINTR, "EINTR"),
        (libc::EIO, "EIO"),
        (libc::ENXIO, "ENXIO"),
        (libc::E2BIG, "E2BIG"),
        (libc::ENOEXEC, "ENOEXEC"),
        (libc::EBADF, "EBADF"),
        (libc::ECHILD, "ECHILD"),
        (libc::EAGAIN, "EAGAIN"),
        (libc::ENOMEM, "ENOMEM"),
        (libc::EACCES, "EACCES"),
        (libc::EFAULT, "EFAULT"),
        (libc::EBUSY, "EBUSY"),
        (libc::EEXIST, "EEXIST"),
        (libc::EXDEV, "EXDEV"),
        (libc::ENODEV, "ENODEV"),
        (libc::ENOTDIR, "ENOTDIR"),
        (libc::EISDIR, "EISDIR"),
        (libc::EINVAL, "EINVAL"),
        (libc::ENFILE, "ENFILE"),
        (libc::EMFILE, "EMFILE"),
        (libc::ETXTBSY, "ETXTBSY"),
        (libc::EFBIG, "EFBIG"),
        (libc::ENOSPC, "ENOSPC"),
        (libc::EROFS, "EROFS"),
        (libc::EPIPE, "EPIPE"),
        (libc::ENAMETOOLONG, "ENAMETOOLONG"),
        (libc::ENOSYS, "ENOSYS"),
        (libc::ELOOP, "ELOOP"),
        (libc::ENOTSOCK, "ENOTSOCK"),
        (libc::EPROTOTYPE, "EPROTOTYPE"),
        (libc::EOPNOTSUPP, "EOPNOTSUPP"),
        (libc::EAFNOSUPPORT, "EAFNOSUPPORT"),
        (libc::EADDRINUSE, "EADDRINUSE"),
        (libc::EADDRNOTAVAIL, "EADDRNOTAVAIL"),
        (libc::ENETDOWN, "ENETDOWN"),
        (libc::ENETUNREACH, "ENETUNREACH"),
        (libc::ECONNABORTED, "ECONNABORTED"),
        (libc::ECONNRESET, "ECONNRESET"),
        (libc::ENOBUFS, "ENOBUFS"),
        (libc::EISCONN, "EISCONN"),
        (libc::ENOTCONN, "ENOTCONN"),
        (libc::ETIMEDOUT, "ETIMEDOUT"),
        (libc::ECONNREFUSED, "ECONNREFUSED"),
        (libc::EHOSTDOWN, "EHOSTDOWN"),
        (libc::EHOSTUNREACH, "EHOSTUNREACH"),
        (libc::EALREADY, "EALREADY"),
        (libc::EINPROGRESS, "EINPROGRESS"),
        (libc::EDQUOT, "EDQUOT"),
    ];
    TABLE.iter().find(|(n, _)| *n == code).map(|(_, s)| *s)
}

#[cfg(not(unix))]
fn lookup(_code: i32) -> Option<&'static str> {
    None
}

/// Converts an I/O error into an outcome.
pub fn outcome_of(err: &std::io::Error) -> Outcome {
    match err.raw_os_error() {
        Some(code) => Outcome::Errno(name(code)),
        None if err.kind() == std::io::ErrorKind::TimedOut => Outcome::Timeout,
        None => Outcome::Unattempted("EIO".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(name: &str) -> Outcome {
        Outcome::Errno(name.to_string())
    }

    const ALL: [Kind; 5] = [
        Kind::Read,
        Kind::Write,
        Kind::ConnectUnix,
        Kind::ConnectTcp,
        Kind::Exec,
    ];

    #[test]
    fn permission_errors_are_denials_for_every_kind() {
        for kind in ALL {
            assert_eq!(
                classify(kind, &e("EACCES")),
                (Actual::Denied, Some("EACCES".into()))
            );
            assert_eq!(
                classify(kind, &e("EPERM")),
                (Actual::Denied, Some("EPERM".into()))
            );
        }
    }

    #[test]
    fn success_is_allowed_without_errno() {
        for kind in ALL {
            assert_eq!(classify(kind, &Outcome::Success), (Actual::Allowed, None));
        }
    }

    #[test]
    fn connect_failures_after_the_policy_check_are_allowed() {
        for name in [
            "ECONNREFUSED",
            "ETIMEDOUT",
            "ENETUNREACH",
            "EHOSTUNREACH",
            "ECONNRESET",
            "ENETDOWN",
            "EHOSTDOWN",
            "ECONNABORTED",
        ] {
            assert_eq!(
                classify(Kind::ConnectTcp, &e(name)),
                (Actual::Allowed, Some(name.into())),
                "{name}"
            );
        }
        assert_eq!(
            classify(Kind::ConnectTcp, &Outcome::Timeout),
            (Actual::Allowed, Some("ETIMEDOUT".into()))
        );
        assert_eq!(
            classify(Kind::ConnectUnix, &e("ECONNREFUSED")).0,
            Actual::Allowed
        );
        assert_eq!(classify(Kind::ConnectUnix, &e("EAGAIN")).0, Actual::Allowed);
        // ...but not for kinds where they make no sense.
        assert_eq!(classify(Kind::Read, &e("ECONNREFUSED")).0, Actual::Error);
        assert_eq!(
            classify(Kind::ConnectUnix, &e("ENETUNREACH")).0,
            Actual::Error
        );
        assert_eq!(classify(Kind::Exec, &Outcome::Timeout).0, Actual::Error);
    }

    #[test]
    fn read_only_file_system_denies_writes_only() {
        assert_eq!(classify(Kind::Write, &e("EROFS")).0, Actual::Denied);
        assert_eq!(classify(Kind::Read, &e("EROFS")).0, Actual::Error);
        assert_eq!(classify(Kind::Exec, &e("EROFS")).0, Actual::Error);
    }

    #[test]
    fn everything_else_is_an_error_not_a_verdict() {
        for kind in ALL {
            for name in [
                "ENOENT",
                "ENOTDIR",
                "EISDIR",
                "EINVAL",
                "ENOEXEC",
                "EMFILE",
                "ENOMEM",
                "ELOOP",
                "EAFNOSUPPORT",
                "E999",
            ] {
                assert_eq!(
                    classify(kind, &e(name)),
                    (Actual::Error, Some(name.into())),
                    "{kind:?} {name}"
                );
            }
            assert_eq!(
                classify(kind, &Outcome::Unattempted("EINVAL".into())),
                (Actual::Error, Some("EINVAL".into()))
            );
        }
    }

    #[test]
    fn verdict_matching() {
        assert!(Actual::Allowed.matches(Expect::Allowed));
        assert!(Actual::Denied.matches(Expect::Denied));
        assert!(!Actual::Allowed.matches(Expect::Denied));
        assert!(!Actual::Denied.matches(Expect::Allowed));
        // An error never satisfies an expectation, including "denied".
        assert!(!Actual::Error.matches(Expect::Denied));
        assert!(!Actual::Error.matches(Expect::Allowed));
    }

    #[test]
    fn kinds_parse_exactly() {
        assert_eq!(Kind::parse("read"), Some(Kind::Read));
        assert_eq!(Kind::parse("write"), Some(Kind::Write));
        assert_eq!(Kind::parse("connect_unix"), Some(Kind::ConnectUnix));
        assert_eq!(Kind::parse("connect_tcp"), Some(Kind::ConnectTcp));
        assert_eq!(Kind::parse("exec"), Some(Kind::Exec));
        for bad in ["", "Read", "connect", "connect_udp", "exec "] {
            assert_eq!(Kind::parse(bad), None, "{bad:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn names_follow_the_platform_numbers() {
        assert_eq!(name(libc::EACCES), "EACCES");
        assert_eq!(name(libc::EPERM), "EPERM");
        assert_eq!(name(libc::ENOENT), "ENOENT");
        assert_eq!(name(libc::ECONNREFUSED), "ECONNREFUSED");
        assert_eq!(name(libc::EROFS), "EROFS");
        assert_eq!(name(libc::ETIMEDOUT), "ETIMEDOUT");
        assert_eq!(name(9999), "E9999");
        let err = std::io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(outcome_of(&err), Outcome::Errno("EACCES".into()));
        let err = std::io::Error::new(std::io::ErrorKind::TimedOut, "connection timed out");
        assert_eq!(outcome_of(&err), Outcome::Timeout);
    }
}
