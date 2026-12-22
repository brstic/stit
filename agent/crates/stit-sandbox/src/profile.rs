//! The sandbox profile (contracts §7.1) and the probe list (§7.2).
//!
//! Both documents come from a signed bundle but are still decoded strictly:
//! an unknown member means the control plane asked for something this build
//! does not understand, and silently ignoring it would run a weaker sandbox
//! than the one that was authorised.

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::microvm::REQ_MICROVM;
use crate::strict;

/// Requirement tokens understood in `require`.
/// Canonical token for the identity switch (the one the control plane emits).
pub const REQ_USER: &str = "dedicated_user";
/// Accepted spelling of the same requirement.
pub const REQ_USER_ALIAS: &str = "user";
pub const REQ_RLIMITS: &str = "rlimits";
pub const REQ_NO_NEW_PRIVS: &str = "no_new_privs";
pub const REQ_LANDLOCK: &str = "landlock";
pub const REQ_LANDLOCK_NET: &str = "landlock_net";
/// The limits of [`crate::ceilings`].
pub const REQ_CPU: &str = "cpu_limit";
pub const REQ_DISK: &str = "disk_limit";
pub const REQ_LOG: &str = "log_limit";
pub const REQ_SECCOMP: &str = "seccomp";
pub const REQ_NO_EXEC_MEMORY: &str = "no_exec_memory";
/// A network of the workload's own that leads nowhere: loopback only.
pub const REQ_PRIVATE_NETWORK: &str = "private_network";

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Profile {
    #[serde(default, deserialize_with = "null_default")]
    pub workload: String,
    #[serde(default, deserialize_with = "null_default")]
    pub profile: String,
    /// Mechanisms without which the workload must not start.
    #[serde(default, deserialize_with = "null_default")]
    pub require: Vec<String>,
    #[serde(
        default,
        deserialize_with = "strict::nested_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub user: Option<User>,
    #[serde(
        default,
        deserialize_with = "strict::nested_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub fs: Option<Fs>,
    #[serde(
        default,
        deserialize_with = "strict::nested_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub net: Option<Net>,
    #[serde(
        default,
        deserialize_with = "strict::nested_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub limits: Option<Limits>,
    #[serde(
        default,
        deserialize_with = "strict::nested_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub seccomp: Option<Seccomp>,
    /// No memory that is writable and executable, and none that becomes
    /// executable later. Off for runtimes that compile code as they run.
    #[serde(
        default,
        deserialize_with = "null_default",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub deny_executable_memory: bool,
    #[serde(
        default,
        deserialize_with = "strict::nested_object",
        skip_serializing_if = "Option::is_none"
    )]
    pub env: Option<Env>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

/// File system allow-list. When the section is present every file system
/// access Landlock can mediate is denied unless a path below grants it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Fs {
    #[serde(default, deserialize_with = "null_default")]
    pub read_only: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub read_write: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    pub execute: Vec<String>,
}

/// TCP port allow-lists. When the section is present, connect and bind are
/// denied for every port that is not listed (a missing list is an empty list).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Net {
    #[serde(default, deserialize_with = "null_default")]
    pub connect_tcp_ports: Vec<u16>,
    #[serde(default, deserialize_with = "null_default")]
    pub bind_tcp_ports: Vec<u16>,
}

/// Resource limits. A value of 0 (or an absent member) means "not limited by
/// this profile"; it never means a limit of zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    #[serde(default, deserialize_with = "null_default")]
    pub memory_bytes: u64,
    /// Share of one processor in percent; 200 is two processors.
    #[serde(
        default,
        deserialize_with = "null_default",
        skip_serializing_if = "is_zero"
    )]
    pub cpu_percent: u64,
    /// Size of the kept log.
    #[serde(
        default,
        deserialize_with = "null_default",
        skip_serializing_if = "is_zero"
    )]
    pub log_bytes: u64,
    /// Space for what the workload writes.
    #[serde(
        default,
        deserialize_with = "null_default",
        skip_serializing_if = "is_zero"
    )]
    pub disk_bytes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub max_processes: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub max_open_files: u64,
    #[serde(default, deserialize_with = "null_default")]
    pub max_file_bytes: u64,
}

impl Limits {
    /// True when at least one limit is set.
    pub fn any(&self) -> bool {
        self.memory_bytes != 0
            || self.max_processes != 0
            || self.max_open_files != 0
            || self.max_file_bytes != 0
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Seccomp {
    /// System call names that fail with `EPERM`.
    #[serde(default, deserialize_with = "null_default")]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Env {
    /// Variables passed through from the launcher's environment.
    #[serde(default, deserialize_with = "null_default")]
    pub allow: Vec<String>,
    /// Variables set explicitly (these win over `allow`).
    #[serde(default, deserialize_with = "null_default")]
    pub set: BTreeMap<String, String>,
}

impl Profile {
    /// Strict decode followed by semantic validation.
    pub fn parse(data: &[u8]) -> Result<Profile, String> {
        let p: Profile = strict::object_from_slice(data)?;
        p.validate()?;
        Ok(p)
    }

    pub fn requires(&self, token: &str) -> bool {
        self.require.iter().any(|r| r == token)
    }

    /// The identity switch is required (under either spelling).
    pub fn requires_user(&self) -> bool {
        self.requires(REQ_USER) || self.requires(REQ_USER_ALIAS)
    }

    /// The Landlock TCP rules are required: named explicitly, or implied by
    /// requiring Landlock for a profile that lists ports. (An empty `net`
    /// section under a plain `landlock` requirement is enforced where the
    /// kernel can and reported where it cannot, without blocking.)
    pub fn requires_net(&self) -> bool {
        self.requires(REQ_LANDLOCK_NET) || (self.requires(REQ_LANDLOCK) && self.lists_ports())
    }

    fn lists_ports(&self) -> bool {
        self.net
            .as_ref()
            .is_some_and(|n| !n.connect_tcp_ports.is_empty() || !n.bind_tcp_ports.is_empty())
    }

    /// Rejects profiles that cannot mean what they say.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(fs) = &self.fs {
            for (list, name) in [
                (&fs.read_only, "readOnly"),
                (&fs.read_write, "readWrite"),
                (&fs.execute, "execute"),
            ] {
                for p in list {
                    if !p.starts_with('/') || p.contains('\0') {
                        return Err(format!("fs.{name}: {p:?} is not an absolute path"));
                    }
                }
            }
        }
        if let Some(sc) = &self.seccomp {
            for name in &sc.deny {
                if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err(format!("seccomp.deny: {name:?} is not a system call name"));
                }
            }
        }
        if let Some(env) = &self.env {
            for name in env.allow.iter().chain(env.set.keys()) {
                if name.is_empty() || name.contains('=') || name.contains('\0') {
                    return Err(format!("env: {name:?} is not a variable name"));
                }
            }
            if env.set.values().any(|v| v.contains('\0')) {
                return Err("env.set: value contains NUL".into());
            }
        }
        for (i, token) in self.require.iter().enumerate() {
            if self.require[..i].contains(token) {
                return Err(format!("require: {token:?} listed twice"));
            }
        }
        // A requirement with nothing to enforce would report an "active"
        // mechanism that restricts nothing. Refuse instead of guessing.
        let unconfigured = |token: &str, configured: bool, section: &str| -> Result<(), String> {
            if self.requires(token) && !configured {
                return Err(format!(
                    "require lists {token:?} but the profile has no {section}"
                ));
            }
            Ok(())
        };
        unconfigured(REQ_USER, self.user.is_some(), "\"user\" section")?;
        unconfigured(REQ_USER_ALIAS, self.user.is_some(), "\"user\" section")?;
        unconfigured(
            REQ_RLIMITS,
            self.limits.is_some_and(|l| l.any()),
            "non-zero \"limits\"",
        )?;
        unconfigured(
            REQ_LANDLOCK,
            self.fs.is_some() || self.net.is_some(),
            "\"fs\" or \"net\" section",
        )?;
        let l = self.limits.unwrap_or_default();
        unconfigured(REQ_CPU, l.cpu_percent != 0, "\"cpuPercent\"")?;
        unconfigured(REQ_DISK, l.disk_bytes != 0, "\"diskBytes\"")?;
        unconfigured(REQ_LOG, l.log_bytes != 0, "\"logBytes\"")?;
        if l.cpu_percent > 100_000 {
            return Err("limits.cpuPercent is out of range".into());
        }
        unconfigured(REQ_LANDLOCK_NET, self.net.is_some(), "\"net\" section")?;
        unconfigured(REQ_MICROVM, self.fs.is_some(), "\"fs\" section")?;
        unconfigured(REQ_SECCOMP, self.seccomp.is_some(), "\"seccomp\" section")?;
        unconfigured(
            REQ_NO_EXEC_MEMORY,
            self.deny_executable_memory,
            "\"denyExecutableMemory\"",
        )?;
        if self.requires(REQ_PRIVATE_NETWORK) && self.lists_ports() {
            return Err(format!(
                "require lists {REQ_PRIVATE_NETWORK:?}, which leads nowhere, and \"net\" lists ports"
            ));
        }
        Ok(())
    }

    /// The environment the workload gets: allowed variables that are set in
    /// `current`, then everything in `set`. Without an `env` section the
    /// environment is empty — the launcher's own variables never leak.
    pub fn child_env<I>(&self, current: I) -> BTreeMap<String, String>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut out = BTreeMap::new();
        let Some(env) = &self.env else {
            return out;
        };
        for (k, v) in current {
            if env.allow.contains(&k) {
                out.insert(k, v);
            }
        }
        for (k, v) in &env.set {
            out.insert(k.clone(), v.clone());
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Expect {
    Allowed,
    Denied,
}

/// One probe. `kind` stays a string so that a probe kind added by a newer
/// control plane yields an `error` result for that probe instead of making the
/// whole list unreadable.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Probe {
    pub id: String,
    pub kind: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    pub expect: Expect,
}

/// Strictly decodes a probe list.
pub fn parse_probes(data: &[u8]) -> Result<Vec<Probe>, String> {
    let probes: Vec<Probe> = strict::objects_from_slice(data)?;
    for (i, p) in probes.iter().enumerate() {
        if p.id.is_empty() {
            return Err(format!("probe #{i}: empty id"));
        }
        if probes[..i].iter().any(|q| q.id == p.id) {
            return Err(format!("probe id {:?} used twice", p.id));
        }
    }
    Ok(probes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata::{CONTRACT_PROBES, CONTRACT_PROFILE, GENERATED_PROFILE};

    #[test]
    fn parses_the_contract_example() {
        let p = Profile::parse(CONTRACT_PROFILE.as_bytes()).unwrap();
        assert_eq!(p.workload, "shop-web");
        assert_eq!(p.profile, "isolated");
        assert_eq!(
            p.require,
            ["no_new_privs", "landlock", "seccomp", "rlimits"]
        );
        assert_eq!(
            p.user,
            Some(User {
                uid: 2001,
                gid: 2001
            })
        );
        let fs = p.fs.as_ref().unwrap();
        assert_eq!(fs.read_only, ["/usr", "/lib", "/srv/shop/code"]);
        assert_eq!(fs.read_write, ["/srv/shop/uploads"]);
        assert_eq!(fs.execute, ["/usr/bin/php"]);
        assert_eq!(
            p.net,
            Some(Net {
                connect_tcp_ports: vec![8443],
                bind_tcp_ports: vec![9000]
            })
        );
        assert_eq!(
            p.limits,
            Some(Limits {
                memory_bytes: 536870912,
                max_processes: 64,
                max_open_files: 1024,
                max_file_bytes: 104857600,
                ..Limits::default()
            })
        );
        assert_eq!(p.seccomp.as_ref().unwrap().deny.len(), 8);
        let env = p.env.as_ref().unwrap();
        assert_eq!(env.allow, ["PATH", "LANG"]);
        assert_eq!(
            env.set.get("APP_ENV").map(String::as_str),
            Some("production")
        );
    }

    #[test]
    fn parses_what_the_control_plane_generates() {
        let p = Profile::parse(GENERATED_PROFILE.as_bytes()).unwrap();
        assert!(p.requires_user());
        assert!(p.requires("landlock") && p.requires("seccomp"));
        // Every section is present; empty lists mean "nothing allowed".
        assert_eq!(p.fs.as_ref().unwrap().execute, ["/usr/sbin/php-fpm8.3"]);
        assert_eq!(p.net, Some(Net::default()));
        assert!(!p.requires_net());
        // Zero limits are "not set", not a limit of zero.
        let limits = p.limits.unwrap();
        assert_eq!(
            (
                limits.memory_bytes,
                limits.max_processes,
                limits.max_open_files
            ),
            (0, 0, 1024)
        );
        assert!(p
            .seccomp
            .as_ref()
            .unwrap()
            .deny
            .contains(&"memfd_create".to_string()));
        assert_eq!(
            p.env,
            Some(Env {
                allow: vec!["PATH".into()],
                set: BTreeMap::new()
            })
        );
    }

    #[test]
    fn network_requirement_is_implied_only_when_ports_are_listed() {
        let net = |require: &str, net: &str| {
            Profile::parse(format!(r#"{{"require":[{require}],"fs":{{}},"net":{net}}}"#).as_bytes())
                .unwrap()
                .requires_net()
        };
        assert!(net(r#""landlock""#, r#"{"connectTcpPorts":[443]}"#));
        assert!(net(r#""landlock""#, r#"{"bindTcpPorts":[9000]}"#));
        assert!(!net(
            r#""landlock""#,
            r#"{"connectTcpPorts":[],"bindTcpPorts":[]}"#
        ));
        assert!(!net(r#""landlock""#, "{}"));
        assert!(net(r#""landlock_net""#, "{}"));
        // Without a Landlock requirement, listed ports are best effort.
        assert!(!net(r#""no_new_privs""#, r#"{"connectTcpPorts":[443]}"#));
    }

    #[test]
    fn minimal_profile_and_nulls() {
        let p = Profile::parse(b"{}").unwrap();
        assert_eq!(p, Profile::default());
        let p = Profile::parse(br#"{"workload":"w","require":null,"fs":{"readOnly":null},"net":null,"env":{"set":null}}"#).unwrap();
        assert!(p.require.is_empty());
        assert_eq!(p.fs, Some(Fs::default()));
        assert_eq!(p.net, None);
        assert_eq!(p.env, Some(Env::default()));
    }

    #[test]
    fn unknown_fields_are_rejected_everywhere() {
        for doc in [
            r#"{"workload":"w","extra":1}"#,
            r#"{"user":{"uid":1,"gid":1,"groups":[4]}}"#,
            r#"{"fs":{"readOnly":[],"readonly":[]}}"#,
            r#"{"fs":{"write":["/tmp"]}}"#,
            r#"{"net":{"connectTcpPorts":[1],"connectUdpPorts":[53]}}"#,
            r#"{"limits":{"cpuSeconds":1}}"#,
            r#"{"seccomp":{"deny":[],"allow":["read"]}}"#,
            r#"{"env":{"allow":[],"inherit":true}}"#,
            r#"{"Workload":"w"}"#,
        ] {
            let err = Profile::parse(doc.as_bytes()).unwrap_err();
            assert!(err.contains("unknown field"), "{doc}: {err}");
        }
    }

    #[test]
    fn duplicate_keys_and_trailing_data_are_rejected() {
        assert!(Profile::parse(br#"{"workload":"a","workload":"b"}"#)
            .unwrap_err()
            .contains("duplicate"));
        assert!(
            Profile::parse(br#"{"fs":{"execute":["/a"],"execute":["/bin/sh"]}}"#)
                .unwrap_err()
                .contains("duplicate")
        );
        assert!(Profile::parse(br#"{"env":{"set":{"A":"1","A":"2"}}}"#)
            .unwrap_err()
            .contains("duplicate"));
        assert!(Profile::parse(br#"{} {}"#).is_err());
        // serde would happily read a struct from an array; we do not.
        assert!(Profile::parse(br#"[]"#).is_err());
        assert!(Profile::parse(br#"["w","p",["landlock"]]"#).is_err());
        assert!(Profile::parse(br#"{"user":[0,0]}"#).is_err());
        assert!(Profile::parse(br#"{"fs":[["/"],["/"],["/bin/sh"]]}"#).is_err());
        assert!(Profile::parse(br#"{"net":[[],[]]}"#).is_err());
        assert!(Profile::parse(br#"{"limits":[1,2,3,4]}"#).is_err());
        assert!(Profile::parse(br#"{"seccomp":[[]]}"#).is_err());
        assert!(Profile::parse(br#"{"env":[["PATH"],{}]}"#).is_err());
    }

    #[test]
    fn wrong_types_and_ranges_are_rejected() {
        for doc in [
            r#"{"user":{"uid":-1,"gid":0}}"#,
            r#"{"user":{"uid":4294967296,"gid":0}}"#,
            r#"{"user":{"uid":1}}"#,
            r#"{"net":{"connectTcpPorts":[65536]}}"#,
            r#"{"net":{"bindTcpPorts":["80"]}}"#,
            r#"{"limits":{"maxOpenFiles":1.5}}"#,
            r#"{"limits":{"memoryBytes":-5}}"#,
            r#"{"require":"landlock"}"#,
            r#"{"fs":{"readOnly":"/usr"}}"#,
        ] {
            assert!(Profile::parse(doc.as_bytes()).is_err(), "{doc}");
        }
    }

    #[test]
    fn semantic_validation() {
        for (doc, needle) in [
            (r#"{"fs":{"readOnly":["usr"]}}"#, "absolute"),
            (r#"{"fs":{"execute":[""]}}"#, "absolute"),
            (r#"{"fs":{"readWrite":["/a\u0000b"]}}"#, "absolute"),
            (r#"{"seccomp":{"deny":["ptrace; rm"]}}"#, "system call name"),
            (r#"{"seccomp":{"deny":[""]}}"#, "system call name"),
            (r#"{"env":{"allow":["A=B"]}}"#, "variable name"),
            (r#"{"env":{"set":{"":"x"}}}"#, "variable name"),
            (r#"{"env":{"set":{"A":"x\u0000y"}}}"#, "NUL"),
            (
                r#"{"require":["seccomp","seccomp"],"seccomp":{"deny":[]}}"#,
                "twice",
            ),
            (r#"{"require":["user"]}"#, "\"user\" section"),
            (r#"{"require":["dedicated_user"]}"#, "\"user\" section"),
            (r#"{"require":["rlimits"]}"#, "limits"),
            (
                r#"{"require":["rlimits"],"limits":{"memoryBytes":0}}"#,
                "limits",
            ),
            (r#"{"require":["landlock"]}"#, "\"fs\" or \"net\""),
            (r#"{"require":["landlock_net"],"fs":{}}"#, "\"net\" section"),
            (r#"{"require":["seccomp"]}"#, "\"seccomp\" section"),
            (r#"{"require":["no_exec_memory"]}"#, "denyExecutableMemory"),
            (
                r#"{"require":["private_network"],"net":{"bindTcpPorts":[80]}}"#,
                "leads nowhere",
            ),
        ] {
            let err = Profile::parse(doc.as_bytes()).unwrap_err();
            assert!(err.contains(needle), "{doc}: {err}");
        }
        // Unknown requirement tokens are not a parse error: they resolve to "missing".
        Profile::parse(br#"{"require":["no_new_privs","tpm_attestation"]}"#).unwrap();
        Profile::parse(br#"{"require":["landlock"],"net":{}}"#).unwrap();
    }

    #[test]
    fn environment_filtering() {
        let current = || {
            vec![
                ("PATH".to_string(), "/usr/bin".to_string()),
                ("LANG".to_string(), "C".to_string()),
                ("AWS_SECRET_ACCESS_KEY".to_string(), "hunter2".to_string()),
                ("APP_ENV".to_string(), "dev".to_string()),
            ]
        };
        let p = Profile::parse(CONTRACT_PROFILE.as_bytes()).unwrap();
        let env = p.child_env(current());
        assert_eq!(
            env.into_iter().collect::<Vec<_>>(),
            vec![
                ("APP_ENV".to_string(), "production".to_string()),
                ("LANG".to_string(), "C".to_string()),
                ("PATH".to_string(), "/usr/bin".to_string()),
            ]
        );
        // `set` wins over an allowed variable of the same name.
        let p = Profile::parse(br#"{"env":{"allow":["APP_ENV"],"set":{"APP_ENV":"production"}}}"#)
            .unwrap();
        assert_eq!(
            p.child_env(current()).get("APP_ENV").map(String::as_str),
            Some("production")
        );
        // No env section: nothing is inherited.
        assert!(Profile::default().child_env(current()).is_empty());
        // Allowed but unset variables are simply absent.
        let p = Profile::parse(br#"{"env":{"allow":["TZ"]}}"#).unwrap();
        assert!(p.child_env(current()).is_empty());
    }

    #[test]
    fn parses_the_contract_probes() {
        let probes = parse_probes(CONTRACT_PROBES.as_bytes()).unwrap();
        assert_eq!(probes.len(), 6);
        assert_eq!(probes[0].kind, "read");
        assert_eq!(probes[0].path.as_deref(), Some("/srv/other/secret"));
        assert_eq!(probes[0].expect, Expect::Denied);
        assert_eq!(probes[3].address.as_deref(), Some("169.254.169.254:80"));
        assert_eq!(probes[5].expect, Expect::Allowed);
    }

    #[test]
    fn probe_list_is_strict() {
        for doc in [
            r#"{"id":"a","kind":"read","path":"/x","expect":"denied"}"#,
            r#"[{"id":"a","kind":"read","path":"/x","expect":"denied","note":"hi"}]"#,
            r#"[{"id":"a","kind":"read","path":"/x","expect":"maybe"}]"#,
            r#"[{"id":"a","kind":"read","path":"/x","expect":"Denied"}]"#,
            r#"[{"id":"a","kind":"read","path":"/x"}]"#,
            r#"[{"kind":"read","path":"/x","expect":"denied"}]"#,
            r#"[{"id":"","kind":"read","path":"/x","expect":"denied"}]"#,
            r#"[{"id":"a","kind":"read","path":"/x","expect":"denied"},{"id":"a","kind":"read","path":"/y","expect":"denied"}]"#,
            r#"[{"id":"a","id":"b","kind":"read","path":"/x","expect":"denied"}]"#,
            r#"[{"id":"a","kind":"read","path":"/x","expect":"denied"}] []"#,
            r#"[["a","read","/x",null,"denied"]]"#,
        ] {
            assert!(parse_probes(doc.as_bytes()).is_err(), "{doc}");
        }
        assert!(parse_probes(b"[]").unwrap().is_empty());
        // An unknown kind is carried through and reported per probe.
        let probes =
            parse_probes(br#"[{"id":"a","kind":"ioctl","path":"/x","expect":"denied"}]"#).unwrap();
        assert_eq!(probes[0].kind, "ioctl");
    }
}
