//! Structured JSON logs, one object per line on stderr.
//!
//! Callers pass identifiers and reason codes only. Tokens, proofs, keys and
//! payload bytes are never logged; nothing in this module can enforce that,
//! which is why every call site names its fields explicitly.

use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Debug => "debug",
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

static COMPONENT: OnceLock<String> = OnceLock::new();
static MIN_LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);

/// Names the component and reads the minimum level from `STIT_LOG_LEVEL`
/// (`debug`, `info`, `warn`, `error`; default `info`).
pub fn init(component: &str) {
    let _ = COMPONENT.set(component.to_owned());
    let level = match std::env::var("STIT_LOG_LEVEL")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "debug" => Level::Debug,
        "warn" | "warning" => Level::Warn,
        "error" => Level::Error,
        _ => Level::Info,
    };
    MIN_LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Converts a field value; a value that cannot be serialised becomes `null`.
pub fn value<T: Serialize>(v: T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Renders one log line (without the trailing newline).
pub fn render(level: Level, msg: &str, fields: &[(&str, Value)]) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let mut m = Map::new();
    m.insert("ts".into(), Value::from(ts as u64));
    m.insert("level".into(), Value::from(level.as_str()));
    if let Some(c) = COMPONENT.get() {
        m.insert("component".into(), Value::from(c.as_str()));
    }
    m.insert("msg".into(), Value::from(msg));
    for (k, v) in fields {
        // Reserved names are never overwritten by a field.
        if !m.contains_key(*k) {
            m.insert((*k).to_owned(), v.clone());
        }
    }
    Value::Object(m).to_string()
}

pub fn emit(level: Level, msg: &str, fields: &[(&str, Value)]) {
    if (level as u8) < MIN_LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let mut line = render(level, msg, fields);
    line.push('\n');
    // One write per line keeps lines whole when several tasks log.
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

#[macro_export]
macro_rules! log_at {
    ($level:expr, $msg:expr $(, $k:ident = $v:expr)* $(,)?) => {
        $crate::log::emit($level, $msg, &[$((stringify!($k), $crate::log::value(&$v))),*])
    };
}

#[macro_export]
macro_rules! debug {
    ($($t:tt)*) => { $crate::log_at!($crate::log::Level::Debug, $($t)*) };
}

#[macro_export]
macro_rules! info {
    ($($t:tt)*) => { $crate::log_at!($crate::log::Level::Info, $($t)*) };
}

#[macro_export]
macro_rules! warn {
    ($($t:tt)*) => { $crate::log_at!($crate::log::Level::Warn, $($t)*) };
}

#[macro_export]
macro_rules! error {
    ($($t:tt)*) => { $crate::log_at!($crate::log::Level::Error, $($t)*) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_are_json_objects() {
        let line = render(
            Level::Warn,
            "flow \"denied\"\n",
            &[
                ("reason", value("grant_expired")),
                ("n", value(3)),
                ("msg", value("spoof")),
            ],
        );
        assert!(!line.contains('\n'));
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["level"], "warn");
        assert_eq!(v["msg"], "flow \"denied\"\n");
        assert_eq!(v["reason"], "grant_expired");
        assert_eq!(v["n"], 3);
        assert!(v["ts"].as_u64().unwrap() > 0);
    }
}
