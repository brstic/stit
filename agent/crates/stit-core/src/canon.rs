//! Canonical JSON (contracts §1): the subset of RFC 8785 that every runtime
//! reproduces byte for byte. Keys sorted by UTF-16 code units, minimal string
//! escaping, integers only within ±(2^53−1).

use std::fmt;

use sha2::{Digest, Sha256};

use crate::strictjson::{self, Value};

const MAX_SAFE_INT: i64 = (1 << 53) - 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The input is not strict JSON.
    Json(strictjson::Error),
    /// A number has a fraction or an exponent.
    Float,
    /// An integer is outside ±(2^53−1).
    Range,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Json(e) => write!(f, "canon: {e}"),
            Error::Float => f.write_str("canon: non-integer numbers are not allowed"),
            Error::Range => f.write_str("canon: integer outside the interoperable range"),
        }
    }
}

impl std::error::Error for Error {}

/// Re-encodes an arbitrary JSON document canonically.
pub fn canonicalize(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let v = strictjson::parse(raw).map_err(Error::Json)?;
    marshal(&v)
}

/// Encodes a parsed value canonically.
pub fn marshal(v: &Value) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    write(&mut out, v)?;
    Ok(out)
}

/// Lowercase hex SHA-256 of the canonical encoding of `v`.
pub fn hash(v: &Value) -> Result<String, Error> {
    Ok(sha256_hex(&marshal(v)?))
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn write(out: &mut Vec<u8>, v: &Value) -> Result<(), Error> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::String(s) => write_string(out, s),
        Value::Number(n) => write_number(out, n)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(out, item)?;
            }
            out.push(b']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<&(String, Value)> = members.iter().collect();
            sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (k, val)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_string(out, k);
                out.push(b':');
                write(out, val)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_number(out: &mut Vec<u8>, n: &str) -> Result<(), Error> {
    if n.contains(['.', 'e', 'E']) {
        return Err(Error::Float);
    }
    let i: i64 = n.parse().map_err(|_| Error::Range)?;
    if !(-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&i) {
        return Err(Error::Range);
    }
    // `-0` parses to 0 and is written as `0`.
    out.extend_from_slice(i.to_string().as_bytes());
    Ok(())
}

fn write_string(out: &mut Vec<u8>, s: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &c in s.as_bytes() {
        match c {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(c >> 4)]);
                out.push(HEX[usize::from(c & 0x0f)]);
            }
            c => out.push(c),
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(s: &str) -> Result<String, Error> {
        canonicalize(s.as_bytes()).map(|b| String::from_utf8(b).unwrap())
    }

    #[test]
    fn golden_vectors() {
        let raw = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/vectors/canon.json"
        ))
        .unwrap();
        let doc = strictjson::parse(&raw).unwrap();
        let cases = doc.as_array().unwrap();
        assert!(cases.len() >= 5);
        for case in cases {
            let input = case.get("input").unwrap();
            let want = case.get("canonical").and_then(Value::as_str).unwrap();
            let want_hash = case.get("sha256").and_then(Value::as_str).unwrap();
            let got = marshal(input).unwrap();
            assert_eq!(String::from_utf8(got.clone()).unwrap(), want);
            assert_eq!(sha256_hex(&got), want_hash);
            assert_eq!(hash(input).unwrap(), want_hash);
            // Canonical output is a fixed point.
            assert_eq!(canonicalize(&got).unwrap(), got);
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(
            canon("[0,-0,1,-1,9007199254740991,-9007199254740991]").unwrap(),
            "[0,0,1,-1,9007199254740991,-9007199254740991]"
        );
        assert_eq!(canon("9007199254740992"), Err(Error::Range));
        assert_eq!(canon("-9007199254740992"), Err(Error::Range));
        assert_eq!(canon("123456789012345678901234567890"), Err(Error::Range));
        assert_eq!(canon("1.0"), Err(Error::Float));
        assert_eq!(canon("-0.0"), Err(Error::Float));
        assert_eq!(canon("1e2"), Err(Error::Float));
        assert_eq!(canon("1E2"), Err(Error::Float));
        assert_eq!(canon("{\"a\":[1.5]}"), Err(Error::Float));
    }

    #[test]
    fn strings_and_keys() {
        assert_eq!(
            canon("\"\\u0000\\u001f\\u007f\\/\\b\\f\"").unwrap(),
            "\"\\u0000\\u001f\u{7f}/\\b\\f\""
        );
        // U+FB01 sorts after U+1F600 in UTF-16 code units (0xFB01 > 0xD83D)
        // although it is smaller as a code point.
        assert_eq!(
            canon("{\"\u{fb01}\":1,\"\u{1f600}\":2,\"a\":3}").unwrap(),
            "{\"a\":3,\"\u{1f600}\":2,\"\u{fb01}\":1}"
        );
        assert_eq!(
            canon(" { \"b\" : [ ] , \"a\" : { } } ").unwrap(),
            "{\"a\":{},\"b\":[]}"
        );
        assert!(matches!(canon("{\"a\":1,\"a\":2}"), Err(Error::Json(_))));
    }
}
