//! Strict JSON.
//!
//! Every document received from a peer goes through [`parse`] (or
//! [`validate`]) before anything else looks at it. The parser rejects what
//! lenient decoders silently accept: duplicate object keys, trailing data,
//! nesting deeper than [`MAX_DEPTH`], invalid UTF-8, lone surrogates and any
//! deviation from the RFC 8259 grammar. Two parsers that disagree about a
//! duplicate key are a classic authorization bypass.
//!
//! Typed decoding ([`decode`], [`from_value`]) runs `serde` over the value
//! tree produced by that same parser, so there is exactly one opinion about
//! what the bytes mean. A struct is only ever built from an object. Whether
//! unknown fields are rejected is a property of the target type
//! (`#[serde(deny_unknown_fields)]`), which every strict contract type in this
//! crate carries.

mod de;

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;

/// Maximum nesting depth of a value (the top level value is depth 0).
pub const MAX_DEPTH: usize = 64;

/// Why a document was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The same key appears twice in one object.
    DuplicateKey(String),
    /// Non-whitespace bytes follow the JSON value.
    TrailingData,
    /// Nesting exceeds [`MAX_DEPTH`].
    TooDeep,
    /// The bytes are not a JSON document.
    Syntax { offset: usize, what: &'static str },
    /// The document is well formed but does not fit the target type.
    Type(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::DuplicateKey(k) => write!(f, "strictjson: duplicate object key {k:?}"),
            Error::TrailingData => f.write_str("strictjson: trailing data after JSON value"),
            Error::TooDeep => f.write_str("strictjson: nesting too deep"),
            Error::Syntax { offset, what } => write!(f, "strictjson: {what} at byte {offset}"),
            Error::Type(m) => write!(f, "strictjson: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// A generic JSON value. Numbers keep their source text so that canonical
/// encoding can tell `1` from `1.0` and never rounds through a float.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Value>),
    /// Members in document order; keys are unique.
    Object(Vec<(String, Value)>),
}

impl Value {
    /// Looks up a member of an object.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(members) => members.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(n) => n.parse().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
}

/// Parses exactly one JSON value.
pub fn parse(data: &[u8]) -> Result<Value, Error> {
    let text = std::str::from_utf8(data).map_err(|e| Error::Syntax {
        offset: e.valid_up_to(),
        what: "invalid UTF-8",
    })?;
    let mut p = Parser {
        src: text.as_bytes(),
        text,
        pos: 0,
    };
    p.skip_ws();
    let v = p.value(0)?;
    p.skip_ws();
    if p.pos != p.src.len() {
        return Err(Error::TrailingData);
    }
    Ok(v)
}

/// Checks structure only: one value, no duplicate keys, bounded depth.
pub fn validate(data: &[u8]) -> Result<(), Error> {
    parse(data).map(|_| ())
}

/// Parses `data` strictly and decodes it into `T`.
///
/// Strict contract types carry `#[serde(deny_unknown_fields)]`; types for
/// forward compatible documents (grant claims, bundle content) do not.
pub fn decode<T: for<'de> Deserialize<'de>>(data: &[u8]) -> Result<T, Error> {
    from_value(&parse(data)?)
}

/// Decodes an already parsed value into `T`.
pub fn from_value<'de, T: Deserialize<'de>>(v: &'de Value) -> Result<T, Error> {
    T::deserialize(de::ValueDeserializer(v)).map_err(|e| Error::Type(e.0))
}

struct Parser<'a> {
    src: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl Parser<'_> {
    fn err<T>(&self, what: &'static str) -> Result<T, Error> {
        Err(Error::Syntax {
            offset: self.pos,
            what,
        })
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b' ' | b'\t' | b'\n' | b'\r') = self.peek() {
            self.pos += 1;
        }
    }

    fn literal(&mut self, word: &'static str, v: Value) -> Result<Value, Error> {
        if self.src[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(v)
        } else {
            self.err("invalid literal")
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooDeep);
        }
        match self.peek() {
            None => self.err("unexpected end of input"),
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => self.string().map(Value::String),
            Some(b't') => self.literal("true", Value::Bool(true)),
            Some(b'f') => self.literal("false", Value::Bool(false)),
            Some(b'n') => self.literal("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => self.err("unexpected character"),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        self.pos += 1; // {
        let mut members: Vec<(String, Value)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Value::Object(members));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return self.err("object key is not a string");
            }
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return Err(Error::DuplicateKey(key));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return self.err("expected ':'");
            }
            self.pos += 1;
            self.skip_ws();
            let v = self.value(depth + 1)?;
            members.push((key, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Value::Object(members));
                }
                _ => return self.err("expected ',' or '}'"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        self.pos += 1; // [
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return self.err("expected ',' or ']'"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let Some(digits) = self.src.get(self.pos..self.pos + 4) else {
            return self.err("truncated \\u escape");
        };
        let mut v = 0u32;
        for &d in digits {
            let n = match d {
                b'0'..=b'9' => d - b'0',
                b'a'..=b'f' => d - b'a' + 10,
                b'A'..=b'F' => d - b'A' + 10,
                _ => return self.err("invalid \\u escape"),
            };
            v = (v << 4) | u32::from(n);
        }
        self.pos += 4;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, Error> {
        self.pos += 1; // opening quote
        let mut out = String::new();
        loop {
            let start = self.pos;
            // Copy the run of ordinary characters in one go. The input is
            // valid UTF-8 and the run ends on an ASCII byte, so both ends are
            // character boundaries.
            while let Some(b) = self.peek() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(&self.text[start..self.pos]);
            match self.peek() {
                None => return self.err("unterminated string"),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let Some(e) = self.peek() else {
                        return self.err("unterminated escape");
                    };
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi) {
                                if self.src.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return self.err("lone surrogate in string");
                                }
                                self.pos += 2;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return self.err("lone surrogate in string");
                                }
                                0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return self.err("lone surrogate in string");
                            } else {
                                hi
                            };
                            match char::from_u32(cp) {
                                Some(c) => out.push(c),
                                None => return self.err("invalid code point"),
                            }
                        }
                        _ => {
                            self.pos -= 1;
                            return self.err("invalid escape");
                        }
                    }
                }
                Some(_) => return self.err("control character in string"),
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        self.pos - start
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return self.err("invalid number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if self.digits() == 0 {
                return self.err("invalid number");
            }
        }
        if let Some(b'e' | b'E') = self.peek() {
            self.pos += 1;
            if let Some(b'+' | b'-') = self.peek() {
                self.pos += 1;
            }
            if self.digits() == 0 {
                return self.err("invalid number");
            }
        }
        Ok(Value::Number(self.text[start..self.pos].to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_documents() {
        let v = parse(br#" {"a":[1,-2,3.5e2,true,false,null],"b":{"c":"d\u00e9\ud83d\ude00\n"}} "#)
            .unwrap();
        assert_eq!(
            v.get("b").and_then(|b| b.get("c")).and_then(Value::as_str),
            Some("dé😀\n")
        );
        assert_eq!(
            v.get("a").and_then(Value::as_array).map(<[Value]>::len),
            Some(6)
        );
    }

    #[test]
    fn rejects_duplicate_keys_even_when_escaped() {
        assert_eq!(
            parse(br#"{"a":1,"a":2}"#),
            Err(Error::DuplicateKey("a".into()))
        );
        assert_eq!(
            parse(br#"{"a":1,"\u0061":2}"#),
            Err(Error::DuplicateKey("a".into()))
        );
        assert_eq!(
            parse(br#"{"x":{"k":1,"k":1}}"#),
            Err(Error::DuplicateKey("k".into()))
        );
        // Same key in different objects is fine.
        assert!(parse(br#"[{"k":1},{"k":2}]"#).is_ok());
    }

    #[test]
    fn rejects_trailing_data() {
        assert_eq!(parse(b"{} {}"), Err(Error::TrailingData));
        assert_eq!(parse(b"1 2"), Err(Error::TrailingData));
        assert_eq!(parse(b"{}x"), Err(Error::TrailingData));
        assert!(parse(b"{}\n").is_ok());
    }

    #[test]
    fn bounds_depth() {
        // The value at depth 64 is allowed, depth 65 is not.
        let ok = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(parse(ok.as_bytes()).is_ok());
        let deep = format!("{}{}", "[".repeat(66), "]".repeat(66));
        assert_eq!(parse(deep.as_bytes()), Err(Error::TooDeep));
        let scalar = format!("{}1{}", "[".repeat(65), "]".repeat(65));
        assert_eq!(parse(scalar.as_bytes()), Err(Error::TooDeep));
        let huge = "[".repeat(100_000);
        assert_eq!(parse(huge.as_bytes()), Err(Error::TooDeep));
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            &b""[..],
            b"{",
            b"[1,]",
            b"{\"a\":1,}",
            b"{a:1}",
            b"01",
            b"1.",
            b"-",
            b"+1",
            b"1e",
            b".5",
            b"nul",
            b"\"\\x\"",
            b"\"\\ud800\"",
            b"\"\\udc00\\ud800\"",
            b"\"a\nb\"",
            b"\"abc",
            b"\xff",
            b"\"\xc3\x28\"",
            b"NaN",
            b"'a'",
        ] {
            assert!(
                parse(bad).is_err(),
                "accepted {:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn decode_is_strict_for_strict_types() {
        #[derive(serde::Deserialize, Debug)]
        #[serde(deny_unknown_fields)]
        struct S {
            a: i64,
        }
        assert_eq!(decode::<S>(br#"{"a":1}"#).unwrap().a, 1);
        assert!(decode::<S>(br#"{"a":1,"b":2}"#).is_err());
        assert!(decode::<S>(br#"{"a":1,"a":1}"#).is_err());
        assert!(decode::<S>(br#"{"a":1}{}"#).is_err());
        assert!(decode::<S>(br#"{"a":1.0}"#).is_err());
        assert!(decode::<S>(br#"{"A":1}"#).is_err());
        assert!(decode::<S>(br#"{"a":null}"#).is_err());
        assert!(decode::<S>(br#"{"a":"1"}"#).is_err());
        assert!(decode::<S>(br#"{"a":9223372036854775808}"#).is_err());
        // A struct is never built positionally from an array.
        assert!(decode::<S>(b"[1]").is_err());
        #[derive(serde::Deserialize, Debug, Default)]
        struct AllDefault {
            #[serde(default)]
            a: i64,
        }
        assert!(decode::<AllDefault>(b"[]").is_err());
        assert!(decode::<AllDefault>(b"[7]").is_err());
        assert_eq!(decode::<AllDefault>(br#"{"zzz":[{}]}"#).unwrap().a, 0);
    }

    #[test]
    fn decode_supports_the_shapes_contracts_use() {
        use std::collections::BTreeMap;
        #[derive(serde::Deserialize, Debug, PartialEq)]
        #[serde(rename_all = "snake_case")]
        enum Kind {
            Read,
            ConnectTcp,
        }
        #[derive(serde::Deserialize, Debug)]
        #[serde(deny_unknown_fields)]
        struct Doc {
            s: String,
            b: bool,
            u: u16,
            o: Option<String>,
            #[serde(default)]
            missing: Option<i64>,
            list: Vec<Kind>,
            map: BTreeMap<String, i64>,
            nested: Inner,
            f: f64,
        }
        #[derive(serde::Deserialize, Debug)]
        struct Inner {
            x: i64,
        }
        let d: Doc = decode(
            br#"{"s":"a","b":true,"u":65535,"o":null,"list":["read","connect_tcp"],"map":{"k":-1},"nested":{"x":1,"y":2},"f":1.5}"#,
        )
        .unwrap();
        assert_eq!(
            (d.s.as_str(), d.b, d.u, d.o, d.missing),
            ("a", true, 65535, None, None)
        );
        assert_eq!(d.list, vec![Kind::Read, Kind::ConnectTcp]);
        assert_eq!(d.map.get("k"), Some(&-1));
        assert_eq!(d.nested.x, 1);
        assert_eq!(d.f, 1.5);
        assert!(decode::<Vec<Kind>>(br#"["exec"]"#).is_err());
        assert!(decode::<Vec<u16>>(b"[65536]").is_err());
        assert!(decode::<Vec<u16>>(b"[-1]").is_err());
    }
}
