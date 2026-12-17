//! Strict JSON decoding for profile and probe files: one value, no duplicate
//! object keys at any depth, bounded nesting, and (through the target types'
//! `deny_unknown_fields`) no unknown members.
//!
//! Duplicate detection walks the document with the same tokenizer that later
//! performs the typed decode, so the two passes cannot disagree about what a
//! key is.

use std::collections::HashSet;
use std::fmt;

use serde::de::{
    DeserializeOwned, DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor,
};
use serde::Deserialize;
use serde_json::{Map, Value};

/// Maximum nesting of arrays and objects.
pub const MAX_DEPTH: usize = 64;

/// Decodes `data` strictly into `T`, which must be encoded as a JSON object.
///
/// serde-derived structs also accept a JSON *array* (fields by position);
/// for a security document that is a second, unintended syntax, so the top
/// level is forced through an object here and nested structs go through
/// [`nested_object`].
pub fn object_from_slice<T: DeserializeOwned>(data: &[u8]) -> Result<T, String> {
    validate(data)?;
    let map: Map<String, Value> = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    serde_json::from_value(Value::Object(map)).map_err(|e| e.to_string())
}

/// Decodes `data` strictly into a list of `T`, each encoded as a JSON object.
pub fn objects_from_slice<T: DeserializeOwned>(data: &[u8]) -> Result<Vec<T>, String> {
    validate(data)?;
    let maps: Vec<Map<String, Value>> = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    maps.into_iter()
        .enumerate()
        .map(|(i, m)| {
            serde_json::from_value(Value::Object(m)).map_err(|e| format!("element {i}: {e}"))
        })
        .collect()
}

/// `deserialize_with` helper for an optional nested struct: accepts a JSON
/// object or `null`, never an array.
pub fn nested_object<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    Option::<Map<String, Value>>::deserialize(d)?
        .map(|m| serde_json::from_value(Value::Object(m)).map_err(D::Error::custom))
        .transpose()
}

/// Structural validation only.
pub fn validate(data: &[u8]) -> Result<(), String> {
    let mut de = serde_json::Deserializer::from_slice(data);
    Walk { depth: 0 }
        .deserialize(&mut de)
        .map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())
}

#[derive(Clone, Copy)]
struct Walk {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for Walk {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let depth = self.depth + 1;
        if depth > MAX_DEPTH {
            return Err(A::Error::custom("nesting too deep"));
        }
        while seq.next_element_seed(Walk { depth })?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let depth = self.depth + 1;
        if depth > MAX_DEPTH {
            return Err(A::Error::custom("nesting too deep"));
        }
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.contains(&key) {
                return Err(A::Error::custom(format_args!(
                    "duplicate object key {key:?}"
                )));
            }
            map.next_value_seed(Walk { depth })?;
            seen.insert(key);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_ordinary_documents() {
        for doc in [
            r#"{}"#,
            r#"[]"#,
            r#"{"a":1,"b":[true,null,{"c":"x"}],"d":-2.5}"#,
            " 1 ",
            r#""s""#,
        ] {
            validate(doc.as_bytes()).unwrap_or_else(|e| panic!("{doc}: {e}"));
        }
    }

    #[test]
    fn rejects_duplicate_keys_at_any_depth() {
        for doc in [
            r#"{"a":1,"a":2}"#,
            r#"{"a":{"b":1,"b":1}}"#,
            r#"[{"x":[{"k":0,"k":0}]}]"#,
            // The same key spelled with an escape is still the same key.
            r#"{"a":1,"\u0061":2}"#,
        ] {
            let err = validate(doc.as_bytes()).unwrap_err();
            assert!(err.contains("duplicate object key"), "{doc}: {err}");
        }
        // Same key in sibling objects is fine.
        validate(br#"[{"a":1},{"a":2}]"#).unwrap();
    }

    #[test]
    fn rejects_trailing_data_and_garbage() {
        for doc in ["{} {}", "{}x", "", "{", r#"{"a":}"#, "[1,]", "nul"] {
            assert!(validate(doc.as_bytes()).is_err(), "{doc:?}");
        }
        assert!(validate(&[b'"', 0xff, b'"']).is_err());
    }

    #[test]
    fn structs_must_be_objects() {
        #[derive(Debug, PartialEq, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Inner {
            a: u32,
        }
        #[derive(Debug, PartialEq, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Outer {
            #[serde(default, deserialize_with = "nested_object")]
            inner: Option<Inner>,
            #[serde(default)]
            n: u32,
        }
        assert_eq!(
            object_from_slice::<Outer>(br#"{"inner":{"a":1},"n":2}"#).unwrap(),
            Outer {
                inner: Some(Inner { a: 1 }),
                n: 2
            }
        );
        assert_eq!(
            object_from_slice::<Outer>(br#"{"inner":null}"#).unwrap(),
            Outer { inner: None, n: 0 }
        );
        assert_eq!(
            object_from_slice::<Outer>(b"{}").unwrap(),
            Outer { inner: None, n: 0 }
        );
        // Positional (array) encodings of structs are refused at every level.
        assert!(object_from_slice::<Outer>(b"[]").is_err());
        assert!(object_from_slice::<Outer>(br#"[{"a":1},2]"#).is_err());
        assert!(object_from_slice::<Outer>(br#"{"inner":[1]}"#).is_err());
        assert!(object_from_slice::<Outer>(br#"{"inner":{"a":1,"b":2}}"#).is_err());
        assert_eq!(
            objects_from_slice::<Inner>(br#"[{"a":1},{"a":2}]"#).unwrap(),
            [Inner { a: 1 }, Inner { a: 2 }]
        );
        assert!(objects_from_slice::<Inner>(br#"[[1]]"#).is_err());
        assert!(objects_from_slice::<Inner>(br#"{"a":1}"#).is_err());
        assert!(objects_from_slice::<Inner>(br#"[{"a":1,"a":1}]"#).is_err());
    }

    #[test]
    fn bounds_depth() {
        let ok = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
        validate(ok.as_bytes()).unwrap();
        let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert!(validate(deep.as_bytes()).unwrap_err().contains("too deep"));
        let mixed = format!("{}1{}", r#"{"a":["#.repeat(40), "]}".repeat(40));
        assert!(validate(mixed.as_bytes()).is_err());
    }
}
