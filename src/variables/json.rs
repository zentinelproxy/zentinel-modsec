//! The JSON request body processor: flattens a body into `ARGS_POST` while it
//! is parsed.
//!
//! Every scalar becomes one argument named by its path, prefixed with `json.`
//! and joined with `.`, with array indices as path segments, the naming
//! libmodsecurity uses, so CRS exclusions written as `ARGS:json.user.name`
//! keep working:
//!
//! ```text
//! {"user": {"name": "bob"}, "tags": ["a", "b"]}
//!   -> json.user.name = bob
//!      json.tags.0    = a
//!      json.tags.1    = b
//! ```
//!
//! **Arguments are added as they are parsed.** libmodsecurity v3 parses with
//! yajl's callbacks and adds each scalar as yajl reaches it
//! (`src/request_body_processor/json.cc`), so a body that turns out to be
//! malformed keeps every complete key and value before the error, and
//! `REQBODY_ERROR` is still set. A body cut short by
//! `SecRequestBodyLimitAction ProcessPartial` or by a proxy's inspection
//! limit is the common case: parsing the whole document first and flattening
//! it afterwards left `ARGS_POST` empty for it, and every `ARGS` rule had
//! nothing to inspect. A string cut off at the end is not added, as in v3.
//!
//! **Duplicate keys are all kept.** `serde_json::Value` stores objects in a
//! map, so `{"a":"<payload>","a":"safe"}` would collapse to `a = safe`, while
//! an origin application whose parser keeps the first occurrence receives the
//! payload. Keys arrive here as a stream, so every value sent is inspected,
//! in document order.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

use super::collection::HashMapCollection;

/// Most arguments extracted from a single JSON body.
///
/// A hostile body can be small on the wire and still expand into an enormous
/// number of arguments, `[[[...]]]` or a long array of scalars, each of which
/// would then be run through every rule's operator. The cap bounds that work;
/// exceeding it is reported as a body-processor error rather than silently
/// truncating, since a partially inspected body is not a safe body.
pub(super) const MAX_JSON_ARGS: usize = 4096;

/// Deepest JSON nesting the processor descends.
///
/// `serde_json` refuses to parse beyond its own recursion limit (128); this
/// lower limit is reported as a processing limit.
pub(super) const MAX_JSON_DEPTH: usize = 64;

/// Flatten the JSON document `body` into `args`.
///
/// Returns the reason the body could not be processed in full. The arguments
/// added before that point stay in `args`.
pub(super) fn flatten_json_body(body: &[u8], args: &mut HashMapCollection) -> Result<(), String> {
    let mut flattener = Flattener {
        path: String::from("json"),
        args,
        count: 0,
        limit_hit: false,
    };
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let parsed = Node {
        flattener: &mut flattener,
        depth: 0,
    }
    .deserialize(&mut deserializer)
    .and_then(|()| deserializer.end());

    match parsed {
        Ok(()) => Ok(()),
        Err(_) if flattener.limit_hit => Err(format!(
            "JSON body exceeded processing limits ({MAX_JSON_ARGS} arguments or \
             {MAX_JSON_DEPTH} levels of nesting); only part of the body was inspected"
        )),
        Err(e) => Err(format!("JSON parsing error: {e}")),
    }
}

/// What is shared while one body is flattened.
struct Flattener<'a> {
    /// The path of the value being parsed. Restored after each value, so one
    /// buffer serves the whole document.
    path: String,
    args: &'a mut HashMapCollection,
    count: usize,
    /// Whether parsing stopped at [`MAX_JSON_ARGS`] or [`MAX_JSON_DEPTH`].
    limit_hit: bool,
}

impl Flattener<'_> {
    /// Add the scalar at the current path. `null` adds an empty value rather
    /// than nothing, so a rule testing for the presence of a key still sees it.
    fn push<E: de::Error>(&mut self, value: String) -> Result<(), E> {
        if self.count >= MAX_JSON_ARGS {
            return Err(self.limit());
        }
        self.count += 1;
        self.args.add(self.path.clone(), value);
        Ok(())
    }

    fn limit<E: de::Error>(&mut self) -> E {
        self.limit_hit = true;
        E::custom("JSON processing limit reached")
    }
}

/// One value of the document, at `depth` (the document itself is at 0).
struct Node<'f, 'a> {
    flattener: &'f mut Flattener<'a>,
    depth: usize,
}

impl<'a> Node<'_, 'a> {
    /// The node for a child of this one, whose path segment has been pushed.
    fn child(&mut self) -> Node<'_, 'a> {
        Node {
            flattener: &mut *self.flattener,
            depth: self.depth + 1,
        }
    }

    fn scalar<E: de::Error>(self, value: String) -> Result<(), E> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.flattener.limit());
        }
        self.flattener.push(value)
    }
}

impl<'de> DeserializeSeed<'de> for Node<'_, '_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        self.scalar(String::new())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        self.scalar(String::new())
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    // Numbers keep their exact value: integers do not go through f64.
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        self.scalar(v.to_string())
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<(), E> {
        self.scalar(v)
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut seq: A) -> Result<(), A::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.flattener.limit());
        }
        let mut index = 0usize;
        loop {
            let restore = self.flattener.path.len();
            self.flattener.path.push('.');
            self.flattener.path.push_str(&index.to_string());
            let next = seq.next_element_seed(self.child());
            self.flattener.path.truncate(restore);
            if next?.is_none() {
                return Ok(());
            }
            index += 1;
        }
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<(), A::Error> {
        if self.depth > MAX_JSON_DEPTH {
            return Err(self.flattener.limit());
        }
        // Each key arrives on its own, so a duplicated key adds every value
        // under the same name.
        while let Some(key) = map.next_key::<String>()? {
            let restore = self.flattener.path.len();
            self.flattener.path.push('.');
            self.flattener.path.push_str(&key);
            let value = map.next_value_seed(self.child());
            self.flattener.path.truncate(restore);
            value?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The arguments `body` gives, in order, and whether it was processed in
    /// full.
    fn flatten(body: &str) -> (Vec<(String, String)>, Result<(), String>) {
        let mut args = HashMapCollection::new();
        let result = flatten_json_body(body.as_bytes(), &mut args);
        let args = args
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        (args, result)
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_document_is_flattened_by_path() {
        let (args, result) =
            flatten(r#"{"user":{"name":"bob"},"tags":["a","b"],"n":null,"t":true}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(
            args,
            pairs(&[
                ("json.user.name", "bob"),
                ("json.tags.0", "a"),
                ("json.tags.1", "b"),
                ("json.n", ""),
                ("json.t", "true"),
            ])
        );
    }

    #[test]
    fn duplicate_keys_are_all_kept_in_order() {
        let (args, result) = flatten(r#"{"a":"first","a":"second"}"#);
        assert_eq!(result, Ok(()));
        assert_eq!(args, pairs(&[("json.a", "first"), ("json.a", "second")]));
    }

    #[test]
    fn numbers_keep_their_value() {
        let (args, _) = flatten(r#"{"big":9007199254740993,"neg":-7,"f":1.5}"#);
        assert_eq!(
            args,
            pairs(&[
                ("json.big", "9007199254740993"),
                ("json.neg", "-7"),
                ("json.f", "1.5"),
            ])
        );
    }

    #[test]
    fn a_scalar_document_is_one_argument() {
        assert_eq!(flatten(r#""x""#).0, pairs(&[("json", "x")]));
    }

    /// The case of zentinelproxy/zentinel-modsec#188: a body cut short keeps
    /// what was complete before the cut, and is still an error.
    #[test]
    fn a_truncated_body_keeps_the_values_before_the_cut() {
        let (args, result) = flatten(r#"{"payload":"' OR '1'='1","nested":{"a":[1,2"#);
        assert!(result.unwrap_err().starts_with("JSON parsing error"));
        assert_eq!(
            args,
            pairs(&[
                ("json.payload", "' OR '1'='1"),
                ("json.nested.a.0", "1"),
                ("json.nested.a.1", "2"),
            ]),
            "a number at the end of the input is complete, as \
             `yajl_complete_parse` flushes it in v3"
        );
    }

    #[test]
    fn a_string_cut_off_at_the_end_is_not_added() {
        let (args, result) = flatten(r#"{"q":"' OR '1'='1","pad":"aaaa"#);
        assert!(result.is_err());
        assert_eq!(args, pairs(&[("json.q", "' OR '1'='1")]));
    }

    #[test]
    fn trailing_garbage_keeps_the_document_and_is_an_error() {
        let (args, result) = flatten(r#"{"q":"x"} junk"#);
        assert!(result.unwrap_err().starts_with("JSON parsing error"));
        assert_eq!(args, pairs(&[("json.q", "x")]));
    }

    #[test]
    fn the_argument_cap_keeps_the_first_arguments() {
        let body = format!("[{}]", vec!["1"; MAX_JSON_ARGS + 10].join(","));
        let (args, result) = flatten(&body);
        assert!(result.unwrap_err().contains("processing limits"));
        assert_eq!(args.len(), MAX_JSON_ARGS);
    }

    #[test]
    fn the_depth_limit_is_a_processing_limit() {
        let at_limit = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        assert_eq!(flatten(&at_limit).1, Ok(()));

        let over = format!(
            "[\"x\",{}1{}]",
            "[".repeat(MAX_JSON_DEPTH),
            "]".repeat(MAX_JSON_DEPTH)
        );
        let (args, result) = flatten(&over);
        assert!(result.unwrap_err().contains("processing limits"));
        assert_eq!(args, pairs(&[("json.0", "x")]));
    }
}
