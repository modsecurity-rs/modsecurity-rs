//! The JSON request body processor: every scalar of the document becomes an
//! `ARGS` entry (origin "JSON") named after its path, e.g. `json.a.b` for
//! `{"a":{"b":1}}` and `json.a.array_0` for `{"a":[1]}`.
//!
//! The parser reads the whole body and gives each argument to a callback.
//! The callback returns `false` to stop parsing (at the argument limit):
//! the arguments given so far stay, and the error is the one yajl reports
//! for a cancelled parse.
//!
//! An error is the parser's text (yajl's) on one line, without the line
//! feed yajl ends it with, and after it the reason the processor stopped
//! for, if it did: `parse error: client cancelled parse via callback
//! return value. Parsing depth limit exceeded`.
//!
//! The names of the arguments of one body have a limit on their total size
//! (`crate::names`); past it, parsing stops with an error.

use std::ops::Range;

use modsecurity_compat::json::{JsonHandler, parse};

use crate::names::NameBudget;

const JSON_DEPTH_LIMIT_DEFAULT: u32 = 10000;
const JSON_DEPTH_LIMIT_EXCEEDED_MSG: &str = "Parsing depth limit exceeded";
const JSON_NAMES_LIMIT_EXCEEDED_MSG: &str = "Argument names too long";

/// Adds `reason` to `error` as a sentence of its own.
fn add_reason(error: &mut String, reason: &str) {
    if !error.ends_with('.') {
        error.push('.');
    }
    error.push(' ');
    error.push_str(reason);
}

/// An open array or object.
#[derive(Debug)]
enum JsonContainer {
    /// An array: where its part of the path starts, where its element
    /// number starts (after `.array_`), and the number of elements seen.
    Array { start: usize, number: usize, element_counter: usize },
    /// An object: where its part of the path starts.
    Map { start: usize },
}

impl JsonContainer {
    fn start(&self) -> usize {
        match self {
            JsonContainer::Array { start, .. } | JsonContainer::Map { start } => *start,
        }
    }
}

/// The state of the JSON body processor: the open containers, the path
/// they make, the current key and the depth limit.
#[derive(Debug)]
pub struct Json {
    containers: Vec<JsonContainer>,
    /// The name of the open containers, outermost first: for each, the
    /// key it was found under, then `.array_<element>` for an array or `.`
    /// for an object (`json.a.array_0.`). The name of a value is this,
    /// followed by its key in an object.
    path: Vec<u8>,
    current_key: Vec<u8>,
    max_depth: u32,
    depth_limit_exceeded: bool,
}

impl Default for Json {
    fn default() -> Self {
        Json {
            containers: Vec::new(),
            path: Vec::new(),
            current_key: Vec::new(),
            max_depth: JSON_DEPTH_LIMIT_DEFAULT,
            depth_limit_exceeded: false,
        }
    }
}

impl Json {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum nesting depth (`SecRequestBodyJsonDepthLimit`).
    pub fn set_max_depth(&mut self, d: u32) {
        self.max_depth = d;
    }

    /// Parses `body`, giving each argument (name, value) to `on_argument`
    /// in document order; `on_argument` returns `false` to stop parsing.
    /// Parsing also stops with an error when the names of the arguments of
    /// `body` exceed their allowance.
    pub fn parse(&mut self, body: &[u8], mut on_argument: impl FnMut(&[u8], &[u8]) -> bool) -> Result<(), String> {
        self.parse_with_spans(body, |name, value, _| on_argument(name, value))
    }

    /// [`Self::parse`], with where each value is in `body` (its text as
    /// written: a string with its quotes and escapes).
    pub fn parse_with_spans(
        &mut self,
        body: &[u8],
        on_argument: impl FnMut(&[u8], &[u8], Range<usize>) -> bool,
    ) -> Result<(), String> {
        let mut parser = JsonParser {
            json: self,
            on_argument,
            names: NameBudget::for_body(body.len()),
            names_too_long: false,
            value_at: 0..0,
        };
        let result = parse(body, &mut parser);
        let names_too_long = parser.names_too_long;
        result.map_err(|mut error| {
            // The parser ends its text with a line feed, as yajl does.
            error.truncate(error.trim_end_matches('\n').len());
            if self.depth_limit_exceeded {
                add_reason(&mut error, JSON_DEPTH_LIMIT_EXCEEDED_MSG);
            }
            if names_too_long {
                add_reason(&mut error, JSON_NAMES_LIMIT_EXCEEDED_MSG);
            }
            error
        })
    }

    /// Whether the innermost container is an array.
    fn is_previous_array(&self) -> bool {
        matches!(self.containers.last(), Some(JsonContainer::Array { .. }))
    }

    /// Takes the current key onto the path: `json` outside any container,
    /// nothing inside an array, and `empty-key` for an empty key in an
    /// object.
    fn push_current_key(&mut self) {
        if self.containers.is_empty() {
            self.path.extend_from_slice(b"json");
        } else if self.current_key.is_empty() {
            if !self.is_previous_array() {
                self.path.extend_from_slice(b"empty-key");
            }
        } else {
            self.path.append(&mut self.current_key);
        }
    }

    /// Counts an element of the innermost container if it is an array:
    /// the number in the path is the next element's.
    fn count_array_element(&mut self) {
        if let Some(JsonContainer::Array { number, element_counter, .. }) = self.containers.last_mut() {
            *element_counter += 1;
            self.path.truncate(*number);
            write_number(&mut self.path, *element_counter);
        }
    }

    /// Opens an object or an array, named after the current key; `false`
    /// past the depth limit.
    fn start_container(&mut self, array: bool) -> bool {
        let start = self.path.len();
        self.push_current_key();
        self.containers.push(if array {
            self.path.extend_from_slice(b".array_");
            let number = self.path.len();
            self.path.push(b'0');
            JsonContainer::Array { start, number, element_counter: 0 }
        } else {
            self.path.push(b'.');
            JsonContainer::Map { start }
        });
        if self.containers.len() > self.max_depth as usize {
            self.depth_limit_exceeded = true;
            return false;
        }
        true
    }

    /// Closes the innermost object or array.
    fn end_container(&mut self) -> bool {
        if let Some(container) = self.containers.pop() {
            self.path.truncate(container.start());
        }
        self.count_array_element();
        true
    }
}

/// Appends `n` in decimal.
fn write_number(out: &mut Vec<u8>, n: usize) {
    use std::io::Write;
    let _ = write!(out, "{n}");
}

/// A parse in progress: the processor's state and the caller's callback.
struct JsonParser<'j, F> {
    json: &'j mut Json,
    on_argument: F,
    /// What is left of the allowance of argument names of the body.
    names: NameBudget,
    /// Parsing stopped because the names exceeded their allowance.
    names_too_long: bool,
    /// Where the value being given is in the body.
    value_at: Range<usize>,
}

impl<F: FnMut(&[u8], &[u8], Range<usize>) -> bool> JsonParser<'_, F> {
    /// Passes a scalar to the sink, named after its path; `false` cancels
    /// the parse (the sink refused it, or the name does not fit in what is
    /// left of the allowance of names).
    fn add_argument(&mut self, value: &[u8]) -> bool {
        let json = &mut *self.json;
        let containers_path = json.path.len();
        if json.is_previous_array() {
            // The element's name is the array's path, with its number.
            let name_len = containers_path;
            if !self.names.take(name_len) {
                json.count_array_element();
                self.names_too_long = true;
                return false;
            }
            let accepted = (self.on_argument)(&json.path, value, self.value_at.clone());
            json.count_array_element();
            return accepted;
        }
        json.push_current_key();
        let fits = self.names.take(json.path.len());
        let accepted = fits && (self.on_argument)(&json.path, value, self.value_at.clone());
        json.path.truncate(containers_path);
        if !fits {
            self.names_too_long = true;
        }
        accepted
    }
}

impl<F: FnMut(&[u8], &[u8], Range<usize>) -> bool> JsonHandler for JsonParser<'_, F> {
    fn value_at(&mut self, span: Range<usize>) {
        self.value_at = span;
    }

    /// `null`: an argument with an empty value.
    fn null(&mut self) -> bool {
        self.add_argument(b"")
    }

    fn boolean(&mut self, v: bool) -> bool {
        self.add_argument(if v { b"true" } else { b"false" })
    }

    /// A number, as written in the document.
    fn number(&mut self, raw: &[u8]) -> bool {
        self.add_argument(raw)
    }

    fn string(&mut self, s: &[u8]) -> bool {
        self.add_argument(s)
    }

    /// An object starts, named after the current key.
    fn start_map(&mut self) -> bool {
        self.json.start_container(false)
    }

    /// A key of an object: the last part of the name of the value that
    /// follows.
    fn map_key(&mut self, key: &[u8]) -> bool {
        // The buffer is kept: its bytes are moved into the path, not it.
        self.json.current_key.clear();
        self.json.current_key.extend_from_slice(key);
        true
    }

    /// An object ends: the names go back to those of the container
    /// around it.
    fn end_map(&mut self) -> bool {
        self.json.end_container()
    }

    fn start_array(&mut self) -> bool {
        self.json.start_container(true)
    }

    fn end_array(&mut self) -> bool {
        self.json.end_container()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::{NAMES_BASE, NAMES_PER_BODY_BYTE};

    /// Parses `body`: the number of arguments, the total size of their
    /// names, and the result.
    fn names(body: &[u8]) -> (usize, usize, Result<(), String>) {
        let (mut count, mut total) = (0, 0);
        let result = Json::new().parse(body, |name, _| {
            count += 1;
            total += name.len();
            true
        });
        (count, total, result)
    }

    /// `{"<prefix><key>":[<values>]}`, with `[`, `]` around the values
    /// `depth` times.
    fn document(key: &str, depth: usize, values: usize) -> Vec<u8> {
        let values = vec!["1"; values].join(",");
        format!("{{\"{key}\":{}{values}{}}}", "[".repeat(depth), "]".repeat(depth)).into_bytes()
    }

    /// Each argument comes with its text in the body.
    #[test]
    fn arguments_with_where_their_values_are() {
        let body = br#"{"a":{"b":"x\u0041"},"c":[1,null],"d":true}"#;
        let mut got = Vec::new();
        Json::new()
            .parse_with_spans(body, |name, value, span| {
                got.push((name.to_vec(), value.to_vec(), body[span].to_vec()));
                true
            })
            .unwrap();
        let expected: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = [
            ("json.a.b", "xA", r#""x\u0041""#),
            ("json.c.array_0", "1", "1"),
            ("json.c.array_1", "", "null"),
            ("json.d", "true", "true"),
        ]
        .iter()
        .map(|(n, v, t)| (n.as_bytes().to_vec(), v.as_bytes().to_vec(), t.as_bytes().to_vec()))
        .collect();
        assert_eq!(got, expected);
    }

    /// A long key over many values is repeated in the name of each: the
    /// names stop at their allowance, with an error. A body that only
    /// gives some of its arguments always reports an error.
    #[test]
    fn total_size_of_names_is_bounded() {
        let body = document(&"k".repeat(64 << 10), 1, 10_000);
        let (count, total, result) = names(&body);
        assert_eq!(
            result.unwrap_err(),
            "parse error: client cancelled parse via callback return value. Argument names too long"
        );
        assert!(total <= NAMES_BASE + NAMES_PER_BODY_BYTE * body.len(), "{total}");
        assert!(count < 10_000, "{count}");

        // Names 25 times the size of the body (four arrays deep under a
        // key, a one-digit number each) are all given.
        let body = document("instances", 4, 100_000);
        let (count, total, result) = names(&body);
        assert_eq!(result, Ok(()));
        assert_eq!(count, 100_000);
        assert!(total > NAMES_BASE && total > 20 * body.len(), "{total}");
    }
}
