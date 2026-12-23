//! A JSON document as a value, for the documents that are small and read as
//! a whole.

use super::reader::{Error, Event, Reader};

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    /// A number, as written.
    Number(Vec<u8>),
    String(Vec<u8>),
    /// The keys are in the order of the document; one may be there twice.
    Object(Vec<(Vec<u8>, JsonValue)>),
    Array(Vec<JsonValue>),
}

impl JsonValue {
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(o) => o.iter().find(|(k, _)| k == key.as_bytes()).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&[u8]> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Number(n) => std::str::from_utf8(n)
                .ok()
                .and_then(|n| n.parse::<i64>().ok().or_else(|| n.parse::<f64>().ok().map(|f| f as i64))),
            _ => None,
        }
    }
}

/// Reads `input`, a complete document.
pub fn parse_tree(input: &[u8]) -> Result<JsonValue, Error> {
    let mut reader = Reader::new(input);
    // The open containers, each with the key it is under in the one around it.
    let mut open: Vec<(Vec<u8>, JsonValue)> = Vec::new();
    let mut key = Vec::new();
    let mut root = JsonValue::Null;
    while let Some(event) = reader.next()? {
        let value = match event {
            Event::Null => JsonValue::Null,
            Event::Bool(value) => JsonValue::Bool(value),
            Event::Number(text) => JsonValue::Number(text.to_vec()),
            Event::String(text) => JsonValue::String(text.into_owned()),
            Event::Key(text) => {
                key = text.into_owned();
                continue;
            }
            Event::StartObject => {
                open.push((std::mem::take(&mut key), JsonValue::Object(Vec::new())));
                continue;
            }
            Event::StartArray => {
                open.push((std::mem::take(&mut key), JsonValue::Array(Vec::new())));
                continue;
            }
            Event::End => {
                let (its_key, container) = open.pop().expect("an open container");
                key = its_key;
                container
            }
        };
        match open.last_mut() {
            Some((_, JsonValue::Object(members))) => members.push((std::mem::take(&mut key), value)),
            Some((_, JsonValue::Array(elements))) => elements.push(value),
            _ => root = value,
        }
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document() {
        let text = |s: &str| s.as_bytes().to_vec();
        let number = |n: &str| JsonValue::Number(text(n));
        let value = parse_tree(br#"{"a": [1, "b", [], null], "o": {"k": {"c": true}, "d": 2}, "a": 3.5}"#).unwrap();
        let inner = JsonValue::Object(vec![
            (text("k"), JsonValue::Object(vec![(text("c"), JsonValue::Bool(true))])),
            (text("d"), number("2")),
        ]);
        let array = vec![number("1"), JsonValue::String(text("b")), JsonValue::Array(vec![]), JsonValue::Null];
        assert_eq!(
            value,
            JsonValue::Object(vec![
                (text("a"), JsonValue::Array(array)),
                (text("o"), inner),
                (text("a"), number("3.5")),
            ])
        );
        assert_eq!(value.get("o").and_then(|o| o.get("d")).and_then(JsonValue::as_i64), Some(2));
        assert_eq!(value.get("missing"), None);
        assert_eq!(number("3.5").as_i64(), Some(3));
        assert_eq!(parse_tree(b"\"x\"").unwrap().as_str(), Some(&b"x"[..]));
        assert_eq!(parse_tree(b"{} x"), Err("parse error: trailing garbage"));
    }
}
