//! What a schema of the document declares, for reading text (query strings,
//! headers, form fields, XML) into the JSON value the schema describes.

use serde_json::{Map, Value};

use super::document::follow_references;
use super::spec::CompiledSchema;

/// A schema of the document, its `$ref`s followed; or no schema, which is
/// what the document says of a value it does not declare. That one declares
/// no type, no items and no properties.
#[derive(Clone, Copy)]
pub struct Schema<'d> {
    /// The document, which the references of the schema point into.
    document: &'d Value,
    declared: Option<&'d Value>,
}

impl<'d> Schema<'d> {
    /// `written` is the schema where the document has it: often a `$ref`.
    pub fn new(document: &'d Value, written: Option<&'d Value>) -> Self {
        Schema { document, declared: written.map(|schema| follow_references(document, schema)) }
    }

    pub fn of(compiled: Option<&'d CompiledSchema>, document: &'d Value) -> Self {
        Self::new(document, compiled.map(|schema| &schema.written))
    }

    /// No schema, for a value this one does not declare.
    pub fn undeclared(self) -> Self {
        Self::new(self.document, None)
    }

    pub fn keyword(self, name: &str) -> Option<&'d Value> {
        self.declared?.get(name)
    }

    /// The types `type` lists (it may be a string or an array).
    pub fn types(self) -> Vec<&'d str> {
        match self.keyword("type") {
            Some(Value::String(t)) => vec![t.as_str()],
            Some(Value::Array(ts)) => ts.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        }
    }

    pub fn is_array(self) -> bool {
        self.types().contains(&"array")
    }

    pub fn is_object(self) -> bool {
        self.types().contains(&"object") || self.keyword("properties").is_some()
    }

    /// The schema of the items of an array.
    pub fn items(self) -> Self {
        Self::new(self.document, self.keyword("items"))
    }

    pub fn property(self, name: &str) -> Self {
        Self::new(self.document, self.keyword("properties").and_then(|properties| properties.get(name)))
    }

    /// The names of the properties declared, with their schemas as written.
    pub fn properties(self) -> Option<&'d Map<String, Value>> {
        self.keyword("properties")?.as_object()
    }

    /// The JSON value `text` stands for under this schema.
    ///
    /// A `type: string` schema never reinterprets its input, so values like
    /// `123`, `true` or `null` stay strings. When several types are allowed,
    /// the most specific parse that succeeds wins. Text is never the JSON
    /// `null`: OpenAPI does not say how a parameter would carry one, and
    /// reading `null` or an empty value as `null` let it skip the string's
    /// own constraints (`pattern`, `minLength`) under `type: [string,
    /// "null"]`.
    ///
    /// Without a declared type (OpenAPI 3.0.4: "JSON Schema keywords and
    /// formats do NOT implicitly require the expected type"), the text is a
    /// string, or a number or a boolean when it is written as one. It is
    /// never parsed into an object, an array or `null`, nor stripped of
    /// quotes: the text was parsed as JSON, so `{"q": "<script>"}` became an
    /// object, which the string keywords of the schema (`pattern`,
    /// `maxLength`) do not look at. The two readings of a number or a
    /// boolean differ only for text that carries nothing but that literal.
    pub fn value_of(self, text: &str) -> Value {
        let types = self.types();
        if types.is_empty() {
            return number_or_boolean(text).unwrap_or_else(|| Value::String(text.to_string()));
        }

        if types.contains(&"integer") {
            if let Ok(i) = text.parse::<i64>() {
                return Value::from(i);
            }
            if let Ok(u) = text.parse::<u64>() {
                return Value::from(u);
            }
        }
        if types.contains(&"number")
            && let Some(n) = text.parse::<f64>().ok().and_then(serde_json::Number::from_f64)
        {
            return Value::Number(n);
        }
        if types.contains(&"boolean") {
            match text {
                "true" => return Value::Bool(true),
                "false" => return Value::Bool(false),
                _ => {}
            }
        }
        if types.contains(&"string") {
            return Value::String(text.to_string());
        }
        if (types.contains(&"object") || types.contains(&"array"))
            && let Ok(v) = super::value::from_str(text)
        {
            return v;
        }

        // Nothing matched: hand the text to the validator so it reports the
        // type mismatch.
        Value::String(text.to_string())
    }
}

/// `true`, `false`, or a JSON number written without spaces.
fn number_or_boolean(text: &str) -> Option<Value> {
    match text {
        "true" => Some(Value::Bool(true)),
        "false" => Some(Value::Bool(false)),
        _ if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit() || b"+-.eE".contains(&b)) => {
            super::value::from_str(text).ok().filter(Value::is_number)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn value_of(text: &str, schema: Option<Value>) -> Value {
        Schema::new(&Value::Null, schema.as_ref()).value_of(text)
    }

    #[test]
    fn references_are_followed() {
        let document = json!({"components": {"schemas": {
            "List": {"type": "array", "items": {"$ref": "#/components/schemas/A"}},
            "A": {"$ref": "#/components/schemas/B"}, "B": {"type": "integer"}
        }}});
        let list = Schema::new(&document, Some(&document["components"]["schemas"]["List"]));
        assert!(list.is_array());
        assert_eq!(list.items().types(), ["integer"]);
        assert_eq!(list.property("x").types(), [""; 0]);
    }

    #[test]
    fn text_by_type() {
        for (text, schema, expected) in [
            ("12", json!({"type": "integer"}), json!(12)),
            ("12", json!({"type": "string"}), json!("12")),
            ("1.5", json!({"type": "number"}), json!(1.5)),
            ("true", json!({"type": "boolean"}), json!(true)),
            ("", json!({"type": ["integer", "null"]}), json!("")),
            ("null", json!({"type": ["string", "null"]}), json!("null")),
            ("x", json!({"type": "integer"}), json!("x")),
        ] {
            assert_eq!(value_of(text, Some(schema)), expected, "{text}");
        }
    }

    /// Without a type, only a number or a boolean literal is not a string
    /// (objects, arrays, null and quoted strings were parsed as JSON).
    #[test]
    fn text_without_a_type() {
        for (text, expected) in [
            ("12", json!(12)),
            ("-1.5e3", json!(-1500.0)),
            ("true", json!(true)),
            ("abc", json!("abc")),
            ("[1]", json!("[1]")),
            (r#"{"q": "<script>"}"#, json!(r#"{"q": "<script>"}"#)),
            ("null", json!("null")),
            (r#""abc""#, json!(r#""abc""#)),
            (" 1", json!(" 1")),
            ("01", json!("01")),
            ("1e999", json!("1e999")),
            ("", json!("")),
        ] {
            assert_eq!(value_of(text, None), expected, "{text}");
            assert_eq!(value_of(text, Some(json!({"maxLength": 3}))), expected, "{text}");
        }
    }
}
