//! Decoding of `application/x-www-form-urlencoded` bodies into JSON, driven
//! by the media type's schema and `encoding` object.

use std::collections::HashMap;

use serde_json::{Map, Value};

use super::error::{ErrorClass, Location, Violation};
use super::schema::Schema;
use super::{brackets, content_type, path};

/// RFC 3986 reserved characters, which a field may only contain unencoded
/// when its encoding sets `allowReserved: true`. Without `+`: in a form
/// body it is how a space is written (a plus sign is `%2B`), and what
/// every browser sends for one.
const RESERVED: &[char] = &[':', '/', '?', '#', '[', ']', '@', '!', '$', '&', '\'', '(', ')', '*', ',', ';', '='];

/// Decode a form body into a JSON object suitable for schema validation.
/// `encoding` is the object of that name of the media type.
pub fn decode(raw: &[u8], schema: Schema<'_>, encoding: Option<&Value>) -> Result<Value, Vec<Violation>> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| vec![invalid_encoding("", "invalid_utf8", "Form body is not valid UTF-8".to_string())])?;

    // The fields by name, in the order of the body (their errors are
    // reported in it); `positions` is where each name is among them.
    let mut fields: Vec<(String, Vec<Occurrence>)> = Vec::new();
    let mut positions: HashMap<String, usize> = HashMap::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_key).map_err(|e| {
            vec![invalid_encoding(
                "",
                "percent_encoding",
                format!("Malformed URL encoding in field name '{raw_key}': {e}"),
            )]
        })?;
        let (top, path) = brackets::split(&key)
            .map_err(|e| vec![invalid_encoding("", "nesting", format!("Malformed field name '{key}': {e}"))])?;
        if path.len() > brackets::MAX_NESTING {
            return Err(vec![invalid_encoding(
                "",
                "nesting",
                format!("Field '{top}' is nested deeper than {} levels", brackets::MAX_NESTING),
            )]);
        }
        match positions.get(&top) {
            Some(&position) => fields[position].1.push((path, raw_value.to_string())),
            None => {
                positions.insert(top.clone(), fields.len());
                fields.push((top, vec![(path, raw_value.to_string())]));
            }
        }
    }

    let mut errors = Vec::new();
    let mut object = Map::new();

    for (name, occurrences) in fields {
        let field_encoding = Encoding::new(encoding.and_then(|e| e.get(&name)));
        let field_path = format!("/{name}");

        match decode_field(&name, &occurrences, schema.property(&name), &field_encoding) {
            Ok(value) => {
                object.insert(name, value);
            }
            Err(e) => errors.push(match e {
                FieldError::Encoding(msg) => invalid_encoding(&field_path, "percent_encoding", msg),
                FieldError::Nesting(msg) => {
                    invalid_encoding(&field_path, "nesting", format!("Field '{name}' is malformed: {msg}"))
                }
                FieldError::Syntax(msg) => {
                    Violation::new(Location::Body, ErrorClass::InvalidSyntax, Some("invalid_json"), &field_path, msg)
                }
                FieldError::Reserved => invalid_encoding(
                    &field_path,
                    "reserved_characters",
                    format!("Field '{name}' contains reserved characters but its encoding does not set allowReserved"),
                ),
            }),
        }
    }

    if errors.is_empty() { Ok(Value::Object(object)) } else { Err(errors) }
}

enum FieldError {
    Encoding(String),
    /// Bracketed names that do not make one structure.
    Nesting(String),
    Syntax(String),
    Reserved,
}

/// One occurrence of a field: its bracket path and still-encoded value.
type Occurrence = (Vec<String>, String);

/// How the document says a field is written: an Encoding Object, with its
/// defaults.
struct Encoding<'d> {
    /// The field is a document of this type.
    content_type: Option<&'d str>,
    allow_reserved: bool,
    /// What separates the items of an array, when the style packs several
    /// items into one value.
    delimiter: Option<char>,
}

impl<'d> Encoding<'d> {
    fn new(written: Option<&'d Value>) -> Self {
        let text = |key: &str| written.and_then(|e| e.get(key)).and_then(Value::as_str);
        let flag = |key: &str| written.and_then(|e| e.get(key)).and_then(Value::as_bool);
        let style = text("style").unwrap_or("form");
        let explode = flag("explode").unwrap_or(style == "form");
        Encoding {
            content_type: text("contentType"),
            allow_reserved: flag("allowReserved").unwrap_or(false),
            delimiter: match style {
                "pipeDelimited" => Some('|'),
                "spaceDelimited" => Some(' '),
                _ if !explode => Some(','),
                _ => None,
            },
        }
    }
}

fn decode_field(
    name: &str,
    occurrences: &[Occurrence],
    schema: Schema<'_>,
    encoding: &Encoding<'_>,
) -> Result<Value, FieldError> {
    // A field with its own content type is an embedded document. Given
    // more than once, each is validated: the validator sees them as an
    // array, which a schema for one document refuses. (The last was
    // validated alone.)
    if let Some(content_type) = encoding.content_type {
        let is_json = content_type.parse().is_ok_and(|m| content_type::is_json(&m));
        let document = |(_, raw): &Occurrence| {
            let decoded = percent_decode(raw).map_err(FieldError::Encoding)?;
            if !is_json {
                return Ok(Value::String(decoded));
            }
            super::value::from_str(&decoded)
                .map_err(|e| FieldError::Syntax(format!("Field '{name}' is not valid JSON: {e}")))
        };
        return Ok(one_or_all(occurrences.iter().map(document).collect::<Result<_, _>>()?));
    }

    // Bracketed keys (`content[0][name]`) build a nested structure.
    if occurrences.iter().any(|(path, _)| !path.is_empty()) {
        let mut value = Value::Null;
        for (path, raw) in occurrences {
            let decoded = decode_string(raw, encoding.allow_reserved, None)?;
            let item = brackets::schema_at(schema, path).value_of(&decoded);
            brackets::insert(&mut value, path, item).map_err(FieldError::Nesting)?;
        }
        return Ok(value);
    }

    if schema.is_array() {
        let items_schema = schema.items();
        let mut items = Vec::new();
        for (_, raw) in occurrences {
            let decoded = decode_string(raw, encoding.allow_reserved, encoding.delimiter)?;
            match encoding.delimiter {
                Some(delimiter) => items.extend(decoded.split(delimiter).map(|item| items_schema.value_of(item))),
                None => items.push(items_schema.value_of(&decoded)),
            }
        }
        return Ok(Value::Array(items));
    }

    let value = |(_, raw): &Occurrence| {
        decode_string(raw, encoding.allow_reserved, None).map(|decoded| schema.value_of(&decoded))
    };
    Ok(one_or_all(occurrences.iter().map(value).collect::<Result<_, _>>()?))
}

/// The value of a field given once; or all of them, as an array, for the
/// validator to report that the type does not match.
fn one_or_all(mut values: Vec<Value>) -> Value {
    if values.len() == 1 { values.remove(0) } else { Value::Array(values) }
}

/// Percent-decode a raw field value after checking the reserved-character
/// rule on its still-encoded form. `delimiter` is a style delimiter that is
/// allowed even though it is a reserved character.
fn decode_string(raw: &str, allow_reserved: bool, delimiter: Option<char>) -> Result<String, FieldError> {
    if !allow_reserved && raw.chars().any(|c| RESERVED.contains(&c) && Some(c) != delimiter) {
        return Err(FieldError::Reserved);
    }
    percent_decode(raw).map_err(FieldError::Encoding)
}

/// Strict percent-decoding: every `%` must be followed by two hex digits and
/// the result must be UTF-8. `+` decodes to a space.
fn percent_decode(input: &str) -> Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let byte =
                    path::escaped_byte(&bytes[i..]).ok_or_else(|| format!("invalid percent-escape at byte {i}"))?;
                out.push(byte);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "decoded value is not valid UTF-8".to_string())
}

fn invalid_encoding(target: &str, detail: &str, message: String) -> Violation {
    Violation::new(Location::Body, ErrorClass::InvalidEncoding, Some(detail), target, message)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// A body whose fields have no schema.
    fn decode_undeclared(body: &str) -> Result<Value, Vec<Violation>> {
        decode(body.as_bytes(), Schema::new(&Value::Null, None), None)
    }

    /// A body of fields that all have another name costs what it is long:
    /// each pair looked for its name among all the names before it.
    #[test]
    fn many_field_names() {
        let body: String = (0..150_000).map(|n| format!("f{n}=&")).collect();
        let start = std::time::Instant::now();
        let decoded = decode_undeclared(&body).unwrap();
        assert_eq!(decoded.as_object().unwrap().len(), 150_000);
        // 17 seconds in a release build when it was the square, 0.1 now.
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{:?}", start.elapsed());
        // A name twice is one field.
        let decoded = decode_undeclared("b=1&a=2&b=3").unwrap();
        assert_eq!(decoded, json!({"a": 2, "b": [1, 3]}));
    }

    #[test]
    fn malformed_names() {
        for name in ["a[b]c", "a[b", "a[b]]", "a[b][c"] {
            let error = &decode_undeclared(&format!("{name}=1")).unwrap_err()[0];
            assert_eq!(error.detail.as_deref(), Some("nesting"));
        }
    }

    /// A place given two values, or a value and a structure, is an error.
    #[test]
    fn a_place_is_given_one_value() {
        let decode_err = |body: &str| decode_undeclared(body).unwrap_err()[0].clone();
        for body in ["a[b]=1&a[b]=2", "a=1&a[b]=2", "a[b]=2&a=1", "a[b]=1&a[0]=2", "a[0]=1&a[b]=2", "a[0]=1&a[0]=2"] {
            let error = decode_err(body);
            assert_eq!(
                (error.class, error.detail.as_deref()),
                (ErrorClass::InvalidEncoding, Some("nesting")),
                "{body}"
            );
        }
        assert_eq!(
            decode_undeclared("a[]=1&a[]=2&b[x]=1&b[y]=2").unwrap(),
            json!({"a": [1, 2], "b": {"x": 1, "y": 2}})
        );
        // A field with its own content type, given twice: both documents.
        let schema = json!({"type": "object", "properties": {"j": {"type": "object"}}});
        let encoding = json!({"j": {"contentType": "application/json"}});
        let schema = Schema::new(&Value::Null, Some(&schema));
        let decoded = decode(b"j=%7B%22a%22%3A1%7D&j=%7B%7D", schema, Some(&encoding)).unwrap();
        assert_eq!(decoded, json!({"j": [{"a": 1}, {}]}));
    }

    #[test]
    fn sparse_index_and_deep_nesting_are_rejected() {
        let sparse = decode_undeclared("a[5]=1").unwrap_err();
        assert_eq!(sparse[0].class, ErrorClass::InvalidEncoding);
        let key = format!("a{}=1", "[b]".repeat(brackets::MAX_NESTING + 1));
        assert!(decode_undeclared(&key).is_err());
    }

    #[test]
    fn strict_percent_decoding() {
        assert_eq!(percent_decode("a+b%20c").unwrap(), "a b c");
        assert!(percent_decode("%zz").is_err());
        assert!(percent_decode("%2").is_err());
        // A sign is not a hex digit.
        assert!(percent_decode("%+A").is_err());
        assert!(percent_decode("%-1").is_err());
    }

    #[test]
    fn decode_without_schema_keeps_strings_and_repeats() {
        let v = decode_undeclared("a=1&b=x&b=y").unwrap();
        assert_eq!(v, json!({"a": 1, "b": ["x", "y"]}));
    }
}
