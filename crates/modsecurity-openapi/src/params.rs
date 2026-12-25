//! Parameter decoding and validation.
//!
//! Parameters arrive as strings serialized according to their OpenAPI
//! `style` and `explode`. The raw text is decoded into the JSON value the
//! schema describes (scalar, array or object), whose scalars are read by
//! their declared type, and the value is checked against the schema.

use serde_json::{Map, Value};

use super::error::{ErrorClass, Violation};
use super::schema::Schema;
use super::spec::{Param, ParamStyle};
use super::{brackets, content_type};

/// Parse a query string into key-value pairs.
///
/// Uses `application/x-www-form-urlencoded` rules, so `+` decodes to a space.
/// That matches what most OpenAPI tooling and web frameworks do with query
/// strings, even though RFC 3986 itself gives `+` no special meaning.
pub fn parse_query_string(query: &str) -> Vec<(String, String)> {
    form_urlencoded::parse(query.as_bytes()).into_owned().collect()
}

/// The cookies of the `Cookie` headers, as name-value pairs (RFC 6265, by
/// the `cookie` crate). Values containing commas or spaces are commonly
/// sent in quotes, which are not part of them.
pub fn cookies(headers: &[(String, String)]) -> Vec<(String, String)> {
    let unquoted =
        |value: &str| value.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')).unwrap_or(value).to_string();
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .flat_map(|(_, value)| cookie::Cookie::split_parse(value).filter_map(Result::ok))
        .map(|cookie| (cookie.name().to_string(), unquoted(cookie.value())))
        .collect()
}

/// Validate path parameters captured from the path template.
pub fn validate_path(captured: &[(&str, String)], params: &[Param], document: &Value, violations: &mut Vec<Violation>) {
    for param in params {
        match captured.iter().find(|(name, _)| *name == param.name) {
            Some((_, raw)) if param.content_type.is_some() => validate_content(raw, param, violations),
            Some((_, raw)) => {
                let value = decode_path(raw, param, Schema::of(param.schema.as_ref(), document));
                validate_value(&value, param, violations);
            }
            None => report_missing(param, violations),
        }
    }
}

/// Validate the parameters carried by name-value pairs: the query string,
/// or the cookies.
///
/// The style of a cookie is `form`, as for the query string, and so is its
/// decoding: each cookie of a name is one value of it (an item of an
/// exploded array), and an exploded object spreads its properties over
/// cookies of their names.
pub fn validate_pairs(pairs: &[(String, String)], params: &[Param], document: &Value, violations: &mut Vec<Violation>) {
    for param in params {
        // OpenAPI 3.0.4, `allowEmptyValue`: clients "MAY pass a
        // zero-length string value in place of parameters that would
        // otherwise be omitted entirely, which the server SHOULD interpret
        // as the parameter being unused."
        let unused = |name: &str, value: &str| param.allow_empty_value && name == param.name && value.is_empty();
        let pairs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .filter(|(name, value)| !unused(name, value))
            .collect();

        if param.content_type.is_some() {
            let values = values_of(&param.name, &pairs);
            if values.is_empty() {
                report_missing(param, violations);
            }
            for raw in values {
                validate_content(raw, param, violations);
            }
            continue;
        }
        match decode_pairs(&pairs, param, Schema::of(param.schema.as_ref(), document)) {
            Ok(values) if values.is_empty() => report_missing(param, violations),
            Ok(values) => {
                for value in values {
                    validate_value(&value, param, violations);
                }
            }
            Err(why) => violations.push(invalid_value(param, ErrorClass::InvalidEncoding, "style", &why)),
        }
    }
}

/// Validate header parameters (`simple` style).
///
/// A header sent on several lines is one value: RFC 9110, 5.3, "A
/// recipient MAY combine multiple field lines within a field section that
/// have the same field name into one field line ... by appending each
/// subsequent field line value to the initial field line value in order,
/// separated by a comma (",") and optional whitespace", which is what a
/// backend reading the header as one value sees. (Each line was validated
/// alone, so a list with an item on each line was not a list.) The items
/// of an array or an object are separated by commas with optional
/// whitespace around them, as in any HTTP list.
pub fn validate_headers(
    headers: &[(String, String)],
    params: &[Param],
    document: &Value,
    violations: &mut Vec<Violation>,
) {
    for param in params {
        let lines: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(&param.name))
            .map(|(_, v)| v.trim_matches(OWS))
            .collect();
        if lines.is_empty() {
            report_missing(param, violations);
            continue;
        }
        if param.content_type.is_some() {
            validate_content(&lines.join(", "), param, violations);
            continue;
        }
        let schema = Schema::of(param.schema.as_ref(), document);
        let raw = if schema.is_array() || schema.is_object() {
            lines
                .iter()
                .flat_map(|line| line.split(','))
                .map(|item| item.trim_matches(OWS))
                .collect::<Vec<_>>()
                .join(",")
        } else {
            lines.join(", ")
        };
        validate_value(&decode_delimited(&raw, ',', param.explode, schema), param, violations);
    }
}

/// Optional whitespace in an HTTP field value (RFC 9110, 5.6.3).
const OWS: &[char] = &[' ', '\t'];

/// Whether a query-string key is carried by this parameter, given its style.
/// Used to decide which keys are "undeclared" in strict mode.
pub fn query_key_belongs_to(key: &str, param: &Param, document: &Value) -> bool {
    if key == param.name {
        return true;
    }
    match param.style {
        ParamStyle::DeepObject => is_property_of(key, &param.name),
        ParamStyle::Form if param.explode => {
            Schema::of(param.schema.as_ref(), document).properties().is_some_and(|p| p.contains_key(key))
        }
        _ => false,
    }
}

/// Whether `key` is `name[...`, as `deepObject` writes the properties of
/// the parameter `name`.
fn is_property_of(key: &str, name: &str) -> bool {
    key.strip_prefix(name).is_some_and(|rest| rest.starts_with('['))
}

fn values_of<'p>(name: &str, pairs: &[(&str, &'p str)]) -> Vec<&'p str> {
    pairs.iter().filter(|(key, _)| *key == name).map(|(_, value)| *value).collect()
}

// ---------------------------------------------------------------------------
// Decoding by style
// ---------------------------------------------------------------------------

fn decode_path(raw: &str, param: &Param, schema: Schema<'_>) -> Value {
    match param.style {
        ParamStyle::Label => {
            // `.value`; exploded arrays and objects use `.` between items.
            let body = raw.strip_prefix('.').unwrap_or(raw);
            let delimiter = if param.explode { '.' } else { ',' };
            decode_delimited(body, delimiter, param.explode, schema)
        }
        ParamStyle::Matrix => {
            // `;name=value`; exploded forms repeat `;name=v` or list `;k=v`.
            let body = raw.strip_prefix(';').unwrap_or(raw);
            if param.explode {
                let pairs: Vec<(&str, &str)> =
                    body.split(';').filter(|s| !s.is_empty()).map(|s| s.split_once('=').unwrap_or((s, ""))).collect();
                if schema.is_object() {
                    object_from_pairs(&pairs, schema)
                } else if schema.is_array() {
                    let items = schema.items();
                    values_of(&param.name, &pairs).into_iter().map(|item| items.value_of(item)).collect()
                } else {
                    schema.value_of(values_of(&param.name, &pairs).first().unwrap_or(&body))
                }
            } else {
                let value = body.strip_prefix(&format!("{}=", param.name)).unwrap_or(body);
                decode_delimited(value, ',', false, schema)
            }
        }
        // `simple`: `a,b,c` for arrays, `k,v,k,v` for objects, or
        // `k=v,k=v` when exploded.
        _ => decode_delimited(raw, ',', param.explode, schema),
    }
}

/// Decode a query or cookie parameter: every value to validate (a scalar
/// may be given more than once), none when no key carries it. `Err` reports
/// a value that contradicts the declared serialization style.
fn decode_pairs(pairs: &[(&str, &str)], param: &Param, schema: Schema<'_>) -> Result<Vec<Value>, String> {
    if param.style == ParamStyle::DeepObject {
        let mut value = Value::Null;
        for (key, raw) in pairs.iter().filter(|(key, _)| is_property_of(key, &param.name)) {
            let (_, path) = brackets::split(key)?;
            brackets::insert(&mut value, &path, brackets::schema_at(schema, &path).value_of(raw))?;
        }
        return Ok(if value.is_null() { Vec::new() } else { vec![value] });
    }

    let delimiter = match param.style {
        ParamStyle::SpaceDelimited => ' ',
        ParamStyle::PipeDelimited => '|',
        _ => ',',
    };
    let exploded_form = param.style == ParamStyle::Form && param.explode;
    let values = values_of(&param.name, pairs);

    if schema.is_object() {
        if exploded_form {
            let object = spread_object(pairs, schema)?;
            if !object.is_empty() {
                return Ok(vec![Value::Object(object)]);
            }
        }
        // Each value of the key is an object of its own (the first was
        // validated alone).
        return Ok(values.iter().map(|v| decode_delimited(v, delimiter, false, schema)).collect());
    }

    if schema.is_array() {
        if values.is_empty() {
            return Ok(Vec::new());
        }
        let items = schema.items();
        let array = if exploded_form {
            // Each value is one item. A comma in one is refused: a client
            // that sends comma lists and one that sends an item per key
            // cannot be told apart.
            if let Some(bad) = values.iter().find(|v| v.contains(',')) {
                return Err(format!(
                    "the parameter is exploded (one item per key) but '{bad}' is a comma-separated list"
                ));
            }
            values.iter().map(|item| items.value_of(item)).collect()
        } else {
            values.iter().flat_map(|v| v.split(delimiter)).map(|item| items.value_of(item)).collect()
        };
        return Ok(vec![array]);
    }

    Ok(values.iter().map(|v| schema.value_of(v)).collect())
}

/// An exploded form object, whose properties are keys of their own.
fn spread_object(pairs: &[(&str, &str)], schema: Schema<'_>) -> Result<Map<String, Value>, String> {
    let mut object = Map::new();
    for (key, raw) in pairs {
        if schema.properties().is_some_and(|properties| properties.contains_key(*key))
            && object.insert(key.to_string(), schema.property(key).value_of(raw)).is_some()
        {
            // One backend keeps the first, another the last.
            return Err(format!("the property '{key}' is given twice"));
        }
    }
    Ok(object)
}

/// Decode a single delimited value: arrays split on the delimiter, objects
/// alternate `k,v` pairs (or `k=v` items when `kv_exploded`), and anything
/// else is a scalar.
fn decode_delimited(raw: &str, delimiter: char, kv_exploded: bool, schema: Schema<'_>) -> Value {
    if schema.is_object() {
        let parts: Vec<&str> = raw.split(delimiter).collect();
        let pairs: Option<Vec<(&str, &str)>> = if kv_exploded {
            parts.iter().map(|part| part.split_once('=')).collect()
        } else {
            parts.len().is_multiple_of(2).then(|| parts.chunks(2).map(|kv| (kv[0], kv[1])).collect())
        };
        match pairs {
            Some(pairs) => object_from_pairs(&pairs, schema),
            // Not an object serialization: left a string, which the type
            // check refuses.
            None => Value::String(raw.to_string()),
        }
    } else if schema.is_array() {
        let items = schema.items();
        raw.split(delimiter).map(|item| items.value_of(item)).collect()
    } else {
        schema.value_of(raw)
    }
}

fn object_from_pairs(pairs: &[(&str, &str)], schema: Schema<'_>) -> Value {
    pairs.iter().map(|(key, raw)| (key.to_string(), schema.property(key).value_of(raw))).collect()
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------

fn report_missing(param: &Param, violations: &mut Vec<Violation>) {
    if param.required {
        violations.push(Violation::new(
            param.location,
            ErrorClass::MissingRequired,
            None,
            &param.name,
            format!("Required {} parameter '{}' is missing", param.location.as_str(), param.name),
        ));
    }
}

fn invalid_value(param: &Param, class: ErrorClass, detail: &str, why: &str) -> Violation {
    Violation::new(param.location, class, Some(detail), &param.name, invalid_value_message(param, why))
}

fn invalid_value_message(param: &Param, why: &str) -> String {
    format!("Invalid value for {} parameter '{}': {why}", param.location.as_str(), param.name)
}

/// Validate the value of a parameter with `content`: a JSON document when
/// its media type is JSON, text otherwise. (Only its presence was checked.)
fn validate_content(raw: &str, param: &Param, violations: &mut Vec<Violation>) {
    if !param.content_type.as_ref().is_some_and(content_type::is_json) {
        return validate_value(&Value::String(raw.to_string()), param, violations);
    }
    match super::value::from_str(raw) {
        Ok(value) => validate_value(&value, param, violations),
        Err(e) => {
            let why = format!("not JSON: {e}");
            violations.push(invalid_value(param, ErrorClass::InvalidSyntax, "invalid_json", &why));
        }
    }
}

/// Validate an already-decoded value against the schema of the parameter.
/// The target of a violation is the parameter, whatever is wrong in it.
fn validate_value(value: &Value, param: &Param, violations: &mut Vec<Violation>) {
    let Some(schema) = &param.schema else { return };
    violations.extend(schema.validator.iter_errors(value).map(|error| {
        let violation = Violation::schema(param.location, &param.name, &error);
        Violation { message: invalid_value_message(param, &violation.message), ..violation }
    }));
}

#[cfg(test)]
mod tests {
    use super::super::error::Location;
    use super::super::spec::CompiledSchema;
    use super::*;

    /// A `form` query parameter `p`; `explode` as the document would
    /// write it (`None`: omitted).
    fn param(schema: &str, explode: Option<bool>) -> Param {
        styled(schema, explode, ParamStyle::Form)
    }

    fn styled(schema: &str, explode: Option<bool>, style: ParamStyle) -> Param {
        let schema: Value = serde_json::from_str(schema).unwrap();
        Param {
            name: "p".to_string(),
            location: Location::Query,
            required: true,
            style,
            explode: explode.unwrap_or(style.default_explode()),
            allow_empty_value: false,
            content_type: None,
            schema: Some(CompiledSchema { validator: jsonschema::validator_for(&schema).unwrap(), written: schema }),
        }
    }

    fn query_errors(qs: &str, p: &Param) -> Vec<Violation> {
        let pairs = parse_query_string(qs);
        let mut errors = Vec::new();
        validate_pairs(&pairs, std::slice::from_ref(p), &Value::Null, &mut errors);
        errors
    }

    /// A header or a cookie sent twice is validated whole: the first one
    /// alone was, and a backend that reads the last got a value nothing
    /// had checked. Two lines of a header are one value, `1, 2`, which is
    /// not an integer.
    #[test]
    fn every_header_and_cookie_of_a_name_is_validated() {
        let p = param(r#"{"type": "integer"}"#, None);
        let pair = |value: &str| ("P".to_string(), value.to_string());
        let mut errors = Vec::new();
        validate_headers(&[pair("1")], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        validate_headers(&[pair("1"), pair("2")], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");

        let pair = |value: &str| ("p".to_string(), value.to_string());
        let mut errors = Vec::new();
        validate_pairs(&[pair("1"), pair("x")], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");
        // None at all is still one "missing".
        let mut errors = Vec::new();
        validate_pairs(&[], std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert_eq!(errors.len(), 1, "{errors:?}");
    }

    #[test]
    fn test_parse_query_string() {
        let pairs = parse_query_string("page=1&limit=10&q=hello+world");
        assert_eq!(
            pairs,
            vec![
                ("page".to_string(), "1".to_string()),
                ("limit".to_string(), "10".to_string()),
                ("q".to_string(), "hello world".to_string()),
            ]
        );
    }

    #[test]
    fn test_string_param_keeps_json_looking_values() {
        let p = param(r#"{"type": "string"}"#, None);
        for v in ["123", "true", "null", "[1]", "{\"a\":1}", "\"quoted\""] {
            assert!(query_errors(&format!("p={v}"), &p).is_empty(), "value {v} must be a valid string");
        }
    }

    #[test]
    fn test_integer_param() {
        let p = param(r#"{"type": "integer", "minimum": 1}"#, None);
        assert!(query_errors("p=5", &p).is_empty());
        assert!(!query_errors("p=0", &p).is_empty());
        assert!(!query_errors("p=abc", &p).is_empty());
        assert!(!query_errors("p=1.5", &p).is_empty());
    }

    #[test]
    fn test_number_and_boolean_params() {
        let n = param(r#"{"type": "number"}"#, None);
        assert!(query_errors("p=1.5", &n).is_empty());
        assert!(!query_errors("p=x", &n).is_empty());

        let b = param(r#"{"type": "boolean"}"#, None);
        assert!(query_errors("p=true", &b).is_empty());
        assert!(!query_errors("p=yes", &b).is_empty());
    }

    #[test]
    fn test_array_param_exploded() {
        let p = param(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#, Some(true));
        assert!(query_errors("p=1&p=2", &p).is_empty());
        assert!(!query_errors("p=1", &p).is_empty());
        assert!(!query_errors("p=1&p=x", &p).is_empty());
        // Exploded, a comma in an item is refused, even where the item
        // could be a string with a comma.
        assert!(!query_errors("p=1,2", &p).is_empty());
        let s = param(r#"{"type": "array", "items": {"type": "string"}}"#, Some(true));
        assert!(!query_errors("p=a,b", &s).is_empty());
        // `form` explodes by default (it accepted comma lists as well).
        let p = param(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#, None);
        assert!(query_errors("p=1&p=2", &p).is_empty());
        assert!(!query_errors("p=1,2", &p).is_empty());
    }

    #[test]
    fn test_array_param_comma_separated() {
        let p = param(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 2}"#, Some(false));
        assert!(query_errors("p=1,2", &p).is_empty());
        assert!(!query_errors("p=1", &p).is_empty());
        // Not exploded, each repetition of the key is a list.
        assert!(query_errors("p=1,2&p=3", &p).is_empty());
        assert!(!query_errors("p=1,2&p=x", &p).is_empty());
    }

    #[test]
    fn test_delimited_styles() {
        let schema = r#"{"type": "array", "items": {"type": "integer"}, "minItems": 3}"#;
        assert!(query_errors("p=1|2|3", &styled(schema, None, ParamStyle::PipeDelimited)).is_empty());
        assert!(query_errors("p=1%202%203", &styled(schema, None, ParamStyle::SpaceDelimited)).is_empty());
        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(query_errors("p=a|1|b|true", &styled(obj, None, ParamStyle::PipeDelimited)).is_empty());
    }

    /// A key given twice: each value is validated, and a property of an
    /// exploded or deep object given twice is refused (the first or the
    /// last was validated alone).
    #[test]
    fn test_repeated_keys() {
        let obj = r#"{"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(!query_errors("a=1&a=x", &param(obj, None)).is_empty());
        assert!(!query_errors("a=1&a=2", &param(obj, None)).is_empty());
        assert!(query_errors("p=a,1&p=b,true", &param(obj, Some(false))).is_empty());
        assert!(!query_errors("p=a,1&p=a,x", &param(obj, Some(false))).is_empty());
        let deep = styled(obj, None, ParamStyle::DeepObject);
        assert!(query_errors("p[a]=1&p[b]=true", &deep).is_empty());
        assert!(!query_errors("p[a]=1&p[a]=2", &deep).is_empty());
        assert!(!query_errors("p[a]x=1", &deep).is_empty());
        assert!(!query_errors("p[a=1", &deep).is_empty());
        let int = param(r#"{"type": "integer"}"#, None);
        assert!(!query_errors("p=1&p=x", &int).is_empty());
        assert!(!query_errors("p=x&p=1", &int).is_empty());
    }

    #[test]
    fn test_form_objects() {
        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(query_errors("a=1&b=true", &param(obj, None)).is_empty());
        assert!(query_errors("p=a,1,b,true", &param(obj, Some(false))).is_empty());
        assert!(!query_errors("a=x&b=true", &param(obj, None)).is_empty());
    }

    #[test]
    fn test_deep_object() {
        let obj = r#"{"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}, "n": {"type": "object", "properties": {"c": {"type": "boolean"}}}}}"#;
        let p = styled(obj, None, ParamStyle::DeepObject);
        assert!(query_errors("p[a]=1&p[n][c]=true", &p).is_empty());
        assert!(!query_errors("p[a]=x", &p).is_empty());
        assert_eq!(query_errors("other=1", &p)[0].class, ErrorClass::MissingRequired);
        // Sparse indexes and runaway nesting are rejected, not allocated.
        assert_eq!(query_errors("p[9999]=1", &p)[0].class, ErrorClass::InvalidEncoding);
        let deep = format!("p{}=1", "[x]".repeat(brackets::MAX_NESTING + 1));
        assert_eq!(query_errors(&deep, &p)[0].class, ErrorClass::InvalidEncoding);
        assert!(query_key_belongs_to("p[a]", &p, &Value::Null));
        assert!(!query_key_belongs_to("q", &p, &Value::Null));
    }

    /// Without a `type`, a value that looks like JSON is still a string,
    /// which `pattern` checks (it was parsed into an object, which
    /// `pattern` does not check).
    #[test]
    fn test_untyped_schema_keeps_strings() {
        let p = param(r#"{"pattern": "^[a-z]+$"}"#, None);
        assert!(query_errors("p=abc", &p).is_empty());
        assert!(!query_errors("p=%7B%22a%22%3A%22%3Cx%3E%22%7D", &p).is_empty());
        assert!(!query_errors("p=%5B%22%3Cx%3E%22%5D", &p).is_empty());
        assert!(!query_errors("p=%22abc%22", &p).is_empty());
    }

    /// With `allowEmptyValue`, an empty value is the parameter not sent: a
    /// required one is missing, an optional one is not validated.
    #[test]
    fn test_allow_empty_value() {
        let mut p = param(r#"{"type": "integer"}"#, None);
        assert!(!query_errors("p=", &p).is_empty());
        p.allow_empty_value = true;
        let errors = query_errors("p=", &p);
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].class, ErrorClass::MissingRequired);
        assert!(!query_errors("p=x", &p).is_empty());
        p.required = false;
        assert!(query_errors("p=", &p).is_empty());
        assert!(query_errors("p", &p).is_empty());
        assert!(query_errors("p=&p=3", &p).is_empty());
        assert!(!query_errors("p=&p=x", &p).is_empty());
    }

    /// The text of a parameter is never `null`: an empty value or the
    /// word `null` is a string, which an integer refuses and a string
    /// checks with its own constraints. (Both were `null`.)
    #[test]
    fn test_nullable_type_list() {
        let p = param(r#"{"type": ["integer", "null"]}"#, None);
        assert!(!query_errors("p=", &p).is_empty());
        assert!(!query_errors("p=null", &p).is_empty());
        assert!(query_errors("p=3", &p).is_empty());
        let s = param(r#"{"type": ["string", "null"], "minLength": 5}"#, None);
        assert!(!query_errors("p=null", &s).is_empty());
        assert!(!query_errors("p=", &s).is_empty());
    }

    fn path_errors(raw: &str, p: &Param) -> Vec<Violation> {
        let mut errors = Vec::new();
        validate_path(&[("p", raw.to_string())], std::slice::from_ref(p), &Value::Null, &mut errors);
        errors
    }

    #[test]
    fn test_path_styles() {
        let int = r#"{"type": "integer"}"#;
        assert!(path_errors("42", &styled(int, None, ParamStyle::Simple)).is_empty());
        assert!(!path_errors("x", &styled(int, None, ParamStyle::Simple)).is_empty());
        assert!(path_errors(".42", &styled(int, None, ParamStyle::Label)).is_empty());
        assert!(path_errors(";p=42", &styled(int, None, ParamStyle::Matrix)).is_empty());

        let arr = r#"{"type": "array", "items": {"type": "integer"}, "minItems": 3}"#;
        assert!(path_errors("1,2,3", &styled(arr, None, ParamStyle::Simple)).is_empty());
        assert!(path_errors(".1,2,3", &styled(arr, None, ParamStyle::Label)).is_empty());
        assert!(path_errors(".1.2.3", &styled(arr, Some(true), ParamStyle::Label)).is_empty());
        assert!(path_errors(";p=1,2,3", &styled(arr, None, ParamStyle::Matrix)).is_empty());
        assert!(path_errors(";p=1;p=2;p=3", &styled(arr, Some(true), ParamStyle::Matrix)).is_empty());

        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        assert!(path_errors("a,1,b,true", &styled(obj, None, ParamStyle::Simple)).is_empty());
        assert!(path_errors("a=1,b=true", &styled(obj, Some(true), ParamStyle::Simple)).is_empty());
        assert!(path_errors(".a,1,b,true", &styled(obj, None, ParamStyle::Label)).is_empty());
        assert!(path_errors(".a=1.b=true", &styled(obj, Some(true), ParamStyle::Label)).is_empty());
        assert!(path_errors(";p=a,1,b,true", &styled(obj, None, ParamStyle::Matrix)).is_empty());
        assert!(path_errors(";a=1;b=true", &styled(obj, Some(true), ParamStyle::Matrix)).is_empty());
        assert!(!path_errors(";a=x;b=true", &styled(obj, Some(true), ParamStyle::Matrix)).is_empty());
    }

    #[test]
    fn test_malformed_object_serializations_fail_type_check() {
        let obj = r#"{"type": "object", "properties": {"a": {"type": "integer"}}}"#;
        assert!(!path_errors("I am not an object", &styled(obj, None, ParamStyle::Simple)).is_empty());
        assert!(!path_errors("a,1,b", &styled(obj, None, ParamStyle::Simple)).is_empty());
        assert!(!path_errors("a=1,b", &styled(obj, Some(true), ParamStyle::Simple)).is_empty());
    }

    /// A header on several lines is one comma-separated value, and the
    /// items of a list may have whitespace around them.
    #[test]
    fn test_header_lines_are_combined() {
        let header_errors = |lines: &[&str], p: &Param| {
            let headers: Vec<_> = lines.iter().map(|v| ("X-P".to_string(), v.to_string())).collect();
            let mut errors = Vec::new();
            validate_headers(&headers, std::slice::from_ref(p), &Value::Null, &mut errors);
            errors
        };
        let mut arr =
            styled(r#"{"type": "array", "items": {"type": "integer"}, "minItems": 3}"#, None, ParamStyle::Simple);
        arr.name = "x-p".to_string();
        assert!(header_errors(&["1, 2", "3"], &arr).is_empty());
        assert!(header_errors(&["1,2,3"], &arr).is_empty());
        assert!(!header_errors(&["1", "x", "3"], &arr).is_empty());
        let mut one = styled(r#"{"type": "string", "pattern": "^[a-z]+$"}"#, None, ParamStyle::Simple);
        one.name = "x-p".to_string();
        assert!(header_errors(&[" abc "], &one).is_empty());
        // Two lines are `abc, def`, which the pattern refuses (each line
        // was valid alone).
        assert!(!header_errors(&["abc", "def"], &one).is_empty());
    }

    #[test]
    fn test_header_and_cookie_objects() {
        let obj = r#"{"type": "object", "required": ["a", "b"], "properties": {"a": {"type": "integer"}, "b": {"type": "boolean"}}}"#;
        let mut p = styled(obj, None, ParamStyle::Simple);
        p.name = "X-P".to_string();
        let headers = vec![("x-p".to_string(), "a,1,b,true".to_string())];
        let mut errors = Vec::new();
        validate_headers(&headers, std::slice::from_ref(&p), &Value::Null, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");

        let arr = r#"{"type": "array", "items": {"type": "boolean"}, "minItems": 2}"#;
        let cookie_errors = |cookies: &[(&str, &str)], p: &Param| {
            let header = cookies.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            let mut errors = Vec::new();
            validate_pairs(
                &super::cookies(&[("Cookie".to_string(), header)]),
                std::slice::from_ref(p),
                &Value::Null,
                &mut errors,
            );
            errors
        };
        let p = styled(arr, Some(false), ParamStyle::Form);
        assert!(cookie_errors(&[("p", "\"true,false\"")], &p).is_empty());
        // Exploded (the default), each cookie of the name is an item.
        let p = styled(arr, None, ParamStyle::Form);
        assert!(cookie_errors(&[("p", "true"), ("p", "false")], &p).is_empty());
        assert!(!cookie_errors(&[("p", "\"true,false\"")], &p).is_empty());
        // And an object spreads its properties over cookies.
        let p = styled(obj, None, ParamStyle::Form);
        assert!(cookie_errors(&[("a", "1"), ("b", "true")], &p).is_empty());
        assert!(!cookie_errors(&[("a", "x"), ("b", "true")], &p).is_empty());
    }

    #[test]
    fn cookies_are_parsed_from_the_header() {
        let headers = [
            ("Cookie".to_string(), "a=1; b=x=y; c".to_string()),
            ("cookie".to_string(), "d=\"quoted\"; =nameless".to_string()),
        ];
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
        assert_eq!(cookies(&headers), [pair("a", "1"), pair("b", "x=y"), pair("d", "quoted")]);
    }
}
