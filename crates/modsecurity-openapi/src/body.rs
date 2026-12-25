//! The body of a request: decoded by its media type into a JSON value, and
//! checked against the schema.

use serde_json::Value;

use super::error::{ErrorClass, Location, Violation};
use super::schema::Schema;
use super::spec::RequestBody;
use super::{content_type, form, xml};

/// Check the `Content-Type` and the body of a request against the body its
/// operation declares. An empty `body` is not `None`: the first is a body
/// of no bytes.
pub fn validate(
    content_type: Option<&str>,
    body: Option<&[u8]>,
    declared: &RequestBody,
    document: &Value,
) -> Vec<Violation> {
    let Some(body) = body.filter(|body| !body.is_empty()) else {
        return without_body(content_type, body.is_some(), declared);
    };
    // A body whose Content-Type is refused has no schema to be checked
    // against, and is not decoded for nothing.
    let (sent, media) = match content_type::accept(content_type, declared) {
        Ok(accepted) => accepted,
        Err(refused) => return vec![refused],
    };

    let schema = Schema::of(media.schema.as_ref(), document);
    let decoded = if content_type::is_json(&sent) {
        super::value::from_slice(body)
            .map_err(|e| vec![invalid_syntax("invalid_json", format!("Failed to parse request body as JSON: {e}"))])
    } else if content_type::is_xml(&sent) {
        xml::decode(body, schema)
    } else if content_type::is_form(&sent) {
        form::decode(body, schema, media.encoding.as_ref())
    } else {
        // Nothing here decodes it: that it is there is all that is checked.
        return Vec::new();
    };
    match (decoded, &media.schema) {
        (Ok(value), Some(schema)) => schema.violations(&value, Location::Body),
        (Ok(_), None) => Vec::new(),
        (Err(violations), _) => violations,
    }
}

/// A request without a body, or with an `empty` one. It has nothing for
/// Content-Type to describe, so the header is only demanded when a body is
/// required.
fn without_body(content_type: Option<&str>, empty: bool, declared: &RequestBody) -> Vec<Violation> {
    let mut violations = Vec::new();
    if declared.required {
        violations.extend(content_type::accept(content_type, declared).err());
        violations.push(Violation::new(
            Location::Body,
            ErrorClass::MissingRequired,
            None,
            "",
            "Request body is required but missing",
        ));
    } else if empty && content_type.and_then(content_type::parse_media_type).is_some_and(|m| content_type::is_xml(&m)) {
        // An explicitly present but empty XML body is not a document.
        violations.push(invalid_syntax("invalid_xml", "Request body is empty; expected an XML document".to_string()));
    }
    violations
}

fn invalid_syntax(detail: &str, message: String) -> Violation {
    Violation::new(Location::Body, ErrorClass::InvalidSyntax, Some(detail), "", message)
}
