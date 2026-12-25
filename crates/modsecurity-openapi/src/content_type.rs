//! The `Content-Type` of a request, and media types.

use mime::Mime;

use super::error::{ErrorClass, Location, Violation};
use super::spec::{MediaType, RequestBody};

/// Parse a `Content-Type` header value into a [`Mime`].
///
/// Parameters such as `charset` are retained on the value but ignored when
/// matching. Returns `None` for a malformed value.
pub fn parse_media_type(value: &str) -> Option<Mime> {
    value.trim().parse().ok()
}

/// Whether a media type carries a JSON body: `application/json` or any
/// `+json` structured suffix such as `application/vnd.api+json`.
pub fn is_json(media_type: &Mime) -> bool {
    media_type.subtype() == mime::JSON || media_type.suffix() == Some(mime::JSON)
}

/// Whether a media type carries an XML body: `application/xml`, `text/xml`
/// or any `+xml` structured suffix such as `application/soap+xml`.
pub fn is_xml(media_type: &Mime) -> bool {
    media_type.subtype() == mime::XML || media_type.suffix() == Some(mime::XML)
}

/// Whether a media type carries a form in URL encoding.
pub fn is_form(media_type: &Mime) -> bool {
    media_type.type_() == mime::APPLICATION && media_type.subtype() == mime::WWW_FORM_URLENCODED
}

/// Whether a concrete request media type satisfies a media type from the spec.
///
/// `expected` may be a wildcard such as `*/*` or `application/*`. Type and
/// subtype are compared case-insensitively and parameters are ignored.
pub fn media_type_matches(expected: &Mime, actual: &Mime) -> bool {
    if expected.type_() == mime::STAR {
        return true;
    }
    if !expected.type_().as_str().eq_ignore_ascii_case(actual.type_().as_str()) {
        return false;
    }
    expected.subtype() == mime::STAR || expected.subtype().as_str().eq_ignore_ascii_case(actual.subtype().as_str())
}

/// The media type a request has by its `Content-Type`, and the one
/// `expected` declares for it.
pub fn accept<'b>(content_type: Option<&str>, expected: &'b RequestBody) -> Result<(Mime, &'b MediaType), Violation> {
    let refused =
        |class, detail, message| Violation::new(Location::Header, class, Some(detail), "content-type", message);
    let expected_list = || expected.content.iter().map(|m| m.name.essence_str()).collect::<Vec<_>>().join(", ");

    if expected.content.is_empty() {
        // `content: {}`: no media type has a schema for the body. (The
        // body was accepted unchecked.)
        return Err(refused(
            ErrorClass::UnsupportedMediaType,
            "unsupported",
            "The request body of the operation declares no media type".to_string(),
        ));
    }
    let header = content_type.ok_or_else(|| {
        let message = format!("Missing Content-Type header. Expected one of: {}", expected_list());
        refused(ErrorClass::InvalidMediaType, "missing", message)
    })?;
    let sent = parse_media_type(header).ok_or_else(|| {
        let message = format!("Malformed Content-Type '{}'. Expected one of: {}", header.trim(), expected_list());
        refused(ErrorClass::InvalidMediaType, "malformed", message)
    })?;
    match expected.find_media_type(&sent) {
        Some(declared) => Ok((sent, declared)),
        None => {
            let message =
                format!("Content-Type '{}' is not supported. Expected one of: {}", sent.essence_str(), expected_list());
            Err(refused(ErrorClass::UnsupportedMediaType, "unsupported", message))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Why a request is refused where the media types `expected` are
    /// declared.
    fn refusal(content_type: Option<&str>, expected: &[&str]) -> Option<Violation> {
        let declared = |name: &&str| MediaType { name: name.parse().unwrap(), schema: None, encoding: None };
        let body = RequestBody { required: true, content: expected.iter().map(declared).collect() };
        accept(content_type, &body).err()
    }

    #[test]
    fn a_wildcard_accepts() {
        assert!(refusal(Some("application/json"), &["application/*"]).is_none());
        assert!(refusal(Some("text/plain"), &["*/*"]).is_none());
        assert!(refusal(Some("text/plain"), &["application/*"]).is_some());
    }

    #[test]
    fn a_structured_suffix_is_another_type() {
        // OpenAPI media types are matched exactly; +json suffixes are distinct
        // types.
        assert!(refusal(Some("application/vnd.api+json"), &["application/json"]).is_some());
    }

    #[test]
    fn a_missing_or_malformed_content_type() {
        let missing = refusal(None, &["application/json"]).unwrap();
        assert_eq!((missing.class, missing.detail.as_deref()), (ErrorClass::InvalidMediaType, Some("missing")));
        let malformed = refusal(Some("json"), &["application/json"]).unwrap();
        assert!(malformed.message.starts_with("Malformed Content-Type"));
    }

    #[test]
    fn the_kinds_of_media_types() {
        for (name, json, xml, form) in [
            ("application/json", true, false, false),
            ("application/vnd.api+json; charset=utf-8", true, false, false),
            ("application/xml", false, true, false),
            ("text/xml", false, true, false),
            ("application/soap+xml", false, true, false),
            ("application/x-www-form-urlencoded", false, false, true),
            ("multipart/form-data", false, false, false),
            ("text/plain", false, false, false),
        ] {
            let m: Mime = name.parse().unwrap();
            assert_eq!((is_json(&m), is_xml(&m), is_form(&m)), (json, xml, form), "{name}");
        }
    }
}
