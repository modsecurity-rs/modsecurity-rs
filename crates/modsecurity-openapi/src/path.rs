//! The path of a request: the ones that are refused, and percent-decoding.

use super::error::{ErrorClass, Location, Violation};

/// Why `path` is refused, if it is: see
/// [`CompiledSpec::match_operation`](super::CompiledSpec::match_operation).
pub fn refusal(path: &str) -> Option<Violation> {
    let refuse = |detail: &str, message: String| {
        Some(Violation::new(Location::Path, ErrorClass::InvalidEncoding, Some(detail), "", message))
    };
    if path.contains('#') {
        return refuse("fragment", "The request target has a '#'".to_string());
    }
    let segments: Vec<&str> = path.split('/').skip(1).collect();
    for (i, segment) in segments.iter().enumerate() {
        let decoded = decode(segment);
        if decoded == "." || decoded == ".." {
            return refuse("dot_segment", format!("The request path has the dot segment '{segment}'"));
        }
        if segment.is_empty() && i + 1 < segments.len() {
            return refuse("empty_segment", "The request path has an empty segment ('//')".to_string());
        }
    }
    None
}

/// Percent-decode a path. An encoded `/` stays `%2F`, so that it is not
/// taken for the end of a segment. Invalid escapes are kept as written.
pub fn decode(path: &str) -> String {
    let mut out = Vec::with_capacity(path.len());
    let mut rest = path.as_bytes();
    while let Some(&byte) = rest.first() {
        let escaped = escaped_byte(rest);
        match escaped {
            Some(b'/') => out.extend_from_slice(b"%2F"),
            Some(decoded) => out.push(decoded),
            None => out.push(byte),
        }
        rest = &rest[if escaped.is_some() { 3 } else { 1 }..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The byte that the percent-escape `text` starts with stands for: a `%`
/// and two hex digits, and nothing else. (`u8::from_str_radix` takes a
/// sign: `%+A` was the byte 0x0A.)
pub fn escaped_byte(text: &[u8]) -> Option<u8> {
    let &[b'%', high, low, ..] = text else { return None };
    let digit = |b: u8| char::from(b).to_digit(16);
    Some((digit(high)? * 16 + digit(low)?) as u8)
}

/// `path` without the slashes it ends in, so that `/users/` is `/users`.
/// The root is `/`.
pub fn without_trailing_slash(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_encoded_slash_stays_in_its_segment() {
        assert_eq!(decode("/a%20b/%34%32"), "/a b/42");
        assert_eq!(decode("/pets/4%2F2/x"), "/pets/4%2F2/x");
        assert_eq!(decode("/a%2fb"), "/a%2Fb");
        assert_eq!(decode("/a%zz/%4"), "/a%zz/%4");
        // A sign is not a hex digit.
        assert_eq!(decode("/a%+A/%-1"), "/a%+A/%-1");
        assert_eq!(decode("/plain"), "/plain");
    }
}
