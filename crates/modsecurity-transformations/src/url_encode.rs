//! The `UrlEncode` transformation: URL-encodes the value (a space
//! becomes `+`).

use modsecurity_codec::hex;

/// Transforms `value`, encoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    scratch.clear();
    scratch.reserve(value.len() * 3);
    // Letters, digits and `*` are kept, a space becomes `+`, and every other
    // byte is encoded, including the unreserved `-`, `.`, `_` and `~` of
    // RFC 3986.
    for &c in value.iter() {
        if c == b' ' {
            scratch.push(b'+');
        } else if c == b'*' || c.is_ascii_alphanumeric() {
            scratch.push(c);
        } else {
            scratch.push(b'%');
            scratch.extend_from_slice(&hex::lower_pair(c));
        }
    }
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{UrlDecode, UrlEncode};

    /// `UrlDecode` reverses it, for every byte value.
    #[test]
    fn round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(UrlDecode.of(&UrlEncode.of(&all)), all);
    }
}
