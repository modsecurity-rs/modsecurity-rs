//! The `t:urlEncode` transformation: URL-encodes the value (a space
//! becomes `+`).

use modsecurity_codec::hex;

/// Transforms `value`, encoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let ret = scratch;
    ret.clear();
    ret.reserve(value.len() * 3);

    // Letters, digits and `*` are kept, a space becomes `+`, and every other
    // byte is encoded, including the unreserved `-`, `.`, `_` and `~` of
    // RFC 3986.
    for &c in value.iter() {
        if c == b' ' {
            ret.push(b'+');
        } else if c == b'*' || c.is_ascii_digit() || c.is_ascii_uppercase() || c.is_ascii_lowercase() {
            ret.push(c);
        } else {
            ret.push(b'%');
            ret.extend_from_slice(&hex::lower_pair(c));
        }
    }

    std::mem::swap(value, ret);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::{UrlDecode, UrlEncode};

    /// `t:urlDecode` reverses it, for every byte value.
    #[test]
    fn round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(UrlDecode.of(&UrlEncode.of(&all)), all);
    }
}
