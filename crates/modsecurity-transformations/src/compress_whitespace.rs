//! The `t:compressWhitespace` transformation: replaces each run of
//! whitespace with a single space.

use modsecurity_codec::ascii::is_space;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    let mut in_white_space = false;
    value.retain_mut(|c| {
        let space = is_space(*c);
        let keep = !(space && in_white_space);
        in_white_space = space;
        if space {
            *c = b' ';
        }
        keep
    });
}

#[cfg(test)]
mod tests {
    use crate::Transformation::CompressWhitespace;

    #[test]
    fn other_bytes_are_kept() {
        // A non-breaking space is not whitespace here.
        assert_eq!(CompressWhitespace.of(b"a\xa0b"), b"a\xa0b");
        assert_eq!(CompressWhitespace.of(b"ab"), b"ab");
        assert_eq!(CompressWhitespace.of(b""), b"");
    }
}
