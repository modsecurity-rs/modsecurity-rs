//! The `t:base64Decode` transformation: decodes base64 strictly, leaving
//! the value unchanged when it is not valid base64.

use crate::base64;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    if let Some(transformed) = base64::decode(value) {
        *value = transformed;
    }
}

#[cfg(test)]
mod tests {
    use crate::Transformation::Base64Decode;

    #[test]
    fn decodes_valid_base64() {
        assert_eq!(Base64Decode.of(b"Zm9vYmFy"), b"foobar");
        assert_eq!(Base64Decode.of(b"aGVsbG8="), b"hello");
        assert_eq!(Base64Decode.of(b"Zm9vYg=="), b"foob");
        assert_eq!(Base64Decode.of(b"Zm9v\r\nYmFy"), b"foobar");
    }

    #[test]
    fn leaves_invalid_base64_unchanged() {
        assert_eq!(Base64Decode.of(b"Zm9"), b"Zm9");
        assert_eq!(Base64Decode.of(b"!!!!"), b"!!!!");
        assert_eq!(Base64Decode.of(b"not base64!"), b"not base64!");
        assert_eq!(Base64Decode.of(b"Zm9v_w=="), b"Zm9v_w==");
        assert_eq!(Base64Decode.of(b""), b"");
    }

    #[test]
    fn stops_at_the_first_nul() {
        assert_eq!(Base64Decode.of(b"Zm9v\0Zm9v"), b"foo");
    }
}
