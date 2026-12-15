//! The `t:base64DecodeExt` transformation: decodes base64 leniently
//! (invalid input decodes to an empty value).

use crate::base64;

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    *value = base64::decode_forgiven(value);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::Base64DecodeExt;

    #[test]
    fn decodes_leniently() {
        assert_eq!(Base64DecodeExt.of(b"Zm9vYmFy"), b"foobar");
        // Missing padding and bytes that are not digits are fine.
        assert_eq!(Base64DecodeExt.of(b"Zm9vYg"), b"foob");
        assert_eq!(Base64DecodeExt.of(b"Zm9v.Ym Fy"), b"foobar");
        // The URL-safe alphabet.
        assert_eq!(Base64DecodeExt.of(b"-_8="), b"\xfb\xff");
    }

    #[test]
    fn invalid_input_gives_an_empty_value() {
        assert_eq!(Base64DecodeExt.of(b"Zm9vY="), b"");
        assert_eq!(Base64DecodeExt.of(b""), b"");
    }
}
