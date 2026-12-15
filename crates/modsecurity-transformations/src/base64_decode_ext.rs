//! The `t:base64DecodeExt` transformation: decodes base64 leniently
//! (invalid input decodes to an empty value).

use modsecurity_codec::base64;

/// Transforms `value`, decoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    base64::decode_forgiven_into(value, scratch);
    std::mem::swap(value, scratch);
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
        // The header of a JWT (URL-safe, without padding).
        let header = b"eyJwIjoieHh-IiwiYWxnIjoibm9uZSIsInR5cCI6IkpXVCJ9";
        assert_eq!(Base64DecodeExt.of(header), br#"{"p":"xx~","alg":"none","typ":"JWT"}"#);
    }

    #[test]
    fn invalid_input_gives_an_empty_value() {
        assert_eq!(Base64DecodeExt.of(b"Zm9vY="), b"");
        assert_eq!(Base64DecodeExt.of(b""), b"");
    }
}
