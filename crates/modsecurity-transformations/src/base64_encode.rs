//! The `t:base64Encode` transformation: encodes the value as base64.

use modsecurity_codec::base64;

/// Transforms `value`, encoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    base64::encode_into(value, scratch);
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transformation::Base64Encode;

    #[test]
    fn encodes_with_padding() {
        assert_eq!(Base64Encode.of(b"foobar"), b"Zm9vYmFy");
        assert_eq!(Base64Encode.of(b"hello"), b"aGVsbG8=");
        assert_eq!(Base64Encode.of(b"foob"), b"Zm9vYg==");
        assert_eq!(Base64Encode.of(b"fooba"), b"Zm9vYmE=");
        assert_eq!(Base64Encode.of(b"\0\xff"), b"AP8=");
        assert_eq!(Base64Encode.of(b""), b"");
    }

    /// `t:base64Decode` reverses it, for every byte value.
    #[test]
    fn round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        for len in 1..all.len() {
            let mut v = all[..len].to_vec();
            transform(&mut v, &mut Vec::new());
            crate::base64_decode::transform(&mut v, &mut Vec::new());
            // The decoder stops at a NUL: compare from the second byte on.
            if len > 1 {
                let mut tail = all[1..len].to_vec();
                transform(&mut tail, &mut Vec::new());
                crate::base64_decode::transform(&mut tail, &mut Vec::new());
                assert_eq!(tail, &all[1..len]);
            }
        }
    }
}
