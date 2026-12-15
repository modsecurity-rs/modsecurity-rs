//! The `t:hexEncode` transformation: encodes every byte as two lowercase
//! hex digits.

use modsecurity_compat::chars::hex_lower;

/// Transforms `value`, encoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    scratch.clear();
    scratch.reserve(value.len() * 2);
    for &c in value.iter() {
        scratch.extend_from_slice(&hex_lower(c));
    }
    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transformation::HexEncode;

    #[test]
    fn encodes_lowercase() {
        assert_eq!(HexEncode.of(b"AB"), b"4142");
        assert_eq!(HexEncode.of(b"\0\xff\n"), b"00ff0a");
        assert_eq!(HexEncode.of(b""), b"");
    }

    /// `t:hexDecode` reverses it, for every byte value.
    #[test]
    fn round_trips() {
        let all: Vec<u8> = (0..=255).collect();
        let mut v = all.clone();
        transform(&mut v, &mut Vec::new());
        assert_eq!(v.len(), 512);
        crate::hex_decode::transform(&mut v);
        assert_eq!(v, all);
    }
}
