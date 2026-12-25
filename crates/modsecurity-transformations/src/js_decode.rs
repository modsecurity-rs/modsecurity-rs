//! The `JsDecode` transformation: decodes JavaScript escape sequences.

use crate::escapes::{byte_of_code_point, control_character, octal};
use modsecurity_codec::ascii::is_octal_digit;
use modsecurity_codec::hex;
use modsecurity_codec::in_place;

/// The escape `s` starts with: the byte it decodes to and its length.
fn escape(s: &[u8]) -> Option<(u8, usize)> {
    // A backslash at the end is kept.
    let [b'\\', escape, rest @ ..] = s else {
        return None;
    };
    // The byte of the two hex digits at `at` in `rest`.
    let hex = |at: usize| rest.get(at..).and_then(hex::decode_pair);
    if *escape == b'u'
        && let Some(high) = hex(0)
        && let Some(low) = hex(2)
    {
        return Some((byte_of_code_point(high, low), 6));
    }
    if *escape == b'x'
        && let Some(byte) = hex(0)
    {
        return Some((byte, 4));
    }
    if is_octal_digit(*escape) {
        // \OOO: up to three digits, three only when their value fits a
        // byte (up to `\377`).
        let max = if *escape <= b'3' { 3 } else { 2 };
        let (byte, len) = octal(&s[1..], max);
        return Some((byte, 1 + len));
    }
    // \C. Any other character (`\?`, `\\`, `\'`, `\"`, and `\u` and `\x`
    // without their hex digits) is kept, without its backslash.
    Some((control_character(*escape).unwrap_or(*escape), 2))
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    in_place::decode(value, b"\\", escape);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::JsDecode;

    #[test]
    fn decodes() {
        assert_eq!(JsDecode.of(b"\\u0041\\uff21\\x42"), b"AAB");
        assert_eq!(JsDecode.of(b"\\101\\477"), b"A'7");
        assert_eq!(JsDecode.of(b"\\q\\"), b"q\\");
        assert_eq!(JsDecode.of(b"plain"), b"plain");
    }

    #[test]
    fn simple_escapes() {
        assert_eq!(JsDecode.of(b"\\a\\b\\f\\n\\r\\t\\v"), b"\x07\x08\x0c\n\r\t\x0b");
        assert_eq!(JsDecode.of(b"\\\\\\'\\\""), b"\\'\"");
    }

    #[test]
    fn octal_escapes_stay_within_a_byte() {
        assert_eq!(JsDecode.of(b"\\0"), b"\0");
        assert_eq!(JsDecode.of(b"\\12"), b"\n");
        assert_eq!(JsDecode.of(b"\\377"), b"\xff");
        // `\400` would not fit: two digits are used.
        assert_eq!(JsDecode.of(b"\\400"), b" 0");
    }

    #[test]
    fn full_width_ascii() {
        assert_eq!(JsDecode.of(b"\\uff41"), b"a");
        // Not a full width form: the low byte.
        assert_eq!(JsDecode.of(b"\\u0391"), b"\x91");
        assert_eq!(JsDecode.of(b""), b"");
    }
}
