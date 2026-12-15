//! The `t:cssDecode` transformation: decodes CSS escape sequences.

use crate::js_decode::low_byte_of_code_point;
use modsecurity_codec::hex;
use modsecurity_codec::in_place;
use modsecurity_compat::chars::is_space;

/// The escape `s` starts with (CSS, after a backslash): what it decodes
/// to and its length.
///
/// - Up to six hex digits: the low byte of their code point, plus 0x20
///   for the full width forms of ASCII (U+FF01 to U+FF5E) when there are
///   at least four digits (and, with more than four, the code point is at
///   most U+FFFF). One white space character after them is part of the
///   escape.
/// - A newline: a continuation, which decodes to nothing; so does a
///   backslash at the end.
/// - Any other character: that character.
///
/// References:
/// - <http://www.w3.org/TR/REC-CSS2/syndata.html#q4>
/// - <http://www.unicode.org/roadmaps/>
fn escape(s: &[u8]) -> Option<(Option<u8>, usize)> {
    let [b'\\', rest @ ..] = s else {
        return None;
    };
    let Some(&first) = rest.first() else {
        return Some((None, 1));
    };
    let digits = rest.iter().take(6).take_while(|&&c| hex::digit(c).is_some()).count();
    if digits > 0 {
        let code_point = rest[..digits].iter().fold(0u32, |acc, &c| acc << 4 | u32::from(hex::digit(c).unwrap_or(0)));
        let [.., high, low] = code_point.to_be_bytes();
        let full_width_check = digits == 4 || (digits > 4 && code_point <= 0xffff);
        let byte = if full_width_check { low_byte_of_code_point(high, low) } else { low };
        let space = rest.get(digits).is_some_and(|&c| is_space(c));
        return Some((Some(byte), 1 + digits + usize::from(space)));
    }
    Some((if first == b'\n' { None } else { Some(first) }, 2))
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>) {
    in_place::decode_or_drop(value, |c| c == b'\\', escape);
}

#[cfg(test)]
mod tests {
    use crate::Transformation::CssDecode;

    #[test]
    fn decodes() {
        assert_eq!(CssDecode.of(b"\\41 b"), b"Ab");
        assert_eq!(CssDecode.of(b"\\ff21"), b"A"); // full width 'A'... + 0x20
        assert_eq!(CssDecode.of(b"\\0041"), b"A");
        assert_eq!(CssDecode.of(b"a\\"), b"a");
        assert_eq!(CssDecode.of(b"\\\nx"), b"x");
        assert_eq!(CssDecode.of(b"\\zx"), b"zx");
        assert_eq!(CssDecode.of(b"\\a"), b"\x0a");
    }

    #[test]
    fn hex_escapes_take_up_to_six_digits() {
        assert_eq!(CssDecode.of(b"\\000041"), b"A");
        assert_eq!(CssDecode.of(b"\\0000411"), b"A1");
        // Only the low byte of the code point is kept.
        assert_eq!(CssDecode.of(b"\\141"), b"A");
    }

    #[test]
    fn one_whitespace_after_a_hex_escape_is_dropped() {
        assert_eq!(CssDecode.of(b"\\41  b"), b"A b");
        assert_eq!(CssDecode.of(b"\\41\tb"), b"Ab");
        // Not after other escapes.
        assert_eq!(CssDecode.of(b"\\z b"), b"z b");
    }

    #[test]
    fn full_width_ascii() {
        // Five digits up to U+FFFF are checked too.
        assert_eq!(CssDecode.of(b"\\0ff21"), b"A");
        // Above U+FFFF they are not: the low byte is kept.
        assert_eq!(CssDecode.of(b"\\10ff21"), b"!");
        // U+FF7F is not a full width form of ASCII.
        assert_eq!(CssDecode.of(b"\\ff7f"), b"\x7f");
        assert_eq!(CssDecode.of(b""), b"");
    }
}
