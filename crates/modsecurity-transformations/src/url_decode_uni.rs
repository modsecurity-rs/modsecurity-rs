//! The `t:urlDecodeUni` transformation: URL decoding that also decodes
//! IIS-style `%uHHHH` sequences, through the `SecUnicodeMapFile` map when
//! one is configured.

use crate::UnicodeMap;
use crate::js_decode::low_byte_of_code_point;
use modsecurity_codec::hex;
use modsecurity_codec::in_place;

/// What an escape decodes to.
enum Decoded {
    Byte(u8),
    Char(char),
}

impl in_place::Decoded for Decoded {
    #[inline]
    fn write_to(self, out: &mut [u8]) -> usize {
        match self {
            Decoded::Byte(byte) => byte.write_to(out),
            Decoded::Char(char) => char.write_to(out),
        }
    }
}

/// What `%uHHHH` is, for the code point `high` `low`.
///
/// The map says which characters stand for a byte. One it does not have is
/// itself, in UTF-8 (U+FFFD for a surrogate): its low byte says nothing
/// about it, and is often an ASCII character with a meaning in SQL or
/// HTML (U+B530, a Korean syllable, was `0`). Below U+0100 the low byte is
/// the whole code point, and it stays a byte, as `%HH` gives.
///
/// Without a map it is the low byte: the vectors of the original
/// ModSecurity have that (`urlDecodeUni.json`).
fn code_point(high: u8, low: u8, map: Option<&UnicodeMap>) -> Decoded {
    let code = u16::from_be_bytes([high, low]);
    let Some(map) = map else {
        return Decoded::Byte(low_byte_of_code_point(high, low));
    };
    let full_width_ascii = (0xff01..=0xff5e).contains(&code);
    if let Some(byte) = map.get(code) {
        Decoded::Byte(byte)
    } else if high == 0 || full_width_ascii {
        Decoded::Byte(low_byte_of_code_point(high, low))
    } else {
        Decoded::Char(char::from_u32(code.into()).unwrap_or(char::REPLACEMENT_CHARACTER))
    }
}

/// The escape `s` starts with: what it decodes to and its length.
/// `%uHHHH` (IIS) is a [`code_point`]; `%HH` its byte; `+` a space.
/// Anything else, `%u` without four hex digits too, is kept as it is.
fn escape(s: &[u8], map: Option<&UnicodeMap>) -> Option<(Decoded, usize)> {
    match s {
        [b'%', b'u' | b'U', digits @ ..] => {
            let high = hex::decode_pair(digits)?;
            let low = hex::decode_pair(digits.get(2..)?)?;
            Some((code_point(high, low, map), 6))
        }
        [b'%', digits @ ..] => hex::decode_pair(digits).map(|byte| (Decoded::Byte(byte), 3)),
        [b'+', ..] => Some((Decoded::Byte(b' '), 1)),
        _ => None,
    }
}

/// Transforms `value` in place.
pub fn transform(value: &mut Vec<u8>, map: Option<&UnicodeMap>) {
    in_place::decode(value, b"%+", |s| escape(s, map));
}

#[cfg(test)]
mod tests {
    use crate::Transformation::UrlDecodeUni;
    use crate::UnicodeMap;

    #[test]
    fn uses_the_unicode_map() {
        let mut map = UnicodeMap::default();
        map.set(0x0391, b'A');
        // mapped, unmapped (lower byte), unmapped full width (+0x20)
        assert_eq!(UrlDecodeUni.of_with_map(b"%u0391%u00e9%uff21", &map), b"A\xe9A");
        // Without a map.
        assert_eq!(UrlDecodeUni.of(b"%u0391"), b"\x91");
    }

    /// With a map, a character it does not have is itself: `따라와` was
    /// `0|@`, which libinjection takes for SQL (CRS issue 5062).
    #[test]
    fn a_character_that_is_not_in_the_map_is_itself() {
        let mut map = UnicodeMap::default();
        map.set(0x2019, b'\'');
        let decoded = |value: &[u8]| UrlDecodeUni.of_with_map(value, &map);
        assert_eq!(decoded(b"%ub530%ub77c%uc640"), "따라와".as_bytes());
        assert_eq!(decoded(b"a%u0100%u07ff%u0800%uffff%u2019"), "aĀ߿ࠀ\u{ffff}'".as_bytes());
        // Below U+0100, and the full width forms of ASCII: a byte.
        assert_eq!(decoded(b"%u0027%u00ff%uff07%uff01%uff5e"), b"'\xff'!~");
        // Next to the full width forms, and a surrogate.
        assert_eq!(decoded(b"%uff00%uff5f%ud800"), "\u{ff00}\u{ff5f}\u{fffd}".as_bytes());
        // `t:utf8toUnicode` writes U+1F600 with five digits, of which four
        // are read.
        assert_eq!(decoded(b"%u1f600"), "\u{1f60}0".as_bytes());
    }

    #[test]
    fn upper_case_u() {
        assert_eq!(UrlDecodeUni.of(b"%U0041"), b"A");
    }
}
