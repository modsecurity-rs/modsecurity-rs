//! What the escapes of several languages have in common.

use modsecurity_codec::ascii::is_octal_digit;

/// The control character that `\letter` is in C and JavaScript (`\n`,
/// `\t`, ...).
pub fn control_character(letter: u8) -> Option<u8> {
    Some(match letter {
        b'a' => 0x07,
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'v' => 0x0b,
        _ => return None,
    })
}

/// The byte that the octal digits at the start of `s` are, at most `max` of
/// them, and how many there are. A value above 0xff gives its low byte.
pub fn octal(s: &[u8], max: usize) -> (u8, usize) {
    let len = s.iter().take(max).take_while(|&&c| is_octal_digit(c)).count();
    let value = s[..len].iter().fold(0u32, |value, &c| value * 8 + u32::from(c - b'0'));
    (value as u8, len)
}

/// The byte that stands for the code point `high` `low`: the ASCII
/// character of a full width form (U+FF01 to U+FF5E), and the low byte of
/// any other.
pub fn byte_of_code_point(high: u8, low: u8) -> u8 {
    if high == 0xff && (0x01..0x5f).contains(&low) { low + 0x20 } else { low }
}
