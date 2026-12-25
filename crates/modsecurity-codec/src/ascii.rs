//! Kinds of ASCII characters that the standard library does not have.

/// Whether `c` is white space, as C's `isspace` has it: with the vertical
/// tab, which [`u8::is_ascii_whitespace`] leaves out.
#[inline]
pub fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// Whether `c` is an octal digit.
#[inline]
pub fn is_octal_digit(c: u8) -> bool {
    matches!(c, b'0'..=b'7')
}
