//! Values as text for a log: escaped, and cut to a length.

use std::borrow::Cow;

use crate::hex;

/// `s` cut to `len` bytes, followed by ` (N characters omitted)` when it was
/// longer.
pub fn truncated(s: &[u8], len: usize) -> Vec<u8> {
    match s.len().checked_sub(len) {
        None | Some(0) => s.to_vec(),
        Some(omitted) => [&s[..len], omitted_note(omitted).as_bytes()].concat(),
    }
}

fn omitted_note(omitted: usize) -> String {
    format!(" ({omitted} characters omitted)")
}

/// Whether `c` is printable ASCII.
#[inline]
fn is_printable(c: u8) -> bool {
    matches!(c, b' '..=b'~')
}

/// `s` with the bytes that `keep` refuses written `\xHH`.
fn escaped(s: &[u8], keep: impl Fn(u8) -> bool) -> String {
    let mut text = String::with_capacity(s.len());
    for &c in s {
        if keep(c) {
            text.push(char::from(c));
        } else {
            text.push_str("\\x");
            text.extend(hex::lower_pair(c).map(char::from));
        }
    }
    text
}

/// `s` as printable ASCII: every other byte is written `\xHH`.
pub fn printable(s: &[u8]) -> String {
    escaped(s, is_printable)
}

/// `s` as printable ASCII to put between quotes: every other byte, `"` and
/// `\` are written `\xHH`.
pub fn printable_in_quotes(s: &[u8]) -> String {
    escaped(s, |c| is_printable(c) && !matches!(c, b'"' | b'\\'))
}

/// [`truncated`] of [`printable`], which escapes only what is kept: `s` can
/// be a whole request body.
pub fn printable_truncated(s: &[u8], len: usize) -> String {
    let full_len: usize = s.iter().map(|&c| if is_printable(c) { 1 } else { r"\xHH".len() }).sum();
    // Each byte gives at least one character, so the first `len` are enough.
    let mut text = printable(&s[..s.len().min(len)]);
    if full_len > len {
        // This may cut an escape in the middle.
        text.truncate(len);
        text.push_str(&omitted_note(full_len - len));
    }
    text
}

/// `value` with each `"` written `\x22`, for a value that a log line puts
/// between quotes: it cannot close its field and add fields of its own (log
/// forging). Every other byte stays as it is, a `\` too.
pub fn escape_quotes(value: &[u8]) -> Cow<'_, [u8]> {
    if !value.contains(&b'"') {
        return Cow::Borrowed(value);
    }
    let mut escaped = Vec::with_capacity(value.len() + 8);
    for &byte in value {
        match byte {
            b'"' => escaped.extend_from_slice(b"\\x22"),
            byte => escaped.push(byte),
        }
    }
    Cow::Owned(escaped)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Escapes cut in the middle included: every value of up to 6 bytes over
    /// printable and other bytes, at every length.
    #[test]
    fn printable_truncated_is_truncated_of_printable() {
        let alphabet = [b'a', 0, b'"', b'\\', 0xff];
        for len in 0..=6u32 {
            for code in 0..5usize.pow(len) {
                let mut s = Vec::new();
                let mut c = code;
                for _ in 0..len {
                    s.push(alphabet[c % 5]);
                    c /= 5;
                }
                for cut in 0..=26 {
                    let expected = truncated(printable(&s).as_bytes(), cut);
                    assert_eq!(printable_truncated(&s, cut).into_bytes(), expected, "{s:?} {cut}");
                }
            }
        }
    }

    #[test]
    fn every_byte_is_kept_or_escaped() {
        for c in 0..=255u8 {
            let escape = format!("\\x{c:02x}");
            let as_is = String::from_utf8_lossy(&[c]).into_owned();
            let printed = if (32..=126).contains(&c) { &as_is } else { &escape };
            assert_eq!(&printable(&[c]), printed);
            assert_eq!(&printable_in_quotes(&[c]), if c == b'"' || c == b'\\' { &escape } else { printed });
        }
        assert_eq!(printable(b"a\x01\""), "a\\x01\"");
        assert_eq!(printable_in_quotes(b"a\x01\""), "a\\x01\\x22");
    }

    #[test]
    fn what_is_cut_is_counted() {
        assert_eq!(truncated(b"abcdef", 3), b"abc (3 characters omitted)");
        assert_eq!(truncated(b"abc", 3), b"abc");
        assert_eq!(truncated(b"ab", 3), b"ab");
    }
}
