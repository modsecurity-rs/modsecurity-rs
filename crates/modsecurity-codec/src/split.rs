//! Parts of a byte string.

/// The parts of `s` that `delimiter` ends or separates, as
/// [`str::split_terminator`] gives them: a delimiter at the end is not
/// followed by an empty part, and an empty input has no parts.
pub fn split_terminator(s: &[u8], delimiter: u8) -> impl Iterator<Item = &[u8]> {
    let s = if s.is_empty() { None } else { Some(s.strip_suffix(&[delimiter]).unwrap_or(s)) };
    s.into_iter().flat_map(move |s| s.split(move |&c| c == delimiter))
}

/// What is before the first `delimiter` of `s`, and what is after it
/// (nothing when there is none).
pub fn split_at_first(s: &[u8], delimiter: u8) -> (&[u8], &[u8]) {
    match s.iter().position(|&c| c == delimiter) {
        Some(at) => (&s[..at], &s[at + 1..]),
        None => (s, b""),
    }
}

/// `s` up to its first NUL byte: what C code sees of it.
#[inline]
pub fn up_to_nul(s: &[u8]) -> &[u8] {
    split_at_first(s, 0).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_delimiter_at_the_end_ends_the_last_part() {
        let split = |s: &'static [u8]| split_terminator(s, b'&').collect::<Vec<_>>();
        assert_eq!(split(b"a&b&"), [&b"a"[..], b"b"]);
        assert_eq!(split(b"&a"), [&b""[..], b"a"]);
        assert!(split(b"").is_empty());
        assert_eq!(split(b"&"), [&b""[..]]);
        assert_eq!(split(b"&&"), [&b""[..], b""]);
        assert_eq!(split(b"a"), [&b"a"[..]]);
    }

    #[test]
    fn the_first_delimiter_splits() {
        assert_eq!(split_at_first(b"a=b=c", b'='), (&b"a"[..], &b"b=c"[..]));
        assert_eq!(split_at_first(b"=b", b'='), (&b""[..], &b"b"[..]));
        assert_eq!(split_at_first(b"a=", b'='), (&b"a"[..], &b""[..]));
        assert_eq!(split_at_first(b"a", b'='), (&b"a"[..], &b""[..]));
        assert_eq!((up_to_nul(b"a\0b\0"), up_to_nul(b"ab")), (&b"a"[..], &b"ab"[..]));
    }
}
