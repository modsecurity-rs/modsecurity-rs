//! The loop of the decoders whose escapes are never shorter than what
//! they decode to.

use crate::search::first_of;

/// What an escape decodes to.
pub trait Decoded {
    /// Writes it at the start of `out`, and returns its length.
    fn write_to(self, out: &mut [u8]) -> usize;
}

/// One byte.
impl Decoded for u8 {
    #[inline]
    fn write_to(self, out: &mut [u8]) -> usize {
        out[0] = self;
        1
    }
}

/// One byte, or nothing (`None`: the escape is dropped).
impl Decoded for Option<u8> {
    #[inline]
    fn write_to(self, out: &mut [u8]) -> usize {
        self.map_or(0, |byte| byte.write_to(out))
    }
}

/// A character, in UTF-8.
impl Decoded for char {
    #[inline]
    fn write_to(self, out: &mut [u8]) -> usize {
        self.encode_utf8(out).len()
    }
}

/// Decodes `value` in place. An escape can only start at a byte of
/// `starts`; there, `escape` reads the input: `Some((decoded, len))`
/// when an escape of `len` bytes starts there and decodes to `decoded`,
/// `None` to keep the byte as it is. The bytes in between are kept as they
/// are, moved in blocks (found with [`first_of`]).
///
/// An escape is never shorter than what it decodes to, so the output
/// (`value[..write]`) never catches up with the input (`value[read..]`).
#[inline]
pub fn decode<D: Decoded>(value: &mut Vec<u8>, starts: &[u8], mut escape: impl FnMut(&[u8]) -> Option<(D, usize)>) {
    let mut read = 0;
    let mut write = 0;
    while let Some(plain) = first_of(starts, &value[read..]) {
        let at = read + plain;
        if plain > 0 && write != read {
            value.copy_within(read..at, write);
        }
        write += plain;
        match escape(&value[at..]) {
            Some((decoded, len)) => {
                debug_assert!(len > 0);
                write += decoded.write_to(&mut value[write..]);
                read = at + len;
            }
            None => {
                value[write] = value[at];
                write += 1;
                read = at + 1;
            }
        }
    }
    let len = value.len();
    if write != read {
        value.copy_within(read..len, write);
    }
    write += len - read;
    value.truncate(write);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `%XX` decodes, `\` and the byte after it are dropped, `+` is kept.
    fn escape(s: &[u8]) -> Option<(Option<u8>, usize)> {
        match s {
            [b'%', digits @ ..] => crate::hex::decode_pair(digits).map(|byte| (Some(byte), 3)),
            [b'\\', _, ..] => Some((None, 2)),
            _ => None,
        }
    }

    fn decoded(input: &[u8]) -> Vec<u8> {
        let mut value = input.to_vec();
        decode(&mut value, b"%\\+", escape);
        value
    }

    #[test]
    fn an_escape_decodes_to_its_byte() {
        assert_eq!(decoded(b"a%41b"), b"aAb");
        assert_eq!(decoded(b"%41"), b"A");
        assert_eq!(decoded(b"%41%42%43"), b"ABC");
        assert_eq!(decoded(b"long text %41 and more %42 after it"), b"long text A and more B after it");
        // What an escape decodes to is not read again.
        assert_eq!(decoded(b"%2541"), b"%41");
    }

    #[test]
    fn an_escape_may_decode_to_nothing() {
        assert_eq!(decoded(b"a\\xb"), b"ab");
        assert_eq!(decoded(b"\\x\\y"), b"");
        assert_eq!(decoded(b"a\\%41"), b"a41");
        assert_eq!(decoded(b"%41\\x%42"), b"AB");
    }

    #[test]
    fn what_is_not_an_escape_is_kept() {
        assert_eq!(decoded(b""), b"");
        assert_eq!(decoded(b"plain"), b"plain");
        assert_eq!(decoded(b"a+b"), b"a+b");
        assert_eq!(decoded(b"%zz%4"), b"%zz%4");
        assert_eq!(decoded(b"%"), b"%");
        assert_eq!(decoded(b"a\\"), b"a\\");
        assert_eq!(decoded(b"%4%41+%"), b"%4A+%");
    }

    /// `escape` is asked at the bytes of `starts` only.
    #[test]
    fn an_escape_starts_at_a_byte_of_starts() {
        let mut asked = Vec::new();
        let mut value = b"a%41\\x+%42".to_vec();
        decode(&mut value, b"%", |s| {
            asked.push(s.to_vec());
            escape(s)
        });
        assert_eq!(value, b"aA\\x+B");
        assert_eq!(asked, [b"%41\\x+%42".to_vec(), b"%42".to_vec()]);
    }
}
