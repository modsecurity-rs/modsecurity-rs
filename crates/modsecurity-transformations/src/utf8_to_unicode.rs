//! The `t:utf8toUnicode` transformation: replaces each UTF-8 encoded
//! non-ASCII character with `%uHHHH`.

use modsecurity_codec::hex;

/// Appends `%u` followed by the code point in lowercase hex, zero padded to
/// four digits (a code point here has at most 21 bits: six digits).
fn push_code_point(data: &mut Vec<u8>, d: u32) {
    let [_, high, middle, low] = d.to_be_bytes();
    data.extend_from_slice(b"%u");
    if high != 0 {
        let [first, second] = hex::lower(high);
        if first != b'0' {
            data.push(first);
        }
        data.push(second);
    }
    data.extend_from_slice(&hex::lower(middle));
    data.extend_from_slice(&hex::lower(low));
}

/// The code point of the `len` byte UTF-8 sequence (2 to 4 bytes, by its
/// lead byte) at the start of `bytes`; `None` when `bytes` is shorter or a
/// continuation byte does not start with binary 10. Overlong forms,
/// surrogates and values above U+10FFFF are decoded too.
fn decode_sequence(bytes: &[u8], len: usize) -> Option<u32> {
    let sequence = bytes.get(..len)?;
    let lead_bits = 0x7f >> len;
    sequence[1..].iter().try_fold(u32::from(sequence[0] & lead_bits), |d, &c| {
        (c & 0xC0 == 0x80).then_some(d << 6 | u32::from(c & 0x3F))
    })
}

/// Transforms `value`, decoding it into `scratch` (the two are swapped).
pub fn transform(value: &mut Vec<u8>, scratch: &mut Vec<u8>) {
    let (input, data) = (&*value, &mut *scratch);
    data.clear();
    data.reserve(input.len());

    let mut i = 0usize;
    while i < input.len() {
        // A run of ASCII bytes other than NUL is copied as it is.
        let run = input[i..].iter().position(|&c| c == 0 || !c.is_ascii()).unwrap_or(input.len() - i);
        data.extend_from_slice(&input[i..i + run]);
        i += run;
        let Some(&c) = input.get(i) else { break };
        // The length of the sequence by its lead byte (RFC 3629).
        let len = match c {
            0x00..=0x7F => 1,
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            // A continuation byte or a byte UTF-8 never uses: copied.
            _ => 0,
        };
        if len <= 1 {
            // A byte that is not the lead byte of a sequence is copied.
            // Known quirk: a NUL that is not the last byte is dropped.
            if !(c == 0 && i + 1 < input.len()) {
                data.push(c);
            }
            i += 1;
            continue;
        }
        // A lead byte beyond U+10FFFF is copied (and the sequence decoded).
        if c >= 0xF5 {
            data.push(c);
        }
        let Some(d) = decode_sequence(&input[i..], len) else {
            // Missing or invalid continuation bytes: the lead byte is
            // dropped, and the bytes after it are read on their own.
            i += 1;
            continue;
        };
        push_code_point(data, d);
        // A surrogate (not a character), or an overlong form (fewer bytes
        // would do): the lead byte is also copied after it.
        if (0xD800..=0xDFFF).contains(&d) {
            data.push(c);
        }
        let shortest = match len {
            2 => 0x80,
            3 => 0x800,
            _ => 0x10000,
        };
        if d < shortest {
            data.push(c);
        }
        i += len;
    }

    std::mem::swap(value, scratch);
}

#[cfg(test)]
mod tests {
    use super::decode_sequence;
    use crate::Transformation::Utf8ToUnicode;
    use crate::testing::every_input;
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// The transformation as it was first written, a byte at a time and
    /// through `write!`: [`transform`] must give the same values.
    fn reference(input: &[u8]) -> Vec<u8> {
        fn push_code_point(data: &mut Vec<u8>, d: u32) {
            use std::io::Write;
            let _ = write!(data, "%u{d:04x}");
        }
        let mut data = Vec::new();
        let data = &mut data;

        let mut i = 0usize;
        while i < input.len() {
            let c = input[i];
            // The length of the sequence by its lead byte (RFC 3629).
            let len = match c {
                0x00..=0x7F => 1,
                0xC0..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF7 => 4,
                // A continuation byte or a byte UTF-8 never uses: copied.
                _ => 0,
            };
            if len <= 1 {
                // A byte that is not the lead byte of a sequence is copied.
                // Known quirk: a NUL that is not the last byte is dropped.
                if !(c == 0 && i + 1 < input.len()) {
                    data.push(c);
                }
                i += 1;
                continue;
            }
            // A lead byte beyond U+10FFFF is copied (and the sequence decoded).
            if c >= 0xF5 {
                data.push(c);
            }
            let Some(d) = decode_sequence(&input[i..], len) else {
                // Missing or invalid continuation bytes: the lead byte is
                // dropped, and the bytes after it are read on their own.
                i += 1;
                continue;
            };
            push_code_point(data, d);
            // A surrogate (not a character), or an overlong form (fewer bytes
            // would do): the lead byte is also copied after it.
            if (0xD800..=0xDFFF).contains(&d) {
                data.push(c);
            }
            let shortest = match len {
                2 => 0x80,
                3 => 0x800,
                _ => 0x10000,
            };
            if d < shortest {
                data.push(c);
            }
            i += len;
        }

        std::mem::take(data)
    }

    #[test]
    fn encodes() {
        assert_eq!(Utf8ToUnicode.of("aé€😀".as_bytes()), b"a%u00e9%u20ac%u1f600");
        assert_eq!(Utf8ToUnicode.of(b"plain"), b"plain");
        // NUL inside the value is dropped, a final NUL is kept
        assert_eq!(Utf8ToUnicode.of(b"a\0b\0"), b"ab\0");
        // truncated / invalid sequences produce nothing for the lead byte
        assert_eq!(Utf8ToUnicode.of(b"ab\xc3"), b"ab");
        assert_eq!(Utf8ToUnicode.of(b"\xc3("), b"(");
        // overlong encodings also copy the lead byte
        assert_eq!(Utf8ToUnicode.of(b"\xc0\xaf"), b"%u002f\xc0");
        // invalid first byte copied as is
        assert_eq!(Utf8ToUnicode.of(b"\xff"), b"\xff");
    }

    #[test]
    fn surrogates_also_copy_the_lead_byte() {
        assert_eq!(Utf8ToUnicode.of(b"\xed\xa0\x80"), b"%ud800\xed");
    }

    #[test]
    fn lead_bytes_beyond_u10ffff_are_copied_and_decoded() {
        assert_eq!(Utf8ToUnicode.of(b"\xf5\x80\x80\x80"), b"\xf5%u140000");
    }

    #[test]
    fn stray_continuation_bytes_are_copied() {
        assert_eq!(Utf8ToUnicode.of(b"a\x80b"), b"a\x80b");
        assert_eq!(Utf8ToUnicode.of(b""), b"");
    }

    #[test]
    fn gives_what_the_byte_loop_gives() {
        // Lead bytes of each length, continuation bytes, NUL, ASCII, and
        // bytes UTF-8 never uses.
        every_input(b"\0a\x80\xbf\xc0\xc3\xe0\xed\xf0\xf5\xff", 5, |input| {
            assert_eq!(Utf8ToUnicode.of(input), reference(input), "{input:x?}");
        });
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..20_000 {
            let len = rng.random_range(0..40);
            let input: Vec<u8> = (0..len)
                .map(|_| match rng.random_range(0..4) {
                    0 => rng.random_range(b'a'..=b'z'),
                    1 => rng.random_range(0x80..=0xbf),
                    _ => rng.random(),
                })
                .collect();
            assert_eq!(Utf8ToUnicode.of(&input), reference(&input), "{input:x?}");
        }
    }

    #[test]
    fn every_code_point_is_written_as_format_writes_it() {
        for d in 0..1 << 21 {
            let mut data = Vec::new();
            super::push_code_point(&mut data, d);
            assert_eq!(data, format!("%u{d:04x}").into_bytes());
        }
    }
}
