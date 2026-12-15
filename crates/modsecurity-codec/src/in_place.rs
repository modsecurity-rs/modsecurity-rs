//! The loop of the decoders whose escapes each decode to at most one byte.

use crate::find::first_of;

/// Decodes `value` in place. An escape can only start at a byte of
/// `starts`; there, `escape` reads the input: `Some((byte, len))`
/// when an escape of `len` bytes starts there and decodes to `byte`, `None`
/// to keep the byte as it is. The bytes in between are kept as they are,
/// moved in blocks (found with [`first_of`]).
///
/// An escape is never shorter than what it decodes to, so the output
/// (`value[..write]`) never catches up with the input (`value[read..]`).
#[inline]
pub fn decode(value: &mut Vec<u8>, starts: &[u8], mut escape: impl FnMut(&[u8]) -> Option<(u8, usize)>) {
    decode_or_drop(value, starts, |s| escape(s).map(|(byte, len)| (Some(byte), len)));
}

/// [`decode`] for escapes that may decode to nothing: `Some((None, len))`
/// drops the `len` bytes at the position.
#[inline]
pub fn decode_or_drop(
    value: &mut Vec<u8>,
    starts: &[u8],
    mut escape: impl FnMut(&[u8]) -> Option<(Option<u8>, usize)>,
) {
    let mut read = 0;
    let mut write = 0;
    while let Some(plain) = first_of(starts, &value[read..]) {
        let at = read + plain;
        if plain > 0 && write != read {
            value.copy_within(read..at, write);
        }
        write += plain;
        let (byte, len) = escape(&value[at..]).unwrap_or((Some(value[at]), 1));
        if let Some(byte) = byte {
            value[write] = byte;
            write += 1;
        }
        read = at + len;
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
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// The loop as it was first written, a byte at a time and a turn for
    /// the bytes in between: [`decode_or_drop`] must give the same values.
    fn reference(value: &mut Vec<u8>, starts: &[u8], mut escape: impl FnMut(&[u8]) -> Option<(Option<u8>, usize)>) {
        let len = value.len();
        let mut read = 0;
        let mut write = 0;
        while read < len {
            let plain = value[read..].iter().position(|c| starts.contains(c)).unwrap_or(len - read);
            if plain > 0 {
                value.copy_within(read..read + plain, write);
                read += plain;
                write += plain;
                continue;
            }
            let (byte, n) = escape(&value[read..]).unwrap_or((Some(value[read]), 1));
            if let Some(byte) = byte {
                value[write] = byte;
                write += 1;
            }
            read += n;
        }
        value.truncate(write);
    }

    /// `%XX` decodes, `\` and the byte after it are dropped, `+` is kept.
    fn escape(s: &[u8]) -> Option<(Option<u8>, usize)> {
        match s {
            [b'%', digits @ ..] => crate::hex::pair(digits).map(|byte| (Some(byte), 3)),
            [b'\\', _, ..] => Some((None, 2)),
            _ => None,
        }
    }

    #[test]
    fn gives_what_the_byte_loop_gives() {
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..50_000 {
            let len = rng.random_range(0..60);
            // Mostly plain bytes, with runs of every length between escapes.
            let gap = rng.random_range(1..20);
            let input: Vec<u8> = (0..len)
                .map(|_| match rng.random_range(0..gap) {
                    0 => *b"%\\+4a".get(rng.random_range(0..5)).unwrap(),
                    _ => rng.random_range(b'0'..=b'g'),
                })
                .collect();
            let starts: &[u8] = [&b"%"[..], b"%\\", b"%\\+", b"%\\+a"][rng.random_range(0..4)];
            let (mut new, mut old) = (input.clone(), input.clone());
            decode_or_drop(&mut new, starts, escape);
            reference(&mut old, starts, escape);
            assert_eq!(new, old, "{starts:?} {:?}", String::from_utf8_lossy(&input));
        }
    }
}
