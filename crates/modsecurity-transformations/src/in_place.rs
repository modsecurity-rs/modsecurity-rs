//! The loop of the decoders whose escapes each decode to at most one byte.

/// Decodes `value` in place. An escape can only start at a byte that
/// `starts` accepts; there, `escape` reads the input: `Some((byte, len))`
/// when an escape of `len` bytes starts there and decodes to `byte`, `None`
/// to keep the byte as it is. The bytes in between are kept as they are,
/// moved in blocks.
///
/// An escape is never shorter than what it decodes to, so the output
/// (`value[..write]`) never catches up with the input (`value[read..]`).
#[inline]
pub(crate) fn decode(
    value: &mut Vec<u8>,
    starts: impl Fn(u8) -> bool,
    mut escape: impl FnMut(&[u8]) -> Option<(u8, usize)>,
) {
    decode_or_drop(value, starts, |s| escape(s).map(|(byte, len)| (Some(byte), len)));
}

/// [`decode`] for escapes that may decode to nothing: `Some((None, len))`
/// drops the `len` bytes at the position.
#[inline]
pub(crate) fn decode_or_drop(
    value: &mut Vec<u8>,
    starts: impl Fn(u8) -> bool,
    mut escape: impl FnMut(&[u8]) -> Option<(Option<u8>, usize)>,
) {
    let len = value.len();
    let mut read = 0;
    let mut write = 0;
    while read < len {
        let plain = value[read..].iter().position(|&c| starts(c)).unwrap_or(len - read);
        if plain > 0 {
            if write != read {
                value.copy_within(read..read + plain, write);
            }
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
