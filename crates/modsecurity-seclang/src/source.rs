//! The text of a configuration, and the places in it.

use std::borrow::Cow;

/// A piece of a configuration: the offsets `start..end` in the bytes of the
/// file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// A configuration: its bytes, and the text the grammar reads, with one
/// `char` per byte.
pub struct Source<'a> {
    bytes: &'a [u8],
    text: Cow<'a, str>,
    /// Where the bytes of the file above 0x7f are in `text`, in order: each
    /// is two bytes there. Empty for an ASCII file, whose text is itself.
    high: Vec<usize>,
    /// The offsets in the file of its line feeds, in order.
    line_feeds: Vec<usize>,
}

/// A line and a column of a configuration, from 1. The column counts the
/// bytes of the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub line: usize,
    pub column: usize,
}

impl<'a> Source<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        let line_feeds = memchr::memchr_iter(b'\n', bytes).collect();
        // ASCII is its own Latin-1 text (the usual case): no copy.
        match std::str::from_utf8(bytes) {
            Ok(s) if s.is_ascii() => Source { bytes, text: Cow::Borrowed(s), high: Vec::new(), line_feeds },
            _ => Source {
                bytes,
                text: Cow::Owned(bytes.iter().map(|&b| char::from(b)).collect()),
                // The `n`th of them is after `n` others, which are one byte
                // longer in the text than in the file.
                high: (0..bytes.len()).filter(|&i| !bytes[i].is_ascii()).enumerate().map(|(n, i)| i + n).collect(),
                line_feeds,
            },
        }
    }

    /// The bytes of the file.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The line and the column of the offset `at` of the file (a line feed
    /// is the last byte of its line).
    pub fn position(&self, at: usize) -> Position {
        let line = self.line_feeds.partition_point(|&f| f < at);
        let line_start = if line == 0 { 0 } else { self.line_feeds[line - 1] + 1 };
        Position { line: line + 1, column: at - line_start + 1 }
    }

    /// The offset in the file of a line and a column.
    pub(crate) fn offset(&self, at: Position) -> usize {
        let line_start = if at.line == 1 { 0 } else { self.line_feeds[at.line - 2] + 1 };
        (line_start + at.column - 1).min(self.bytes.len())
    }

    /// The text the grammar reads.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// The offset in the file of the offset `at` of the text.
    pub(crate) fn file_offset(&self, at: usize) -> usize {
        // Each byte above 0x7f before `at` is one byte more in the text.
        at - self.high.partition_point(|&h| h < at)
    }
}

/// A piece of the text the grammar read (one `char` per byte of the file),
/// which is not the file's text when the file is not ASCII.
#[derive(Clone, Copy)]
pub(crate) struct Latin1<'a>(pub(crate) &'a str);

impl<'a> Latin1<'a> {
    /// The bytes of the file.
    pub(crate) fn bytes(self) -> Cow<'a, [u8]> {
        if self.0.is_ascii() {
            return Cow::Borrowed(self.0.as_bytes());
        }
        // Every char of a `Source` is below 256.
        Cow::Owned(self.0.chars().map(|c| c as u8).collect())
    }

    /// The bytes of the file as UTF-8 (each byte that is not of a UTF-8
    /// character replaced with U+FFFD).
    pub(crate) fn to_string_lossy(self) -> Cow<'a, str> {
        if self.0.is_ascii() {
            return Cow::Borrowed(self.0);
        }
        Cow::Owned(String::from_utf8_lossy(&self.bytes()).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::{Position, Source};

    /// The offsets of the grammar's text map to those of the file as
    /// counting the bytes does, and the line and column of an offset are
    /// those counting the line feeds gives, on every input of up to 8 bytes
    /// over an ASCII letter, a line feed and two bytes above 0x7f.
    #[test]
    fn offsets_and_positions() {
        let alphabet = [b'a', b'\n', 0xe9, 0xff];
        for len in 0..=8u32 {
            for n in 0..alphabet.len().pow(len) {
                let file: Vec<u8> = (0..len).map(|i| alphabet[n / alphabet.len().pow(i) % alphabet.len()]).collect();
                let source = Source::new(&file);
                for at in 0..=file.len() {
                    // A byte above 0x7f is two bytes of the text.
                    let text = file[..at].iter().map(|&b| if b.is_ascii() { 1 } else { 2 }).sum::<usize>();
                    assert_eq!(source.file_offset(text), at, "{file:x?} at {text}");
                    let before = &file[..at];
                    let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
                    let column = at - before.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1) + 1;
                    assert_eq!(source.position(at), Position { line, column }, "{file:x?} at {at}");
                    assert_eq!(source.offset(Position { line, column }), at, "{file:x?} at {at}");
                }
            }
        }
    }
}
