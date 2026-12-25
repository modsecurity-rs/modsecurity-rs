//! The order of the pseudo headers in a header block (HPACK, RFC 7541).

/// The first letters of the pseudo headers in the first header block of a
/// connection, in order; of as much of the block as there is.
pub(super) fn pseudo_headers(block: &[u8]) -> Vec<char> {
    let mut letters = Vec::with_capacity(4);
    let mut fields = Fields { rest: block, added: Vec::new() };
    while letters.len() < 4
        && let Some(letter) = fields.next_letter()
    {
        letters.extend(letter);
    }
    letters
}

/// The fields of a header block that is the first one of its connection.
/// Of each, all that is kept is the letter of its name: `None` for one that
/// is no pseudo header.
struct Fields<'b> {
    /// What is left of the block.
    rest: &'b [u8],
    /// The fields the block added to the dynamic table, oldest first.
    added: Vec<Option<char>>,
}

impl<'b> Fields<'b> {
    /// The letter of the next field. `None` at the end.
    fn next_letter(&mut self) -> Option<Option<char>> {
        let first = *self.rest.first()?;
        if first & 0x80 != 0 {
            let index = self.number(7)?;
            return Some(self.letter_at(index));
        }
        if first & 0xe0 == 0x20 {
            self.number(5)?; // The size of the dynamic table.
            return Some(None);
        }
        let add = first & 0x40 != 0;
        let index = self.number(if add { 6 } else { 4 })?;
        let letter = if index == 0 { self.string()?.letter() } else { self.letter_at(index) };
        if add {
            self.added.push(letter);
        }
        // The name counts even when the value is not all there.
        if self.string().is_none() {
            self.rest = &[];
        }
        Some(letter)
    }

    /// The letter of an entry of the static table (its first seven are the
    /// pseudo headers of a request) or of the dynamic one.
    fn letter_at(&self, index: usize) -> Option<char> {
        const STATIC: usize = 61;
        match index {
            1 => Some('a'),
            2 | 3 => Some('m'),
            4 | 5 => Some('p'),
            6 | 7 => Some('s'),
            // The newest entry has the lowest index.
            _ => *self.added.iter().nth_back(index.checked_sub(STATIC + 1)?)?,
        }
    }

    /// A number with a prefix of `bits` bits.
    fn number(&mut self, bits: u32) -> Option<usize> {
        let max = (1 << bits) - 1;
        let mut number = usize::from(self.byte()?) & max;
        if number == max {
            for shift in [0, 7, 14, 21] {
                let byte = self.byte()?;
                number += usize::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    return Some(number);
                }
            }
            return None;
        }
        Some(number)
    }

    fn string(&mut self) -> Option<HpackString<'b>> {
        let huffman = self.rest.first()? & 0x80 != 0;
        let len = self.number(7)?;
        let (bytes, rest) = self.rest.split_at_checked(len)?;
        self.rest = rest;
        Some(if huffman { HpackString::Huffman(bytes) } else { HpackString::Plain(bytes) })
    }

    fn byte(&mut self) -> Option<u8> {
        let (&byte, rest) = self.rest.split_first()?;
        self.rest = rest;
        Some(byte)
    }
}

/// A string as it is in the block.
enum HpackString<'b> {
    Plain(&'b [u8]),
    Huffman(&'b [u8]),
}

impl HpackString<'_> {
    /// The letter of the pseudo header with this name. A request has these
    /// four; a server refuses one with another.
    fn letter(&self) -> Option<char> {
        match self {
            Self::Plain(b":method") | Self::Huffman(b"\xb9\x49\x53\x39\xe4") => Some('m'),
            Self::Plain(b":authority") | Self::Huffman(b"\xb8\x3b\x53\x39\xec\x32\x7d\x7f") => Some('a'),
            Self::Plain(b":scheme") | Self::Huffman(b"\xb8\x82\x4e\x5a\x4b") => Some('s'),
            Self::Plain(b":path") | Self::Huffman(b"\xb9\x58\xd3\x3f") => Some('p'),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn letters(block: &[u8]) -> String {
        crate::joined(pseudo_headers(block), ',')
    }

    #[test]
    fn names_plain_huffman_coded_and_from_the_tables() {
        // New names, plain and Huffman coded.
        assert_eq!(letters(b"\0\x07:method\x03GET\x10\x05:path\x01/\x40\x07:scheme\x01s\x0f\0"), "m,p,s");
        assert_eq!(
            letters(
                b"\0\x85\xb9\x49\x53\x39\xe4\x03GET\0\x84\xb9\x58\xd3\x3f\x01/\0\x85\xb8\x82\x4e\x5a\x4b\x01s\0\x88\xb8\x3b\x53\x39\xec\x32\x7d\x7f\x01h"
            ),
            "m,p,s,a"
        );
        // By the dynamic table: the newest entry is 62.
        assert_eq!(letters(b"\x20\x40\x05:path\x01/\x40\x01x\x01y\xbf\xbe\xc0\x82"), "p,p,m");
        // No pseudo header, and an index of nothing.
        assert_eq!(letters(b"\0\x01x\x01y\xff\x80\x80\x80\x80\x80"), "");
        assert_eq!(letters(b"\x82\x80\xff\xff\xff\xff\x7f\x84"), "m,p");
        // The first four.
        assert_eq!(letters(b"\x82\x82\x82\x84\x87"), "m,m,m,p");
    }
}
