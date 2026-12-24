//! Which kinds of bytes a value has: a capital, a `%`, white space, ...
//!
//! [`Classes::of`] reads a value once. What only looks for some kinds of
//! bytes then knows, without reading the value again, whether it has
//! anything to do: a URL decoder nothing in a value without `%` and `+`.

use std::ops::BitOr;

/// The kinds of bytes a value has, or a set of kinds to look for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classes(u32);

impl Classes {
    pub const UPPER: Classes = Classes(1 << 0);
    pub const LOWER: Classes = Classes(1 << 1);
    pub const PERCENT: Classes = Classes(1 << 2);
    pub const PLUS: Classes = Classes(1 << 3);
    pub const AMPERSAND: Classes = Classes(1 << 4);
    pub const BACKSLASH: Classes = Classes(1 << 5);
    pub const NUL: Classes = Classes(1 << 6);
    /// A byte that is not ASCII.
    pub const HIGH: Classes = Classes(1 << 7);
    /// White space as C's `isspace` has it.
    pub const SPACE: Classes = Classes(1 << 8);
    pub const SLASH: Classes = Classes(1 << 9);
    pub const STAR: Classes = Classes(1 << 10);
    pub const DASH: Classes = Classes(1 << 11);
    pub const HASH: Classes = Classes(1 << 12);
    pub const LESS_THAN: Classes = Classes(1 << 13);
    pub const DOT: Classes = Classes(1 << 14);
    pub const ZERO: Classes = Classes(1 << 15);
    /// `x` or `X`.
    pub const X: Classes = Classes(1 << 16);
    /// What hides or separates the words of a shell command, besides white
    /// space and `\`: `"`, `'`, `^`, `,` and `;`.
    pub const SHELL: Classes = Classes(1 << 17);
    /// Any other byte that is not an ASCII letter or digit.
    pub const OTHER: Classes = Classes(1 << 18);
    /// The kinds of the ASCII letters and digits.
    pub const PLAIN: Classes = Classes(Self::UPPER.0 | Self::LOWER.0 | Self::X.0 | Self::ZERO.0);

    /// The kinds of bytes of `value`.
    pub fn of(value: &[u8]) -> Classes {
        Classes(value.iter().fold(0, |classes, &byte| classes | CLASS[usize::from(byte)]))
    }

    /// Whether the value has a byte of one of the kinds `any_of`.
    pub fn has(self, any_of: Classes) -> bool {
        self.0 & any_of.0 != 0
    }

    /// Whether the value is plain: ASCII letters and digits only (an
    /// empty value is).
    pub fn is_plain(self) -> bool {
        self.0 & !Self::PLAIN.0 == 0
    }
}

impl BitOr for Classes {
    type Output = Classes;

    fn bitor(self, other: Classes) -> Classes {
        Classes(self.0 | other.0)
    }
}

/// The kind of one byte (two for `x`, `X`; none for `1` to `9`).
const fn class_of(byte: u8) -> Classes {
    match byte {
        b'A'..=b'Z' if byte == b'X' => Classes(Classes::UPPER.0 | Classes::X.0),
        b'A'..=b'Z' => Classes::UPPER,
        b'a'..=b'z' if byte == b'x' => Classes(Classes::LOWER.0 | Classes::X.0),
        b'a'..=b'z' => Classes::LOWER,
        b'%' => Classes::PERCENT,
        b'+' => Classes::PLUS,
        b'&' => Classes::AMPERSAND,
        b'\\' => Classes::BACKSLASH,
        0 => Classes::NUL,
        0x80..=0xff => Classes::HIGH,
        b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ' => Classes::SPACE,
        b'/' => Classes::SLASH,
        b'*' => Classes::STAR,
        b'-' => Classes::DASH,
        b'#' => Classes::HASH,
        b'<' => Classes::LESS_THAN,
        b'.' => Classes::DOT,
        b'0' => Classes::ZERO,
        b'"' | b'\'' | b'^' | b',' | b';' => Classes::SHELL,
        b'1'..=b'9' => Classes(0),
        _ => Classes::OTHER,
    }
}

static CLASS: [u32; 256] = {
    let mut table = [0; 256];
    let mut byte = 0;
    while byte < 256 {
        table[byte] = class_of(byte as u8).0;
        byte += 1;
    }
    table
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_of_values() {
        assert_eq!(Classes::of(b"abc19"), Classes::LOWER);
        assert_eq!(Classes::of(b"abc_19"), Classes::LOWER | Classes::OTHER);
        assert_eq!(Classes::of(b"aX"), Classes::LOWER | Classes::UPPER | Classes::X);
        assert!(!Classes::of(b"").has(Classes::PLAIN | Classes::OTHER));
        for byte in 0..=255u8 {
            assert_eq!(Classes::of(&[byte]).is_plain(), byte.is_ascii_alphanumeric(), "{byte}");
            assert_eq!(Classes::of(&[b'a', byte]).is_plain(), byte.is_ascii_alphanumeric(), "{byte}");
        }
        assert!(Classes::of(b"").is_plain());
    }
}
