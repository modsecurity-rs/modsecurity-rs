//! Which transformations can change a value, told from the kinds of bytes
//! it has.
//!
//! Most transformations of a rule leave most values as they are:
//! `HtmlEntityDecode` a value without `&`, `LowerCase` one without a
//! capital. [`Transformation::leaves_unchanged`] says so from the
//! [`Classes`] of the value, without reading it again, and the
//! transformation need not run.
//!
//! The answer may be "it can change" for a value the transformation would
//! in fact leave alone (it then runs), never the other way: the test of
//! this module applies every transformation to generated values and checks
//! that the ones said to be left unchanged are.

use modsecurity_codec::classes::Classes;

use crate::Transformation;

impl Transformation {
    /// Whether the transformation gives a plain value ([`Classes::is_plain`])
    /// for every plain value.
    pub fn keeps_plain(self) -> bool {
        use Transformation as T;
        // These change the case of a plain value and nothing else.
        matches!(self, T::LowerCase | T::UpperCase | T::CmdLine) || self.leaves_unchanged(Classes::PLAIN)
    }

    /// Whether the transformation gives back unchanged every value whose
    /// bytes are of these kinds. `false` when it may change one.
    pub fn leaves_unchanged(self, value: Classes) -> bool {
        use Classes as C;
        use Transformation as T;
        let unless = |any_of: Classes| !value.has(any_of);
        match self {
            T::None => true,
            T::LowerCase => unless(C::UPPER),
            T::UpperCase => unless(C::LOWER),
            T::UrlDecode | T::UrlDecodeUni => unless(C::PERCENT | C::PLUS),
            T::HtmlEntityDecode => unless(C::AMPERSAND),
            T::JsDecode | T::CssDecode | T::EscapeSeqDecode => unless(C::BACKSLASH),
            T::RemoveNulls | T::ReplaceNulls => unless(C::NUL),
            // With the bytes of a non-breaking space (0xa0, and 0xc2).
            T::RemoveWhitespace | T::CompressWhitespace => unless(C::SPACE | C::HIGH),
            T::Trim | T::TrimLeft | T::TrimRight => unless(C::SPACE),
            T::ReplaceComments => unless(C::SLASH | C::STAR),
            T::RemoveComments | T::RemoveCommentsChar => unless(C::SLASH | C::STAR | C::DASH | C::HASH | C::LESS_THAN),
            T::Utf8ToUnicode => unless(C::HIGH | C::NUL),
            T::NormalisePath => unless(C::SLASH | C::DOT),
            T::NormalisePathWin => unless(C::SLASH | C::DOT | C::BACKSLASH),
            // `0x` and hexadecimal digits after it.
            T::SqlHexDecode => !(value.has(C::ZERO) && value.has(C::X)),
            T::CmdLine => unless(C::UPPER | C::SPACE | C::BACKSLASH | C::SHELL),
            // These give another value for (nearly) every value.
            T::Base64Decode
            | T::Base64DecodeExt
            | T::Base64Encode
            | T::HexDecode
            | T::HexEncode
            | T::Length
            | T::Md5
            | T::Sha1
            | T::Sha256
            | T::ParityEven7bit
            | T::ParityOdd7bit
            | T::ParityZero7bit
            | T::UrlEncode => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Buffers, Context, UnicodeMap};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};

    /// Applies every transformation to `value`: one that is said to leave
    /// it unchanged must.
    fn check(value: &[u8], map: &UnicodeMap, skipped: &mut [u64]) {
        // Shared by every transformation below: none may depend on what
        // the one before it left there.
        let mut buffers = Buffers::default();
        let classes = Classes::of(value);
        for (i, &t) in Transformation::ALL.iter().enumerate() {
            if classes.is_plain() && t.keeps_plain() {
                let mut transformed = value.to_vec();
                t.apply(&mut transformed, &mut buffers, &Context { unicode_map: Some(map) });
                assert!(Classes::of(&transformed).is_plain(), "{t:?} of {value:?} is not plain");
            }
            if !t.leaves_unchanged(classes) {
                continue;
            }
            skipped[i] += 1;
            for context in [Context::default(), Context { unicode_map: Some(map) }] {
                let mut transformed = value.to_vec();
                t.apply(&mut transformed, &mut buffers, &context);
                assert_eq!(transformed, value, "{t:?} changes {value:?}");
            }
        }
    }

    #[test]
    fn a_transformation_said_to_leave_a_value_unchanged_does() {
        let mut map = UnicodeMap::default();
        map.set(0x0391, b'A');
        let mut skipped = vec![0u64; Transformation::ALL.len()];

        // Every value of up to two bytes.
        check(b"", &map, &mut skipped);
        for a in 0..=255u8 {
            check(&[a], &map, &mut skipped);
            for b in 0..=255u8 {
                check(&[a, b], &map, &mut skipped);
            }
        }

        // Every value of three and four bytes over one byte of each kind
        // and what the transformations look for around them.
        let alphabet: Vec<u8> = b"aAxX0159fF%+&\\\0\x80\xa0\xc2 \t\n/*-#<.\"'^,;()>!=:u_~`|$@[]{}?".to_vec();
        for &a in &alphabet {
            for &b in &alphabet {
                for &c in &alphabet {
                    check(&[a, b, c], &map, &mut skipped);
                }
            }
        }
        let fewer: Vec<u8> = b"aX0f%+&\\\0\xc2\xa0 \n/*-#<.'(;>u".to_vec();
        for &a in &fewer {
            for &b in &fewer {
                for &c in &fewer {
                    for &d in &fewer {
                        check(&[a, b, c, d], &map, &mut skipped);
                    }
                }
            }
        }

        // Longer values: pieces the transformations decode, in a random
        // order, with plain text between them.
        let pieces: [&[u8]; 40] = [
            b"abc",
            b"ABC",
            b"123",
            b"0x41",
            b"0X4a",
            b"%41",
            b"%u0391",
            b"%zz",
            b"+",
            b"&lt;",
            b"&#x41;",
            b"&amp",
            b"\\x41",
            b"\\u0041",
            b"\\n",
            b"\\",
            b"\0",
            b"\xc2\xa0",
            b"\xe2\x82\xac",
            b"\xff",
            b" ",
            b"\t\r\n",
            b"/",
            b"/*",
            b"*/",
            b"--",
            b"#",
            b"<!--",
            b"-->",
            b"..",
            b"./",
            b"//",
            b"\"",
            b"'",
            b"^",
            b",",
            b";",
            b"(",
            b"a.b",
            b"_-_",
        ];
        let mut rng = StdRng::seed_from_u64(1);
        let mut value = Vec::new();
        for _ in 0..200_000 {
            value.clear();
            for _ in 0..rng.random_range(1..=6) {
                value.extend_from_slice(pieces[rng.random_range(0..pieces.len())]);
            }
            check(&value, &map, &mut skipped);
        }

        // The test means something: each transformation that can be
        // skipped was, on some value.
        for (i, &t) in Transformation::ALL.iter().enumerate() {
            let never = !t.leaves_unchanged(Classes::of(b""));
            assert_eq!(skipped[i] == 0, never, "{t:?}");
        }
    }

    #[test]
    fn cases() {
        assert!(Transformation::LowerCase.leaves_unchanged(Classes::of(b"abc_19")));
        assert!(!Transformation::LowerCase.leaves_unchanged(Classes::of(b"aBc")));
        assert!(Transformation::SqlHexDecode.leaves_unchanged(Classes::of(b"x41")));
        assert!(!Transformation::SqlHexDecode.leaves_unchanged(Classes::of(b"0x41")));
        assert!(!Transformation::Length.leaves_unchanged(Classes::of(b"")));
    }
}
