//! The SecLang transformations (`t:lowercase`, `t:urlDecodeUni`, ...): pure
//! functions that rewrite a value in place.
//!
//! A [`Transformation`] names one of them; [`Transformation::apply`] runs
//! it. Nothing here knows about rules or transactions: the only outside
//! input is the [`Context`] (the unicode map of `t:urlDecodeUni`).
//!
//! ```
//! use modsecurity_transformations::{Buffers, Context, Transformation};
//!
//! let t = Transformation::from_name("urlDecode").unwrap();
//! let mut value = b"a%20b".to_vec();
//! t.apply(&mut value, &mut Buffers::default(), &Context::default());
//! assert_eq!(value, b"a b");
//! ```
//!
//! The decoders the engine also uses elsewhere (URL, base64) are in
//! `modsecurity-codec`.

#![forbid(unsafe_code)]

mod base64_decode;
mod base64_decode_ext;
mod base64_encode;
mod case;
mod classes;
mod cmd_line;
mod compress_whitespace;
mod css_decode;
mod escape_seq_decode;
mod hex_decode;
mod hex_encode;
mod html_entity_decode;
mod js_decode;
mod normalise_path;
mod parity_7bit;
mod remove_comments;
mod remove_comments_char;
mod remove_nulls;
mod remove_whitespace;
mod replace_comments;
mod replace_nulls;
mod sql_hex_decode;
mod trim;
mod unicode_map;
mod url_decode_uni;
mod url_encode;
mod utf8_to_unicode;

pub use classes::Classes;
use sha1::Digest;
pub use unicode_map::UnicodeMap;

/// Space a transformation may write a new value into, kept by the caller
/// from one value to the next so that its capacity is reused.
///
/// A transformation that cannot rewrite a value where it is (`t:hexEncode`
/// makes it longer) writes the new value here and swaps it with the old
/// one: both buffers keep their capacity.
#[derive(Debug, Default)]
pub struct Buffers {
    scratch: Vec<u8>,
}

/// What a transformation may use besides the value.
#[derive(Debug, Clone, Copy, Default)]
pub struct Context<'a> {
    /// The map of `t:urlDecodeUni`, when one is configured.
    pub unicode_map: Option<&'a UnicodeMap>,
}

/// A transformation function (`t:xxx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transformation {
    Base64Decode,
    Base64DecodeExt,
    Base64Encode,
    CmdLine,
    CompressWhitespace,
    CssDecode,
    EscapeSeqDecode,
    HexDecode,
    HexEncode,
    HtmlEntityDecode,
    JsDecode,
    Length,
    LowerCase,
    Md5,
    /// `t:none`: changes nothing; rules use it to discard the
    /// transformations listed before it.
    None,
    NormalisePath,
    NormalisePathWin,
    ParityEven7bit,
    ParityOdd7bit,
    ParityZero7bit,
    RemoveComments,
    RemoveCommentsChar,
    RemoveNulls,
    RemoveWhitespace,
    ReplaceComments,
    ReplaceNulls,
    Sha1,
    SqlHexDecode,
    Trim,
    TrimLeft,
    TrimRight,
    UpperCase,
    UrlDecode,
    UrlDecodeUni,
    UrlEncode,
    Utf8ToUnicode,
}

use Transformation as T;

impl Transformation {
    /// Every transformation, in the order of their names.
    pub const ALL: &[Transformation] = &[
        T::Base64Decode,
        T::Base64DecodeExt,
        T::Base64Encode,
        T::CmdLine,
        T::CompressWhitespace,
        T::CssDecode,
        T::EscapeSeqDecode,
        T::HexDecode,
        T::HexEncode,
        T::HtmlEntityDecode,
        T::JsDecode,
        T::Length,
        T::LowerCase,
        T::Md5,
        T::None,
        T::NormalisePath,
        T::NormalisePathWin,
        T::ParityEven7bit,
        T::ParityOdd7bit,
        T::ParityZero7bit,
        T::RemoveComments,
        T::RemoveCommentsChar,
        T::RemoveNulls,
        T::RemoveWhitespace,
        T::ReplaceComments,
        T::ReplaceNulls,
        T::Sha1,
        T::SqlHexDecode,
        T::Trim,
        T::TrimLeft,
        T::TrimRight,
        T::UpperCase,
        T::UrlDecode,
        T::UrlDecodeUni,
        T::UrlEncode,
        T::Utf8ToUnicode,
    ];

    /// The transformation a rule names after `t:` (`lowercase`,
    /// `urlDecodeUni`, ...), whatever its case; `None` for an unknown
    /// name. `normalizePath` and `normalizePathWin` are also accepted.
    pub fn from_name(name: &str) -> Option<Transformation> {
        let alias = [("normalizePath", T::NormalisePath), ("normalizePathWin", T::NormalisePathWin)];
        let mut names = Self::ALL.iter().map(|&t| (t.name(), t)).chain(alias);
        names.find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, t)| t)
    }

    /// The name of the transformation as the SecLang reference spells it
    /// (`urlDecodeUni`, `utf8toUnicode`), without `t:`.
    pub fn name(self) -> &'static str {
        match self {
            T::Base64Decode => "base64Decode",
            T::Base64DecodeExt => "base64DecodeExt",
            T::Base64Encode => "base64Encode",
            T::CmdLine => "cmdLine",
            T::CompressWhitespace => "compressWhitespace",
            T::CssDecode => "cssDecode",
            T::EscapeSeqDecode => "escapeSeqDecode",
            T::HexDecode => "hexDecode",
            T::HexEncode => "hexEncode",
            T::HtmlEntityDecode => "htmlEntityDecode",
            T::JsDecode => "jsDecode",
            T::Length => "length",
            T::LowerCase => "lowercase",
            T::Md5 => "md5",
            T::None => "none",
            T::NormalisePath => "normalisePath",
            T::NormalisePathWin => "normalisePathWin",
            T::ParityEven7bit => "parityEven7bit",
            T::ParityOdd7bit => "parityOdd7bit",
            T::ParityZero7bit => "parityZero7bit",
            T::RemoveComments => "removeComments",
            T::RemoveCommentsChar => "removeCommentsChar",
            T::RemoveNulls => "removeNulls",
            T::RemoveWhitespace => "removeWhitespace",
            T::ReplaceComments => "replaceComments",
            T::ReplaceNulls => "replaceNulls",
            T::Sha1 => "sha1",
            T::SqlHexDecode => "sqlHexDecode",
            T::Trim => "trim",
            T::TrimLeft => "trimLeft",
            T::TrimRight => "trimRight",
            T::UpperCase => "uppercase",
            T::UrlDecode => "urlDecode",
            T::UrlDecodeUni => "urlDecodeUni",
            T::UrlEncode => "urlEncode",
            T::Utf8ToUnicode => "utf8toUnicode",
        }
    }

    /// Whether what the transformation gives for a value depends on the
    /// [`Context`] (the unicode map of `t:urlDecodeUni`), and not only on
    /// the value.
    pub fn uses_context(self) -> bool {
        self == T::UrlDecodeUni
    }

    /// Transforms `value`, with the space of `buffers` when it needs more
    /// than the value's own.
    pub fn apply(self, value: &mut Vec<u8>, buffers: &mut Buffers, context: &Context<'_>) {
        let scratch = &mut buffers.scratch;
        match self {
            T::Base64Decode => base64_decode::transform(value, scratch),
            T::Base64DecodeExt => base64_decode_ext::transform(value, scratch),
            T::Base64Encode => base64_encode::transform(value, scratch),
            T::CmdLine => cmd_line::transform(value),
            T::CompressWhitespace => compress_whitespace::transform(value),
            T::CssDecode => css_decode::transform(value),
            T::EscapeSeqDecode => escape_seq_decode::transform(value),
            T::HexDecode => hex_decode::transform(value),
            T::HexEncode => hex_encode::transform(value, scratch),
            T::HtmlEntityDecode => html_entity_decode::transform(value),
            T::JsDecode => js_decode::transform(value),
            T::Length => {
                use std::io::Write;
                let len = value.len();
                value.clear();
                // Writing to a Vec cannot fail.
                let _ = write!(value, "{len}");
            }
            T::LowerCase => case::lower(value),
            T::UpperCase => case::upper(value),
            T::Md5 => {
                let digest = md5::Md5::digest(&*value);
                value.clear();
                value.extend_from_slice(&digest);
            }
            T::Sha1 => {
                let digest = sha1::Sha1::digest(&*value);
                value.clear();
                value.extend_from_slice(&digest);
            }
            T::NormalisePath => normalise_path::transform(value),
            T::NormalisePathWin => normalise_path::transform_win(value),
            T::ParityEven7bit => parity_7bit::even(value),
            T::ParityOdd7bit => parity_7bit::odd(value),
            T::ParityZero7bit => parity_7bit::zero(value),
            T::RemoveComments => remove_comments::transform(value),
            T::RemoveCommentsChar => remove_comments_char::transform(value),
            T::RemoveNulls => remove_nulls::transform(value),
            T::RemoveWhitespace => remove_whitespace::transform(value),
            T::ReplaceComments => replace_comments::transform(value),
            T::ReplaceNulls => replace_nulls::transform(value),
            T::SqlHexDecode => sql_hex_decode::transform(value),
            T::Trim => trim::trim(value),
            T::TrimLeft => trim::ltrim(value),
            T::TrimRight => trim::rtrim(value),
            T::UrlDecode => {
                modsecurity_codec::url::decode_form(value);
            }
            T::UrlDecodeUni => url_decode_uni::transform(value, context.unicode_map),
            T::UrlEncode => url_encode::transform(value, scratch),
            T::Utf8ToUnicode => utf8_to_unicode::transform(value, scratch),
            T::None => {}
        }
    }
}

/// For the tests of the modules.
#[cfg(test)]
impl Transformation {
    /// What the transformation gives for `input`, without a unicode map.
    pub(crate) fn of(self, input: &[u8]) -> Vec<u8> {
        let mut value = input.to_vec();
        self.apply(&mut value, &mut Buffers::default(), &Context::default());
        value
    }
}

/// Helpers for the tests of the modules.
#[cfg(test)]
pub(crate) mod testing {
    /// Calls `check` with every value of up to `max_len` bytes from
    /// `alphabet`: for comparing an implementation with a reference.
    pub(crate) fn every_input(alphabet: &[u8], max_len: usize, mut check: impl FnMut(&[u8])) {
        let mut value = Vec::with_capacity(max_len);
        fn extend(value: &mut Vec<u8>, alphabet: &[u8], max_len: usize, check: &mut impl FnMut(&[u8])) {
            check(value);
            if value.len() < max_len {
                for &byte in alphabet {
                    value.push(byte);
                    extend(value, alphabet, max_len, check);
                    value.pop();
                }
            }
        }
        extend(&mut value, alphabet, max_len, &mut check);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(name: &str, input: &[u8]) -> Vec<u8> {
        Transformation::from_name(name).unwrap().of(input)
    }

    #[test]
    fn names() {
        assert_eq!(Transformation::from_name("LowerCase"), Some(T::LowerCase));
        assert_eq!(Transformation::from_name("normalizePathWin"), Some(T::NormalisePathWin));
        assert_eq!(Transformation::from_name("cmdLine"), Some(T::CmdLine));
        assert_eq!(Transformation::from_name("trimLeftX"), None);
        assert_eq!(Transformation::from_name("transformation"), None);
        assert_eq!(Transformation::from_name("NORMALISEPATH"), Some(T::NormalisePath));
        // Every transformation is in ALL once, and its name finds it.
        let mut seen = std::collections::HashSet::new();
        for &t in Transformation::ALL {
            assert!(seen.insert(t), "{t:?}");
            assert_eq!(Transformation::from_name(t.name()), Some(t));
            assert_eq!(Transformation::from_name(&t.name().to_ascii_uppercase()), Some(t));
        }
        assert_eq!(Transformation::ALL.len(), 36);
        assert!(Transformation::ALL.is_sorted_by_key(|t| t.name().to_ascii_lowercase()));
    }

    #[test]
    fn simple_kinds() {
        assert_eq!(apply("length", b"abcd"), b"4");
        assert_eq!(apply("uppercase", b"aB1"), b"AB1");
        assert_eq!(apply("lowercase", b"ab1"), b"ab1");
        assert_eq!(apply("trimLeft", b" a "), b"a ");
        assert_eq!(apply("trimRight", b" a "), b" a");
        assert_eq!(apply("urlDecode", b"a%41+"), b"aA ");
        assert_eq!(modsecurity_codec::hex::encode(&apply("md5", b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(modsecurity_codec::hex::encode(&apply("sha1", b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(apply("none", b"x"), b"x");
        assert_eq!(apply("normalizePathWin", b"a\\b"), b"a/b");
    }

    /// No transformation panics, whatever the value: empty, every byte
    /// value, and escapes or comments cut short at the end.
    #[test]
    fn every_transformation_takes_any_value() {
        let all: Vec<u8> = (0..=255).collect();
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new(), all.clone(), all.iter().rev().copied().collect()];
        let tails: [&[u8]; 27] = [
            b"\\",
            b"\\x",
            b"\\x4",
            b"\\u",
            b"\\u12",
            b"\\0",
            b"%",
            b"%4",
            b"%u",
            b"%u00",
            b"&",
            b"&#",
            b"&#x",
            b"&amp",
            b"/*",
            b"<!-",
            b"<!--",
            b"--",
            b"#",
            b"0x",
            b"0x4",
            b"/..",
            b"/.",
            b".",
            b"\\..",
            b"\xc3",
            b"\xf0\x9f",
        ];
        for tail in tails {
            inputs.push(tail.to_vec());
            inputs.push([b"a".as_slice(), tail].concat());
        }
        let mut map = UnicodeMap::default();
        map.set(0x0041, b'Z');
        let mut buffers = Buffers::default();
        for &t in Transformation::ALL {
            let name = t.name();
            for input in &inputs {
                for context in [Context::default(), Context { unicode_map: Some(&map) }] {
                    let mut v = input.clone();
                    t.apply(&mut v, &mut buffers, &context);
                    if t == T::Length {
                        assert_eq!(v, input.len().to_string().as_bytes(), "{name}");
                    }
                }
            }
        }
    }

    /// The transformations of a rule of the CRS (941110) give the tag of a
    /// script written with full-width brackets (an argument, already
    /// URL-decoded).
    #[test]
    fn a_chain_decodes_full_width_brackets() {
        let mut value = "＜script ＞alert(1)＜/script＞".as_bytes().to_vec();
        for name in ["utf8toUnicode", "urlDecodeUni", "htmlEntityDecode", "jsDecode", "cssDecode", "removeNulls"] {
            value = Transformation::from_name(name).unwrap().of(&value);
        }
        assert_eq!(value, b"<script >alert(1)</script>");
    }

    /// What a transformation gives does not depend on what an earlier one
    /// left in the buffers.
    #[test]
    fn used_buffers_give_the_same_value() {
        let inputs: [&[u8]; 6] = [b"", b"a", b"Zm9vYmFy", b"\xc3\xa9 %41 &amp;", b"Zm9vY===", b"0x41/*b*/"];
        let mut used = Buffers::default();
        let long: Vec<u8> = (0..=255).cycle().take(3000).collect();
        for &t in Transformation::ALL {
            for input in inputs {
                let mut fresh = input.to_vec();
                t.apply(&mut fresh, &mut Buffers::default(), &Context::default());
                // Leave a long value of another transformation in `used`.
                T::Base64Encode.apply(&mut long.clone(), &mut used, &Context::default());
                let mut again = input.to_vec();
                t.apply(&mut again, &mut used, &Context::default());
                assert_eq!(again, fresh, "t:{} of {:?}", t.name(), input.escape_ascii().to_string());
            }
        }
    }

    #[test]
    fn url_decode_uni_uses_the_map_of_the_context() {
        let mut map = UnicodeMap::default();
        map.set(0x0041, b'Z');
        let mut v = b"%u0041%u0042".to_vec();
        T::UrlDecodeUni.apply(&mut v, &mut Buffers::default(), &Context { unicode_map: Some(&map) });
        assert_eq!(v, b"ZB");
        let mut v = b"%u0041".to_vec();
        T::UrlDecodeUni.apply(&mut v, &mut Buffers::default(), &Context::default());
        assert_eq!(v, b"A");
    }
}
