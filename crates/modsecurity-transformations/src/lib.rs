//! Pure functions that rewrite a value in place, so that a rule can match
//! what an attacker encoded or disguised: decoders, comment and white space
//! removal, path normalisation, digests.
//!
//! A [`Transformation`] is one of them; [`Transformation::apply`] runs it.
//! Nothing here knows about rules, or how they name a transformation: the
//! only outside input is the [`Context`] (the unicode map of
//! [`Transformation::UrlDecodeUni`]).
//!
//! ```
//! use modsecurity_transformations::{Scratch, Context, Transformation};
//!
//! let mut value = b"a%20b".to_vec();
//! Transformation::UrlDecode.apply(&mut value, &mut Scratch::default(), &Context::default());
//! assert_eq!(value, b"a b");
//! ```
//!
//! The decoders the engine also uses elsewhere (URL, base64) are in
//! `modsecurity-codec`.

#![forbid(unsafe_code)]

// A transformation is the `transform` of the module of its name. Those that
// are forms of one another share a module, which names each by what sets it
// apart (`case::lower`, `digest::md5`, `trim::left`). `escapes` has what
// several decoders use, and `unchanged` when none need run. The tests of a module
// call a transformation as a rule does, by its name: `LowerCase.of(b"A")`.
mod base64_decode;
mod base64_decode_ext;
mod base64_encode;
mod case;
mod cmd_line;
mod compress_whitespace;
mod css_decode;
mod digest;
mod escape_seq_decode;
mod escapes;
mod hex_decode;
mod hex_encode;
mod html_entity_decode;
mod js_decode;
mod length;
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
mod unchanged;
mod unicode_map;
mod url_decode;
mod url_decode_uni;
mod url_encode;
mod utf8_to_unicode;

pub use modsecurity_codec::classes::Classes;
pub use unicode_map::UnicodeMap;

/// Space a transformation may write a new value into, kept by the caller
/// from one value to the next so that its capacity is reused.
///
/// A transformation that cannot rewrite a value where it is (`HexEncode`
/// makes it longer) writes the new value here and swaps it with the old
/// one: both keep their capacity.
#[derive(Debug, Default)]
pub struct Scratch(Vec<u8>);

/// What a transformation may use besides the value.
#[derive(Debug, Clone, Copy, Default)]
pub struct Context<'a> {
    /// The map of `UrlDecodeUni`, when one is configured.
    pub unicode_map: Option<&'a UnicodeMap>,
}

/// Declares the transformations once: the enum and the list of them all.
macro_rules! transformations {
    ($($(#[$doc:meta])* $variant:ident,)*) => {
        /// A transformation.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Transformation {
            $($(#[$doc])* $variant,)*
        }

        impl Transformation {
            /// Every transformation.
            pub const ALL: &[Transformation] = &[$(Transformation::$variant,)*];
        }
    };
}

transformations! {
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
    /// Changes nothing.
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
    Sha256,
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
    /// Transforms `value`, with the space of `scratch` when it needs more
    /// than the value's own.
    pub fn apply(self, value: &mut Vec<u8>, Scratch(scratch): &mut Scratch, context: &Context<'_>) {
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
            T::Length => length::transform(value),
            T::LowerCase => case::lower(value),
            T::Md5 => digest::md5(value),
            T::None => {}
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
            T::Sha1 => digest::sha1(value),
            T::Sha256 => digest::sha256(value),
            T::SqlHexDecode => sql_hex_decode::transform(value),
            T::Trim => trim::both(value),
            T::TrimLeft => trim::left(value),
            T::TrimRight => trim::right(value),
            T::UpperCase => case::upper(value),
            T::UrlDecode => url_decode::transform(value),
            T::UrlDecodeUni => url_decode_uni::transform(value, context.unicode_map),
            T::UrlEncode => url_encode::transform(value, scratch),
            T::Utf8ToUnicode => utf8_to_unicode::transform(value, scratch),
        }
    }
}

/// For the tests of the modules.
#[cfg(test)]
impl Transformation {
    /// What the transformation gives for `input`, without a unicode map.
    pub(crate) fn of(self, input: &[u8]) -> Vec<u8> {
        self.of_in_context(input, &Context::default())
    }

    /// What the transformation gives for `input` with the unicode map
    /// `map`.
    pub(crate) fn of_with_map(self, input: &[u8], map: &UnicodeMap) -> Vec<u8> {
        self.of_in_context(input, &Context { unicode_map: Some(map) })
    }

    fn of_in_context(self, input: &[u8], context: &Context<'_>) -> Vec<u8> {
        let mut value = input.to_vec();
        self.apply(&mut value, &mut Scratch::default(), context);
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut scratch = Scratch::default();
        for &t in Transformation::ALL {
            for input in &inputs {
                for context in [Context::default(), Context { unicode_map: Some(&map) }] {
                    let mut v = input.clone();
                    t.apply(&mut v, &mut scratch, &context);
                    if t == T::Length {
                        assert_eq!(v, input.len().to_string().as_bytes());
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
        for t in [T::Utf8ToUnicode, T::UrlDecodeUni, T::HtmlEntityDecode, T::JsDecode, T::CssDecode, T::RemoveNulls] {
            value = t.of(&value);
        }
        assert_eq!(value, b"<script >alert(1)</script>");
    }

    /// What a transformation gives does not depend on what an earlier one
    /// left in the scratch space.
    #[test]
    fn a_used_scratch_gives_the_same_value() {
        let inputs: [&[u8]; 6] = [b"", b"a", b"Zm9vYmFy", b"\xc3\xa9 %41 &amp;", b"Zm9vY===", b"0x41/*b*/"];
        let mut used = Scratch::default();
        let long: Vec<u8> = (0..=255).cycle().take(3000).collect();
        for &t in Transformation::ALL {
            for input in inputs {
                let mut fresh = input.to_vec();
                t.apply(&mut fresh, &mut Scratch::default(), &Context::default());
                // Leave a long value of another transformation in `used`.
                T::Base64Encode.apply(&mut long.clone(), &mut used, &Context::default());
                let mut again = input.to_vec();
                t.apply(&mut again, &mut used, &Context::default());
                assert_eq!(again, fresh, "{t:?} of {:?}", input.escape_ascii().to_string());
            }
        }
    }
}
